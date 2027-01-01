//! Centralized `~/.lpm` path layer.
//!
//! Before this module, every crate that needed a machine-global path computed
//! it independently by reading `HOME` / `USERPROFILE` or calling
//! `dirs::home_dir()`, then joining `.lpm` + a crate-specific subpath. That
//! pattern made testing hard (no single injection point for a fake root) and
//! it let the global layout drift silently as new crates were added.
//!
//! Everything downstream now goes through [`LpmRoot`]. Paths are computed
//! once at startup (respecting `$LPM_HOME` for test / power-user overrides)
//! and passed around as a typed value.
//!
//! ## Layout
//!
//! ```text
//! <root>/
//!   bin/                          ← unix symlinks / Windows shim triples (on PATH)
//!   cache/
//!     metadata/                   ← registry metadata cache (lpm-registry)
//!     tasks/                      ← task cache (lpm-task)
//!     dlx/                        ← ephemeral dlx installs (lpm-runner) — was ~/.lpm/dlx-cache/
//!     mcp/                        ← verified MCP server runtime
//!     .clean.lock                 ← serializes concurrent `cache clean` ops
//!     .mcp.lock                   ← coordinates MCP refresh, execution, and cleanup
//!   engines/                      ← managed engine installs with preserved layouts
//!   store/
//!     v2/                         ← default virtual store
//!     v3/                         ← experimental file-CAS virtual store
//!     v1/                         ← explicit legacy rollback + upgrade compatibility
//!     .gc.lock                    ← serializes `store gc`
//!   global/
//!     manifest.toml               ← [packages.*] active + [pending.*] in-flight + [aliases] + [tombstones]
//!     build-state.json            ← pending blocked scripts (reuses lpm-cli BuildState shape)
//!     trusted-dependencies.json   ← GlobalTrustFile; parallel to project `package.json`'s lpm.trustedDependencies
//!     wal.jsonl                   ← framed write-ahead log for crash recovery
//!     .tx.lock                    ← fs2 advisory lock for install tx critical sections
//!     .tx.lock.pid                ← best-effort PID of current holder (unlinked on clean exit)
//!     installs/
//!       <name>@<ver>/             ← per-package isolated install root
//!         .lpm-install-ready      ← durable completeness marker
//!         lpm.lock
//!         node_modules/
//!         .lpm/
//! ```
//!
//! ## Testing
//!
//! Tests use [`LpmRoot::from_dir`] to inject a `tempfile::TempDir` as the
//! root. [`LpmRoot::from_env`] is strictly for production startup and is
//! the single canonical entry point for deciding where machine-global state
//! lives on a real user's machine.

use crate::LpmError;
use crate::color::Painted;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// `service` as the LPM root from the environment names it in the OS
/// credential store; see [`LpmRoot::credential_service`]. Without a
/// resolvable root the bare name is used.
pub fn credential_service(service: &str) -> String {
    scoped_service(service, credential_scope_from_env().as_deref())
}

fn scoped_service(service: &str, scope: Option<&str>) -> String {
    match scope {
        Some(scope) => format!("{service}:{scope}"),
        None => service.to_owned(),
    }
}

/// The environment's credential scope, resolved once per value of the
/// variables that choose the root, as credential-store paths ask for it
/// on every entry they touch.
fn credential_scope_from_env() -> Option<String> {
    type Key = [Option<OsString>; 3];
    static CACHE: std::sync::Mutex<Option<(Key, Option<String>)>> = std::sync::Mutex::new(None);
    let key: Key = ["LPM_HOME", "HOME", "USERPROFILE"].map(std::env::var_os);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((cached, scope)) = cache.as_ref()
        && *cached == key
    {
        return scope.clone();
    }
    let scope = LpmRoot::from_env()
        .ok()
        .and_then(|root| root.credential_scope());
    *cache = Some((key, scope.clone()));
    scope
}

/// Whether `component` names a Windows reserved device (with or without an
/// extension).
pub fn is_windows_reserved_component(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or_default();
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

/// A Windows verbatim path (`\\?\C:\work\app`) as people and shells write
/// it (`C:\work\app`), when dropping the prefix keeps its meaning: a drive
/// path with no `/`, no `.` or `..` component, and no component ending in a
/// dot or space, which the plain form would rewrite.
pub fn plain_drive_path(verbatim: &str) -> Option<&str> {
    let rest = verbatim.strip_prefix(r"\\?\")?;
    let path = match rest.as_bytes() {
        [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic() => &rest[3..],
        _ => return None,
    };
    let unchanged_by_win32 = !path.contains('/')
        && path
            .split('\\')
            .filter(|part| !part.is_empty())
            .all(|part| {
                part != "."
                    && part != ".."
                    && !part.ends_with('.')
                    && !part.ends_with(' ')
                    && !is_windows_reserved_component(
                        part.split('.').next().unwrap_or(part).trim_end(),
                    )
            });
    unchanged_by_win32.then_some(rest)
}

/// A location as one comparable value: canonical where it exists, else its
/// nearest existing ancestor made canonical with the rest appended, so the
/// value doesn't change when the location is created.
pub fn canonical_identity(path: &Path) -> PathBuf {
    let mut missing = Vec::new();
    let mut current = path;
    loop {
        if let Ok(mut canonical) = std::fs::canonicalize(current) {
            canonical.extend(missing.iter().rev());
            return canonical;
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name.to_os_string());
                current = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Filename of the durable completeness marker written into every
/// global install root. The marker is written **only after** the
/// extract / link / lockfile / bin-targets pipeline has fully
/// finished, and it is the load-bearing signal `is_ready()` and
/// `validate_install_root()` use to decide whether a partial install
/// is bootable.
///
/// Ephemeral (dlx) installs do NOT use this marker — they rely on the cheaper
/// `{package.json, node_modules/.bin}` pair plus mtime-based TTL.
pub const INSTALL_READY_MARKER: &str = ".lpm-install-ready";

/// Typed handle for the `~/.lpm/` directory tree.
///
/// Prefer passing `&LpmRoot` between crates over raw `PathBuf`s — it makes
/// call sites self-documenting and lets tests inject a fake home without
/// touching `$HOME` or `$LPM_HOME`.
#[derive(Debug, Clone)]
pub struct LpmRoot {
    home: PathBuf,
}

impl LpmRoot {
    /// Resolve the LPM root from the environment.
    ///
    /// Precedence:
    /// 1. `$LPM_HOME` if set (used by tests and power users)
    /// 2. `$HOME/.lpm` on Unix
    /// 3. `$USERPROFILE\.lpm` on Windows (via `dirs::home_dir`)
    ///
    /// A relative `$LPM_HOME` is taken against the current directory, so
    /// every crate resolves the same absolute root.
    ///
    /// Returns an error only when no home directory can be resolved, which
    /// on a sanely configured system is essentially never. This function
    /// performs **no** filesystem I/O beyond reading the current directory
    /// and is safe to call from any command path, including read-only ones
    /// like `--help`.
    pub fn from_env() -> Result<Self, LpmError> {
        if let Some(explicit) = std::env::var_os("LPM_HOME")
            && !explicit.is_empty()
        {
            return Ok(LpmRoot {
                home: std::path::absolute(PathBuf::from(explicit)).map_err(LpmError::Io)?,
            });
        }

        let home = dirs::home_dir().ok_or_else(|| {
            LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "could not determine home directory (neither $LPM_HOME nor $HOME / $USERPROFILE is set)",
            ))
        })?;

        Ok(LpmRoot {
            home: home.join(".lpm"),
        })
    }

    /// Build an `LpmRoot` pointing at an explicit directory. For tests and
    /// internal migration helpers only.
    pub fn from_dir(home: impl Into<PathBuf>) -> Self {
        LpmRoot { home: home.into() }
    }

    // ─── Core accessors ─────────────────────────────────────────────

    pub fn root(&self) -> &Path {
        &self.home
    }

    /// The root's location as one comparable value: canonical where it
    /// exists, else its nearest existing ancestor made canonical with the
    /// rest appended, so the value doesn't change when the root is created.
    pub fn identity(&self) -> PathBuf {
        canonical_identity(&self.home)
    }

    /// Whether this is the user's default root, `~/.lpm`, by identity.
    pub fn is_default(&self) -> bool {
        dirs::home_dir().is_some_and(|home| self.is_default_for(&home))
    }

    /// Whether this is the default root, `.lpm`, of the user whose home
    /// directory is `user_home`, by identity.
    pub fn is_default_for(&self, user_home: &Path) -> bool {
        canonical_identity(&user_home.join(".lpm")) == self.identity()
    }

    /// `service` as this root names it in the OS credential store. The
    /// default root keeps the bare name; another root appends a digest of
    /// its identity, so its login and env keys stay apart from the default
    /// root's and each root's locks guard only its own entries.
    pub fn credential_service(&self, service: &str) -> String {
        scoped_service(service, self.credential_scope().as_deref())
    }

    /// The suffix [`Self::credential_service`] appends: `None` for the
    /// default root, else 16 hex digits of a digest of the root's identity.
    pub fn credential_scope(&self) -> Option<String> {
        if self.is_default() {
            return None;
        }
        Some(self.identity_digest())
    }

    /// [`Self::credential_scope`] for the user whose home directory is
    /// `user_home`, for a process that doesn't take it from the environment.
    pub fn credential_scope_for(&self, user_home: &Path) -> Option<String> {
        (!self.is_default_for(user_home)).then(|| self.identity_digest())
    }

    fn identity_digest(&self) -> String {
        use sha2::Digest as _;
        use std::fmt::Write as _;
        let digest = sha2::Sha256::digest(self.identity().as_os_str().as_encoded_bytes());
        let mut scope = String::with_capacity(16);
        for byte in &digest[..8] {
            let _ = write!(scope, "{byte:02x}");
        }
        scope
    }

    // ─── Store ──────────────────────────────────────────────────────

    pub fn store_root(&self) -> PathBuf {
        self.home.join("store")
    }

    /// Legacy v1 store root retained for explicit rollback, migration,
    /// verification, and cleanup. Do not remove this accessor while direct
    /// upgrades from a v1-writing release remain supported.
    pub fn store_v1(&self) -> PathBuf {
        self.store_root().join("v1")
    }

    /// Path to the store's reader/writer lock file.
    ///
    /// `lpm install` and other store-reading commands acquire it as
    /// shared (multiple readers OK); `lpm cache prune --apply` and
    /// `lpm store clean` acquire it as exclusive (waits for in-flight
    /// readers, then blocks new ones until done).
    ///
    /// On-disk path is `~/.lpm/store/.gc.lock` for backwards
    /// compatibility — pre-rename in-flight processes still see the
    /// same file. Renamed from `store_gc_lock` because the lock now
    /// serializes more than gc against itself.
    pub fn store_lock(&self) -> PathBuf {
        self.store_root().join(".gc.lock")
    }

    /// Held shared by a workspace install for as long as it may still go back to
    /// what its projects linked to before, which their records no longer name.
    /// `lpm cache prune --apply` takes it exclusively.
    pub fn undoable_installs_lock(&self) -> PathBuf {
        self.store_root().join(".undoable-installs.lock")
    }

    // ─── Cache ──────────────────────────────────────────────────────

    pub fn cache_root(&self) -> PathBuf {
        self.home.join("cache")
    }

    pub fn cache_metadata(&self) -> PathBuf {
        self.cache_root().join("metadata")
    }

    /// Sigstore attestation snapshots captured per `@name@version` during
    /// install-time provenance-drift checks. Nested under `cache/metadata`
    /// deliberately so the existing `lpm cache clean metadata` sweep already
    /// invalidates it — no new cache category, no new command surface.
    pub fn cache_metadata_attestations(&self) -> PathBuf {
        self.cache_metadata().join("attestations")
    }

    /// Versions recorded per Node binary, so later commands can skip
    /// `node --version`. Nested under `cache/metadata` so `lpm cache clean
    /// metadata` removes them without a new cache category.
    pub fn cache_node_versions(&self) -> PathBuf {
        self.cache_metadata().join("node-versions")
    }

    pub fn cache_tasks(&self) -> PathBuf {
        self.cache_root().join("tasks")
    }

    pub fn cache_dlx(&self) -> PathBuf {
        self.cache_root().join("dlx")
    }

    /// The npm MCP server runtime `lpm mcp serve` installed before it
    /// served natively. Used only to remove it; do not read or write
    /// through this path in new code.
    pub fn retired_mcp_runtime(&self) -> PathBuf {
        self.cache_root().join("mcp")
    }

    /// The lock an older `lpm` holds shared while it runs
    /// [`Self::retired_mcp_runtime`].
    pub fn retired_mcp_runtime_lock(&self) -> PathBuf {
        self.cache_root().join(".mcp.lock")
    }

    pub fn cache_clean_lock(&self) -> PathBuf {
        self.cache_root().join(".clean.lock")
    }

    /// Legacy dlx cache location. Used only by the one-shot migration; do not
    /// read or write through this path in new code.
    pub fn legacy_dlx_cache(&self) -> PathBuf {
        self.home.join("dlx-cache")
    }

    // ─── Bin (PATH-exposed shims) ──────────────────────────────────

    pub fn bin_dir(&self) -> PathBuf {
        self.home.join("bin")
    }

    // ─── Plugins (versioned per-name machine-global binaries) ───────

    /// Root of the plugin tree: `~/.lpm/plugins/`.
    /// Plugins are stored as `<plugins_root>/<name>/<version>/<binary>`.
    pub fn plugins_root(&self) -> PathBuf {
        self.home.join("plugins")
    }

    /// Root of the managed-engine tree: `~/.lpm/engines/`.
    /// Engines are stored as `<engines_root>/<name>/<version>/<platform>/...`.
    pub fn engines_root(&self) -> PathBuf {
        self.home.join("engines")
    }

    // ─── Runner: port allocation state ─────────────────────────────

    /// Machine-global port-allocation state at `~/.lpm/ports.toml`.
    /// Consumed by `lpm-runner` to coordinate dev-server ports across
    /// concurrent project invocations.
    pub fn ports_toml(&self) -> PathBuf {
        self.home.join("ports.toml")
    }

    /// Cross-process lock covering dev-service port selection and persistence.
    pub fn ports_lock(&self) -> PathBuf {
        self.home.join(".ports.lock")
    }

    /// Active `lpm dev` endpoint records used by standalone tunnel discovery.
    pub fn dev_sessions_dir(&self) -> PathBuf {
        self.home.join("dev-sessions")
    }

    /// State of the Sessions menu and its cached remote cache checks.
    pub fn sessions_dir(&self) -> PathBuf {
        self.home.join("sessions")
    }

    /// Machine-global local proxy daemon state at `~/.lpm/proxy.json`.
    pub fn proxy_state(&self) -> PathBuf {
        self.home.join("proxy.json")
    }

    /// Local proxy control socket at `~/.lpm/proxy.sock` on Unix platforms.
    /// Windows control uses an owner-restricted named pipe derived by
    /// `lpm-proxy` from the LPM root.
    pub fn proxy_socket(&self) -> PathBuf {
        self.home.join("proxy.sock")
    }

    // ─── Global install tree ────────────────────────────────────────

    pub fn global_root(&self) -> PathBuf {
        self.home.join("global")
    }

    pub fn global_manifest(&self) -> PathBuf {
        self.global_root().join("manifest.toml")
    }

    pub fn global_installs(&self) -> PathBuf {
        self.global_root().join("installs")
    }

    pub fn global_build_state(&self) -> PathBuf {
        self.global_root().join("build-state.json")
    }

    pub fn global_trusted_deps(&self) -> PathBuf {
        self.global_root().join("trusted-dependencies.json")
    }

    pub fn global_wal(&self) -> PathBuf {
        self.global_root().join("wal.jsonl")
    }

    pub fn global_tx_lock(&self) -> PathBuf {
        self.global_root().join(".tx.lock")
    }

    pub fn global_tx_lock_pid(&self) -> PathBuf {
        self.global_root().join(".tx.lock.pid")
    }

    /// The install root for a specific `(name, version)` pair, under
    /// `global/installs/`. Name is sanitized: `@scope/pkg` becomes
    /// `@scope+pkg`, matching existing `lpm-store` conventions.
    ///
    /// M50: also normalises `\` to `+` on every platform. Pre-fix
    /// Windows treated `\` as a path separator, so a registry- or
    /// spec-supplied name like `..\\..\\target` would land
    /// `~/.lpm/global/installs/..\\..\\target@1.0.0/`, which the OS
    /// would interpret as `~/.lpm/global/target@1.0.0/` after parent
    /// traversal — outside the intended directory. Sanitising the
    /// backslash on all platforms keeps Unix and Windows behaviour
    /// in lockstep and removes the platform-specific escape.
    /// Null bytes and traversal segments are also collapsed; the
    /// caller is expected to have validated the name via
    /// `PackageName`, but this is the last line of defence for the
    /// pre-tombstone create/write/rollback path.
    pub fn install_root_for(&self, name: &str, version: &str) -> PathBuf {
        let safe_name = name
            .replace('\0', "")
            .replace("..", "_")
            .replace(['/', '\\'], "+");
        self.global_installs()
            .join(format!("{safe_name}@{version}"))
    }

    // ─── Known-projects registry ─────────────────────────────────────

    /// Machine-global registry of project directories that have ever
    /// completed an `lpm install`. Lives at
    /// `~/.lpm/known-projects.json`. Used by
    /// [`lpm cache prune`](../../lpm-cli-cache/src/cache.rs) as the
    /// root set when computing v2-store orphan reachability — every
    /// project here contributes its `node_modules/<dep>` symlinks
    /// to the "graph keys still in use" set; entries not reachable
    /// from any registered project are pruneable.
    ///
    /// Schema is owned by [`lpm_common::known_projects`]; see that
    /// module for the on-disk JSON shape, atomic-rewrite contract,
    /// and silent-drop policy for moved/deleted projects.
    pub fn known_projects(&self) -> PathBuf {
        self.home.join("known-projects.json")
    }

    // ─── Onboarding / notice markers ────────────────────────────────

    /// Sentinel file created after the first successful `install -g` on a
    /// host, used to suppress the PATH-onboarding banner on subsequent runs.
    pub fn path_hint_marker(&self) -> PathBuf {
        self.home.join(".path-hint-shown")
    }

    /// Sentinel file created after the one-time "cache clean semantics
    /// changed" banner fires, used to suppress it on subsequent runs.
    pub fn cache_clean_notice_marker(&self) -> PathBuf {
        self.home.join(".cache-clean-notice-shown")
    }

    /// Sentinel file created after the one-time network-filesystem warning
    /// fires, used to suppress it on subsequent runs.
    pub fn network_fs_notice_marker(&self) -> PathBuf {
        self.home.join(".network-fs-notice-shown")
    }
}

// ─── Advisory-lock helpers ────────────────────────────────────────────
//
// Writer-preference reader/writer protocol on top of three `fd-lock`
// flock-style files:
//
// - **data lock** (`<lock_path>`) — the actual access lock. Held shared
//   by readers in the body, held exclusive by writers in the body.
// - **writer-intent gate** (`<lock_path>.writer-intent`) — derived
//   automatically from the data lock path. Used to block new reader
//   admissions while a writer owns the gate.
// - **writer-queue baton** (`<lock_path>.writer-queue`) — derived
//   automatically. Held SHARED by every queued writer (including the
//   one currently in the body). Readers probe it with a non-blocking
//   EXCLUSIVE try; if the probe `WouldBlock`s, at least one writer is
//   queued and the reader backs off. Closes the multi-writer
//   starvation hole the gate alone leaves open: between W1 releasing
//   the gate and W2 polling for it, the kernel could otherwise let
//   queued readers grab gate-shared first and leapfrog W2.
//
// Reader flow:
//   1. Non-blocking probe of `writer-queue` exclusive. WouldBlock →
//      a writer is queued; back off. (Probe is microseconds; reader
//      releases queue immediately.)
//   2. Acquire `writer-intent` shared (queue is now empty so this is
//      uncontended in the steady state).
//   3. Acquire `data` shared.
//   4. Drop gate.
//   5. Body. Drop data on exit.
//
// Writer flow:
//   1. Acquire `writer-queue` shared. Multiple writers may queue
//      simultaneously; each one signals "I'm queued" to readers.
//   2. Acquire `writer-intent` exclusive. Blocks new readers from
//      passing the gate; existing in-body readers drain.
//   3. Acquire `data` exclusive. Waits for in-body readers to release.
//   4. Body.
//   5. Release in reverse order: data → gate → queue.
//
// Backwards-compatible with pre-turnstile processes: they only touch
// the data lock and don't observe the gate or queue. The protocol
// degrades between mixed-version processes, but in-flight pre-fix
// processes are bounded, so this is acceptable.

/// How long to wait under contention before emitting the
/// "waiting for…" hint message. Below this, brief contention stays
/// silent.
const LOCK_WAIT_HINT_AFTER: std::time::Duration = std::time::Duration::from_secs(1);
/// The longest wait between attempts at a contended lock, which a long
/// wait settles at: ten attempts a second cost next to nothing.
const LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
/// The first wait between attempts at a contended lock. Readers probe the
/// writer queue exclusively for a moment, so two readers probing at once
/// see contention that clears within microseconds.
const LOCK_POLL_FIRST: std::time::Duration = std::time::Duration::from_micros(50);

/// The waits between attempts at a contended lock: from `LOCK_POLL_FIRST`,
/// doubling up to `LOCK_POLL_INTERVAL`.
struct LockBackoff {
    next: std::time::Duration,
}

impl LockBackoff {
    const fn new() -> Self {
        Self {
            next: LOCK_POLL_FIRST,
        }
    }

    fn next_delay(&mut self) -> std::time::Duration {
        let delay = self.next;
        self.next = (delay * 2).min(LOCK_POLL_INTERVAL);
        delay
    }
}
const TEST_LOCK_CONTENTION_MARKER_ENV: &str = "LPM_TEST_LOCK_CONTENTION_MARKER";

type LockWaitCallback = Box<dyn FnOnce() + Send>;

#[derive(Clone, Copy)]
enum LockFileComponent {
    Data,
    WriterIntent,
    WriterQueue,
}

trait LockFileSource {
    fn display_path(&self) -> &Path;

    fn open(&self, component: LockFileComponent) -> std::io::Result<std::fs::File>;
}

struct AmbientLockFileSource<'a> {
    data_path: &'a Path,
}

impl LockFileSource for AmbientLockFileSource<'_> {
    fn display_path(&self) -> &Path {
        self.data_path
    }

    fn open(&self, component: LockFileComponent) -> std::io::Result<std::fs::File> {
        let path = match component {
            LockFileComponent::Data => self.data_path.to_path_buf(),
            LockFileComponent::WriterIntent => writer_intent_path_for(self.data_path),
            LockFileComponent::WriterQueue => writer_queue_path_for(self.data_path),
        };
        open_lock_file(&path)
    }
}

/// A retained capability for project-local lock files under `.lpm`.
#[derive(Debug)]
pub struct ProjectLockDirectory {
    directory: cap_std::fs::Dir,
    display: PathBuf,
    project_root: Option<cap_std::fs::Dir>,
}

impl ProjectLockDirectory {
    /// The retained directory containing this project's lock files.
    pub fn directory(&self) -> &cap_std::fs::Dir {
        &self.directory
    }

    /// Open or create `.lpm` relative to an already-open project or workspace
    /// root, keeping it out of git ([`crate::project_state`]).
    pub fn open_or_create(
        project_root: &cap_std::fs::Dir,
        project_display: &Path,
    ) -> Result<Self, LpmError> {
        let directory = crate::ensure_project_state_dir_in(project_root, project_display)
            .map_err(LpmError::Io)?;
        let retained_root = project_root.try_clone().map_err(LpmError::Io)?;
        Ok(Self {
            directory,
            display: crate::project_state_dir(project_display),
            project_root: Some(retained_root),
        })
    }

    /// Read-only fallback variant of [`Self::open_or_create`] for read-only
    /// project inspection commands (`publish --check`, `publish --dry-run --ignore-scripts`).
    ///
    /// On writable projects, behaves identically to [`Self::open_or_create`].
    /// When the project resides on a read-only filesystem or genuinely
    /// read-only directory, opens an existing `.lpm` directory read-only if
    /// present, or returns `Ok(None)` when `.lpm` does not exist so the caller
    /// can proceed without creating files.
    pub fn open_or_create_readonly_fallback(
        project_root: &cap_std::fs::Dir,
        project_display: &Path,
    ) -> Result<Option<Self>, LpmError> {
        Self::open_or_create_readonly_fallback_inner(project_root, project_display, false)
    }

    /// Stricter read-only fallback variant for dry-run commands that may run
    /// lifecycle scripts (`publish --dry-run` without `--ignore-scripts`).
    ///
    /// Only allows the read-only fallback when the project directory itself is
    /// genuinely read-only (never when the checkout is writable and only `.lpm`
    /// is read-only).
    pub fn open_or_create_exclusive_readonly_fallback(
        project_root: &cap_std::fs::Dir,
        project_display: &Path,
    ) -> Result<Option<Self>, LpmError> {
        Self::open_or_create_readonly_fallback_inner(project_root, project_display, true)
    }

    fn open_or_create_readonly_fallback_inner(
        project_root: &cap_std::fs::Dir,
        project_display: &Path,
        require_readonly_project_root: bool,
    ) -> Result<Option<Self>, LpmError> {
        use cap_fs_ext::DirExt as _;

        match Self::open_or_create(project_root, project_display) {
            Ok(dir) => Ok(Some(dir)),
            Err(err)
                if if require_readonly_project_root {
                    is_readonly_project_root_fallback_safe(project_root, &err)
                } else {
                    is_readonly_project_dir_fallback_safe(project_root, &err)
                } =>
            {
                match project_root.open_dir_nofollow(crate::PROJECT_STATE_DIR) {
                    Ok(directory) => {
                        let meta = directory.dir_metadata().map_err(LpmError::Io)?;
                        if !meta.is_dir() || capability_metadata_is_link_or_reparse(&meta) {
                            return Err(LpmError::Io(std::io::Error::other(format!(
                                "refusing project state path that is not a directory: {}",
                                crate::project_state_dir(project_display).display()
                            ))));
                        }
                        let retained_root = project_root.try_clone().map_err(LpmError::Io)?;
                        Ok(Some(Self {
                            directory,
                            display: crate::project_state_dir(project_display),
                            project_root: Some(retained_root),
                        }))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(LpmError::Io(e)),
                }
            }
            Err(err) => Err(err),
        }
    }

    /// Clone the retained directory capability for an independent lock acquisition.
    pub fn try_clone(&self) -> Result<Self, LpmError> {
        let project_root = self
            .project_root
            .as_ref()
            .map(cap_std::fs::Dir::try_clone)
            .transpose()
            .map_err(LpmError::Io)?;
        Ok(Self {
            directory: self.directory.try_clone().map_err(LpmError::Io)?,
            display: self.display.clone(),
            project_root,
        })
    }
}

/// Selects one of the stable project-local lock domains.
#[derive(Clone, Copy)]
pub enum ProjectLockKind {
    Install,
    Publish,
}

impl ProjectLockKind {
    fn file_name(self) -> &'static OsStr {
        match self {
            Self::Install => OsStr::new(".install.lock"),
            Self::Publish => OsStr::new(".publish.lock"),
        }
    }
}

struct CapabilityLockFileSource {
    directory: cap_std::fs::Dir,
    project_root: Option<cap_std::fs::Dir>,
    data_name: OsString,
    display_path: PathBuf,
}

impl CapabilityLockFileSource {
    fn new(directory: ProjectLockDirectory, kind: ProjectLockKind) -> Self {
        let data_name = kind.file_name().to_os_string();
        let display_path = directory.display.join(&data_name);
        Self {
            directory: directory.directory,
            project_root: directory.project_root,
            data_name,
            display_path,
        }
    }

    fn from_directory(
        directory: &cap_std::fs::Dir,
        display_directory: &Path,
        data_name: &OsStr,
    ) -> Result<Self, LpmError> {
        Ok(Self {
            directory: directory.try_clone().map_err(LpmError::Io)?,
            project_root: None,
            data_name: data_name.to_os_string(),
            display_path: display_directory.join(data_name),
        })
    }

    fn component_name(&self, component: LockFileComponent) -> OsString {
        match component {
            LockFileComponent::Data => self.data_name.clone(),
            LockFileComponent::WriterIntent => derived_lock_name(&self.data_name, "writer-intent"),
            LockFileComponent::WriterQueue => derived_lock_name(&self.data_name, "writer-queue"),
        }
    }
}

impl LockFileSource for CapabilityLockFileSource {
    fn display_path(&self) -> &Path {
        &self.display_path
    }

    fn open(&self, component: LockFileComponent) -> std::io::Result<std::fs::File> {
        let name = self.component_name(component);
        open_capability_lock_file(&self.directory, &name).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!(
                    "failed to open project lock component {}: {error}",
                    self.display_path.with_file_name(&name).display()
                ),
            )
        })
    }
}

/// Derive the writer-intent gate path from the data lock path.
/// `~/.lpm/store/.gc.lock` → `~/.lpm/store/.gc.lock.writer-intent`.
fn writer_intent_path_for(data_path: &Path) -> PathBuf {
    derived_lock_path(data_path, "writer-intent")
}

/// Derive the writer-queue baton path from the data lock path.
/// `~/.lpm/store/.gc.lock` → `~/.lpm/store/.gc.lock.writer-queue`.
fn writer_queue_path_for(data_path: &Path) -> PathBuf {
    derived_lock_path(data_path, "writer-queue")
}

fn derived_lock_path(data_path: &Path, suffix: &str) -> PathBuf {
    let mut p = data_path.to_path_buf();
    let new_name = format!(
        "{}.{suffix}",
        p.file_name().unwrap_or_default().to_string_lossy()
    );
    p.set_file_name(new_name);
    p
}

fn derived_lock_name(data_name: &OsStr, suffix: &str) -> OsString {
    let mut name = data_name.to_os_string();
    name.push(".");
    name.push(suffix);
    name
}

/// Default "waiting for…" message used by every wrapper that doesn't
/// pass its own. Single short line on stderr — enough to tell a user
/// "you're not stuck, another LPM process is in the way" without
/// claiming a PID we can't actually look up via `fd-lock`.
fn default_wait_hint() {
    eprintln!("{}", format_default_wait_hint());
}

fn format_default_wait_hint() -> String {
    format!(
        "{} Waiting for another lpm operation to finish...",
        "›".blue()
    )
}

/// An acquired advisory lock, owned without its guard so a handle can hold
/// it without borrowing (the guard is forgotten at acquisition). Dropping it
/// unlocks, then closes the file. A process spawned at that instant holds a
/// copy of the descriptor until it executes its program, and closing alone
/// would leave the lock held through that copy until then.
struct HeldLock {
    lock: Option<fd_lock::RwLock<std::fs::File>>,
}

impl HeldLock {
    fn new(lock: fd_lock::RwLock<std::fs::File>) -> Self {
        Self { lock: Some(lock) }
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        let Some(lock) = self.lock.take() else {
            return;
        };
        let file = lock.into_inner();
        // Windows children don't inherit the handle, so closing releases it there.
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            // SAFETY: `file` keeps the descriptor open for the duration of the call.
            unsafe {
                libc::flock(file.as_raw_fd(), libc::LOCK_UN);
            }
        }
        drop(file);
    }
}

/// RAII handle for a held shared (multi-reader) lock. Drop releases.
///
/// Readers only retain the data lock — the writer-intent gate is
/// released once they've successfully acquired data-shared, so new
/// writers can immediately raise their gate and queue.
pub struct SharedLockHandle {
    _data: Option<HeldLock>,
}

/// RAII handle for a single-file shared advisory lock.
pub struct SingleFileSharedLockHandle {
    _data: HeldLock,
}

/// RAII handle for a held exclusive (single-writer) lock. Holds the
/// data lock exclusive, the writer-intent gate exclusive, and the
/// writer-queue baton shared until drop. Field order matters: drop
/// runs `_data → _writer_intent → _writer_queue`, so the access lock
/// releases first, then the new-reader gate is lowered, then the
/// "writer is queued" signal clears. That ordering keeps the writer's
/// successor (if any) from being preempted by readers between
/// release-of-intent and release-of-queue.
pub struct ExclusiveLockHandle {
    _data: HeldLock,
    _writer_intent: HeldLock,
    _writer_queue: HeldLock,
    /// The data lock's descriptor, open for as long as `_data` holds it.
    #[cfg(unix)]
    data_fd: std::os::fd::RawFd,
}

impl ExclusiveLockHandle {
    /// The device and inode of the data file this handle locked, read from
    /// the locked descriptor, so a file put at the lock's path since is
    /// never taken for it.
    #[cfg(unix)]
    pub fn data_file_identity(&self) -> std::io::Result<(u64, u64)> {
        use std::os::fd::FromRawFd as _;
        use std::os::unix::fs::MetadataExt as _;

        // SAFETY: `data_fd` stays open while `self` holds the lock, and the
        // `ManuallyDrop` view never closes it.
        let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(self.data_fd) });
        let metadata = file.metadata()?;
        Ok((metadata.dev(), metadata.ino()))
    }
}

/// RAII handle for a single-file exclusive advisory lock.
pub struct SingleFileExclusiveLockHandle {
    _data: HeldLock,
}

fn open_lock_file(lock_path: &Path) -> std::io::Result<std::fs::File> {
    match open_lock_file_nofollow(lock_path) {
        Ok(file) => Ok(file),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = lock_path.parent()
                && !parent.as_os_str().is_empty()
                && !crate::ensure_owner_only_store_dir_from_env(parent)?
            {
                std::fs::create_dir_all(parent)?;
            }
            open_lock_file_nofollow(lock_path).map_err(|e| {
                crate::global_fs::wrap_state_dir_io_error(
                    lock_path,
                    e,
                    crate::global_fs::path_is_inside_lpm_home_from_env(lock_path),
                )
            })
        }
        Err(error) => Err(crate::global_fs::wrap_state_dir_io_error(
            lock_path,
            error,
            crate::global_fs::path_is_inside_lpm_home_from_env(lock_path),
        )),
    }
}

/// Opens the lock file at `lock_path`, created owner-only, without following
/// a link there, for a lock in a directory whose entries a repository can
/// supply, such as a project's `.lpm`. Anything but a regular file is
/// refused.
pub fn open_lock_file_nofollow(lock_path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(lock_path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(format!(
            "refusing lock path that is a link or not a regular file: {}",
            lock_path.display()
        )));
    }
    Ok(file)
}

fn open_capability_lock_file(
    directory: &cap_std::fs::Dir,
    name: &OsStr,
) -> std::io::Result<std::fs::File> {
    const TRANSIENT_NOT_FOUND_RETRIES: usize = 2;

    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};

    let mut options = cap_std::fs::OpenOptions::new();
    options
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .follow(FollowSymlinks::No)
        .nonblock(true);
    #[cfg(unix)]
    {
        use cap_std::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut retries = 0;
    let file = loop {
        match directory.open_with(name, &options) {
            Ok(file) => break file,
            // macOS can transiently report ENOENT when no-follow creates race on
            // the same missing entry. Retry only through the retained capability.
            Err(error)
                if error.kind() == std::io::ErrorKind::NotFound
                    && retries < TRANSIENT_NOT_FOUND_RETRIES =>
            {
                retries += 1;
                std::thread::yield_now();
            }
            Err(error) => return Err(error),
        }
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || capability_metadata_is_link_or_reparse(&metadata) {
        return Err(std::io::Error::other(format!(
            "refusing project lock path that is not a regular file: {}",
            Path::new(name).display()
        )));
    }
    Ok(file.into_std())
}

#[cfg(not(windows))]
pub(crate) fn capability_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    metadata.is_symlink()
}

#[cfg(windows)]
pub(crate) fn capability_metadata_is_link_or_reparse(metadata: &cap_std::fs::Metadata) -> bool {
    use cap_std::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// What lock mode a poll iteration is trying to acquire.
#[derive(Clone, Copy)]
enum LockMode {
    Shared,
    Exclusive,
}

/// Try to acquire `rw` once in the requested mode. On success the
/// guard is `mem::forget`'d so the OS-level lock survives — caller
/// retains the lock by wrapping `rw` in a [`HeldLock`].
fn try_acquire(rw: &mut fd_lock::RwLock<std::fs::File>, mode: LockMode) -> Result<bool, LpmError> {
    let attempt = match mode {
        LockMode::Shared => rw.try_read().map(|g| {
            std::mem::forget(g);
        }),
        LockMode::Exclusive => rw.try_write().map(|g| {
            std::mem::forget(g);
        }),
    };
    match attempt {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
        Err(e) => Err(LpmError::Io(e)),
    }
}

thread_local! {
    /// Set on the thread an async lock wrapper waits on: it reads `true` once
    /// the wrapper's caller has gone away.
    static LOCK_WAIT_ABANDONED: std::cell::RefCell<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
tokio::task_local! {
    static TASK_OWN_THREAD_LOCK_SPAWNS: std::sync::Arc<std::sync::atomic::AtomicUsize>;
}

/// A lock wait for an async wrapper, run on a thread of its own: another
/// process can hold the lock for as long as it likes, and waits held on the
/// blocking pool could take every thread the holders in this process need to
/// finish. The wait stops once the wrapper's future is dropped; without that
/// it polls on until the other holder lets go.
async fn acquire_on_own_thread<H: Send + 'static>(
    join_context: &'static str,
    acquire: impl FnOnce() -> Result<H, LpmError> + Send + 'static,
) -> Result<H, LpmError> {
    #[cfg(test)]
    let _ = TASK_OWN_THREAD_LOCK_SPAWNS.try_with(|counter| {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    });
    struct AbandonOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);
    impl Drop for AbandonOnDrop {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Release);
        }
    }
    struct WaitScope;
    impl Drop for WaitScope {
        fn drop(&mut self) {
            LOCK_WAIT_ABANDONED.with(|slot| slot.borrow_mut().take());
        }
    }

    let abandoned = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let _abandon_on_drop = AbandonOnDrop(std::sync::Arc::clone(&abandoned));
    crate::own_thread::run_on_own_thread("lpm-lock-wait", None, move || {
        LOCK_WAIT_ABANDONED.with(|slot| *slot.borrow_mut() = Some(abandoned));
        let _scope = WaitScope;
        acquire()
    })
    .await
    .map_err(|error| LpmError::Io(std::io::Error::other(format!("{join_context}: {error}"))))?
}

/// Stops a lock wait whose async caller has gone away.
fn check_lock_wait_wanted() -> Result<(), LpmError> {
    let abandoned = LOCK_WAIT_ABANDONED.with(|slot| {
        slot.borrow()
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
    });
    if abandoned {
        Err(LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "the lock wait stopped: nothing waits for it any more",
        )))
    } else {
        Ok(())
    }
}

/// Poll `rw` to acquire `mode`, calling `on_first_wait` exactly once
/// the first time `LOCK_WAIT_HINT_AFTER` of contention has elapsed.
/// Returns when the acquisition succeeds.
fn poll_until_acquired(
    rw: &mut fd_lock::RwLock<std::fs::File>,
    mode: LockMode,
    mut on_first_wait: Option<LockWaitCallback>,
    mut on_first_contention: Option<&mut Option<LockWaitCallback>>,
) -> Result<(), LpmError> {
    let start = std::time::Instant::now();
    let mut backoff = LockBackoff::new();
    loop {
        if try_acquire(rw, mode)? {
            return Ok(());
        }
        if let Some(callback) = on_first_contention.as_deref_mut().and_then(Option::take) {
            callback();
        }
        check_lock_wait_wanted()?;
        if on_first_wait.is_some()
            && start.elapsed() >= LOCK_WAIT_HINT_AFTER
            && let Some(cb) = on_first_wait.take()
        {
            cb();
        }
        std::thread::sleep(backoff.next_delay());
    }
}

fn test_lock_contention_callback(data_path: &Path) -> Option<LockWaitCallback> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let marker_path = std::env::var_os(TEST_LOCK_CONTENTION_MARKER_ENV).map(PathBuf::from)?;
    let lock_path = data_path.to_string_lossy().into_owned();
    Some(Box::new(move || {
        if let Some(parent) = marker_path.parent()
            && let Err(error) = std::fs::create_dir_all(parent)
        {
            eprintln!(
                "failed to create lock contention marker directory {}: {error}",
                parent.display()
            );
            return;
        }
        if let Err(error) = crate::atomic_write::write_file_atomic(&marker_path, lock_path) {
            eprintln!(
                "failed to write lock contention marker {}: {error}",
                marker_path.display()
            );
        }
    }))
}

/// Probe `rw` non-blocking-exclusive — used by readers to test whether
/// any writer currently holds the queue shared. Returns `Ok(true)` if
/// the probe succeeded (queue is empty; safe to proceed) and the lock
/// has already been released; `Ok(false)` if the probe blocked (a
/// writer is queued and we should back off); `Err` for any other I/O
/// error.
fn probe_queue_empty(rw: &mut fd_lock::RwLock<std::fs::File>) -> Result<bool, LpmError> {
    match rw.try_write() {
        Ok(g) => {
            // Drop the guard immediately — we just used it as a probe.
            // The exclusive grant releases via the guard's normal
            // `flock(LOCK_UN)` drop here; we are NOT keeping the lock.
            drop(g);
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
        Err(e) => Err(LpmError::Io(e)),
    }
}

const PARENT_INSTALL_LOCKS_ENV: &str = "LPM_INTERNAL_PARENT_INSTALL_LOCKS";

fn inherited_install_locks() -> Vec<Vec<u8>> {
    std::env::var(PARENT_INSTALL_LOCKS_ENV)
        .ok()
        .and_then(|value| serde_json::from_str(&value).ok())
        .unwrap_or_default()
}

/// Preserve ancestor install locks when launching a lifecycle subprocess.
/// This context requests nonblocking acquisition; it never bypasses locking.
pub fn parent_install_lock_environment(project_root: &Path) -> Result<(String, String), LpmError> {
    let lock = project_install_lock(project_root).canonicalize()?;
    let identity = lock.as_os_str().as_encoded_bytes().to_vec();
    let mut locks = inherited_install_locks();
    if !locks.contains(&identity) {
        locks.push(identity);
    }
    Ok((
        PARENT_INSTALL_LOCKS_ENV.to_string(),
        serde_json::to_string(&locks)?,
    ))
}

/// Whether this process runs inside an installation, as a lifecycle script
/// of one: it holds the install locks its parents took.
pub fn runs_inside_an_install() -> bool {
    !inherited_install_locks().is_empty()
}

fn inherits_install_lock(path: &Path) -> bool {
    let locks = inherited_install_locks();
    if locks.is_empty() {
        return false;
    }
    path.canonicalize().is_ok_and(|path| {
        locks
            .iter()
            .any(|lock| lock == path.as_os_str().as_encoded_bytes())
    })
}

fn lifecycle_lock_conflict() -> LpmError {
    LpmError::Script(
        "this lifecycle command conflicts with its parent installation; run it after installation completes".into(),
    )
}

fn try_acquire_shared_from_source(
    source: &impl LockFileSource,
) -> Result<Option<SharedLockHandle>, LpmError> {
    let mut queue = fd_lock::RwLock::new(source.open(LockFileComponent::WriterQueue)?);
    if !probe_queue_empty(&mut queue)? {
        return Ok(None);
    }
    let mut intent = fd_lock::RwLock::new(source.open(LockFileComponent::WriterIntent)?);
    if !try_acquire(&mut intent, LockMode::Shared)? {
        return Ok(None);
    }
    let intent = HeldLock::new(intent);
    let mut data = fd_lock::RwLock::new(source.open(LockFileComponent::Data)?);
    if !try_acquire(&mut data, LockMode::Shared)? {
        return Ok(None);
    }
    let handle = SharedLockHandle {
        _data: Some(HeldLock::new(data)),
    };
    drop(intent);
    Ok(Some(handle))
}

/// Acquire a shared lock under the writer-preference turnstile.
///
/// 1. Probe the writer-queue baton. If any writer is queued (probe
///    `WouldBlock`s), back off and retry — this is the multi-writer
///    starvation defense. Hint fires here on prolonged contention.
/// 2. Acquire `gate` shared. Uncontended in the steady state because
///    no writer holds gate exclusive when no writer is queued.
/// 3. Acquire `data` shared.
/// 4. Drop the gate (kept shared only as long as needed to take data).
///
/// Only the data lock is returned in the handle.
fn acquire_shared_from_source(
    source: &impl LockFileSource,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<SharedLockHandle, LpmError> {
    if inherits_install_lock(source.display_path()) {
        return try_acquire_shared_from_source(source)?.ok_or_else(lifecycle_lock_conflict);
    }
    let mut on_first_wait = Some(Box::new(on_first_wait) as Box<dyn FnOnce() + Send>);
    let mut on_first_contention = test_lock_contention_callback(source.display_path());
    let start = std::time::Instant::now();
    let mut backoff = LockBackoff::new();

    // poll the writer-queue baton until no writer is queued.
    // Re-open the file each iteration — the probe transitions through
    // a brief exclusive grant + immediate release; reusing the same
    // RwLock across iterations would require dropping the prior probe
    // anyway, so opening fresh is simpler.
    loop {
        let queue_file = source.open(LockFileComponent::WriterQueue)?;
        let mut queue_rw = fd_lock::RwLock::new(queue_file);
        if probe_queue_empty(&mut queue_rw)? {
            break;
        }
        if let Some(callback) = on_first_contention.take() {
            callback();
        }
        // queue_rw drops here, closing the fd — no carry between iterations.
        check_lock_wait_wanted()?;
        if on_first_wait.is_some()
            && start.elapsed() >= LOCK_WAIT_HINT_AFTER
            && let Some(cb) = on_first_wait.take()
        {
            cb();
        }
        std::thread::sleep(backoff.next_delay());
    }

    // acquire gate-shared. Uncontended in the steady state.
    let intent_file = source.open(LockFileComponent::WriterIntent)?;
    let mut intent_rw = fd_lock::RwLock::new(intent_file);
    poll_until_acquired(
        &mut intent_rw,
        LockMode::Shared,
        on_first_wait,
        Some(&mut on_first_contention),
    )?;
    let intent = HeldLock::new(intent_rw);

    // acquire data-shared.
    let data_file = source.open(LockFileComponent::Data)?;
    let mut data_rw = fd_lock::RwLock::new(data_file);
    poll_until_acquired(
        &mut data_rw,
        LockMode::Shared,
        None,
        Some(&mut on_first_contention),
    )?;
    let handle = SharedLockHandle {
        _data: Some(HeldLock::new(data_rw)),
    };

    // Drop gate so new writers can raise it immediately.
    drop(intent);
    Ok(handle)
}

/// Acquire an exclusive lock under the writer-preference turnstile.
///
/// 1. Acquire `writer-queue` shared. Multiple writers may queue
///    concurrently; their combined shared hold makes readers'
///    queue-exclusive probe `WouldBlock`. This is the multi-writer
///    starvation defense.
/// 2. Acquire `gate` exclusive. Blocks new readers at the gate;
///    existing in-body readers drain naturally.
/// 3. Acquire `data` exclusive. Waits for in-body readers to release.
/// 4. Hold all three for the body. Drop order on exit: data → intent →
///    queue, so the access lock releases first, then new readers are
///    re-admitted only after the next writer (if any) has had a chance
///    to take the queue.
fn acquire_exclusive_from_source(
    source: &impl LockFileSource,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<ExclusiveLockHandle, LpmError> {
    if inherits_install_lock(source.display_path()) {
        return try_acquire_exclusive_from_source(source)?.ok_or_else(lifecycle_lock_conflict);
    }
    let mut on_first_contention = test_lock_contention_callback(source.display_path());

    // take queue-shared. Multiple writers can each hold this
    // shared simultaneously — that's the point: every queued writer
    // contributes to the "writer is queued" signal readers see.
    let queue_file = source.open(LockFileComponent::WriterQueue)?;
    let mut queue_rw = fd_lock::RwLock::new(queue_file);
    poll_until_acquired(
        &mut queue_rw,
        LockMode::Shared,
        Some(Box::new(on_first_wait)),
        Some(&mut on_first_contention),
    )?;
    let queue = HeldLock::new(queue_rw);

    // gate exclusive. Blocks new readers from passing the
    // gate. Existing in-body readers don't hold the gate so they
    // don't compete here.
    let intent_file = source.open(LockFileComponent::WriterIntent)?;
    let mut intent_rw = fd_lock::RwLock::new(intent_file);
    poll_until_acquired(
        &mut intent_rw,
        LockMode::Exclusive,
        None,
        Some(&mut on_first_contention),
    )?;
    let intent = HeldLock::new(intent_rw);

    // data exclusive. Wait for in-body readers to release.
    let data_file = source.open(LockFileComponent::Data)?;
    #[cfg(unix)]
    let data_fd = std::os::fd::AsRawFd::as_raw_fd(&data_file);
    let mut data_rw = fd_lock::RwLock::new(data_file);
    poll_until_acquired(
        &mut data_rw,
        LockMode::Exclusive,
        None,
        Some(&mut on_first_contention),
    )?;

    Ok(ExclusiveLockHandle {
        _data: HeldLock::new(data_rw),
        _writer_intent: intent,
        _writer_queue: queue,
        #[cfg(unix)]
        data_fd,
    })
}

/// Whether a shared lock acquisition failure on `data_path` may safely degrade
/// for **store read** operations:
/// - only when opening failed with `PermissionDenied` or `ReadOnlyFilesystem`
/// - only when the parent directory already exists as a real non-symlink dir
///   that is genuinely read-only to this caller:
///   - on Unix: never world-writable (`(mode & 0o002) != 0`), and either on a
///     read-only filesystem (`EROFS`), or not group-writable (`(mode & 0o020) == 0`)
///     and either non-writable (`(mode & 0o222) == 0`) owned by the current user
///     or root, or root-owned while the caller is non-root. Never accepts a
///     writable directory owned by another ordinary non-root UID.
///   - on Windows/non-Unix: only `ReadOnlyFilesystem` (NTFS ignores
///     `FILE_ATTRIBUTE_READONLY` on directories for file creation).
/// - never when any existing lock file component is a symlink or non-regular file.
///
/// Exclusive locks and non-store shared locks never use this fallback.
fn is_readonly_shared_lock_fallback_safe(data_path: &Path, err: &LpmError) -> bool {
    let LpmError::Io(io_err) = err else {
        return false;
    };
    let kind = io_err.kind();
    if !matches!(
        kind,
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
    ) {
        return false;
    }
    let Some(parent) = data_path.parent() else {
        return false;
    };
    let Ok(parent_meta) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if !parent_meta.is_dir() || crate::is_symlink_or_junction(&parent_meta) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = parent_meta.permissions().mode();
        if (mode & 0o002) != 0 {
            return false;
        }
        let uid = parent_meta.uid();
        let euid = crate::current_uid();
        let dir_is_readonly_to_caller = if kind == std::io::ErrorKind::ReadOnlyFilesystem {
            true
        } else if (mode & 0o020) != 0 {
            false
        } else {
            ((mode & 0o222) == 0 && (uid == euid || uid == 0)) || (uid == 0 && euid != 0)
        };
        if !dir_is_readonly_to_caller {
            return false;
        }
    }
    #[cfg(not(unix))]
    {
        // On Windows/NTFS, `FILE_ATTRIBUTE_READONLY` on a directory is ignored
        // for file creation; only genuine read-only filesystems may degrade.
        if kind != std::io::ErrorKind::ReadOnlyFilesystem {
            return false;
        }
    }
    for component_path in [
        data_path.to_path_buf(),
        writer_intent_path_for(data_path),
        writer_queue_path_for(data_path),
    ] {
        match std::fs::symlink_metadata(&component_path) {
            Ok(meta) if meta.file_type().is_file() && !crate::is_symlink_or_junction(&meta) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return false,
        }
    }
    true
}

/// On Unix, when opening lock files read-write fails in a read-only store
/// directory, first attempt `O_RDONLY` + `flock(LOCK_SH)` on any existing
/// readable `WriterIntent` and `Data` lock files so active exclusive writers
/// (`store clean`, `cache prune --apply`) still serialize readers rather than
/// being bypassed lock-free. Only degrade to `_data: None` when the lock files
/// do not exist or cannot be opened read-only.
#[cfg(unix)]
fn try_acquire_readonly_shared_lock_unix(
    data_path: &Path,
) -> Result<Option<SharedLockHandle>, LpmError> {
    let intent_path = writer_intent_path_for(data_path);
    let intent_guard = match crate::open_nofollow(&intent_path) {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(LpmError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing non-regular lock file component: {}",
                        intent_path.display()
                    ),
                )));
            }
            let mut intent_rw = fd_lock::RwLock::new(file);
            if !try_acquire(&mut intent_rw, LockMode::Shared)? {
                return Ok(None);
            }
            Some(HeldLock::new(intent_rw))
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            None
        }
        Err(e) => return Err(LpmError::Io(e)),
    };

    let data_handle = match crate::open_nofollow(data_path) {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(LpmError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing non-regular lock file component: {}",
                        data_path.display()
                    ),
                )));
            }
            let mut data_rw = fd_lock::RwLock::new(file);
            if !try_acquire(&mut data_rw, LockMode::Shared)? {
                return Ok(None);
            }
            SharedLockHandle {
                _data: Some(HeldLock::new(data_rw)),
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            SharedLockHandle { _data: None }
        }
        Err(e) => return Err(LpmError::Io(e)),
    };
    drop(intent_guard);
    Ok(Some(data_handle))
}

#[cfg(unix)]
fn acquire_readonly_shared_lock_unix(
    data_path: &Path,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<SharedLockHandle, LpmError> {
    if inherits_install_lock(data_path) {
        return try_acquire_readonly_shared_lock_unix(data_path)?
            .ok_or_else(lifecycle_lock_conflict);
    }
    let mut on_first_contention = test_lock_contention_callback(data_path);
    let intent_path = writer_intent_path_for(data_path);
    let intent_guard = match crate::open_nofollow(&intent_path) {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(LpmError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing non-regular lock file component: {}",
                        intent_path.display()
                    ),
                )));
            }
            let mut intent_rw = fd_lock::RwLock::new(file);
            poll_until_acquired(
                &mut intent_rw,
                LockMode::Shared,
                Some(Box::new(on_first_wait)),
                Some(&mut on_first_contention),
            )?;
            Some(HeldLock::new(intent_rw))
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            None
        }
        Err(e) => return Err(LpmError::Io(e)),
    };

    let data_handle = match crate::open_nofollow(data_path) {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.file_type().is_file() {
                return Err(LpmError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing non-regular lock file component: {}",
                        data_path.display()
                    ),
                )));
            }
            let mut data_rw = fd_lock::RwLock::new(file);
            poll_until_acquired(
                &mut data_rw,
                LockMode::Shared,
                None,
                Some(&mut on_first_contention),
            )?;
            SharedLockHandle {
                _data: Some(HeldLock::new(data_rw)),
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            SharedLockHandle { _data: None }
        }
        Err(e) => return Err(LpmError::Io(e)),
    };
    drop(intent_guard);
    Ok(data_handle)
}

#[cfg(unix)]
fn is_cap_dir_on_readonly_mount(dir: &cap_std::fs::Dir) -> bool {
    use std::os::fd::AsFd as _;
    use std::os::unix::io::AsRawFd as _;

    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` holds a valid open directory fd for the duration of this
    // call and `stat` is a properly aligned writable `libc::statvfs`.
    let rc = unsafe { libc::fstatvfs(dir.as_fd().as_raw_fd(), &mut stat) };
    rc == 0 && (stat.f_flag & libc::ST_RDONLY) != 0
}

fn is_readonly_project_root_fallback_safe(project_root: &cap_std::fs::Dir, err: &LpmError) -> bool {
    let LpmError::Io(io_err) = err else {
        return false;
    };
    let kind = io_err.kind();
    if !matches!(
        kind,
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
    ) {
        return false;
    }
    let Ok(meta) = project_root.dir_metadata() else {
        return false;
    };
    if !meta.is_dir() || capability_metadata_is_link_or_reparse(&meta) {
        return false;
    }
    #[cfg(unix)]
    {
        // Verify the project root ITSELF is genuinely read-only (either by its
        // own permission/ownership bits or because its own mount has ST_RDONLY),
        // never trusting an EROFS returned from a separate `.lpm` mount under a
        // writable checkout.
        is_cap_directory_genuinely_readonly(&meta, std::io::ErrorKind::PermissionDenied)
            || (kind == std::io::ErrorKind::ReadOnlyFilesystem
                && is_cap_dir_on_readonly_mount(project_root))
    }
    #[cfg(not(unix))]
    {
        kind == std::io::ErrorKind::ReadOnlyFilesystem
    }
}

fn is_readonly_project_dir_fallback_safe(project_root: &cap_std::fs::Dir, err: &LpmError) -> bool {
    let LpmError::Io(io_err) = err else {
        return false;
    };
    let kind = io_err.kind();
    if !matches!(
        kind,
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
    ) {
        return false;
    }
    // Check `.lpm` through the retained capability handle if it already exists,
    // otherwise check the project root handle itself — never ambient paths.
    match project_root.symlink_metadata(crate::PROJECT_STATE_DIR) {
        Ok(meta) => is_cap_directory_genuinely_readonly(&meta, kind),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => project_root
            .dir_metadata()
            .is_ok_and(|meta| is_cap_directory_genuinely_readonly(&meta, kind)),
        Err(_) => false,
    }
}

fn is_cap_directory_genuinely_readonly(
    meta: &cap_std::fs::Metadata,
    err_kind: std::io::ErrorKind,
) -> bool {
    if !meta.is_dir() || capability_metadata_is_link_or_reparse(meta) {
        return false;
    }
    #[cfg(unix)]
    {
        use cap_std::fs::{MetadataExt as _, PermissionsExt as _};
        let mode = meta.permissions().mode();
        if (mode & 0o002) != 0 {
            return false;
        }
        let uid = meta.uid();
        let euid = crate::current_uid();
        if err_kind == std::io::ErrorKind::ReadOnlyFilesystem {
            true
        } else if (mode & 0o020) != 0 {
            false
        } else {
            ((mode & 0o222) == 0 && (uid == euid || uid == 0)) || (uid == 0 && euid != 0)
        }
    }
    #[cfg(not(unix))]
    {
        err_kind == std::io::ErrorKind::ReadOnlyFilesystem
    }
}

fn is_readonly_capability_shared_lock_fallback_safe(
    source: &CapabilityLockFileSource,
    err: &LpmError,
) -> bool {
    let LpmError::Io(io_err) = err else {
        return false;
    };
    let kind = io_err.kind();
    if !matches!(
        kind,
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
    ) {
        return false;
    }
    let Ok(dir_meta) = source.directory.dir_metadata() else {
        return false;
    };
    if !is_cap_directory_genuinely_readonly(&dir_meta, kind) {
        return false;
    }
    for component in [
        LockFileComponent::Data,
        LockFileComponent::WriterIntent,
        LockFileComponent::WriterQueue,
    ] {
        let name = source.component_name(component);
        match source.directory.symlink_metadata(&name) {
            Ok(meta) if meta.is_file() && !capability_metadata_is_link_or_reparse(&meta) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return false,
        }
    }
    true
}

#[cfg(unix)]
fn is_cross_user_unreadable_regular_lock(
    meta_uid: u32,
    current_uid: u32,
    mode: u32,
    is_regular_non_link: bool,
) -> bool {
    // Only allow the cross-user fallback for the exact `0o600` mode (with no
    // setuid/setgid/sticky bits) that LPM creates project lock files with; fail
    // closed on unusual modes (0000/0200/4600/2600).
    is_regular_non_link && meta_uid != current_uid && (mode & 0o7777) == 0o600
}

#[cfg(unix)]
fn open_capability_lock_file_readonly(
    directory: &cap_std::fs::Dir,
    name: &OsStr,
    display_path: &Path,
) -> Result<Option<std::fs::File>, LpmError> {
    use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _, OpenOptionsSyncExt as _};

    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).follow(FollowSymlinks::No).nonblock(true);
    let file = match directory.open_with(name, &options) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let component_path = display_path.with_file_name(name);
            if let Ok(meta) = directory.symlink_metadata(name) {
                use cap_std::fs::{MetadataExt as _, PermissionsExt as _};
                let is_regular_non_link =
                    meta.is_file() && !capability_metadata_is_link_or_reparse(&meta);
                if is_cross_user_unreadable_regular_lock(
                    meta.uid(),
                    crate::current_uid(),
                    meta.permissions().mode(),
                    is_regular_non_link,
                ) {
                    return Ok(None);
                }
            }
            return Err(LpmError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("cannot read lock file {}: {e}", component_path.display()),
            )));
        }
        Err(e) => return Err(LpmError::Io(e)),
    };
    let meta = file.metadata().map_err(LpmError::Io)?;
    if !meta.is_file() || capability_metadata_is_link_or_reparse(&meta) {
        return Err(LpmError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing non-regular lock file component: {}",
                display_path.with_file_name(name).display()
            ),
        )));
    }
    Ok(Some(file.into_std()))
}

#[cfg(unix)]
fn try_acquire_readonly_capability_shared_lock_unix(
    source: &CapabilityLockFileSource,
) -> Result<Option<SharedLockHandle>, LpmError> {
    let intent_name = source.component_name(LockFileComponent::WriterIntent);
    let intent_guard = match open_capability_lock_file_readonly(
        &source.directory,
        &intent_name,
        &source.display_path,
    )? {
        Some(file) => {
            let mut intent_rw = fd_lock::RwLock::new(file);
            if !try_acquire(&mut intent_rw, LockMode::Shared)? {
                return Ok(None);
            }
            Some(HeldLock::new(intent_rw))
        }
        None => None,
    };

    let data_name = source.component_name(LockFileComponent::Data);
    let data_handle = match open_capability_lock_file_readonly(
        &source.directory,
        &data_name,
        &source.display_path,
    )? {
        Some(file) => {
            let mut data_rw = fd_lock::RwLock::new(file);
            if !try_acquire(&mut data_rw, LockMode::Shared)? {
                return Ok(None);
            }
            SharedLockHandle {
                _data: Some(HeldLock::new(data_rw)),
            }
        }
        None => SharedLockHandle { _data: None },
    };
    drop(intent_guard);
    Ok(Some(data_handle))
}

#[cfg(unix)]
fn acquire_readonly_capability_shared_lock_unix(
    source: &CapabilityLockFileSource,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<SharedLockHandle, LpmError> {
    if inherits_install_lock(source.display_path()) {
        return try_acquire_readonly_capability_shared_lock_unix(source)?
            .ok_or_else(lifecycle_lock_conflict);
    }
    let mut on_first_contention = test_lock_contention_callback(source.display_path());
    let intent_name = source.component_name(LockFileComponent::WriterIntent);
    let intent_guard = match open_capability_lock_file_readonly(
        &source.directory,
        &intent_name,
        &source.display_path,
    )? {
        Some(file) => {
            let mut intent_rw = fd_lock::RwLock::new(file);
            poll_until_acquired(
                &mut intent_rw,
                LockMode::Shared,
                Some(Box::new(on_first_wait)),
                Some(&mut on_first_contention),
            )?;
            Some(HeldLock::new(intent_rw))
        }
        None => None,
    };

    let data_name = source.component_name(LockFileComponent::Data);
    let data_handle = match open_capability_lock_file_readonly(
        &source.directory,
        &data_name,
        &source.display_path,
    )? {
        Some(file) => {
            let mut data_rw = fd_lock::RwLock::new(file);
            poll_until_acquired(
                &mut data_rw,
                LockMode::Shared,
                None,
                Some(&mut on_first_contention),
            )?;
            SharedLockHandle {
                _data: Some(HeldLock::new(data_rw)),
            }
        }
        None => SharedLockHandle { _data: None },
    };
    drop(intent_guard);
    Ok(data_handle)
}

fn acquire_project_shared_from_source_readonly_fallback(
    source: &CapabilityLockFileSource,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<SharedLockHandle, LpmError> {
    match acquire_shared_from_source(source, on_first_wait) {
        Ok(handle) => Ok(handle),
        Err(err) if is_readonly_capability_shared_lock_fallback_safe(source, &err) => {
            #[cfg(unix)]
            {
                acquire_readonly_capability_shared_lock_unix(source, default_wait_hint)
            }
            #[cfg(not(unix))]
            {
                Ok(SharedLockHandle { _data: None })
            }
        }
        Err(err) => Err(err),
    }
}

#[expect(
    dead_code,
    reason = "holds the underlying lock guard alive until dropped"
)]
enum ExclusiveOrReadonlySharedLockHandle {
    Exclusive(ExclusiveLockHandle),
    ReadonlyShared(SharedLockHandle),
}

fn is_readonly_capability_exclusive_lock_fallback_safe(
    source: &CapabilityLockFileSource,
    err: &LpmError,
) -> bool {
    if !is_readonly_capability_shared_lock_fallback_safe(source, err) {
        return false;
    }
    let Some(project_root) = source.project_root.as_ref() else {
        return false;
    };
    is_readonly_project_root_fallback_safe(project_root, err)
}

fn acquire_project_exclusive_from_source_readonly_fallback(
    source: &CapabilityLockFileSource,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<ExclusiveOrReadonlySharedLockHandle, LpmError> {
    match acquire_exclusive_from_source(source, on_first_wait) {
        Ok(handle) => Ok(ExclusiveOrReadonlySharedLockHandle::Exclusive(handle)),
        Err(err) if is_readonly_capability_exclusive_lock_fallback_safe(source, &err) => {
            #[cfg(unix)]
            {
                acquire_readonly_capability_shared_lock_unix(source, default_wait_hint)
                    .map(ExclusiveOrReadonlySharedLockHandle::ReadonlyShared)
            }
            #[cfg(not(unix))]
            {
                Ok(ExclusiveOrReadonlySharedLockHandle::ReadonlyShared(
                    SharedLockHandle { _data: None },
                ))
            }
        }
        Err(err) => Err(err),
    }
}

fn acquire_shared_with_hint(
    data_path: &Path,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<SharedLockHandle, LpmError> {
    acquire_shared_from_source(&AmbientLockFileSource { data_path }, on_first_wait)
}

fn acquire_shared_with_hint_readonly_fallback(
    data_path: &Path,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<SharedLockHandle, LpmError> {
    match acquire_shared_from_source(&AmbientLockFileSource { data_path }, on_first_wait) {
        Ok(handle) => Ok(handle),
        Err(err) if is_readonly_shared_lock_fallback_safe(data_path, &err) => {
            #[cfg(unix)]
            {
                acquire_readonly_shared_lock_unix(data_path, default_wait_hint)
            }
            #[cfg(not(unix))]
            {
                Ok(SharedLockHandle { _data: None })
            }
        }
        Err(err) => Err(err),
    }
}

tokio::task_local! {
    /// Shared locks that enclosing [`with_shared_lock_async`] sections of the
    /// current task hold.
    static TASK_SHARED_LOCKS: Vec<PathBuf>;
}

thread_local! {
    /// Shared locks that enclosing [`with_shared_lock`] sections of the
    /// current thread hold.
    static THREAD_SHARED_LOCKS: std::cell::RefCell<Vec<PathBuf>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Whether an enclosing section of the caller already holds `lock_path`
/// shared. A nested section joins that hold instead of queueing again: a
/// writer that queued in between waits for the outer hold, and a new reader
/// waits for the writer, so the nested acquire would never finish. `lpm dlx`
/// holds the store lock around an install that takes it too.
///
/// Independent readers, other tasks and threads, still queue behind a waiting
/// writer.
fn shared_lock_held_by_caller(lock_path: &Path) -> bool {
    TASK_SHARED_LOCKS
        .try_with(|held| held.iter().any(|path| path == lock_path))
        .unwrap_or(false)
        || THREAD_SHARED_LOCKS.with(|held| held.borrow().iter().any(|path| path == lock_path))
}

struct ThreadSharedLockScope;

impl ThreadSharedLockScope {
    fn enter(lock_path: &Path) -> Self {
        THREAD_SHARED_LOCKS.with(|held| held.borrow_mut().push(lock_path.to_path_buf()));
        Self
    }
}

impl Drop for ThreadSharedLockScope {
    fn drop(&mut self) {
        THREAD_SHARED_LOCKS.with(|held| {
            held.borrow_mut().pop();
        });
    }
}

fn acquire_exclusive_with_hint(
    data_path: &Path,
    on_first_wait: impl FnOnce() + Send + 'static,
) -> Result<ExclusiveLockHandle, LpmError> {
    acquire_exclusive_from_source(&AmbientLockFileSource { data_path }, on_first_wait)
}

/// Run `body` under a **shared** `fd-lock` advisory lock on
/// `lock_path`. Multiple shared holders may run concurrently;
/// exclusive acquirers block until every shared holder releases.
///
/// The lock file is created if missing (including its parent
/// directory). The lock releases when the internal handle is dropped,
/// so even a panic inside `body` frees it. If the lock is held
/// exclusively by another process, this call blocks until acquired
/// and emits a single "waiting for another lpm store operation to
/// finish…" line on stderr after one second of contention (no PID
/// claim — `fd-lock` doesn't expose lock-owner introspection).
///
/// Used by store-reading commands (`lpm install`, `lpm patch`,
/// `lpm rebuild`, `lpm approve-scripts`, `lpm inventory`,
/// `lpm store path`) so they don't race with `lpm cache prune --apply` /
/// `lpm store clean` mid-read.
pub fn with_shared_lock<P, F, R>(lock_path: P, body: F) -> Result<R, LpmError>
where
    P: AsRef<Path>,
    F: FnOnce() -> Result<R, LpmError>,
{
    let lock_path = lock_path.as_ref();
    if shared_lock_held_by_caller(lock_path) {
        return body();
    }
    let _h = acquire_shared_with_hint(lock_path, default_wait_hint)?;
    let _scope = ThreadSharedLockScope::enter(lock_path);
    body()
}

/// Store-read variant of [`with_shared_lock`] that safely falls back to
/// read-only shared locking (`O_RDONLY` + `flock(LOCK_SH)` on existing lock
/// files, degrading to lock-free only when lock files cannot be created in a
/// genuinely read-only store directory). Must only be used for read-only store
/// operations; writers and non-store locks must use [`with_shared_lock`].
pub fn with_shared_lock_readonly_fallback<P, F, R>(lock_path: P, body: F) -> Result<R, LpmError>
where
    P: AsRef<Path>,
    F: FnOnce() -> Result<R, LpmError>,
{
    let lock_path = lock_path.as_ref();
    if shared_lock_held_by_caller(lock_path) {
        return body();
    }
    let _h = acquire_shared_with_hint_readonly_fallback(lock_path, default_wait_hint)?;
    let _scope = ThreadSharedLockScope::enter(lock_path);
    body()
}

/// Run a synchronous body under a shared lock in a retained project directory.
pub fn with_project_shared_lock<R>(
    lock_directory: ProjectLockDirectory,
    kind: ProjectLockKind,
    body: impl FnOnce() -> Result<R, LpmError>,
) -> Result<R, LpmError> {
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let _handle = acquire_shared_from_source(&source, default_wait_hint)?;
    body()
}

/// Read-only fallback variant of [`with_project_shared_lock`].
pub fn with_project_shared_lock_readonly_fallback<R>(
    lock_directory: Option<ProjectLockDirectory>,
    kind: ProjectLockKind,
    body: impl FnOnce() -> Result<R, LpmError>,
) -> Result<R, LpmError> {
    let Some(lock_directory) = lock_directory else {
        return body();
    };
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let _handle = acquire_project_shared_from_source_readonly_fallback(&source, default_wait_hint)?;
    body()
}

/// Run a synchronous body under an exclusive lock in a retained project directory.
pub fn with_project_exclusive_lock<R>(
    lock_directory: ProjectLockDirectory,
    kind: ProjectLockKind,
    body: impl FnOnce() -> Result<R, LpmError>,
) -> Result<R, LpmError> {
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let _handle = acquire_exclusive_from_source(&source, default_wait_hint)?;
    body()
}

/// Non-blocking variant of [`with_project_exclusive_lock`]: returns `Ok(None)`
/// immediately if another process already holds the lock.
pub fn try_with_project_exclusive_lock<R>(
    lock_directory: ProjectLockDirectory,
    kind: ProjectLockKind,
    body: impl FnOnce() -> Result<R, LpmError>,
) -> Result<Option<R>, LpmError> {
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let Some(_handle) = try_acquire_exclusive_from_source(&source)? else {
        return Ok(None);
    };
    body().map(Some)
}

/// Async variant of [`with_shared_lock`]. The lock acquisition runs on
/// a thread of its own so a contended lock blocks neither the tokio reactor
/// nor a blocking-pool thread. The acquired handle is held across `body`'s
/// `.await` points and released when the future returns.
///
/// `body` is taken as a future directly (typically an `async {}` block
/// at the call site) — that side-steps the closure-returning-future
/// lifetime puzzle when the body captures references from the caller's
/// stack. The future is constructed before the call but only polled
/// after the lock is acquired.
///
/// This is the entrypoint the install pipeline uses — `commands::install::run_with_options`
/// is async and touches the store across multiple await boundaries
/// (offline gate, fetch loop, link phase).
pub async fn with_shared_lock_async<R>(
    lock_path: PathBuf,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    if shared_lock_held_by_caller(&lock_path) {
        return body.await;
    }
    let _h = match try_acquire_shared_from_source(&AmbientLockFileSource {
        data_path: &lock_path,
    })? {
        Some(handle) => handle,
        None => {
            let acquire_path = lock_path.clone();
            acquire_on_own_thread("lock task join", move || {
                acquire_shared_with_hint(&acquire_path, default_wait_hint)
            })
            .await?
        }
    };
    let mut held = TASK_SHARED_LOCKS.try_with(Clone::clone).unwrap_or_default();
    held.push(lock_path);
    TASK_SHARED_LOCKS.scope(held, body).await
}

/// Async store-read variant of [`with_shared_lock_readonly_fallback`].
pub async fn with_shared_lock_async_readonly_fallback<R>(
    lock_path: PathBuf,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    if shared_lock_held_by_caller(&lock_path) {
        return body.await;
    }
    let _h = match try_acquire_shared_from_source(&AmbientLockFileSource {
        data_path: &lock_path,
    }) {
        Ok(Some(handle)) => handle,
        Ok(None) | Err(_) => {
            let acquire_path = lock_path.clone();
            acquire_on_own_thread("lock task join", move || {
                acquire_shared_with_hint_readonly_fallback(&acquire_path, default_wait_hint)
            })
            .await?
        }
    };
    let mut held = TASK_SHARED_LOCKS.try_with(Clone::clone).unwrap_or_default();
    held.push(lock_path);
    TASK_SHARED_LOCKS.scope(held, body).await
}

/// Run an async body under a shared project lock opened through a retained
/// `.lpm` directory capability.
pub async fn with_project_shared_lock_async<R>(
    lock_directory: ProjectLockDirectory,
    kind: ProjectLockKind,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let _handle = match try_acquire_shared_from_source(&source)? {
        Some(handle) => handle,
        None => {
            acquire_on_own_thread("project lock task join", move || {
                acquire_shared_from_source(&source, default_wait_hint)
            })
            .await?
        }
    };
    body.await
}

/// Read-only fallback variant of [`with_project_shared_lock_async`] for
/// read-only project inspection commands (`publish --check`, `publish --dry-run`).
pub async fn with_project_shared_lock_async_readonly_fallback<R>(
    lock_directory: Option<ProjectLockDirectory>,
    kind: ProjectLockKind,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    let Some(lock_directory) = lock_directory else {
        return body.await;
    };
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let _handle = match try_acquire_shared_from_source(&source) {
        Ok(Some(handle)) => handle,
        Ok(None) | Err(_) => {
            acquire_on_own_thread("project lock task join", move || {
                acquire_project_shared_from_source_readonly_fallback(&source, default_wait_hint)
            })
            .await?
        }
    };
    body.await
}

/// Run `body` under an **exclusive** `fd-lock` advisory lock on
/// `lock_path`. Blocks until every shared and exclusive holder
/// releases.
///
/// The lock file is created if missing (including its parent
/// directory). The lock releases when the internal handle is dropped,
/// so even a panic inside `body` frees it. This is the canonical
/// primitive for serializing destructive machine-global operations —
/// `lpm cache clean`, `lpm store clean`, `lpm cache prune --apply`, and the
/// `.tx.lock`-guarded install-commit section.
///
/// On contention, emits the same one-shot "waiting for…" hint as
/// [`with_shared_lock`] after one second.
///
/// **Lock scope is per-path.** Callers that want the *same*
/// serialization domain must pass the *same* path. Established roots:
///
/// - [`LpmRoot::cache_clean_lock`] — `lpm cache clean`
/// - [`LpmRoot::store_lock`]       — store readers (shared) + `lpm cache prune --apply` / `lpm store clean` (exclusive)
/// - `LpmRoot::global_tx_lock`     — install/uninstall tx
///
/// **Advisory semantics.** Processes that don't participate in the
/// locking protocol are not blocked — this defends against concurrent
/// `lpm` invocations, not against external tools that reach directly
/// into `~/.lpm/`.
pub fn with_exclusive_lock<P, F, R>(lock_path: P, body: F) -> Result<R, LpmError>
where
    P: AsRef<Path>,
    F: FnOnce() -> Result<R, LpmError>,
{
    let _h = acquire_exclusive_with_hint(lock_path.as_ref(), default_wait_hint)?;
    body()
}

/// Run `body` under a writer-preferred exclusive lock rooted at an open directory.
/// Lock components are opened without following final-component links.
pub fn with_capability_exclusive_lock<F, R>(
    directory: &cap_std::fs::Dir,
    display_directory: &Path,
    lock_name: &OsStr,
    body: F,
) -> Result<R, LpmError>
where
    F: FnOnce() -> Result<R, LpmError>,
{
    let source = CapabilityLockFileSource::from_directory(directory, display_directory, lock_name)?;
    let _handle = acquire_exclusive_from_source(&source, default_wait_hint)?;
    body()
}

/// Acquire and return an exclusive advisory lock handle.
///
/// The caller controls the critical-section lifetime by retaining the returned
/// handle. This is useful when existing control flow contains early returns or
/// loop `continue` paths that would make a closure-scoped lock cumbersome.
pub fn acquire_exclusive_lock(
    lock_path: impl AsRef<Path>,
) -> Result<ExclusiveLockHandle, LpmError> {
    acquire_exclusive_with_hint(lock_path.as_ref(), default_wait_hint)
}

/// Acquire a shared advisory lock that retains one file descriptor.
///
/// Use this with [`acquire_single_file_exclusive_lock`] for high-cardinality,
/// independent lock domains whose critical sections are bounded. Unlike the
/// writer-preferred store-wide locks, this compact pair does not allocate
/// separate queue and intent descriptors per key.
pub fn acquire_single_file_shared_lock(
    lock_path: impl AsRef<Path>,
) -> Result<SingleFileSharedLockHandle, LpmError> {
    let file = open_lock_file(lock_path.as_ref())?;
    acquire_single_file_shared_lock_from_file(file)
}

/// Acquire a shared single-file lock only when `lock_path` already exists.
///
/// Opens without creating the file so warm store reads avoid `O_CREAT` metadata
/// churn (and avoid creating lock directories/files for restored read-only caches).
/// Refuses symlinks, junctions, FIFOs, and non-regular files.
/// Returns `Ok(None)` when `lock_path` does not exist.
pub fn try_acquire_existing_single_file_shared_lock(
    lock_path: impl AsRef<Path>,
) -> Result<Option<SingleFileSharedLockHandle>, LpmError> {
    let lock_path = lock_path.as_ref();
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options.custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;

        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(lock_path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(LpmError::Io(error)),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() || crate::is_symlink_or_junction(&metadata) {
        return Err(LpmError::Io(std::io::Error::other(format!(
            "refusing lock path that is a link or not a regular file: {}",
            lock_path.display()
        ))));
    }
    acquire_single_file_shared_lock_from_file(file).map(Some)
}

/// Reason a no-follow descendant directory + regular file verification failed.
#[derive(Debug)]
pub enum DescendantVerifyError {
    /// A component in the relative path was not a normal component or resolved
    /// through a symlink or Windows junction/reparse point.
    UnsafeOrLink(std::path::PathBuf),
    /// A directory component existed on disk but was not a directory.
    NotDirectory(std::path::PathBuf),
    /// The expected regular file inside the verified directory was a symlink,
    /// junction, directory, or other non-regular entry.
    NotRegularFile(std::path::PathBuf),
    /// An underlying I/O error (e.g. `NotFound`, `PermissionDenied`) while
    /// opening a directory component or reading file metadata.
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
}

/// Pinned directory handle rooted at a verified real directory, allowing
/// component-by-component no-follow traversal without re-walking or racing
/// path prefixes.
pub struct OpenRealDir {
    dir: cap_std::fs::Dir,
}

impl OpenRealDir {
    /// Open `path` as a pinned directory handle after confirming it is a real
    /// directory (not a symlink or junction).
    pub fn open_ambient(path: &Path) -> std::io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::os::fd::FromRawFd as _;
            use std::os::unix::ffi::OsStrExt as _;

            let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("interior NUL in directory path {}", path.display()),
                )
            })?;
            // `O_PATH` allows verifying known descendants beneath search-only (`0111`)
            // directories while `O_DIRECTORY | O_NOFOLLOW` rejects symlinks and non-dirs.
            // SAFETY: `c_path` is a valid NUL-terminated string for the duration of the call.
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: `fd` is a newly opened owned descriptor returned by `libc::open`.
            let file = unsafe { std::fs::File::from_raw_fd(fd) };
            let dir = cap_std::fs::Dir::from_std_file(file);
            Ok(Self { dir })
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            use std::os::unix::fs::OpenOptionsExt as _;

            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?;
            let dir = cap_std::fs::Dir::from_std_file(file);
            Ok(Self { dir })
        }
        #[cfg(not(unix))]
        {
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.is_dir() || crate::is_symlink_or_junction(&metadata) {
                return Err(std::io::Error::other(format!(
                    "refusing non-directory or symlink root at {}",
                    path.display()
                )));
            }
            let dir = cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())?;
            let opened_meta = dir.dir_metadata()?;
            if !opened_meta.is_dir() || capability_metadata_is_link_or_reparse(&opened_meta) {
                return Err(std::io::Error::other(format!(
                    "refusing non-directory or symlink root at {}",
                    path.display()
                )));
            }
            Ok(Self { dir })
        }
    }

    /// Walk `relative_dir` component-by-component without following symlinks or
    /// junctions and confirm that `file_name` inside the final pinned directory
    /// is a regular non-symlink file.
    pub fn verify_descendant_dir_and_regular_file(
        &self,
        display_root: &Path,
        relative_dir: &Path,
        file_name: &str,
    ) -> Result<(), DescendantVerifyError> {
        use cap_fs_ext::DirExt as _;

        let mut cursor = display_root.to_path_buf();
        let mut current: Option<cap_std::fs::Dir> = None;
        for component in relative_dir.components() {
            let std::path::Component::Normal(part) = component else {
                return Err(DescendantVerifyError::UnsafeOrLink(cursor));
            };
            cursor.push(part);
            let parent = current.as_ref().unwrap_or(&self.dir);
            #[cfg(not(unix))]
            {
                let meta =
                    parent
                        .symlink_metadata(part)
                        .map_err(|source| DescendantVerifyError::Io {
                            path: cursor.clone(),
                            source,
                        })?;
                if capability_metadata_is_link_or_reparse(&meta) {
                    return Err(DescendantVerifyError::UnsafeOrLink(cursor));
                }
                if !meta.is_dir() {
                    return Err(DescendantVerifyError::NotDirectory(cursor));
                }
            }
            let next = parent.open_dir_nofollow(part).map_err(|source| {
                #[cfg(unix)]
                {
                    if let Ok(meta) = parent.symlink_metadata(part) {
                        if capability_metadata_is_link_or_reparse(&meta) {
                            return DescendantVerifyError::UnsafeOrLink(cursor.clone());
                        }
                        if !meta.is_dir() {
                            return DescendantVerifyError::NotDirectory(cursor.clone());
                        }
                    }
                    if let Some(code) = source.raw_os_error() {
                        if is_nofollow_link_error(&source, code) {
                            return DescendantVerifyError::UnsafeOrLink(cursor.clone());
                        }
                        if code == libc::ENOTDIR {
                            return DescendantVerifyError::NotDirectory(cursor.clone());
                        }
                    }
                }
                DescendantVerifyError::Io {
                    path: cursor.clone(),
                    source,
                }
            })?;
            #[cfg(not(unix))]
            {
                let opened_meta =
                    next.dir_metadata()
                        .map_err(|source| DescendantVerifyError::Io {
                            path: cursor.clone(),
                            source,
                        })?;
                if !opened_meta.is_dir() || capability_metadata_is_link_or_reparse(&opened_meta) {
                    return Err(DescendantVerifyError::UnsafeOrLink(cursor));
                }
            }
            current = Some(next);
        }

        let target_dir = current.as_ref().unwrap_or(&self.dir);
        let file_display = cursor.join(file_name);
        let file_meta =
            target_dir
                .symlink_metadata(file_name)
                .map_err(|source| DescendantVerifyError::Io {
                    path: file_display.clone(),
                    source,
                })?;
        if capability_metadata_is_link_or_reparse(&file_meta) || !file_meta.is_file() {
            return Err(DescendantVerifyError::NotRegularFile(file_display));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn is_nofollow_link_error(_error: &std::io::Error, code: i32) -> bool {
    code == libc::ELOOP || code == libc::EMLINK
}

pub fn acquire_single_file_shared_lock_from_file(
    file: std::fs::File,
) -> Result<SingleFileSharedLockHandle, LpmError> {
    let mut data = fd_lock::RwLock::new(file);
    poll_until_acquired(
        &mut data,
        LockMode::Shared,
        Some(Box::new(default_wait_hint)),
        None,
    )?;
    Ok(SingleFileSharedLockHandle {
        _data: HeldLock::new(data),
    })
}

/// Acquire an exclusive advisory lock that retains one file descriptor.
///
/// This is the exclusive half of [`acquire_single_file_shared_lock`].
pub fn acquire_single_file_exclusive_lock(
    lock_path: impl AsRef<Path>,
) -> Result<SingleFileExclusiveLockHandle, LpmError> {
    let lock_path = lock_path.as_ref();
    let file = open_lock_file(lock_path)?;
    let mut on_first_contention = test_lock_contention_callback(lock_path);
    acquire_single_file_exclusive(file, Some(&mut on_first_contention))
}

/// Like [`acquire_single_file_exclusive_lock`], waiting at most `timeout`
/// before returning `Ok(None)`.
pub fn acquire_single_file_exclusive_lock_within(
    lock_path: impl AsRef<Path>,
    timeout: std::time::Duration,
) -> Result<Option<SingleFileExclusiveLockHandle>, LpmError> {
    let file = open_lock_file(lock_path.as_ref())?;
    acquire_single_file_exclusive_lock_from_file_within(file, timeout)
}

/// [`acquire_single_file_exclusive_lock`] for async callers. The wait runs on
/// a thread of its own, since another process can hold the lock for as long
/// as it likes, and it stops once the returned future is dropped.
pub async fn acquire_single_file_exclusive_lock_async(
    lock_path: PathBuf,
) -> Result<SingleFileExclusiveLockHandle, LpmError> {
    let file = open_lock_file(&lock_path)?;
    if let Some(handle) = try_acquire_single_file_exclusive_lock_from_file(file)? {
        return Ok(handle);
    }
    acquire_on_own_thread("lock task join", move || {
        acquire_single_file_exclusive_lock(lock_path)
    })
    .await
}

pub fn acquire_single_file_exclusive_lock_from_file(
    file: std::fs::File,
) -> Result<SingleFileExclusiveLockHandle, LpmError> {
    acquire_single_file_exclusive(file, None)
}

fn acquire_single_file_exclusive(
    file: std::fs::File,
    on_first_contention: Option<&mut Option<LockWaitCallback>>,
) -> Result<SingleFileExclusiveLockHandle, LpmError> {
    let mut data = fd_lock::RwLock::new(file);
    poll_until_acquired(
        &mut data,
        LockMode::Exclusive,
        Some(Box::new(default_wait_hint)),
        on_first_contention,
    )?;
    Ok(SingleFileExclusiveLockHandle {
        _data: HeldLock::new(data),
    })
}

/// Acquires an exclusive advisory lock on `file`, waiting at most `timeout`
/// for another holder to release it, with the usual hint once the wait is
/// noticeable. `None` when the lock was still held at the deadline.
pub fn acquire_single_file_exclusive_lock_from_file_within(
    file: std::fs::File,
    timeout: std::time::Duration,
) -> Result<Option<SingleFileExclusiveLockHandle>, LpmError> {
    let mut data = fd_lock::RwLock::new(file);
    let start = std::time::Instant::now();
    let mut backoff = LockBackoff::new();
    let mut hinted = false;
    loop {
        if try_acquire(&mut data, LockMode::Exclusive)? {
            return Ok(Some(SingleFileExclusiveLockHandle {
                _data: HeldLock::new(data),
            }));
        }
        let waited = start.elapsed();
        let Some(left) = timeout.checked_sub(waited).filter(|left| !left.is_zero()) else {
            return Ok(None);
        };
        if !hinted && waited >= LOCK_WAIT_HINT_AFTER {
            hinted = true;
            default_wait_hint();
        }
        std::thread::sleep(backoff.next_delay().min(left));
    }
}

pub fn try_acquire_single_file_exclusive_lock_from_file(
    file: std::fs::File,
) -> Result<Option<SingleFileExclusiveLockHandle>, LpmError> {
    let mut data = fd_lock::RwLock::new(file);
    if try_acquire(&mut data, LockMode::Exclusive)? {
        Ok(Some(SingleFileExclusiveLockHandle {
            _data: HeldLock::new(data),
        }))
    } else {
        Ok(None)
    }
}

/// Try to acquire an exclusive advisory lock without waiting.
///
/// Returns `Ok(Some(handle))` when all writer-preference lock components
/// were acquired, or `Ok(None)` when a reader or writer already owns the
/// lock domain. Partially acquired components are released before returning
/// `None`.
pub fn try_acquire_exclusive_lock(
    lock_path: impl AsRef<Path>,
) -> Result<Option<ExclusiveLockHandle>, LpmError> {
    let source = AmbientLockFileSource {
        data_path: lock_path.as_ref(),
    };
    try_acquire_exclusive_from_source(&source)
}

/// Try to acquire a writer-preferred exclusive lock through an open directory.
pub fn try_acquire_capability_exclusive_lock(
    directory: &cap_std::fs::Dir,
    display_directory: &Path,
    lock_name: &OsStr,
) -> Result<Option<ExclusiveLockHandle>, LpmError> {
    let source = CapabilityLockFileSource::from_directory(directory, display_directory, lock_name)?;
    try_acquire_exclusive_from_source(&source)
}

fn try_acquire_exclusive_from_source(
    source: &impl LockFileSource,
) -> Result<Option<ExclusiveLockHandle>, LpmError> {
    try_acquire_exclusive_from_source_inner(source, true)
}

fn try_acquire_exclusive_from_source_inner(
    source: &impl LockFileSource,
    notify_contention: bool,
) -> Result<Option<ExclusiveLockHandle>, LpmError> {
    let queue_file = source.open(LockFileComponent::WriterQueue)?;
    let mut queue_rw = fd_lock::RwLock::new(queue_file);
    if !try_acquire(&mut queue_rw, LockMode::Shared)? {
        if notify_contention
            && let Some(callback) = test_lock_contention_callback(source.display_path())
        {
            callback();
        }
        return Ok(None);
    }
    let queue = HeldLock::new(queue_rw);

    let intent_file = source.open(LockFileComponent::WriterIntent)?;
    let mut intent_rw = fd_lock::RwLock::new(intent_file);
    if !try_acquire(&mut intent_rw, LockMode::Exclusive)? {
        if notify_contention
            && let Some(callback) = test_lock_contention_callback(source.display_path())
        {
            callback();
        }
        return Ok(None);
    }
    let intent = HeldLock::new(intent_rw);

    let data_file = source.open(LockFileComponent::Data)?;
    #[cfg(unix)]
    let data_fd = std::os::fd::AsRawFd::as_raw_fd(&data_file);
    let mut data_rw = fd_lock::RwLock::new(data_file);
    if !try_acquire(&mut data_rw, LockMode::Exclusive)? {
        if notify_contention
            && let Some(callback) = test_lock_contention_callback(source.display_path())
        {
            callback();
        }
        return Ok(None);
    }

    Ok(Some(ExclusiveLockHandle {
        _data: HeldLock::new(data_rw),
        _writer_intent: intent,
        _writer_queue: queue,
        #[cfg(unix)]
        data_fd,
    }))
}

/// Async variant of [`with_exclusive_lock`]. The lock acquisition runs on
/// a thread of its own so a contended lock blocks neither the tokio reactor
/// nor a blocking-pool thread. The acquired handle is held across `body`'s
/// `.await` points and released when the future returns.
///
/// Mirrors [`with_shared_lock_async`]'s shape — `body` is a future taken
/// directly so callers can pass an `async {}` block at the call site,
/// side-stepping the closure-returning-future lifetime puzzle when the
/// body captures references from the caller's stack. The future is
/// constructed before the call but only polled after the lock is
/// acquired.
///
/// Used by lpm-plugin's install path so a contended plugin install
/// doesn't block other unrelated tokio work while one process waits to
/// download a binary.
pub async fn with_exclusive_lock_async<R>(
    lock_path: PathBuf,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    let _h = match try_acquire_exclusive_from_source_inner(
        &AmbientLockFileSource {
            data_path: &lock_path,
        },
        false,
    )? {
        Some(handle) => handle,
        None => {
            acquire_on_own_thread("lock task join", move || {
                acquire_exclusive_with_hint(&lock_path, default_wait_hint)
            })
            .await?
        }
    };
    body.await
}

/// Run an async body under an exclusive project lock opened through a retained
/// `.lpm` directory capability.
pub async fn with_project_exclusive_lock_async<R>(
    lock_directory: ProjectLockDirectory,
    kind: ProjectLockKind,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let _handle = match try_acquire_exclusive_from_source_inner(&source, false)? {
        Some(handle) => handle,
        None => {
            acquire_on_own_thread("project lock task join", move || {
                acquire_exclusive_from_source(&source, default_wait_hint)
            })
            .await?
        }
    };
    body.await
}

/// Read-only fallback variant of [`with_project_exclusive_lock_async`] for
/// dry-run commands that may execute lifecycle scripts on writable checkouts
/// (keeping the exclusive lock there) while still succeeding on genuinely
/// read-only checkouts.
pub async fn with_project_exclusive_lock_async_readonly_fallback<R>(
    lock_directory: Option<ProjectLockDirectory>,
    kind: ProjectLockKind,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<R, LpmError> {
    let Some(lock_directory) = lock_directory else {
        return body.await;
    };
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let _handle = match try_acquire_exclusive_from_source_inner(&source, false) {
        Ok(Some(handle)) => ExclusiveOrReadonlySharedLockHandle::Exclusive(handle),
        Ok(None) | Err(_) => {
            acquire_on_own_thread("project lock task join", move || {
                acquire_project_exclusive_from_source_readonly_fallback(&source, default_wait_hint)
            })
            .await?
        }
    };
    body.await
}

/// [`with_project_exclusive_lock_async`] that never waits: `Ok(None)`
/// without running `body` when another holder has the lock.
pub async fn try_with_project_exclusive_lock_async<R>(
    lock_directory: ProjectLockDirectory,
    kind: ProjectLockKind,
    body: impl std::future::Future<Output = Result<R, LpmError>>,
) -> Result<Option<R>, LpmError> {
    let source = CapabilityLockFileSource::new(lock_directory, kind);
    let handle = tokio::task::spawn_blocking(move || try_acquire_exclusive_from_source(&source))
        .await
        .map_err(|error| {
            LpmError::Io(std::io::Error::other(format!(
                "project lock task join: {error}"
            )))
        })??;
    let Some(_handle) = handle else {
        return Ok(None);
    };
    body.await.map(Some)
}

/// Non-blocking variant of [`with_exclusive_lock`]. Returns `Ok(Some(R))`
/// if the lock was acquired and `body` ran to completion; `Ok(None)`
/// if the lock was already held by another process (caller should
/// silently continue — the holder will run its own commit). Any
/// non-WouldBlock I/O error propagates as `Err`.
///
/// Used by `lpm_global::recover()` to skip recovery when another `lpm`
/// process is already inside a global install transaction. Recovery is
/// idempotent and safe to defer to the next invocation.
pub fn try_with_exclusive_lock<P, F, R>(lock_path: P, body: F) -> Result<Option<R>, LpmError>
where
    P: AsRef<Path>,
    F: FnOnce() -> Result<R, LpmError>,
{
    let lock_path = lock_path.as_ref();
    let file = open_lock_file(lock_path)?;
    let mut lock = fd_lock::RwLock::new(file);
    match lock.try_write() {
        Ok(_guard) => body().map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(LpmError::Io(e)),
    }
}

/// Non-blocking shared counterpart to [`with_shared_lock`].
///
/// Honors the same three-file writer-preference turnstile (`WriterQueue` →
/// `WriterIntent` → `Data`) as [`with_shared_lock`], returning `Ok(None)`
/// immediately when another process holds the exclusive lock or a writer is
/// queued ahead of new readers.
pub fn try_with_shared_lock<P, F, R>(lock_path: P, body: F) -> Result<Option<R>, LpmError>
where
    P: AsRef<Path>,
    F: FnOnce() -> Result<R, LpmError>,
{
    let lock_path = lock_path.as_ref();
    if shared_lock_held_by_caller(lock_path) {
        return body().map(Some);
    }
    let Some(_handle) = try_acquire_shared_from_source(&AmbientLockFileSource {
        data_path: lock_path,
    })?
    else {
        return Ok(None);
    };
    let _scope = ThreadSharedLockScope::enter(lock_path);
    body().map(Some)
}

/// Non-blocking store-read variant of [`try_with_shared_lock`] with read-only
/// fallback (still blocking/yielding `Ok(None)` when an active exclusive writer
/// holds an existing readable lock file on Unix).
pub fn try_with_shared_lock_readonly_fallback<P, F, R>(
    lock_path: P,
    body: F,
) -> Result<Option<R>, LpmError>
where
    P: AsRef<Path>,
    F: FnOnce() -> Result<R, LpmError>,
{
    let lock_path = lock_path.as_ref();
    if shared_lock_held_by_caller(lock_path) {
        return body().map(Some);
    }
    let _handle = match try_acquire_shared_from_source(&AmbientLockFileSource {
        data_path: lock_path,
    }) {
        Ok(Some(handle)) => handle,
        Ok(None) => return Ok(None),
        Err(err) if is_readonly_shared_lock_fallback_safe(lock_path, &err) => {
            #[cfg(unix)]
            {
                let Some(handle) = try_acquire_readonly_shared_lock_unix(lock_path)? else {
                    return Ok(None);
                };
                handle
            }
            #[cfg(not(unix))]
            {
                SharedLockHandle { _data: None }
            }
        }
        Err(err) => return Err(err),
    };
    let _scope = ThreadSharedLockScope::enter(lock_path);
    body().map(Some)
}

// ─── Project install lock ─────────────────────────────────────────────

/// Path to the per-project `lpm install` exclusive lock at
/// `<project_dir>/.lpm/.install.lock`.
///
/// Acquired exclusively (via [`with_exclusive_lock_async`]) by the
/// `lpm install`, `lpm install <pkg>`, `lpm install --filter`, and
/// `lpm add` entry points so two concurrent invocations on the same
/// project serialize through the manifest snapshot → install →
/// lockfile commit window. Without this lock, both processes would
/// snapshot the same pre-edit `package.json`, both stage their own
/// dep on top, and the second-to-commit silently overwrites the
/// first's edits.
///
/// Lock scope is per-project: unrelated installs in different
/// projects do not contend. Within a single project, the lock holds
/// from `ManifestTransaction::snapshot_install_state` through
/// `tx.commit()`, covering `package.json` + `lpm.lock` + `lpm.lockb`
/// + `.lpm/install-hash` + `node_modules/` mutations.
///
/// **Advisory semantics.** External tools (manual edits to
/// `package.json`, `rm -rf node_modules`) are not blocked. Defends
/// only against concurrent `lpm` invocations that participate in
/// the locking protocol.
///
/// **Accepted-posture trade-off (L31):** under heavy concurrent
/// activity (e.g., the user re-running `lpm install` in two
/// terminals AND an IDE auto-formatter rewriting `package.json` in
/// parallel), `ManifestTransaction::rollback` can clobber the
/// editor's concurrent edits when restoring the snapshot. Trading
/// reliable rollback semantics for cross-process notify/lock
/// integration with IDEs was rejected as out of scope for the
/// install layer; the documented contract is "do not edit
/// `package.json` while an `lpm install` is in flight."
///
/// **The lock file's parent (`<project_dir>/.lpm/`) is created on
/// demand by [`open_lock_file`]** — callers do not need to mkdir
/// first. The same `.lpm/` directory holds `install-hash` and is
/// the canonical project-local LPM state directory.
pub fn project_install_lock(project_dir: &Path) -> PathBuf {
    project_dir.join(".lpm").join(".install.lock")
}

/// Return the lock that serializes publication for one project or workspace.
///
/// Publication holds this lock only after local artifacts are immutable and
/// the install lock has been released. Concurrent installs can therefore
/// proceed while a publish waits for credentials, a registry, or review.
pub fn project_publish_lock(project_dir: &Path) -> PathBuf {
    project_dir.join(".lpm").join(".publish.lock")
}

// ─── Windows long-path helper ─────────────────────────────────────────

/// Return a path safe for filesystem APIs that would otherwise hit the
/// Win32 MAX_PATH (260-char) ceiling.
///
/// On Windows, absolute paths longer than 259 characters are truncated by
/// the legacy API unless they carry the `\\?\` extended-length prefix.
/// This helper is a no-op on other platforms and on paths that are already
/// prefixed, relative, or short enough to be safe.
///
/// Call this for every filesystem operation under `~/.lpm/global/installs/`
/// — the combination of `$LPM_HOME` + scope + `@ver` + nested `node_modules`
/// chains routinely pushes paths past the ceiling.
pub fn as_extended_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};

        // Already-prefixed and device paths stay as they are, and the prefix
        // means nothing on a relative path.
        let plain_absolute = path.is_absolute()
            && matches!(
                path.components().next(),
                Some(Component::Prefix(prefix))
                    if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::UNC(..))
            );
        if !plain_absolute {
            return path.to_path_buf();
        }
        // Windows resolves `/`, `.` and `..` in a plain path but not after
        // `\\?\`, where a scoped package's `/` would end up inside a name.
        absolute_extended_path(path).unwrap_or_else(|_| path.to_path_buf())
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Normalize an absolute Windows path for APIs that require extended-length paths.
#[cfg(windows)]
pub fn absolute_extended_path(path: &Path) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Component, Prefix};

    let absolute = std::path::absolute(path)?;
    match absolute.components().next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(_) => {
                let mut extended = std::ffi::OsString::from(r"\\?\");
                extended.push(absolute.as_os_str());
                Ok(PathBuf::from(extended))
            }
            Prefix::UNC(_, _) => {
                let mut extended = std::ffi::OsString::from(r"\\?\UNC\");
                let remainder: Vec<u16> = absolute.as_os_str().encode_wide().skip(2).collect();
                extended.push(std::ffi::OsString::from_wide(&remainder));
                Ok(PathBuf::from(extended))
            }
            _ => Ok(absolute),
        },
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Windows path has no absolute prefix",
        )),
    }
}

/// Absolute-path budget for a global install root before nested
/// `node_modules/.bin/<cmd>.cmd` traversal would push us over the legacy
/// Win32 MAX_PATH ceiling (260). Allows 13 chars of headroom for the deepest
/// expected suffix.
pub const GLOBAL_INSTALL_PATH_BUDGET: usize = 247;

/// Reject install-root paths that would overflow Windows' legacy MAX_PATH
/// once normal nested `node_modules/.bin/...` paths are appended.
///
/// On non-Windows hosts this is a no-op — POSIX has no equivalent ceiling
/// and the [`as_extended_path`] prefix already handles everything for us
/// on Windows when paths are constructed individually. The pre-check
/// catches the remaining failure mode: the install root *itself* being
/// long enough that legacy fs APIs (or third-party tools that don't honour
/// the extended-length prefix) would truncate. Failing fast with an
/// actionable hint beats failing mid-extraction with cryptic errors.
///
/// `install_root` should be the absolute path of the would-be install root
/// (e.g. `~/.lpm/global/installs/<name>@<ver>/`). Caller is responsible
/// for canonicalising before calling — `Path::canonicalize()` won't work
/// because the directory doesn't exist yet, so callers typically join the
/// canonicalised parent (`~/.lpm/global/installs/`) with the new leaf name.
pub fn check_install_path_budget(install_root: &Path) -> Result<(), LpmError> {
    let len = install_root.to_string_lossy().len();
    if len <= GLOBAL_INSTALL_PATH_BUDGET {
        return Ok(());
    }
    Err(LpmError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "global install root would exceed the {GLOBAL_INSTALL_PATH_BUDGET}-char budget \
             ({len} chars at {}). Set LPM_HOME to a shorter path \
             (e.g. LPM_HOME=/var/lpm or LPM_HOME=C:\\lpm) and retry. \
             Long-path support varies across Windows tooling; this guard \
             prevents cryptic mid-install failures on hosts where the \
             legacy MAX_PATH ceiling still applies.",
            install_root.display(),
        ),
    )))
}

// ─── Network-filesystem detection ─────────────────────────────────────

/// Classification of the filesystem backing a given path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    /// Local storage — advisory locks are reliable.
    Local,
    /// Known unreliable networked filesystem (NFS / SMB / CIFS / AFP).
    /// Advisory locks are lying-or-incomplete; emit a warning at bootstrap.
    Network,
    /// Unknown (statfs failed, unfamiliar filesystem type). Treat as local
    /// to avoid false-positive warnings for legitimate FUSE mounts, tmpfs
    /// on Linux, APFS snapshots, etc.
    Unknown,
}

#[cfg(target_os = "linux")]
fn classify_linux_filesystem(fs_type: u64) -> FsKind {
    const NFS_SUPER_MAGIC: u64 = 0x6969;
    const SMB_SUPER_MAGIC: u64 = 0x517B;
    const SMB2_MAGIC_NUMBER: u64 = 0xFE53_4D42;
    const CIFS_MAGIC_NUMBER: u64 = 0xFF53_4D42;
    const CODA_SUPER_MAGIC: u64 = 0x7375_7245;

    match fs_type {
        NFS_SUPER_MAGIC | SMB_SUPER_MAGIC | SMB2_MAGIC_NUMBER | CIFS_MAGIC_NUMBER
        | CODA_SUPER_MAGIC => FsKind::Network,
        _ => FsKind::Local,
    }
}

/// Best-effort detection of whether `path` lives on a local filesystem.
///
/// The detection is used only to emit a one-time diagnostic warning when
/// `$LPM_HOME` sits on NFS/SMB. We intentionally default to treating
/// unknown filesystems as local — false positives on obscure-but-reliable
/// mounts (FUSE, tmpfs, loopback) would be more annoying than the rare
/// missed NFS warning.
pub fn is_local_fs(path: &Path) -> FsKind {
    #[cfg(target_os = "linux")]
    {
        // /proc/self/mountinfo parsing would be more robust, but statfs with
        // f_type matching is simpler and good enough for the warning use case.
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return FsKind::Unknown;
        };
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut buf) };
        if rc != 0 {
            return FsKind::Unknown;
        }
        classify_linux_filesystem(buf.f_type as u64)
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return FsKind::Unknown;
        };
        let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut buf) };
        if rc != 0 {
            return FsKind::Unknown;
        }
        // f_fstypename is a null-terminated [c_char; MFSTYPENAMELEN]. Convert
        // to &str for comparison; any non-UTF8 implies an exotic FS we
        // should not try to classify.
        let raw: Vec<u8> = buf
            .f_fstypename
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        let Ok(fstype) = std::str::from_utf8(&raw) else {
            return FsKind::Unknown;
        };
        match fstype {
            "nfs" | "smbfs" | "cifs" | "afpfs" | "webdav" => FsKind::Network,
            _ => FsKind::Local,
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;

        // `DRIVE_REMOTE` is part of the stable Win32 ABI — value 4 since
        // Windows NT. Inlining the constant avoids pulling in another
        // `windows-sys` feature flag (`Win32_System_WindowsProgramming`,
        // where windows-sys 0.60+ now exposes the symbol) for a single
        // numeric literal that hasn't moved in three decades.
        const DRIVE_REMOTE: u32 = 4;

        // GetDriveTypeW takes a root path like "C:\\". Extract the root
        // component of the input; if we can't, default to Unknown.
        let Some(root) = path.ancestors().last() else {
            return FsKind::Unknown;
        };
        let wide: Vec<u16> = root
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let drive_type = unsafe { GetDriveTypeW(wide.as_ptr()) };
        if drive_type == DRIVE_REMOTE {
            FsKind::Network
        } else {
            FsKind::Local
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = path;
        FsKind::Unknown
    }
}

/// Whether `name` is a safe single package slot under `node_modules/`
/// (either an unscoped `<pkg>` or a scoped `@<scope>/<pkg>`).
///
/// Rejects path traversal, separators, drive prefixes (`:`), control
/// characters, and reserved `node_modules` internals (`.bin`, `.lpm`,
/// `node_modules`).
pub fn is_safe_node_modules_entry_name(name: &str) -> bool {
    if name.is_empty()
        || name.contains('\\')
        || name.contains(':')
        || name.chars().any(char::is_control)
    {
        return false;
    }
    let slash_count = name.matches('/').count();
    if slash_count == 0 {
        if name.starts_with('@')
            || matches!(name, "." | "..")
            || name.eq_ignore_ascii_case(".bin")
            || name.eq_ignore_ascii_case(".lpm")
            || name.eq_ignore_ascii_case("node_modules")
        {
            return false;
        }
        return true;
    }
    if slash_count == 1 && name.starts_with('@') {
        let Some((scope, pkg)) = name.split_once('/') else {
            return false;
        };
        if scope.len() <= 1
            || matches!(scope, "@." | "@..")
            || pkg.is_empty()
            || matches!(pkg, "." | "..")
            || pkg.eq_ignore_ascii_case(".bin")
            || pkg.eq_ignore_ascii_case(".lpm")
            || pkg.eq_ignore_ascii_case("node_modules")
        {
            return false;
        }
        return true;
    }
    false
}

/// Whether `rel_path` matches the strict flat-hoisted placement grammar
/// `<slot>(/node_modules/<slot>)*` where every `<slot>` satisfies
/// [`is_safe_node_modules_entry_name`].
pub fn is_valid_hoisted_rel_path(rel_path: &str) -> bool {
    !rel_path.is_empty()
        && rel_path
            .split("/node_modules/")
            .all(is_safe_node_modules_entry_name)
}

/// Serializes the crate's tests that change the process environment.
#[cfg(test)]
pub(crate) fn test_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn an_async_lock_wait_leaves_the_blocking_pool_to_the_work_that_lets_the_lock_go() {
        let _guard = env_lock();
        for single_file in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let lock_path = dir.path().join("store.lock");
            let contended = dir.path().join("contended");
            // SAFETY: the crate's tests that change the environment hold
            // `env_lock`.
            unsafe {
                std::env::set_var(TEST_LOCK_CONTENTION_MARKER_ENV, &contended);
            }
            // Another holder keeps the lock until the pool's only thread runs
            // the task that tells it to let go.
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
            let holder_path = lock_path.clone();
            let holder = std::thread::spawn(move || -> Result<(), LpmError> {
                let hold = || {
                    held_tx.send(()).unwrap();
                    let _ = release_rx.recv_timeout(std::time::Duration::from_secs(20));
                };
                if single_file {
                    let _handle = acquire_single_file_exclusive_lock(&holder_path)?;
                    hold();
                } else {
                    with_exclusive_lock(&holder_path, || {
                        hold();
                        Ok::<_, LpmError>(())
                    })?;
                }
                Ok(())
            });
            held_rx.recv().unwrap();
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .max_blocking_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let (released, acquired) = runtime.block_on(async {
                let path = lock_path.clone();
                let waiter = tokio::spawn(async move {
                    if single_file {
                        acquire_single_file_exclusive_lock_async(path)
                            .await
                            .map(drop)
                    } else {
                        with_shared_lock_async(path, async { Ok::<_, LpmError>(()) }).await
                    }
                });
                tokio::time::timeout(std::time::Duration::from_secs(10), async {
                    while !contended.exists() {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the async wait never met the held lock");
                let released = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    tokio::task::spawn_blocking(move || release_tx.send(()).is_ok()),
                )
                .await;
                let acquired =
                    tokio::time::timeout(std::time::Duration::from_secs(10), waiter).await;
                (released, acquired)
            });
            // SAFETY: as above.
            unsafe {
                std::env::remove_var(TEST_LOCK_CONTENTION_MARKER_ENV);
            }
            runtime.shutdown_background();
            holder.join().unwrap().unwrap();
            assert!(
                matches!(released, Ok(Ok(true))),
                "single_file={single_file}: the lock wait held the blocking pool's only thread"
            );
            assert!(
                matches!(acquired, Ok(Ok(Ok(())))),
                "single_file={single_file}: {acquired:?}"
            );
        }
    }

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        test_env_lock()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_filesystem_magic_classifies_nfs_as_network() {
        assert_eq!(classify_linux_filesystem(0x6969), FsKind::Network);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_filesystem_magic_classifies_unknown_type_as_local() {
        assert_eq!(classify_linux_filesystem(0x0102_1994), FsKind::Local);
    }

    #[test]
    fn from_env_respects_lpm_home_override() {
        let _guard = env_lock();
        let tmp = TempDir::new().unwrap();
        unsafe {
            std::env::set_var("LPM_HOME", tmp.path());
        }
        let root = LpmRoot::from_env().unwrap();
        assert_eq!(root.root(), tmp.path());
        unsafe {
            std::env::remove_var("LPM_HOME");
        }
    }

    #[test]
    fn from_env_falls_back_to_home_dot_lpm() {
        let _guard = env_lock();
        unsafe {
            std::env::remove_var("LPM_HOME");
        }
        let root = LpmRoot::from_env().unwrap();
        assert_eq!(root.root().file_name().unwrap(), ".lpm");
    }

    #[cfg(unix)]
    #[test]
    fn from_env_preserves_non_unicode_lpm_home_override() {
        use std::os::unix::ffi::OsStringExt;

        let _guard = env_lock();
        let explicit = std::ffi::OsString::from_vec(b"lpm-home-\xff".to_vec());
        unsafe {
            std::env::set_var("LPM_HOME", &explicit);
        }
        let root = LpmRoot::from_env().unwrap();
        unsafe {
            std::env::remove_var("LPM_HOME");
        }

        assert!(root.root().is_absolute());
        assert_eq!(root.root().file_name().unwrap(), explicit.as_os_str());
    }

    #[test]
    fn from_env_takes_a_relative_lpm_home_against_the_current_directory() {
        let _guard = env_lock();
        unsafe {
            std::env::set_var("LPM_HOME", "relative-lpm-home");
        }
        let root = LpmRoot::from_env().unwrap();
        unsafe {
            std::env::remove_var("LPM_HOME");
        }

        assert_eq!(
            root.root(),
            std::env::current_dir().unwrap().join("relative-lpm-home")
        );
    }

    #[test]
    fn a_root_s_identity_holds_before_and_after_it_exists() {
        let tmp = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(tmp.path().join("lpm-home"));
        let before = root.identity();
        std::fs::create_dir(root.root()).unwrap();

        assert_eq!(before, root.identity());
        assert_eq!(before, std::fs::canonicalize(root.root()).unwrap());
    }

    #[test]
    fn only_another_root_scopes_its_credential_service_names() {
        let tmp = TempDir::new().unwrap();
        let first = LpmRoot::from_dir(tmp.path().join("first"));
        let second = LpmRoot::from_dir(tmp.path().join("second"));

        let scoped = first.credential_service("dev.lpm.vault");
        assert!(scoped.starts_with("dev.lpm.vault:"), "{scoped}");
        assert_eq!(scoped.len(), "dev.lpm.vault:".len() + 16);
        assert_eq!(scoped, first.credential_service("dev.lpm.vault"));
        assert_ne!(scoped, second.credential_service("dev.lpm.vault"));

        if let Some(home) = dirs::home_dir() {
            let default = LpmRoot::from_dir(home.join(".lpm"));
            assert!(default.is_default());
            assert_eq!(default.credential_service("dev.lpm.vault"), "dev.lpm.vault");
        }
    }

    #[test]
    fn a_given_user_home_decides_the_default_root_and_its_scope() {
        let tmp = TempDir::new().unwrap();
        let user_home = tmp.path().join("user");
        std::fs::create_dir(&user_home).unwrap();
        let default = LpmRoot::from_dir(user_home.join(".lpm"));
        let other = LpmRoot::from_dir(tmp.path().join("other"));

        assert!(default.is_default_for(&user_home));
        assert_eq!(default.credential_scope_for(&user_home), None);
        assert!(!other.is_default_for(&user_home));
        let scope = other.credential_scope_for(&user_home).unwrap();
        assert_eq!(scope.len(), 16);
        assert!(scope.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_eq!(
            other.credential_service("dev.lpm.vault"),
            format!("dev.lpm.vault:{scope}"),
            "the scope matches the one the environment's root gets"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_root_reached_through_a_link_is_the_default_root() {
        let tmp = TempDir::new().unwrap();
        let user_home = tmp.path().join("user");
        std::fs::create_dir_all(user_home.join(".lpm")).unwrap();
        std::os::unix::fs::symlink(&user_home, tmp.path().join("linked")).unwrap();

        let linked = LpmRoot::from_dir(tmp.path().join("linked/.lpm"));

        assert!(linked.is_default_for(&user_home));
        assert_eq!(linked.credential_scope_for(&user_home), None);
    }

    #[test]
    fn from_dir_injects_explicit_home() {
        let tmp = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        assert_eq!(root.root(), tmp.path());
    }

    #[test]
    fn accessors_all_compose_under_home() {
        let tmp = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        for p in [
            root.store_root(),
            root.store_v1(),
            root.store_lock(),
            root.cache_root(),
            root.cache_metadata(),
            root.cache_tasks(),
            root.cache_dlx(),
            root.retired_mcp_runtime(),
            root.retired_mcp_runtime_lock(),
            root.cache_clean_lock(),
            root.legacy_dlx_cache(),
            root.bin_dir(),
            root.plugins_root(),
            root.ports_toml(),
            root.ports_lock(),
            root.global_root(),
            root.global_manifest(),
            root.global_installs(),
            root.global_build_state(),
            root.global_trusted_deps(),
            root.global_wal(),
            root.global_tx_lock(),
            root.global_tx_lock_pid(),
            root.install_root_for("eslint", "9.24.0"),
            root.install_root_for("@lpm.dev/owner.tool", "1.2.0"),
            root.path_hint_marker(),
            root.cache_clean_notice_marker(),
            root.network_fs_notice_marker(),
        ] {
            assert!(
                p.starts_with(tmp.path()),
                "accessor produced {p:?} outside root"
            );
        }
    }

    #[test]
    fn install_root_for_sanitizes_scoped_names() {
        let root = LpmRoot::from_dir("/tmp/lpm-test");
        let p = root.install_root_for("@lpm.dev/owner.tool", "1.2.0");
        let tail = p.file_name().unwrap().to_string_lossy();
        assert_eq!(tail, "@lpm.dev+owner.tool@1.2.0");
        assert!(!tail.contains('/'));
    }

    /// M50: backslashes are sanitised to `+` on every platform — not
    /// just `/`. Pre-fix, Windows treated `\` as a path separator, so
    /// a registry- or spec-supplied name like `..\\..\\target` would
    /// escape the installs dir. Same posture on Unix (defence in depth
    /// — backslash isn't a separator there but normalising keeps the
    /// behaviour consistent).
    #[test]
    fn install_root_for_neutralises_windows_backslashes() {
        let root = LpmRoot::from_dir("/tmp/lpm-test");
        let p = root.install_root_for("evil\\..\\target", "1.0.0");
        let tail = p.file_name().unwrap().to_string_lossy();
        assert!(!tail.contains('\\'), "backslash must be sanitised: {tail}");
        // The `..` substring collapses to `_` so the directory name
        // can't be re-interpreted as a parent-traversal by the OS.
        assert!(
            !tail.contains(".."),
            "parent-traversal segment must collapse: {tail}"
        );
    }

    /// M50: null bytes in the name are stripped before path
    /// composition. The pre-fix path could pass `\0` into
    /// `PathBuf::join`, where Unix would happily build a path
    /// containing the byte (which downstream POSIX syscalls might
    /// then truncate at).
    #[test]
    fn install_root_for_strips_null_bytes() {
        let root = LpmRoot::from_dir("/tmp/lpm-test");
        let p = root.install_root_for("name\0evil", "1.0.0");
        let tail = p.file_name().unwrap().to_string_lossy();
        assert!(!tail.contains('\0'), "null byte must be stripped: {tail}");
    }

    #[test]
    fn default_wait_hint_uses_slim_phase_shape() {
        let hint = format_default_wait_hint();

        assert!(
            hint.contains('›'),
            "wait hint should use phase glyph: {hint:?}"
        );
        assert!(
            hint.contains("Waiting for another lpm operation to finish..."),
            "wait hint should explain contention: {hint:?}"
        );
    }

    #[test]
    fn as_extended_path_is_noop_on_unix() {
        #[cfg(not(windows))]
        {
            let p = Path::new("/some/long/path");
            assert_eq!(as_extended_path(p), p);
        }
    }

    #[test]
    #[cfg(windows)]
    fn as_extended_path_prefixes_absolute_windows_paths() {
        let p = Path::new(r"C:\Users\test\AppData\Local\.lpm\global\installs\pkg@1.0.0");
        let got = as_extended_path(p);
        assert!(got.to_string_lossy().starts_with(r"\\?\"));
    }

    #[test]
    #[cfg(windows)]
    fn as_extended_path_keeps_naming_the_file_a_scoped_package_path_names() {
        let p =
            Path::new(r"C:\lpm\global\installs\tool@1.0.0\node_modules\@scope/name\.\package.json");
        assert_eq!(
            as_extended_path(p),
            Path::new(
                r"\\?\C:\lpm\global\installs\tool@1.0.0\node_modules\@scope\name\package.json"
            )
        );
    }

    #[test]
    #[cfg(windows)]
    fn as_extended_path_prefixes_a_unc_share() {
        assert_eq!(
            as_extended_path(Path::new(r"\\server\share\lpm")),
            Path::new(r"\\?\UNC\server\share\lpm")
        );
    }

    #[test]
    #[cfg(windows)]
    fn as_extended_path_skips_already_prefixed() {
        let p = Path::new(r"\\?\C:\already\prefixed");
        assert_eq!(as_extended_path(p), p);
    }

    #[test]
    #[cfg(windows)]
    fn as_extended_path_skips_relative() {
        let p = Path::new(r"some\relative\path");
        assert_eq!(as_extended_path(p), p);
    }

    #[test]
    fn with_exclusive_lock_runs_body_and_releases() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("sub").join("test.lock");
        let got = with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(42)).unwrap();
        assert_eq!(got, 42);
        // Parent dir created on demand.
        assert!(lock_path.parent().unwrap().is_dir());
        assert!(lock_path.is_file());
        // Re-acquire: the prior guard must have been released on scope exit.
        let got2 = with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(7)).unwrap();
        assert_eq!(got2, 7);
    }

    #[test]
    fn try_with_exclusive_lock_returns_some_when_uncontended() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");
        let got = try_with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(99)).unwrap();
        assert_eq!(got, Some(99));
    }

    #[test]
    fn try_with_exclusive_lock_returns_none_when_held_by_other_process() {
        // Simulate "another process holds the lock" by holding it on a
        // background thread for the duration of the try call. Both
        // threads use fd-lock against the same path — same semantics
        // as cross-process contention.
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let lock_path_for_thread = lock_path.clone();
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            with_exclusive_lock(&lock_path_for_thread, move || {
                held_tx.send(()).unwrap();
                // Hold the lock until the test signals release.
                release_rx.recv().unwrap();
                Ok(())
            })
        });
        // Wait until the holder confirms it owns the lock.
        held_rx.recv().unwrap();

        let got = try_with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(())).unwrap();
        assert!(
            got.is_none(),
            "try_with_exclusive_lock must not block when contended"
        );

        release_tx.send(()).unwrap();
        handle.join().unwrap().unwrap();

        // After the holder releases, the next attempt succeeds.
        let got2 = try_with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(7)).unwrap();
        assert_eq!(got2, Some(7));
    }

    #[test]
    fn with_exclusive_lock_propagates_body_error() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");
        let err = with_exclusive_lock(&lock_path, || {
            Err::<(), _>(LpmError::Io(std::io::Error::other("test error")))
        });
        assert!(err.is_err());
        // Lock must be released even after a body error; a second call succeeds.
        with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(())).unwrap();
    }

    /// Runs `body` while threads keep spawning processes, so a descriptor can
    /// be copied into a child at any instant.
    #[cfg(unix)]
    fn while_spawning_processes(body: impl FnOnce()) {
        let _spawners = ProcessSpawners::new();
        body();
    }

    #[cfg(unix)]
    struct ProcessSpawners {
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        threads: Vec<std::thread::JoinHandle<()>>,
    }

    #[cfg(unix)]
    impl ProcessSpawners {
        fn new() -> Self {
            let mut spawners = Self {
                stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                threads: Vec::with_capacity(4),
            };
            for _ in 0..4 {
                let stop = std::sync::Arc::clone(&spawners.stop);
                spawners.threads.push(std::thread::spawn(move || {
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = std::process::Command::new("true").status();
                    }
                }));
            }
            spawners
        }
    }

    #[cfg(unix)]
    impl Drop for ProcessSpawners {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            let mut worker_panicked = false;
            for thread in self.threads.drain(..) {
                worker_panicked |= thread.join().is_err();
            }
            if !std::thread::panicking() {
                assert!(!worker_panicked, "process-spawning worker panicked");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn process_spawners_stop_and_join_when_the_body_panics() {
        let mut shutdown = None;
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let spawners = ProcessSpawners::new();
            shutdown = Some(std::sync::Arc::downgrade(&spawners.stop));
            panic!("injected body panic");
        }));
        assert!(panic.is_err());
        let shutdown = shutdown.unwrap();
        let stopped = shutdown.upgrade().is_none();
        if let Some(stop) = shutdown.upgrade() {
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        assert!(stopped, "process-spawning workers survived the body panic");
    }

    #[cfg(unix)]
    #[test]
    fn released_locks_are_free_while_other_threads_spawn_processes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.lock");
        let single = dir.path().join("single.lock");
        let mut held = Vec::new();
        let mut released = |kind: &'static str, free: bool| {
            if !free {
                held.push(kind);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        };
        let exclusive_is_free = || try_acquire_exclusive_lock(&path).unwrap().is_some();
        let single_is_free = || {
            try_acquire_single_file_exclusive_lock_from_file(open_lock_file(&single).unwrap())
                .unwrap()
                .is_some()
        };
        while_spawning_processes(|| {
            for _ in 0..500 {
                drop(try_acquire_exclusive_lock(&path).unwrap());
                released("exclusive", exclusive_is_free());
                with_shared_lock(&path, || Ok(())).unwrap();
                released("shared", exclusive_is_free());
                drop(acquire_single_file_exclusive_lock(&single).unwrap());
                released("single-file exclusive", single_is_free());
                drop(acquire_single_file_shared_lock(&single).unwrap());
                released("single-file shared", single_is_free());
            }
        });
        let mut counts = std::collections::BTreeMap::new();
        for kind in held {
            *counts.entry(kind).or_insert(0) += 1;
        }
        assert!(counts.is_empty(), "released locks stayed held: {counts:?}");
    }

    #[test]
    fn try_acquire_exclusive_lock_returns_a_held_raii_handle() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let first = try_acquire_exclusive_lock(&lock_path)
            .unwrap()
            .expect("uncontended lock must be acquired");
        assert!(
            try_acquire_exclusive_lock(&lock_path).unwrap().is_none(),
            "the returned handle must retain the exclusive lock"
        );
        drop(first);
        assert!(
            try_acquire_exclusive_lock(&lock_path).unwrap().is_some(),
            "dropping the handle must release the exclusive lock"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_exclusive_lock_names_the_file_it_locked_after_its_path_is_replaced() {
        use std::os::unix::fs::MetadataExt as _;

        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");
        let held = try_acquire_exclusive_lock(&lock_path).unwrap().unwrap();
        let locked = std::fs::metadata(&lock_path).unwrap();
        assert_eq!(
            held.data_file_identity().unwrap(),
            (locked.dev(), locked.ino())
        );

        std::fs::rename(&lock_path, tmp.path().join("test.lock.old")).unwrap();
        std::fs::write(&lock_path, b"").unwrap();

        assert_eq!(
            held.data_file_identity().unwrap(),
            (locked.dev(), locked.ino()),
            "the identity followed the path instead of the locked file"
        );
    }

    #[test]
    fn check_install_path_budget_accepts_short_path() {
        let p = PathBuf::from("/tmp/lpm/global/installs/eslint@9.24.0");
        assert!(check_install_path_budget(&p).is_ok());
    }

    #[test]
    fn check_install_path_budget_accepts_path_at_budget_boundary() {
        // Build a path whose total length exactly hits the budget.
        let prefix = "/x/";
        let pad = "a".repeat(GLOBAL_INSTALL_PATH_BUDGET - prefix.len());
        let p = PathBuf::from(format!("{prefix}{pad}"));
        assert_eq!(p.to_string_lossy().len(), GLOBAL_INSTALL_PATH_BUDGET);
        assert!(check_install_path_budget(&p).is_ok());
    }

    #[test]
    fn check_install_path_budget_rejects_overlong_path_with_actionable_hint() {
        let p = PathBuf::from(format!("/{}", "a".repeat(GLOBAL_INSTALL_PATH_BUDGET + 1)));
        let err = check_install_path_budget(&p).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("LPM_HOME"), "missing actionable hint: {msg}");
        assert!(msg.contains(&GLOBAL_INSTALL_PATH_BUDGET.to_string()));
    }

    #[test]
    fn is_local_fs_returns_sane_value_for_tempdir() {
        let tmp = TempDir::new().unwrap();
        // Temp dirs are always local on supported platforms; on everything
        // else we expect Unknown, which we still treat as non-Network.
        let kind = is_local_fs(tmp.path());
        assert_ne!(kind, FsKind::Network, "tempdir classified as Network");
    }

    // ─── Reader/writer lock semantics ─────────────────────────────────

    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    /// Readers probe the writer queue exclusively for a moment, so two
    /// readers that probe at once see each other as a queued writer. The one
    /// that backs off must retry within milliseconds, not a full poll
    /// interval later.
    #[test]
    fn a_reader_whose_probe_collides_with_another_reader_s_retries_within_milliseconds() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");
        let queue_path = writer_queue_path_for(&lock_path);
        let (probing_tx, probing_rx) = std::sync::mpsc::channel::<()>();
        let other_reader = std::thread::spawn(move || {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(queue_path)
                .unwrap();
            let mut queue = fd_lock::RwLock::new(file);
            let probe = queue.try_write().unwrap();
            probing_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(2));
            drop(probe);
        });
        probing_rx.recv().unwrap();

        let started = Instant::now();
        with_shared_lock(&lock_path, || Ok::<_, LpmError>(())).unwrap();
        let waited = started.elapsed();
        other_reader.join().unwrap();

        assert!(
            waited < LOCK_POLL_INTERVAL / 2,
            "a reader waited {waited:?} after another reader's momentary probe"
        );
    }

    #[test]
    fn lock_backoff_doubles_from_microseconds_up_to_the_poll_interval() {
        let mut backoff = LockBackoff::new();
        let delays: Vec<Duration> = std::iter::repeat_with(|| backoff.next_delay())
            .take(14)
            .collect();

        assert_eq!(delays[0], LOCK_POLL_FIRST);
        assert!(LOCK_POLL_FIRST <= Duration::from_micros(100));
        for pair in delays.windows(2) {
            assert_eq!(pair[1], (pair[0] * 2).min(LOCK_POLL_INTERVAL));
        }
        assert_eq!(delays.last(), Some(&LOCK_POLL_INTERVAL));
    }

    /// Two shared acquires on the same path may overlap.
    #[test]
    fn shared_locks_can_overlap() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let lock_path_t = lock_path.clone();
        let (acq_tx, acq_rx) = std::sync::mpsc::channel::<()>();
        let (rel_tx, rel_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            with_shared_lock(&lock_path_t, move || {
                acq_tx.send(()).unwrap();
                rel_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });

        acq_rx.recv().unwrap();

        // While holder still has its shared lock, the second shared
        // acquire should succeed without blocking.
        let start = Instant::now();
        let got = with_shared_lock(&lock_path, || Ok::<_, LpmError>(123)).unwrap();
        assert_eq!(got, 123);
        assert!(
            start.elapsed() < Duration::from_millis(200),
            "second shared acquire should not block",
        );

        rel_tx.send(()).unwrap();
        holder.join().unwrap().unwrap();
    }

    #[test]
    fn single_file_lock_handles_from_open_files_share_one_lock_domain() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("single-file.lock");
        let shared_file = open_lock_file(&lock_path).unwrap();
        let shared = acquire_single_file_shared_lock_from_file(shared_file).unwrap();
        let blocked_file = open_lock_file(&lock_path).unwrap();

        assert!(
            try_acquire_single_file_exclusive_lock_from_file(blocked_file)
                .unwrap()
                .is_none()
        );

        drop(shared);
        let exclusive_file = open_lock_file(&lock_path).unwrap();
        assert!(
            try_acquire_single_file_exclusive_lock_from_file(exclusive_file)
                .unwrap()
                .is_some()
        );
    }

    fn lock_nofollow_within(
        lock_path: &Path,
        timeout: std::time::Duration,
    ) -> Result<Option<SingleFileExclusiveLockHandle>, LpmError> {
        let file = open_lock_file_nofollow(lock_path)?;
        acquire_single_file_exclusive_lock_from_file_within(file, timeout)
    }

    #[test]
    fn nofollow_single_file_lock_shares_the_lock_domain_of_its_path() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("inspector.db-lock");
        let held = lock_nofollow_within(&lock_path, std::time::Duration::ZERO)
            .unwrap()
            .unwrap();

        assert!(
            try_acquire_single_file_exclusive_lock_from_file(open_lock_file(&lock_path).unwrap())
                .unwrap()
                .is_none()
        );
        drop(held);
        assert!(
            try_acquire_single_file_exclusive_lock_from_file(open_lock_file(&lock_path).unwrap())
                .unwrap()
                .is_some()
        );
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_single_file_lock_refuses_a_linked_path_and_creates_nothing() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("elsewhere");
        let lock_path = tmp.path().join("inspector.db-lock");
        std::os::unix::fs::symlink(&target, &lock_path).unwrap();

        assert!(open_lock_file_nofollow(&lock_path).is_err());
        assert!(!target.exists());
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_single_file_lock_refuses_a_path_that_is_not_a_regular_file() {
        use std::os::unix::ffi::OsStrExt as _;

        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("inspector.db-lock");
        let name = std::ffi::CString::new(lock_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);

        let error = open_lock_file_nofollow(&lock_path).unwrap_err();

        assert!(error.to_string().contains("not a regular file"), "{error}");
    }

    #[test]
    fn a_lock_wait_with_a_deadline_gives_up_at_it_and_takes_a_released_lock() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("inspector.db-lock");
        let held = lock_nofollow_within(&lock_path, std::time::Duration::ZERO)
            .unwrap()
            .unwrap();

        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_millis(250);
        assert!(lock_nofollow_within(&lock_path, timeout).unwrap().is_none());
        let waited = start.elapsed();
        assert!(waited >= timeout, "{waited:?}");
        assert!(
            waited < timeout + std::time::Duration::from_secs(2),
            "{waited:?}"
        );

        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(150));
            drop(held);
        });
        assert!(
            lock_nofollow_within(&lock_path, std::time::Duration::from_secs(5))
                .unwrap()
                .is_some()
        );
        release.join().unwrap();
    }

    /// Shared lock blocks an exclusive acquire until released.
    #[test]
    fn exclusive_blocks_while_shared_held() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let lock_path_t = lock_path.clone();
        let (acq_tx, acq_rx) = std::sync::mpsc::channel::<()>();
        let (rel_tx, rel_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            with_shared_lock(&lock_path_t, move || {
                acq_tx.send(()).unwrap();
                rel_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        acq_rx.recv().unwrap();

        // Exclusive acquire should NOT succeed quickly while the
        // shared lock is held — try the non-blocking variant.
        let attempt = try_with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(())).unwrap();
        assert!(
            attempt.is_none(),
            "exclusive must be blocked while shared lock is held",
        );

        // Release the shared holder and confirm the exclusive can now
        // acquire.
        rel_tx.send(()).unwrap();
        holder.join().unwrap().unwrap();

        let attempt2 = try_with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(()));
        assert!(
            attempt2.unwrap().is_some(),
            "exclusive must succeed after shared release",
        );
    }

    /// Exclusive lock blocks subsequent shared acquires until released.
    #[test]
    fn shared_blocks_while_exclusive_held() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let lock_path_t = lock_path.clone();
        let (acq_tx, acq_rx) = std::sync::mpsc::channel::<()>();
        let (rel_tx, rel_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            with_exclusive_lock(&lock_path_t, move || {
                acq_tx.send(()).unwrap();
                rel_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        acq_rx.recv().unwrap();

        // Background shared acquire should be blocked while we hold
        // exclusive. We start it and confirm it doesn't complete
        // within a short window.
        let lock_path_s = lock_path;
        let shared_done = Arc::new(AtomicUsize::new(0));
        let shared_done_t = shared_done.clone();
        let shared_handle = std::thread::spawn(move || {
            with_shared_lock(&lock_path_s, move || {
                shared_done_t.fetch_add(1, Ordering::SeqCst);
                Ok::<_, LpmError>(())
            })
        });
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            shared_done.load(Ordering::SeqCst),
            0,
            "shared must remain blocked while exclusive is held",
        );

        // Release exclusive and confirm the shared completes.
        rel_tx.send(()).unwrap();
        holder.join().unwrap().unwrap();
        shared_handle.join().unwrap().unwrap();
        assert_eq!(shared_done.load(Ordering::SeqCst), 1);
    }

    /// Wait-hint callback fires AT MOST ONCE per acquisition, not on
    /// every poll.
    #[test]
    fn wait_hint_fires_exactly_once() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        // Hold an exclusive lock so the shared acquire blocks. We'll
        // hold for ~2.5 seconds, well past the 1-second hint deadline,
        // so the polling loop runs many iterations after the hint
        // fires once.
        let lock_path_t = lock_path.clone();
        let (acq_tx, acq_rx) = std::sync::mpsc::channel::<()>();
        let (rel_tx, rel_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            with_exclusive_lock(&lock_path_t, move || {
                acq_tx.send(()).unwrap();
                rel_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        acq_rx.recv().unwrap();

        let counter = Arc::new(AtomicUsize::new(0));
        let counter_t = counter.clone();

        let lock_path_s = lock_path;
        let waiter = std::thread::spawn(move || -> Result<SharedLockHandle, LpmError> {
            acquire_shared_with_hint(&lock_path_s, move || {
                counter_t.fetch_add(1, Ordering::SeqCst);
            })
        });

        // Wait long enough for the hint to fire (1s) plus several
        // additional poll intervals (~100ms each) where it must NOT
        // fire again.
        std::thread::sleep(Duration::from_millis(2500));
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "wait hint must fire exactly once across the contended polling window",
        );

        // Release the exclusive lock; waiter completes; counter still 1.
        rel_tx.send(()).unwrap();
        holder.join().unwrap().unwrap();
        let _h = waiter.join().unwrap().unwrap();
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "wait hint must not fire on the successful acquire",
        );
    }

    /// Wait hint never fires when contention is brief (under 1 second).
    #[test]
    fn wait_hint_does_not_fire_on_short_contention() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let lock_path_t = lock_path.clone();
        let (acq_tx, acq_rx) = std::sync::mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            with_exclusive_lock(&lock_path_t, move || {
                acq_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(300));
                Ok::<_, LpmError>(())
            })
        });
        acq_rx.recv().unwrap();

        let counter = Arc::new(AtomicUsize::new(0));
        let counter_t = counter.clone();

        let _h = acquire_shared_with_hint(&lock_path, move || {
            counter_t.fetch_add(1, Ordering::SeqCst);
        })
        .unwrap();

        holder.join().unwrap().unwrap();
        assert_eq!(
            counter.load(Ordering::SeqCst),
            0,
            "wait hint must NOT fire when contention resolves under 1s",
        );
    }

    /// Lock is released even if the body panics.
    #[test]
    fn lock_releases_on_panic() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let lock_path_t = lock_path.clone();
        let panicked = std::thread::spawn(move || {
            let _ = with_shared_lock::<_, _, ()>(&lock_path_t, || {
                panic!("intentional");
            });
        })
        .join();
        assert!(panicked.is_err());

        // Lock must be releasable now.
        let attempt = try_with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(()));
        assert!(
            attempt.unwrap().is_some(),
            "lock must release on panic so subsequent acquires succeed",
        );
    }

    /// Async helper holds the shared lock across `.await` points.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shared_lock_async_blocks_exclusive_during_body() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        let (entered, entered_rx) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let body = async move {
            entered.send(()).unwrap();
            // Suspends inside the body, so the lock must be held across an
            // await, not just when it was taken.
            released.await.unwrap();
            Ok::<_, LpmError>(())
        };

        let lock_path_for_async = lock_path.clone();
        let async_handle =
            tokio::spawn(async move { with_shared_lock_async(lock_path_for_async, body).await });
        entered_rx.await.unwrap();

        let lock_path_check = lock_path.clone();
        let attempt = tokio::task::spawn_blocking(move || {
            try_with_exclusive_lock(&lock_path_check, || Ok::<_, LpmError>(()))
        })
        .await
        .unwrap()
        .unwrap();
        assert!(
            attempt.is_none(),
            "exclusive must be blocked while async shared lock is held across await",
        );

        release.send(()).unwrap();
        async_handle.await.unwrap().unwrap();

        // After the async body completes, exclusive can acquire again.
        let attempt2 = tokio::task::spawn_blocking(move || {
            try_with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(()))
        })
        .await
        .unwrap()
        .unwrap();
        assert!(
            attempt2.is_some(),
            "exclusive must succeed after async release"
        );
    }

    /// A lock wait whose caller went away must stop, or shutting down waits
    /// for it until the other holder lets go.
    #[test]
    fn an_abandoned_async_lock_wait_does_not_hold_up_the_runtime_shutdown() {
        #[derive(Clone, Copy, Debug)]
        enum Wait {
            Exclusive,
            Shared,
            SingleFile,
        }
        let _guard = env_lock();
        for wait in [Wait::Exclusive, Wait::Shared, Wait::SingleFile] {
            let tmp = TempDir::new().unwrap();
            let lock_path = tmp.path().join("held.lock");
            let contended = tmp.path().join("contended");
            // SAFETY: the crate's tests that change the environment hold
            // `env_lock`.
            unsafe {
                std::env::set_var(TEST_LOCK_CONTENTION_MARKER_ENV, &contended);
            }
            let held: Box<dyn Send> = match wait {
                Wait::SingleFile => {
                    Box::new(acquire_single_file_exclusive_lock(&lock_path).unwrap())
                }
                Wait::Exclusive | Wait::Shared => {
                    Box::new(acquire_exclusive_with_hint(&lock_path, || {}).unwrap())
                }
            };
            let release = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_secs(3));
                drop(held);
            });

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let path = lock_path.clone();
                let wait = tokio::spawn(async move {
                    let body = async { Ok::<_, LpmError>(()) };
                    match wait {
                        Wait::Exclusive => with_exclusive_lock_async(path, body).await,
                        Wait::Shared => with_shared_lock_async(path, body).await,
                        Wait::SingleFile => acquire_single_file_exclusive_lock_async(path)
                            .await
                            .map(drop),
                    }
                });
                // Abandoned only once it is waiting for the held lock.
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    while !contended.exists() {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the async wait never met the held lock");
                wait.abort();
            });
            let shutdown = std::time::Instant::now();
            drop(runtime);
            crate::own_thread::wait_for_running_work();
            let waited = shutdown.elapsed();
            // SAFETY: as above.
            unsafe {
                std::env::remove_var(TEST_LOCK_CONTENTION_MARKER_ENV);
            }
            release.join().unwrap();
            assert!(
                waited < std::time::Duration::from_secs(1),
                "{wait:?}: shutting down waited {waited:?} for an abandoned lock wait"
            );
        }
    }

    /// Async helper holds the exclusive lock across `.await` points so a
    /// second async acquirer waits until the first releases. Mirrors the
    /// shared-async test shape.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exclusive_lock_async_serializes_two_concurrent_acquires() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        // The two tasks each: acquire → push enter timestamp → sleep across
        // an await → push exit timestamp → release. If serialized, the
        // intervals don't overlap.
        let log = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<(u8, u8)>::new()));

        let task = |id: u8, log: std::sync::Arc<tokio::sync::Mutex<Vec<(u8, u8)>>>| {
            let lock_path = lock_path.clone();
            tokio::spawn(async move {
                let log_inner = log.clone();
                let body = async move {
                    log_inner.lock().await.push((id, 0));
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    log_inner.lock().await.push((id, 1));
                    Ok::<_, LpmError>(())
                };
                with_exclusive_lock_async(lock_path, body).await
            })
        };

        let t1 = task(1, log.clone());
        let t2 = task(2, log.clone());

        t1.await.unwrap().unwrap();
        t2.await.unwrap().unwrap();

        let events = log.lock().await.clone();
        assert!(
            matches!(
                events.as_slice(),
                [(1, 0), (1, 1), (2, 0), (2, 1)] | [(2, 0), (2, 1), (1, 0), (1, 1)]
            ),
            "with_exclusive_lock_async must serialize both tasks without interleaving: {events:?}"
        );
    }

    /// Concrete proof of the lpm-plugin contract: when both tasks target
    /// the SAME lock path (mirrors per-(name, version) install lock or
    /// per-name update lock), they serialize. When they target DIFFERENT
    /// lock paths (different plugin versions / different plugin names),
    /// they run in parallel.
    ///
    /// Uses a `Barrier::new(2)` rendezvous inside both bodies — the
    /// barrier only resolves when both tasks are simultaneously inside
    /// their lock, which is mathematically impossible if they had
    /// serialized on the same lock (one would still be waiting on
    /// acquire). Wrapped in `tokio::time::timeout` so a serialization
    /// regression fails loudly within bounded time instead of hanging
    /// the test runner. Replaces an earlier sleep-and-check-counter
    /// approach that was timing-dependent and flaky on loaded runners.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exclusive_lock_async_different_paths_run_in_parallel() {
        let tmp = TempDir::new().unwrap();
        let path_a = tmp.path().join("a.lock");
        let path_b = tmp.path().join("b.lock");

        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));

        let task = |path: PathBuf, barrier: std::sync::Arc<tokio::sync::Barrier>| {
            tokio::spawn(async move {
                let body = async move {
                    // If the other task is held back on a contended
                    // lock, it never reaches its `barrier.wait().await`,
                    // and this `wait()` blocks forever. The outer
                    // timeout catches that and fails the test.
                    barrier.wait().await;
                    Ok::<_, LpmError>(())
                };
                with_exclusive_lock_async(path, body).await
            })
        };

        let t1 = task(path_a, barrier.clone());
        let t2 = task(path_b, barrier);

        let result = tokio::time::timeout(Duration::from_secs(5), async {
            t1.await.unwrap().unwrap();
            t2.await.unwrap().unwrap();
        })
        .await;

        assert!(
            result.is_ok(),
            "different lock paths must NOT serialize — both bodies must reach the barrier concurrently. \
             Timeout means they were forced to run sequentially (regression in lock scope)."
        );
    }

    /// Writer preference: once an exclusive acquire is queued behind
    /// in-flight readers, NEW readers must block at the writer-intent
    /// gate until the writer has run. Without the turnstile, a steady
    /// stream of readers would starve the writer indefinitely
    /// (`flock` itself has no SH-vs-EX fairness guarantee).
    ///
    /// This scenario was possible in the pre-turnstile design.
    #[test]
    fn late_reader_blocks_when_writer_queued() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        // Step 1: long-running reader holds shared.
        let lock_path_r1 = lock_path.clone();
        let (r1_acq_tx, r1_acq_rx) = std::sync::mpsc::channel::<()>();
        let (r1_rel_tx, r1_rel_rx) = std::sync::mpsc::channel::<()>();
        let r1 = std::thread::spawn(move || {
            with_shared_lock(&lock_path_r1, move || {
                r1_acq_tx.send(()).unwrap();
                r1_rel_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        r1_acq_rx.recv().unwrap();

        // Step 2: writer arrives and queues. It will:
        //   - acquire writer-intent exclusive immediately (no one
        //     else holds it),
        //   - then block on data-exclusive while r1 holds data-shared.
        let lock_path_w = lock_path.clone();
        let (w_acq_tx, w_acq_rx) = std::sync::mpsc::channel::<()>();
        let (w_rel_tx, w_rel_rx) = std::sync::mpsc::channel::<()>();
        let writer = std::thread::spawn(move || {
            with_exclusive_lock(&lock_path_w, move || {
                w_acq_tx.send(()).unwrap();
                w_rel_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        // Give the writer a beat to grab writer-intent and block on data.
        std::thread::sleep(Duration::from_millis(200));

        // Step 3: NEW reader arrives. Under the turnstile, it must
        // block at writer-intent (writer holds it exclusive) and
        // NOT acquire ahead of the queued writer.
        let lock_path_r2 = lock_path;
        let r2_done = Arc::new(AtomicUsize::new(0));
        let r2_done_t = r2_done.clone();
        let r2 = std::thread::spawn(move || {
            with_shared_lock(&lock_path_r2, move || {
                r2_done_t.fetch_add(1, Ordering::SeqCst);
                Ok::<_, LpmError>(())
            })
        });
        // Give the new reader plenty of polling cycles to attempt
        // acquisition. Without the turnstile, it would race past the
        // queued writer and complete here.
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            r2_done.load(Ordering::SeqCst),
            0,
            "late reader must NOT acquire while a writer is queued behind in-flight readers \
             (writer-starvation regression)",
        );

        // Step 4: release r1 → writer can finally take data-exclusive.
        r1_rel_tx.send(()).unwrap();
        r1.join().unwrap().unwrap();

        // Writer should acquire and signal.
        w_acq_rx.recv().unwrap();
        // r2 is still blocked because writer holds the gate.
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            r2_done.load(Ordering::SeqCst),
            0,
            "late reader must remain blocked while writer is in critical section",
        );

        // Step 5: release writer → r2 acquires.
        w_rel_tx.send(()).unwrap();
        writer.join().unwrap().unwrap();
        r2.join().unwrap().unwrap();
        assert_eq!(
            r2_done.load(Ordering::SeqCst),
            1,
            "late reader must complete after writer releases",
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nested_async_shared_section_joins_its_callers_hold_while_a_writer_waits() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("store.lock");
        let writer_path = lock_path.clone();

        let (nested, writer) = with_shared_lock_async(lock_path.clone(), async {
            let writer = std::thread::spawn(move || {
                with_exclusive_lock(&writer_path, || Ok::<_, LpmError>(()))
            });
            tokio::time::sleep(Duration::from_millis(200)).await;
            let nested = tokio::time::timeout(
                Duration::from_secs(5),
                with_shared_lock_async(lock_path.clone(), async { Ok::<_, LpmError>(7) }),
            )
            .await;
            Ok::<_, LpmError>((nested, writer))
        })
        .await
        .unwrap();

        assert_eq!(
            nested
                .expect("a nested section queued behind the writer its caller blocks")
                .unwrap(),
            7
        );
        writer.join().unwrap().unwrap();
    }

    #[test]
    fn nested_sync_shared_section_joins_its_callers_hold_while_a_writer_waits() {
        let tmp = TempDir::new().unwrap();
        let scenario_path = tmp.path().join("store.lock");
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let writer_path = scenario_path.clone();
            let result = with_shared_lock(&scenario_path, || {
                let writer = std::thread::spawn(move || {
                    with_exclusive_lock(&writer_path, || Ok::<_, LpmError>(()))
                });
                std::thread::sleep(Duration::from_millis(200));
                let nested = with_shared_lock(&scenario_path, || Ok::<_, LpmError>(7))?;
                Ok::<_, LpmError>((nested, writer))
            });
            let _ = done_tx.send(result);
        });

        let (nested, writer) = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("a nested section queued behind the writer its caller blocks")
            .unwrap();

        assert_eq!(nested, 7);
        writer.join().unwrap().unwrap();
    }

    /// The intent-gate file is created automatically alongside the
    /// data lock — pin its location so docs and external tooling can
    /// rely on the convention.
    #[test]
    fn writer_intent_path_appended_to_data_path_filename() {
        let derived = writer_intent_path_for(Path::new("/tmp/lpm/store/.gc.lock"));
        assert_eq!(
            derived,
            PathBuf::from("/tmp/lpm/store/.gc.lock.writer-intent")
        );
    }

    /// The writer-queue baton file is also derived from the data lock
    /// path. Pin its location for the same reason.
    #[test]
    fn writer_queue_path_appended_to_data_path_filename() {
        let derived = writer_queue_path_for(Path::new("/tmp/lpm/store/.gc.lock"));
        assert_eq!(
            derived,
            PathBuf::from("/tmp/lpm/store/.gc.lock.writer-queue")
        );
    }

    /// Multi-writer preference: when W1 is in the body and W2 has
    /// queued behind data-exclusive, NEW readers must NOT be able to
    /// leapfrog W2 between W1's release and W2's acquire. Without the
    /// writer-queue baton, the reader-vs-W2 race on gate-exclusive
    /// has no SH-vs-EX fairness guarantee from the kernel and W2 can
    /// starve under reader pressure.
    ///
    /// This scenario was possible before the writer-queue baton.
    #[test]
    fn second_writer_not_leapfrogged_by_late_readers() {
        let tmp = TempDir::new().unwrap();
        let lock_path = tmp.path().join("test.lock");

        // Step 1: W1 takes the exclusive lock and holds it.
        let lock_path_w1 = lock_path.clone();
        let (w1_acq_tx, w1_acq_rx) = std::sync::mpsc::channel::<()>();
        let (w1_rel_tx, w1_rel_rx) = std::sync::mpsc::channel::<()>();
        let w1 = std::thread::spawn(move || {
            with_exclusive_lock(&lock_path_w1, move || {
                w1_acq_tx.send(()).unwrap();
                w1_rel_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        w1_acq_rx.recv().unwrap();

        // Step 2: W2 arrives and queues. It will:
        //   - acquire writer-queue shared (alongside W1's queue-shared),
        //   - block on writer-intent exclusive (W1 holds it).
        let lock_path_w2 = lock_path.clone();
        let w2_done = Arc::new(AtomicUsize::new(0));
        let w2_done_t = w2_done.clone();
        let (w2_rel_tx, w2_rel_rx) = std::sync::mpsc::channel::<()>();
        let w2 = std::thread::spawn(move || {
            with_exclusive_lock(&lock_path_w2, move || {
                w2_done_t.fetch_add(1, Ordering::SeqCst);
                w2_rel_rx.recv().unwrap();
                Ok::<_, LpmError>(())
            })
        });
        // Give W2 a beat to take queue-shared and block on intent.
        std::thread::sleep(Duration::from_millis(200));

        // Step 3: a wave of readers arrives AFTER W2 has queued.
        // Without the queue baton, when W1 releases gate, the readers
        // could race past W2 on gate-shared and starve W2.
        let mut reader_handles = Vec::new();
        let readers_done = Arc::new(AtomicUsize::new(0));
        for _ in 0..3 {
            let lock_path_r = lock_path.clone();
            let counter = readers_done.clone();
            reader_handles.push(std::thread::spawn(move || {
                with_shared_lock(&lock_path_r, move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, LpmError>(())
                })
            }));
        }

        // Step 4: release W1. The reader-vs-W2 race window opens here.
        // With the queue baton in place, readers see W2's queue-shared
        // and back off; W2 acquires next.
        w1_rel_tx.send(()).unwrap();
        w1.join().unwrap().unwrap();

        // Give the system time for either W2 OR readers to acquire
        // (whichever wins the race). Wait long enough that the
        // 100ms-poll-interval scheduling is well past.
        std::thread::sleep(Duration::from_millis(500));

        // Assertion: W2 must have run, NOT the readers.
        assert_eq!(
            w2_done.load(Ordering::SeqCst),
            1,
            "second writer must acquire after first writer releases, not be leapfrogged \
             by the queued reader wave",
        );
        assert_eq!(
            readers_done.load(Ordering::SeqCst),
            0,
            "readers queued behind a queued writer must NOT acquire ahead of that writer",
        );

        // Step 5: release W2 → readers finally acquire.
        w2_rel_tx.send(()).unwrap();
        w2.join().unwrap().unwrap();
        for h in reader_handles {
            h.join().unwrap().unwrap();
        }
        assert_eq!(
            readers_done.load(Ordering::SeqCst),
            3,
            "all queued readers must acquire after the writer chain drains",
        );
    }

    #[cfg(unix)]
    #[test]
    fn try_acquire_existing_single_file_shared_lock_rejects_symlink_and_fifo() {
        use std::ffi::CString;

        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("real.lock");
        std::fs::write(&target, b"").unwrap();
        let symlink_lock = tmp.path().join("link.lock");
        std::os::unix::fs::symlink(&target, &symlink_lock).unwrap();
        assert!(
            try_acquire_existing_single_file_shared_lock(&symlink_lock).is_err(),
            "symlink lock path must be rejected"
        );

        let fifo_lock = tmp.path().join("fifo.lock");
        let c_path = CString::new(fifo_lock.to_str().unwrap()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo failed");
        assert!(
            try_acquire_existing_single_file_shared_lock(&fifo_lock).is_err(),
            "FIFO at lock path must fail immediately without blocking"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_real_dir_rejects_symlinked_descendant_and_manifest() {
        let tmp = TempDir::new().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("package.json"), b"{}").unwrap();

        let root = tmp.path().join("links");
        let pkg = root.join("k1/node_modules/pkg");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(pkg.join("package.json"), b"{}").unwrap();

        let open_root = OpenRealDir::open_ambient(&root).unwrap();
        assert!(
            open_root
                .verify_descendant_dir_and_regular_file(
                    &root,
                    Path::new("k1/node_modules/pkg"),
                    "package.json"
                )
                .is_ok()
        );

        // Replace intermediate directory with symlink outside root.
        let escaped_parent = root.join("k2/node_modules");
        std::fs::create_dir_all(&escaped_parent).unwrap();
        std::os::unix::fs::symlink(&outside, escaped_parent.join("pkg")).unwrap();
        assert!(matches!(
            open_root.verify_descendant_dir_and_regular_file(
                &root,
                Path::new("k2/node_modules/pkg"),
                "package.json"
            ),
            Err(DescendantVerifyError::UnsafeOrLink(_))
        ));

        // Symlinked manifest inside a real directory is also rejected.
        let sym_manifest_dir = root.join("k3/node_modules/pkg");
        std::fs::create_dir_all(&sym_manifest_dir).unwrap();
        std::os::unix::fs::symlink(
            outside.join("package.json"),
            sym_manifest_dir.join("package.json"),
        )
        .unwrap();
        assert!(matches!(
            open_root.verify_descendant_dir_and_regular_file(
                &root,
                Path::new("k3/node_modules/pkg"),
                "package.json"
            ),
            Err(DescendantVerifyError::NotRegularFile(_))
        ));

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let search_only = tmp.path().join("search-only");
            let inner = search_only.join("sub");
            std::fs::create_dir_all(&inner).unwrap();
            std::fs::write(inner.join("package.json"), b"{}").unwrap();
            std::fs::set_permissions(&search_only, std::fs::Permissions::from_mode(0o111)).unwrap();
            let verified = OpenRealDir::open_ambient(&search_only).and_then(|dir| {
                dir.verify_descendant_dir_and_regular_file(
                    &search_only,
                    Path::new("sub"),
                    "package.json",
                )
                .map_err(|e| std::io::Error::other(format!("{e:?}")))
            });
            std::fs::set_permissions(&search_only, std::fs::Permissions::from_mode(0o755)).unwrap();
            verified.expect(
                "search-only 0111 real root must allow verifying known descendants on Linux",
            );
        }
    }

    #[test]
    fn try_with_shared_lock_returns_none_when_exclusive_or_writer_queued_and_runs_when_free() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("store.lock");

        let free_res = try_with_shared_lock(&lock_path, || Ok::<_, LpmError>(42)).unwrap();
        assert_eq!(free_res, Some(42));

        // Exclusive data lock held -> returns None.
        {
            let file = open_lock_file(&lock_path).unwrap();
            let mut excl = fd_lock::RwLock::new(file);
            let _guard = excl.try_write().unwrap();

            let busy_res = try_with_shared_lock(&lock_path, || Ok::<_, LpmError>(99)).unwrap();
            assert_eq!(busy_res, None);
        }

        // Active reader holds Data shared while a writer is queued on WriterIntent ->
        // new reader must yield and return None instead of starving the writer.
        {
            let source = AmbientLockFileSource {
                data_path: &lock_path,
            };
            let data_file = source.open(LockFileComponent::Data).unwrap();
            let data_lock = fd_lock::RwLock::new(data_file);
            let _reader_guard = data_lock.try_read().unwrap();

            let intent_file = source.open(LockFileComponent::WriterIntent).unwrap();
            let mut intent_lock = fd_lock::RwLock::new(intent_file);
            let _writer_intent_guard = intent_lock.try_write().unwrap();

            let queued_res = try_with_shared_lock(&lock_path, || Ok::<_, LpmError>(77)).unwrap();
            assert_eq!(queued_res, None);
        }
    }

    #[cfg(unix)]
    #[test]
    fn acquire_exclusive_lock_creates_build_locks_through_symlinked_store_and_rejects_symlinked_security()
     {
        use std::os::unix::fs::PermissionsExt as _;

        struct RestoreLpmHome(Option<std::ffi::OsString>);
        impl Drop for RestoreLpmHome {
            fn drop(&mut self) {
                unsafe {
                    if let Some(prev) = self.0.take() {
                        std::env::set_var("LPM_HOME", prev);
                    } else {
                        std::env::remove_var("LPM_HOME");
                    }
                }
            }
        }

        let _guard = env_lock();
        let _restore = RestoreLpmHome(std::env::var_os("LPM_HOME"));

        let parent = TempDir::new().unwrap();
        let lpm_home = parent.path().join("lpm-home");
        let ext_store = parent.path().join("ext-store");
        std::fs::create_dir_all(&lpm_home).unwrap();
        std::fs::create_dir_all(&ext_store).unwrap();
        std::fs::set_permissions(&ext_store, std::fs::Permissions::from_mode(0o775)).unwrap();
        std::os::unix::fs::symlink(&ext_store, lpm_home.join("store")).unwrap();
        unsafe {
            std::env::set_var("LPM_HOME", &lpm_home);
        }

        let build_lock = lpm_home.join("store/v2/build-locks/deadbeef.lock");
        let _lock = acquire_exclusive_lock(&build_lock)
            .expect("build lock must succeed when LPM_HOME/store is a user-owned symlink");
        assert!(ext_store.join("v2/build-locks/deadbeef.lock").is_file());
        assert_eq!(
            std::fs::symlink_metadata(&ext_store)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(ext_store.join("v2/build-locks"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let sec_victim = parent.path().join("sec-victim");
        std::fs::create_dir_all(&sec_victim).unwrap();
        std::os::unix::fs::symlink(&sec_victim, lpm_home.join("security")).unwrap();
        assert!(
            acquire_exclusive_lock(lpm_home.join("security/locks/audit.lock")).is_err(),
            "non-store symlinks under LPM_HOME must remain rejected"
        );
        assert!(!sec_victim.join("locks").exists());
    }

    #[cfg(unix)]
    #[test]
    fn shared_lock_degrades_on_readonly_real_dir_while_exclusive_and_symlinks_fail_closed() {
        use std::os::unix::fs::PermissionsExt as _;

        // Skip if running as root (root bypasses 0555/0500 permissions).
        if crate::current_uid() == 0 {
            return;
        }

        let dir = TempDir::new().unwrap();
        let ro_dir = dir.path().join("readonly-store");
        std::fs::create_dir(&ro_dir).unwrap();
        let lock_path = ro_dir.join(".gc.lock");

        // Pre-populate lock files, then make directory and lock files read-only.
        with_shared_lock(&lock_path, || Ok::<_, LpmError>(())).unwrap();
        for path in [
            lock_path.clone(),
            writer_intent_path_for(&lock_path),
            writer_queue_path_for(&lock_path),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

        struct RestorePerms(PathBuf);
        impl Drop for RestorePerms {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
                if let Ok(entries) = std::fs::read_dir(&self.0) {
                    for e in entries.flatten() {
                        let _ = std::fs::set_permissions(
                            e.path(),
                            std::fs::Permissions::from_mode(0o644),
                        );
                    }
                }
            }
        }
        let _restore = RestorePerms(ro_dir.clone());

        // Plain `with_shared_lock` stays strict (no fallback for plugin/task/write locks).
        assert!(
            with_shared_lock(&lock_path, || Ok::<_, LpmError>(())).is_err(),
            "strict with_shared_lock must fail closed on a read-only directory"
        );
        assert!(
            try_with_shared_lock(&lock_path, || Ok::<_, LpmError>(())).is_err(),
            "strict try_with_shared_lock must fail closed on a read-only directory"
        );

        assert_eq!(
            with_shared_lock_readonly_fallback(&lock_path, || Ok::<_, LpmError>(11)).unwrap(),
            11,
            "store-read shared lock must succeed on a read-only real directory"
        );
        assert_eq!(
            try_with_shared_lock_readonly_fallback(&lock_path, || Ok::<_, LpmError>(22)).unwrap(),
            Some(22),
            "store-read try_with_shared_lock must succeed on a read-only real directory"
        );
        assert!(
            with_exclusive_lock(&lock_path, || Ok::<_, LpmError>(())).is_err(),
            "with_exclusive_lock must still fail closed on a read-only directory"
        );

        // When an exclusive writer holds an existing lock file, O_RDONLY+flock
        // fallback must still observe contention instead of bypassing lock-free.
        {
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            for path in [
                lock_path.clone(),
                writer_intent_path_for(&lock_path),
                writer_queue_path_for(&lock_path),
            ] {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let _exclusive = acquire_exclusive_lock(&lock_path).unwrap();
            for path in [
                lock_path.clone(),
                writer_intent_path_for(&lock_path),
                writer_queue_path_for(&lock_path),
            ] {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
            }
            std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            assert_eq!(
                try_with_shared_lock_readonly_fallback(&lock_path, || Ok::<_, LpmError>(33))
                    .unwrap(),
                None,
                "readonly fallback must respect active exclusive lock via O_RDONLY+flock"
            );
        }

        // Group-writable and world-writable directories must fail closed even on fallback.
        let gw_dir = dir.path().join("group-writable-store");
        std::fs::create_dir(&gw_dir).unwrap();
        let gw_lock = gw_dir.join(".gc.lock");
        with_shared_lock(&gw_lock, || Ok::<_, LpmError>(())).unwrap();
        for path in [
            gw_lock.clone(),
            writer_intent_path_for(&gw_lock),
            writer_queue_path_for(&gw_lock),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        std::fs::set_permissions(&gw_dir, std::fs::Permissions::from_mode(0o575)).unwrap();
        let _restore_gw = RestorePerms(gw_dir);
        assert!(
            with_shared_lock_readonly_fallback(&gw_lock, || Ok::<_, LpmError>(())).is_err(),
            "readonly fallback must refuse group-writable directory"
        );

        // Symlinked lock parent directory must still fail closed even when read-only.
        let sym_parent = dir.path().join("sym-store");
        std::os::unix::fs::symlink(&ro_dir, &sym_parent).unwrap();
        assert!(
            with_shared_lock_readonly_fallback(sym_parent.join(".gc.lock"), || Ok::<_, LpmError>(
                ()
            ))
            .is_err(),
            "shared lock must refuse symlinked parent directory"
        );

        // Symlinked lock component inside a read-only dir must fail closed.
        let sym_dir = dir.path().join("sym-lock-dir");
        std::fs::create_dir(&sym_dir).unwrap();
        let target_file = dir.path().join("target.lock");
        std::fs::write(&target_file, b"").unwrap();
        std::os::unix::fs::symlink(&target_file, sym_dir.join(".gc.lock.writer-queue")).unwrap();
        std::fs::set_permissions(&sym_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore_sym = RestorePerms(sym_dir.clone());
        assert!(
            with_shared_lock_readonly_fallback(sym_dir.join(".gc.lock"), || Ok::<_, LpmError>(()))
                .is_err(),
            "shared lock must refuse symlinked lock component even in a read-only directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn readonly_project_shared_lock_fallback_succeeds_without_creating_files() {
        use std::os::unix::fs::PermissionsExt as _;

        if crate::current_uid() == 0 {
            return;
        }
        struct RestorePerms(PathBuf);
        impl Drop for RestorePerms {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        // Case 1: read-only project with no `.lpm/` directory at all.
        let dir = tempfile::tempdir().unwrap();
        let proj_no_lpm = dir.path().join("proj-no-lpm");
        std::fs::create_dir(&proj_no_lpm).unwrap();
        std::fs::set_permissions(&proj_no_lpm, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore1 = RestorePerms(proj_no_lpm.clone());

        let cap_root =
            cap_std::fs::Dir::open_ambient_dir(&proj_no_lpm, cap_std::ambient_authority()).unwrap();
        let lock_dir =
            ProjectLockDirectory::open_or_create_readonly_fallback(&cap_root, &proj_no_lpm)
                .unwrap();
        assert!(lock_dir.is_none());
        let ran =
            with_project_shared_lock_readonly_fallback(lock_dir, ProjectLockKind::Install, || {
                Ok(42)
            })
            .unwrap();
        assert_eq!(ran, 42);
        assert!(!proj_no_lpm.join(".lpm").exists());

        // Case 2: read-only project with an existing read-only `.lpm/` and existing lock files.
        let proj_with_lpm = dir.path().join("proj-with-lpm");
        let lpm_dir = proj_with_lpm.join(".lpm");
        std::fs::create_dir_all(&lpm_dir).unwrap();
        std::fs::write(lpm_dir.join(".install.lock"), b"").unwrap();
        std::fs::write(lpm_dir.join(".install.lock.writer-intent"), b"").unwrap();
        std::fs::set_permissions(&lpm_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore2 = RestorePerms(lpm_dir.clone());
        std::fs::set_permissions(&proj_with_lpm, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore3 = RestorePerms(proj_with_lpm.clone());

        let cap_root2 =
            cap_std::fs::Dir::open_ambient_dir(&proj_with_lpm, cap_std::ambient_authority())
                .unwrap();
        let lock_dir2 =
            ProjectLockDirectory::open_or_create_readonly_fallback(&cap_root2, &proj_with_lpm)
                .unwrap();
        assert!(lock_dir2.is_some());
        let ran2 =
            with_project_shared_lock_readonly_fallback(lock_dir2, ProjectLockKind::Install, || {
                Ok(99)
            })
            .unwrap();
        assert_eq!(ran2, 99);
        assert!(
            !lpm_dir.join(".install.lock.writer-queue").exists(),
            "read-only fallback must not create writer-queue"
        );

        // Case 3: an existing unreadable (`0000`) lock file inside a read-only
        // `.lpm/` must fail closed instead of pretending the lock is absent.
        let proj_unreadable = dir.path().join("proj-unreadable-lock");
        let unreadable_lpm = proj_unreadable.join(".lpm");
        std::fs::create_dir_all(&unreadable_lpm).unwrap();
        let unreadable_lock = unreadable_lpm.join(".install.lock");
        std::fs::write(&unreadable_lock, b"").unwrap();
        std::fs::set_permissions(&unreadable_lock, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _restore_lock = RestorePerms(unreadable_lock);
        std::fs::set_permissions(&unreadable_lpm, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore4 = RestorePerms(unreadable_lpm);
        std::fs::set_permissions(&proj_unreadable, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore5 = RestorePerms(proj_unreadable.clone());

        let cap_root3 =
            cap_std::fs::Dir::open_ambient_dir(&proj_unreadable, cap_std::ambient_authority())
                .unwrap();
        let lock_dir3 =
            ProjectLockDirectory::open_or_create_readonly_fallback(&cap_root3, &proj_unreadable)
                .unwrap();
        assert!(lock_dir3.is_some());
        let err =
            with_project_shared_lock_readonly_fallback(lock_dir3, ProjectLockKind::Install, || {
                Ok::<_, LpmError>(())
            })
            .unwrap_err();
        assert!(
            matches!(err, LpmError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "existing unreadable lock file must fail closed with PermissionDenied, got: {err:?}"
        );
        assert!(
            err.to_string().contains(".install.lock"),
            "PermissionDenied error must name the lock file path: {err}"
        );

        // Cross-user regular `0o600` lock files on a genuinely read-only checkout
        // are treated as unlocked read-only fallback, while same-user, unusual
        // modes (`0o000`, `0o200`, `0o644`), or non-regular lock files fail closed.
        let uid = crate::current_uid();
        assert!(is_cross_user_unreadable_regular_lock(
            uid.wrapping_add(1),
            uid,
            0o600,
            true
        ));
        assert!(!is_cross_user_unreadable_regular_lock(
            uid, uid, 0o600, true
        ));
        assert!(!is_cross_user_unreadable_regular_lock(
            uid.wrapping_add(1),
            uid,
            0o000,
            true
        ));
        assert!(!is_cross_user_unreadable_regular_lock(
            uid.wrapping_add(1),
            uid,
            0o200,
            true
        ));
        assert!(!is_cross_user_unreadable_regular_lock(
            uid.wrapping_add(1),
            uid,
            0o644,
            true
        ));
        assert!(!is_cross_user_unreadable_regular_lock(
            uid.wrapping_add(1),
            uid,
            0o4600,
            true
        ));
        assert!(!is_cross_user_unreadable_regular_lock(
            uid.wrapping_add(1),
            uid,
            0o2600,
            true
        ));
        assert!(!is_cross_user_unreadable_regular_lock(
            uid.wrapping_add(1),
            uid,
            0o600,
            false
        ));

        // Even when an EROFS error originates from a separate read-only `.lpm`
        // mount, a writable project root itself must NOT qualify for the
        // exclusive dry-run read-only fallback.
        let writable_root = dir.path().join("writable-root-erofs-check");
        std::fs::create_dir(&writable_root).unwrap();
        let cap_writable_root =
            cap_std::fs::Dir::open_ambient_dir(&writable_root, cap_std::ambient_authority())
                .unwrap();
        let erofs = LpmError::Io(std::io::Error::from(std::io::ErrorKind::ReadOnlyFilesystem));
        assert!(
            !is_readonly_project_root_fallback_safe(&cap_writable_root, &erofs),
            "writable project root must not accept EROFS fallback from a separate .lpm mount"
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn readonly_project_exclusive_lock_fallback_stays_exclusive_on_writable_dirs() {
        use std::os::unix::fs::PermissionsExt as _;

        if crate::current_uid() == 0 {
            return;
        }
        struct RestorePerms(PathBuf);
        impl Drop for RestorePerms {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }

        // Writable project: must hold an exclusive lock (concurrent try-exclusive fails).
        let dir = tempfile::tempdir().unwrap();
        let writable = dir.path().join("writable");
        std::fs::create_dir(&writable).unwrap();
        let cap_writable =
            cap_std::fs::Dir::open_ambient_dir(&writable, cap_std::ambient_authority()).unwrap();
        let lock_dir = ProjectLockDirectory::open_or_create_exclusive_readonly_fallback(
            &cap_writable,
            &writable,
        )
        .unwrap();
        let contender_dir = lock_dir.as_ref().unwrap().try_clone().unwrap();
        let contended = with_project_exclusive_lock_async_readonly_fallback(
            lock_dir,
            ProjectLockKind::Install,
            async move {
                let second = try_with_project_exclusive_lock(
                    contender_dir,
                    ProjectLockKind::Install,
                    || Ok(true),
                )?;
                Ok(second.is_none())
            },
        )
        .await
        .unwrap();
        assert!(
            contended,
            "writable project must acquire an exclusive lock, blocking a concurrent writer"
        );

        // Writable project with a read-only `.lpm/` subdir: exclusive dry-run
        // must fail closed rather than downgrading the exclusive lock.
        let writable_ro_lpm = dir.path().join("writable-ro-lpm");
        let ro_sub_lpm = writable_ro_lpm.join(".lpm");
        std::fs::create_dir_all(&ro_sub_lpm).unwrap();
        std::fs::write(ro_sub_lpm.join(".install.lock"), b"").unwrap();
        std::fs::set_permissions(&ro_sub_lpm, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore_sub = RestorePerms(ro_sub_lpm);

        let cap_wro =
            cap_std::fs::Dir::open_ambient_dir(&writable_ro_lpm, cap_std::ambient_authority())
                .unwrap();
        let wro_lock_dir = ProjectLockDirectory::open_or_create_exclusive_readonly_fallback(
            &cap_wro,
            &writable_ro_lpm,
        )
        .unwrap();
        let downgrade_err = with_project_exclusive_lock_async_readonly_fallback(
            wro_lock_dir,
            ProjectLockKind::Install,
            async { Ok::<_, LpmError>(()) },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(downgrade_err, LpmError::Io(ref io) if io.kind() == std::io::ErrorKind::PermissionDenied),
            "writable checkout with read-only .lpm must refuse to downgrade exclusive dry-run lock: {downgrade_err:?}"
        );

        // Read-only project with existing lock file: falls back cleanly without creating files.
        let ro = dir.path().join("readonly");
        let ro_lpm = ro.join(".lpm");
        std::fs::create_dir_all(&ro_lpm).unwrap();
        std::fs::write(ro_lpm.join(".install.lock"), b"").unwrap();
        std::fs::set_permissions(&ro_lpm, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore1 = RestorePerms(ro_lpm);
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore2 = RestorePerms(ro.clone());

        let cap_ro = cap_std::fs::Dir::open_ambient_dir(&ro, cap_std::ambient_authority()).unwrap();
        let ro_lock_dir =
            ProjectLockDirectory::open_or_create_exclusive_readonly_fallback(&cap_ro, &ro).unwrap();
        let value = with_project_exclusive_lock_async_readonly_fallback(
            ro_lock_dir,
            ProjectLockKind::Install,
            async { Ok(7) },
        )
        .await
        .unwrap();
        assert_eq!(value, 7);
    }

    #[tokio::test]
    async fn uncontended_async_locks_acquire_without_spawning_wait_thread() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("store.lock");
        let single_path = dir.path().join("single.lock");

        let spawns = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (shared, exclusive) = TASK_OWN_THREAD_LOCK_SPAWNS
            .scope(std::sync::Arc::clone(&spawns), async {
                let shared = with_shared_lock_async(lock_path.clone(), async { Ok(1usize) })
                    .await
                    .unwrap();
                let exclusive = with_exclusive_lock_async(lock_path.clone(), async { Ok(2usize) })
                    .await
                    .unwrap();
                let _single = acquire_single_file_exclusive_lock_async(single_path)
                    .await
                    .unwrap();
                (shared, exclusive)
            })
            .await;

        assert_eq!(shared, 1);
        assert_eq!(exclusive, 2);
        assert_eq!(
            spawns.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "uncontended async locks must succeed via non-blocking try_acquire without spawning a wait thread"
        );
    }
}

#[cfg(all(test, windows))]
mod extended_path_tests {
    use super::absolute_extended_path;
    use std::path::Path;

    #[test]
    fn extended_path_normalizes_drive_slashes_and_parent_components() {
        assert_eq!(
            absolute_extended_path(Path::new("C:/source/child/../file ü")).unwrap(),
            Path::new(r"\\?\C:\source\file ü")
        );
    }

    #[test]
    fn extended_path_preserves_unc_share_and_existing_prefix() {
        assert_eq!(
            absolute_extended_path(Path::new(r"\\server\share\folder\file")).unwrap(),
            Path::new(r"\\?\UNC\server\share\folder\file")
        );
        let prefixed = Path::new(r"\\?\C:\folder\file");
        assert_eq!(absolute_extended_path(prefixed).unwrap(), prefixed);
    }

    #[test]
    fn extended_path_preserves_unpaired_utf16_units() {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let mut units: Vec<u16> = r"C:\folder\".encode_utf16().collect();
        units.push(0xd800);
        let input = OsString::from_wide(&units);
        let output = absolute_extended_path(Path::new(&input)).unwrap();
        let expected: Vec<u16> = r"\\?\".encode_utf16().chain(units).collect();
        assert_eq!(
            output.as_os_str().encode_wide().collect::<Vec<_>>(),
            expected
        );
    }
}
