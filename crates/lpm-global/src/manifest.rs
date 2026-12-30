//! `~/.lpm/global/manifest.toml` — schema, atomic read/write.
//!
//! The manifest is the authoritative record of every globally-installed
//! package on a host. Three top-level tables exist besides
//! the schema version field:
//!
//! - `[packages.<name>]` — currently active installations. One row per
//!   package name. The version exposed on PATH is `packages.<name>.resolved`.
//! - `[pending.<name>]` — in-flight upgrades / installs. Lives alongside
//!   the active row during the slow extract / link phase so the user's
//!   shell keeps resolving the old version. Flipped into `[packages]` on
//!   commit, removed on rollback.
//! - `[aliases.<command>]` — explicit command-name overrides written
//!   when the user resolves a collision (`--alias` flag or interactive
//!   `Install new package under an alias`). The alias is the key; the
//!   value names the owning package and its declared bin entry.
//! - `tombstones = ["installs/..."]` — old install roots whose deletion
//!   is deferred outside the `.tx.lock` critical section so a Windows
//!   `tsc --watch` holding files in the old root doesn't trap the user
//!   in a recovery crash loop. Swept by `lpm cache prune --apply` and the post-commit
//!   janitor.
//!
//! ## Atomic write contract
//!
//! Writes go through [`write_manifest`], which serialises to TOML and
//! renames a tempfile in the manifest's parent directory over the live
//! file. POSIX rename is atomic on the same filesystem; on Windows the
//! `MoveFileEx`-backed `std::fs::rename` is functionally equivalent for
//! this size of file. **Callers are responsible for serialising
//! manifest mutations through the global `.tx.lock`** (.tx.lock must serialize all mutations).
//! `write_manifest` itself only guarantees that observers always see a
//! complete manifest, never a half-written one.
//!
//! ## Schema versioning
//!
//! `schema_version` is a `u32`. Readers tolerate unknown fields (serde
//! default) so additive changes don't break older binaries; bumps are
//! reserved for breaking changes. Current format is v1.

use lpm_common::Timestamp;
use lpm_common::{LpmError, LpmRoot, as_extended_path};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const SCHEMA_VERSION: u32 = 1;
pub const MANIFEST_FILENAME: &str = "manifest.toml";

/// Top-level shape of `~/.lpm/global/manifest.toml`.
///
/// `BTreeMap` (rather than `HashMap`) so on-disk ordering is deterministic
/// — important for diffability when comparing what changed between two
/// installs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalManifest {
    pub schema_version: u32,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub packages: BTreeMap<String, PackageEntry>,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pending: BTreeMap<String, PendingEntry>,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub aliases: BTreeMap<String, AliasEntry>,

    /// Install roots queued for deletion outside the tx-lock critical
    /// section. Stored as relative paths under `~/.lpm/global/` (the
    /// `installs/<name>@<ver>` shape), so the manifest remains portable
    /// across hosts with different `$LPM_HOME` locations even though
    /// portability is not a v1 goal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstones: Vec<String>,
}

impl Default for GlobalManifest {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            packages: BTreeMap::new(),
            pending: BTreeMap::new(),
            aliases: BTreeMap::new(),
            tombstones: Vec::new(),
        }
    }
}

/// One active global install.
///
/// `saved_spec` is what would have been written into a project's
/// `package.json` if this were a project dep — i.e. the output of Phase
/// 33's `decide_saved_dependency_spec`. It is **not** the resolved
/// version. `lpm global update <pkg>` re-resolves against this string
/// using exactly the same precedence as `lpm install` in a project.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageEntry {
    /// `spec_to_write` output. Stored verbatim. Examples:
    /// `"^9"`, `"~5.8"`, `"14.2.0"`, `"*"`.
    pub saved_spec: String,
    /// Resolved version installed at this row's creation time.
    pub resolved: String,
    /// SRI integrity hash of the package tarball.
    pub integrity: String,
    /// `"lpm-dev"` for first-party packages, `"upstream-npm"` for the
    /// proxied npm ecosystem, or `"local-link"` for a developer
    /// checkout linked onto PATH. Determines which registry path
    /// `lpm global update` queries on re-resolution; local links are
    /// intentionally skipped by registry update flows.
    pub source: PackageSource,
    /// When the install committed.
    pub installed_at: Timestamp,
    /// Path relative to `~/.lpm/global/` — typically `"installs/<name>@<ver>"`.
    pub root: String,
    /// Command names this install owns on PATH, in declaration order.
    /// Aliased commands appear under `[aliases]`, not here.
    pub commands: Vec<String>,
}

/// In-flight install or upgrade row.
///
/// Identical to [`PackageEntry`] aside from `started_at` (instead of
/// `installed_at`) and `replaces_version`, which records the prior
/// active version for rollback. On commit, the corresponding
/// `PackageEntry` is written from this row's fields and `[pending]` is
/// cleared.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingEntry {
    pub saved_spec: String,
    pub resolved: String,
    pub integrity: String,
    pub source: PackageSource,
    pub started_at: Timestamp,
    pub root: String,
    pub commands: Vec<String>,
    /// `Some(prior_version)` for upgrades / reinstalls; `None` for fresh
    /// installs. Recovery uses this to decide whether to roll back to a
    /// prior active row or simply remove the pending row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces_version: Option<String>,
}

/// Explicit command-name override. Written during collision resolution
/// when a user runs `--alias <orig>=<alias>` or picks "Install under
/// alias" from the interactive prompt. The owning package's
/// `PackageEntry.commands` keeps the package's *declared* bin name; this
/// table maps the *exposed* name on PATH to that package + bin.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AliasEntry {
    pub package: String,
    pub bin: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PackageSource {
    /// First-party `@lpm.dev/*` package.
    LpmDev,
    /// Proxied npm-ecosystem package.
    UpstreamNpm,
    /// Local package checkout linked into the global PATH surface.
    LocalLink,
}

// ─── Read / write ─────────────────────────────────────────────────────

/// Parse the manifest at `path`. Returns [`GlobalManifest::default`] when
/// the file does not exist — that is the legitimate "fresh install" state
/// and is not an error.
///
/// Schema-version mismatches that *exceed* what this binary understands
/// are surfaced as an error rather than silently downgraded; a user
/// running an older `lpm` against a newer manifest should be told to
/// upgrade rather than corrupt their state.
pub fn read_manifest(path: &Path) -> Result<GlobalManifest, LpmError> {
    // Windows long-path support — no-op on POSIX.
    let path = as_extended_path(path);
    let bytes =
        match lpm_common::read_capped_state_file(&path, lpm_common::STATE_FILE_SIZE_CAP_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(GlobalManifest::default()),
            Err(e) => return Err(LpmError::Io(e)),
        };
    parse_manifest(&bytes)
}

/// Decode a bounded manifest snapshot retained by the caller.
pub fn parse_manifest(bytes: &[u8]) -> Result<GlobalManifest, LpmError> {
    if bytes.len() as u64 > lpm_common::STATE_FILE_SIZE_CAP_BYTES {
        return Err(manifest_parse_error(
            "manifest exceeds the size limit".into(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| manifest_parse_error(format!("manifest is not valid UTF-8: {e}")))?;
    let manifest: GlobalManifest = toml::from_str(text)
        .map_err(|e| manifest_parse_error(format!("manifest TOML parse error: {e}")))?;
    if manifest.schema_version > SCHEMA_VERSION {
        return Err(manifest_parse_error(format!(
            "manifest schema_version {} is newer than this binary supports ({}). Upgrade lpm to read it.",
            manifest.schema_version, SCHEMA_VERSION
        )));
    }
    Ok(manifest)
}

/// Read the manifest at the canonical location for `root`.
pub fn read_for(root: &LpmRoot) -> Result<GlobalManifest, LpmError> {
    read_manifest(&root.global_manifest())
}

/// Atomically write `manifest` to `path` via tempfile + rename.
///
/// The tempfile is created in the same directory as `path` so the rename
/// is guaranteed to be on the same filesystem (cross-fs renames degrade
/// to copy-then-unlink, which is non-atomic). Caller must hold
/// `~/.lpm/global/.tx.lock` to serialise concurrent mutations — this
/// function only guarantees that observers see either the old or new
/// manifest, never a partial.
pub fn write_manifest(path: &Path, manifest: &GlobalManifest) -> Result<(), LpmError> {
    // Windows long-path support — no-op on POSIX.
    let path = as_extended_path(path);
    let parent = path
        .parent()
        .ok_or_else(|| manifest_parse_error("manifest path has no parent directory".to_string()))?;
    lpm_common::ensure_owner_only_dir(parent)?;

    let serialized = toml::to_string_pretty(manifest)
        .map_err(|e| manifest_parse_error(format!("manifest serialize error: {e}")))?;

    lpm_common::write_file_atomic_with_options(
        &path,
        serialized.as_bytes(),
        lpm_common::AtomicWriteOptions::new()
            .sync_file()
            .sync_parent(),
    )?;

    Ok(())
}

/// Write `manifest` to the canonical location for `root`.
pub fn write_for(root: &LpmRoot, manifest: &GlobalManifest) -> Result<(), LpmError> {
    write_manifest(&root.global_manifest(), manifest)
}

fn manifest_parse_error(msg: String) -> LpmError {
    LpmError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, msg))
}

// ─── Convenience accessors ────────────────────────────────────────────

impl GlobalManifest {
    /// True when the manifest holds neither active installs nor pending
    /// rows nor aliases — i.e. the global layer is unused on this host.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty() && self.pending.is_empty() && self.aliases.is_empty()
    }

    /// Set of every command spelling currently exposed on PATH. Union of all
    /// `packages.*.commands` and the keys of `[aliases]`.
    pub fn exposed_commands(&self) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        for entry in self.packages.values() {
            for cmd in &entry.commands {
                out.insert(cmd.clone());
            }
        }
        for alias in self.aliases.keys() {
            out.insert(alias.clone());
        }
        out
    }

    /// Resolve a command name on PATH back to the owning package + the
    /// package's declared bin name. Returns `None` if no install exposes
    /// `command`. All borrows tie to `self` so the result outlives the
    /// input `command` slice. Matching follows the host's global-shim
    /// filesystem policy.
    pub fn owner_of_command(&self, command: &str) -> Option<CommandOwner<'_>> {
        // Aliases take precedence — an alias is by construction the user's
        // explicit override.
        if let Some(alias) = self
            .aliases
            .iter()
            .find_map(|(name, alias)| command_name_eq(name, command).then_some(alias))
        {
            return Some(CommandOwner {
                package: alias.package.as_str(),
                bin: alias.bin.as_str(),
                via_alias: true,
            });
        }
        for (name, entry) in &self.packages {
            if let Some(bin) = entry
                .commands
                .iter()
                .find(|candidate| command_name_eq(candidate, command))
            {
                return Some(CommandOwner {
                    package: name.as_str(),
                    bin: bin.as_str(),
                    via_alias: false,
                });
            }
        }
        None
    }

    /// Return whether any active or pending manifest row references an
    /// install root. Ambiguous non-local rows also return `true` so callers
    /// fail closed before destructive cleanup.
    pub fn install_root_is_referenced(&self, root: &str) -> bool {
        self.install_root_reference_status_impl(root, None)
            != InstallRootReferenceStatus::Unreferenced
    }

    /// Return whether an install root is referenced after excluding one
    /// package's pending row. Active rows and every other pending row still
    /// count, including an active row for the excluded package.
    pub fn install_root_is_referenced_excluding_pending(
        &self,
        root: &str,
        excluded_pending_package: &str,
    ) -> bool {
        self.install_root_reference_status_impl(root, Some(excluded_pending_package))
            != InstallRootReferenceStatus::Unreferenced
    }

    pub(crate) fn install_root_reference_status(&self, root: &str) -> InstallRootReferenceStatus {
        self.install_root_reference_status_impl(root, None)
    }

    /// Check whether an arbitrary leaf under `installs/` (including bounded
    /// `.lpm-sweep-<pid>-<seq>` names without `@`) is referenced by any live
    /// or pending manifest row, failing closed on indeterminate non-local rows.
    pub(crate) fn installs_leaf_reference_status(
        &self,
        target_leaf: &str,
    ) -> InstallRootReferenceStatus {
        self.installs_leaf_reference_status_impl(target_leaf, None)
    }

    fn install_root_reference_status_impl(
        &self,
        root: &str,
        excluded_pending_package: Option<&str>,
    ) -> InstallRootReferenceStatus {
        let Some(target_leaf) = install_root_leaf(root) else {
            return InstallRootReferenceStatus::Indeterminate;
        };
        self.installs_leaf_reference_status_impl(target_leaf, excluded_pending_package)
    }

    fn installs_leaf_reference_status_impl(
        &self,
        target_leaf: &str,
        excluded_pending_package: Option<&str>,
    ) -> InstallRootReferenceStatus {
        let mut status = InstallRootReferenceStatus::Unreferenced;

        for entry in self.packages.values() {
            match install_root_entry_status(entry.source, &entry.root, target_leaf) {
                InstallRootReferenceStatus::Referenced => {
                    return InstallRootReferenceStatus::Referenced;
                }
                InstallRootReferenceStatus::Indeterminate => {
                    status = InstallRootReferenceStatus::Indeterminate;
                }
                InstallRootReferenceStatus::Unreferenced => {}
            }
        }
        for (package, entry) in &self.pending {
            if excluded_pending_package == Some(package.as_str()) {
                continue;
            }
            match install_root_entry_status(entry.source, &entry.root, target_leaf) {
                InstallRootReferenceStatus::Referenced => {
                    return InstallRootReferenceStatus::Referenced;
                }
                InstallRootReferenceStatus::Indeterminate => {
                    status = InstallRootReferenceStatus::Indeterminate;
                }
                InstallRootReferenceStatus::Unreferenced => {}
            }
        }

        status
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InstallRootReferenceStatus {
    Unreferenced,
    Referenced,
    Indeterminate,
}

fn install_root_entry_status(
    source: PackageSource,
    root: &str,
    target_leaf: &str,
) -> InstallRootReferenceStatus {
    if let Some(entry_leaf) = install_root_leaf(root) {
        return if install_root_component_eq(entry_leaf, target_leaf) {
            InstallRootReferenceStatus::Referenced
        } else {
            InstallRootReferenceStatus::Unreferenced
        };
    }
    if source == PackageSource::LocalLink && local_link_root_is_valid(root) {
        InstallRootReferenceStatus::Unreferenced
    } else {
        InstallRootReferenceStatus::Indeterminate
    }
}

fn install_root_leaf(root: &str) -> Option<&str> {
    let mut segments = root.split(['/', '\\']);
    let prefix = segments.next()?;
    let leaf = segments.next()?;
    if segments.next().is_some()
        || !install_root_component_eq(prefix, "installs")
        || leaf.is_empty()
        || leaf == "."
        || leaf == ".."
        || !leaf.contains('@')
        || leaf.contains([':', '\0'])
        || leaf
            .as_bytes()
            .last()
            .is_some_and(|last| matches!(*last, b'.' | b' '))
    {
        return None;
    }
    Some(leaf)
}

fn local_link_root_is_valid(root: &str) -> bool {
    let mut segments = root.split(['/', '\\']);
    let prefix = segments.next();
    let leaf = segments.next();
    segments.next().is_none()
        && prefix.is_some_and(|prefix| install_root_component_eq(prefix, "links"))
        && leaf.is_some_and(|leaf| {
            !leaf.is_empty()
                && leaf != "."
                && leaf != ".."
                && !leaf.contains([':', '\0'])
                && !leaf
                    .as_bytes()
                    .last()
                    .is_some_and(|last| matches!(*last, b'.' | b' '))
        })
}

#[cfg(any(target_os = "macos", windows))]
fn install_root_component_eq(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn install_root_component_eq(left: &str, right: &str) -> bool {
    left == right
}

#[cfg(any(target_os = "macos", windows))]
fn command_name_eq(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn command_name_eq(left: &str, right: &str) -> bool {
    left == right
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandOwner<'a> {
    pub package: &'a str,
    pub bin: &'a str,
    /// True when the command was resolved via `[aliases]`, false when via
    /// the package's `commands` list directly.
    pub via_alias: bool,
}

/// One PATH-name conflict between a candidate install and the existing
/// manifest state. Returned by [`find_command_collisions`] so the
/// caller can render a useful error message naming each conflicting
/// command and its current owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandCollision {
    pub command: String,
    pub current_owner: String,
    pub via_alias: bool,
}

/// Detect command-name collisions a candidate install would create.
///
/// Returns one [`CommandCollision`] per command in `candidate_commands`
/// that is already exposed by **another** package or alias in
/// `manifest`. Self-collisions (the candidate package re-asserting its
/// own already-owned commands) are intentionally excluded — the
/// "package is already installed" check is a separate concern handled
/// at the install entry point. the upgrade path will also use this
/// helper without false-positive on its own pre-existing rows.
///
/// Used by both the global-install commit path and the recovery
/// `reconcile_one` replay path so the invariant is enforced at every
/// commit point.
pub fn find_command_collisions(
    manifest: &GlobalManifest,
    candidate_package: &str,
    candidate_commands: &[String],
) -> Vec<CommandCollision> {
    let mut out = Vec::new();
    for cmd in candidate_commands {
        match manifest.owner_of_command(cmd) {
            Some(owner) if owner.package == candidate_package => continue,
            Some(owner) => out.push(CommandCollision {
                command: cmd.clone(),
                current_owner: owner.package.to_string(),
                via_alias: owner.via_alias,
            }),
            None => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_manifest() -> GlobalManifest {
        let mut m = GlobalManifest::default();
        m.packages.insert(
            "eslint".to_string(),
            PackageEntry {
                saved_spec: "^9".to_string(),
                resolved: "9.24.0".to_string(),
                integrity: "sha512-abc".to_string(),
                source: PackageSource::UpstreamNpm,
                installed_at: "2026-04-14T12:34:56Z".parse().unwrap(),
                root: "installs/eslint@9.24.0".to_string(),
                commands: vec!["eslint".to_string()],
            },
        );
        m.packages.insert(
            "@lpm.dev/owner.tool".to_string(),
            PackageEntry {
                saved_spec: "^1.2.0".to_string(),
                resolved: "1.2.0".to_string(),
                integrity: "sha512-xyz".to_string(),
                source: PackageSource::LpmDev,
                installed_at: "2026-04-14T12:35:00Z".parse().unwrap(),
                root: "installs/@lpm.dev+owner.tool@1.2.0".to_string(),
                commands: vec!["neo".to_string()],
            },
        );
        m.aliases.insert(
            "srv".to_string(),
            AliasEntry {
                package: "pkg-b".to_string(),
                bin: "serve".to_string(),
            },
        );
        m
    }

    #[test]
    fn default_manifest_is_v1_and_empty() {
        let m = GlobalManifest::default();
        assert_eq!(m.schema_version, SCHEMA_VERSION);
        assert!(m.is_empty());
    }

    #[test]
    fn install_root_is_referenced_by_active_package() {
        let manifest = sample_manifest();

        assert!(manifest.install_root_is_referenced("installs/eslint@9.24.0"));
    }

    #[test]
    fn install_root_is_referenced_by_pending_package() {
        let mut manifest = GlobalManifest::default();
        manifest.pending.insert(
            "pkg".into(),
            PendingEntry {
                saved_spec: "^1".into(),
                resolved: "1.0.0".into(),
                integrity: "sha512-pending".into(),
                source: PackageSource::LpmDev,
                started_at: Timestamp::now(),
                root: "installs/pkg@1.0.0".into(),
                commands: Vec::new(),
                replaces_version: None,
            },
        );

        assert!(manifest.install_root_is_referenced("installs/pkg@1.0.0"));
    }

    #[test]
    fn install_root_reference_matches_portable_separator_forms() {
        let manifest = sample_manifest();

        assert!(manifest.install_root_is_referenced(r"installs\eslint@9.24.0"));
    }

    #[test]
    fn malformed_non_local_root_blocks_destructive_cleanup() {
        let mut manifest = sample_manifest();
        manifest.packages.get_mut("eslint").unwrap().root = "installs//eslint@9.24.0".into();

        assert!(manifest.install_root_is_referenced("installs/eslint@9.24.0"));
    }

    #[test]
    fn valid_local_link_root_does_not_block_install_root_cleanup() {
        let mut manifest = sample_manifest();
        let entry = manifest.packages.get_mut("eslint").unwrap();
        entry.source = PackageSource::LocalLink;
        entry.root = "links/eslint".into();

        assert!(!manifest.install_root_is_referenced("installs/other@1.0.0"));
    }

    #[test]
    #[cfg(any(target_os = "macos", windows))]
    fn install_root_reference_matches_case_insensitive_filesystem_aliases() {
        let mut manifest = sample_manifest();
        manifest.packages.get_mut("eslint").unwrap().root = "installs/ESLINT@9.24.0".into();

        assert!(manifest.install_root_is_referenced("installs/eslint@9.24.0"));
    }

    #[test]
    fn install_root_reference_exclusion_ignores_only_named_pending_row() {
        let mut manifest = GlobalManifest::default();
        let pending = PendingEntry {
            saved_spec: "^1".into(),
            resolved: "1.0.0".into(),
            integrity: "sha512-pending".into(),
            source: PackageSource::LpmDev,
            started_at: Timestamp::now(),
            root: "installs/pkg@1.0.0".into(),
            commands: Vec::new(),
            replaces_version: None,
        };
        manifest.pending.insert("pkg".into(), pending.clone());
        assert!(
            !manifest.install_root_is_referenced_excluding_pending("installs/pkg@1.0.0", "pkg")
        );

        manifest.pending.insert("other".into(), pending);
        assert!(manifest.install_root_is_referenced_excluding_pending("installs/pkg@1.0.0", "pkg"));
    }

    #[test]
    fn install_root_reference_exclusion_never_ignores_active_rows() {
        let manifest = sample_manifest();

        assert!(
            manifest
                .install_root_is_referenced_excluding_pending("installs/eslint@9.24.0", "eslint")
        );
    }

    #[test]
    fn unknown_install_root_is_not_referenced() {
        let manifest = sample_manifest();

        assert!(!manifest.install_root_is_referenced("installs/unknown@1.0.0"));
    }

    #[test]
    fn round_trip_preserves_all_fields() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("manifest.toml");
        let original = sample_manifest();
        write_manifest(&path, &original).unwrap();
        let read = read_manifest(&path).unwrap();
        assert_eq!(original, read);
    }

    #[test]
    fn read_missing_file_returns_default() {
        let tmp = TempDir::new().unwrap();
        let m = read_manifest(&tmp.path().join("does-not-exist.toml")).unwrap();
        assert_eq!(m, GlobalManifest::default());
    }

    #[test]
    fn read_rejects_future_schema_version() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("manifest.toml");
        std::fs::write(&path, format!("schema_version = {}", SCHEMA_VERSION + 1)).unwrap();
        let err = read_manifest(&path).unwrap_err();
        assert!(format!("{err}").contains("newer than this binary supports"));
    }

    #[test]
    fn read_tolerates_unknown_fields_for_forward_compat() {
        // Additive schema changes must not break older binaries.
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("manifest.toml");
        std::fs::write(
            &path,
            r#"schema_version = 1
some_future_field = "ignored"

[packages."x"]
saved_spec = "1.0.0"
resolved = "1.0.0"
integrity = "sha512-z"
source = "lpm-dev"
installed_at = "2026-01-01T00:00:00Z"
root = "installs/x@1.0.0"
commands = ["x"]
mystery_field = 42
"#,
        )
        .unwrap();
        let m = read_manifest(&path).unwrap();
        assert_eq!(m.packages.len(), 1);
        assert!(m.packages.contains_key("x"));
    }

    #[test]
    fn write_creates_parent_dir() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("nested").join("dirs").join("manifest.toml");
        write_manifest(&path, &sample_manifest()).unwrap();
        assert!(path.is_file());
    }

    #[test]
    fn write_is_atomic_no_tempfile_leak_on_success() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("manifest.toml");
        write_manifest(&path, &sample_manifest()).unwrap();

        // No `.manifest.toml.tmp.*` debris should remain.
        let leaks: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(".manifest.toml.tmp.")
            })
            .collect();
        assert!(leaks.is_empty(), "tempfile leaked: {leaks:?}");
    }

    #[test]
    fn exposed_commands_unions_packages_and_aliases() {
        let m = sample_manifest();
        let cmds = m.exposed_commands();
        assert_eq!(cmds.len(), 3);
        assert!(cmds.contains("eslint"));
        assert!(cmds.contains("neo"));
        assert!(cmds.contains("srv"));
    }

    #[test]
    fn owner_of_command_resolves_packages() {
        let m = sample_manifest();
        let owner = m.owner_of_command("eslint").unwrap();
        assert_eq!(owner.package, "eslint");
        assert_eq!(owner.bin, "eslint");
        assert!(!owner.via_alias);
    }

    #[test]
    fn owner_of_command_resolves_aliases_with_via_alias_set() {
        let m = sample_manifest();
        let owner = m.owner_of_command("srv").unwrap();
        assert_eq!(owner.package, "pkg-b");
        assert_eq!(owner.bin, "serve");
        assert!(owner.via_alias);
    }

    #[test]
    fn owner_of_command_returns_none_for_unknown() {
        let m = sample_manifest();
        assert!(m.owner_of_command("does-not-exist").is_none());
    }

    #[test]
    fn empty_optional_fields_are_omitted_from_serialized_form() {
        let m = GlobalManifest::default();
        let s = toml::to_string_pretty(&m).unwrap();
        assert!(!s.contains("packages"));
        assert!(!s.contains("pending"));
        assert!(!s.contains("aliases"));
        assert!(!s.contains("tombstones"));
    }

    #[test]
    fn pending_entry_replaces_version_round_trips() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("manifest.toml");
        let mut m = GlobalManifest::default();
        m.pending.insert(
            "eslint".to_string(),
            PendingEntry {
                saved_spec: "^9.25".to_string(),
                resolved: "9.25.0".to_string(),
                integrity: "sha512-new".to_string(),
                source: PackageSource::UpstreamNpm,
                started_at: "2026-04-14T13:00:00Z".parse().unwrap(),
                root: "installs/eslint@9.25.0".to_string(),
                commands: vec!["eslint".to_string()],
                replaces_version: Some("9.24.0".to_string()),
            },
        );
        write_manifest(&path, &m).unwrap();
        let read = read_manifest(&path).unwrap();
        assert_eq!(
            read.pending.get("eslint").unwrap().replaces_version,
            Some("9.24.0".to_string())
        );
    }

    #[test]
    fn find_command_collisions_reports_other_package_owner() {
        let m = sample_manifest();
        let collisions = find_command_collisions(&m, "alt-eslint", &["eslint".to_string()]);
        assert_eq!(collisions.len(), 1);
        assert_eq!(collisions[0].command, "eslint");
        assert_eq!(collisions[0].current_owner, "eslint");
        assert!(!collisions[0].via_alias);
    }

    #[test]
    #[cfg(any(target_os = "macos", windows))]
    fn find_command_collisions_matches_case_insensitive_filesystem_names() {
        let manifest = sample_manifest();

        let collisions = find_command_collisions(&manifest, "alt-eslint", &["ESLint".to_string()]);

        assert_eq!(collisions.len(), 1);
        assert_eq!(collisions[0].current_owner, "eslint");
    }

    #[test]
    #[cfg(any(target_os = "macos", windows))]
    fn find_command_collisions_matches_case_insensitive_aliases() {
        let manifest = sample_manifest();

        let collisions = find_command_collisions(&manifest, "pkg-c", &["SRV".to_string()]);

        assert_eq!(collisions.len(), 1);
        assert_eq!(collisions[0].current_owner, "pkg-b");
        assert!(collisions[0].via_alias);
    }

    #[test]
    #[cfg(any(target_os = "macos", windows))]
    fn find_command_collisions_excludes_case_insensitive_self_owner() {
        let manifest = sample_manifest();

        let collisions = find_command_collisions(&manifest, "eslint", &["ESLint".to_string()]);

        assert!(collisions.is_empty());
    }

    #[test]
    fn find_command_collisions_excludes_self_owned_commands() {
        let m = sample_manifest();
        // eslint package re-claiming its own `eslint` command is NOT
        // a collision with itself. Upgrades use this path too.
        let collisions = find_command_collisions(&m, "eslint", &["eslint".to_string()]);
        assert!(collisions.is_empty());
    }

    #[test]
    fn find_command_collisions_detects_alias_path_with_via_alias_set() {
        let m = sample_manifest(); // has alias `srv` → pkg-b
        let collisions = find_command_collisions(&m, "pkg-c", &["srv".to_string()]);
        assert_eq!(collisions.len(), 1);
        assert!(collisions[0].via_alias);
        assert_eq!(collisions[0].current_owner, "pkg-b");
    }

    #[test]
    fn find_command_collisions_returns_empty_when_no_overlap() {
        let m = sample_manifest();
        let collisions = find_command_collisions(&m, "tsc", &["tsc".to_string()]);
        assert!(collisions.is_empty());
    }

    #[test]
    fn find_command_collisions_reports_multiple() {
        let m = sample_manifest();
        // sample_manifest exposes: eslint, neo, srv (alias)
        let collisions =
            find_command_collisions(&m, "intruder", &["eslint".to_string(), "neo".to_string()]);
        assert_eq!(collisions.len(), 2);
    }

    #[test]
    fn read_for_uses_canonical_location() {
        let tmp = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        write_for(&root, &sample_manifest()).unwrap();
        let read = read_for(&root).unwrap();
        assert_eq!(read.packages.len(), 2);
    }
}
