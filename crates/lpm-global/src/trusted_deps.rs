//! `~/.lpm/global/trusted-dependencies.json` storage.
//!
//! Parallels the project-level `package.json :: lpm.trustedDependencies`
//! for globally-installed packages. Where a project's trust list lives
//! in its `package.json` (per-project scope), a globally-installed
//! package's synthesized `package.json` is ephemeral — the trust list
//! must live in a durable, machine-global file instead.
//!
//! ## Schema
//!
//! ```json
//! {
//!   "schema_version": 1,
//!   "trusted": {
//!     "esbuild@0.25.1": {
//!       "integrity": "sha512-...",
//!       "scriptHash": "sha256-..."
//!     }
//!   }
//! }
//! ```
//!
//! One flat map keyed by `name@version`, with
//! `name@version#artifact-id` siblings when distinct artifacts share a
//! coordinate. The binding payload is
//! wire-identical to the project-level shape, but it is duplicated in
//! this crate so `lpm-global` does not depend on `lpm-workspace`.
//! `script_hash` and `integrity` are both optional because an older
//! `lpm approve-scripts` run may have approved a package before either
//! field was reliably available — strict-gate lookup in
//! [`GlobalTrustedDependencies::matches_strict`] degrades accordingly.
//!
//! ## Atomic-write contract
//!
//! Same pattern as `manifest.toml`: serialize to JSON, write via
//! tempfile + rename. POSIX rename is atomic on the same filesystem;
//! on Windows the `MoveFileEx`-backed `std::fs::rename` is functionally
//! equivalent for a file this size. Callers are responsible for
//! serializing writes through the global `.tx.lock` when updating
//! trust state as part of a larger transaction.
//!
//! ## Why keyed by coordinate and artifact, not only `name`
//!
//! Trust is bound to a specific integrity +
//! script-hash of a specific version. Approving `esbuild@0.20.2`
//! doesn't automatically trust `esbuild@0.25.1` — the install pipeline
//! blocks the new version on the expected "re-review" path. Matches
//! the project-level model exactly.

use lpm_common::{LpmError, LpmRoot};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Binding metadata for one entry in the global trusted-deps map.
///
/// Mirrors the subset of `lpm_workspace::TrustedDependencyBinding`
/// enforced on the global install path: `integrity`, `script_hash`,
/// and `provenance_at_approval` (which drives the install-time drift
/// gate via the synthetic `package.json > lpm > trustedDependencies`
/// projection used by global installs. The
/// project-only fields — `behavioral_tags_hash`, `behavioral_tags`,
/// `capability_hash` — are NOT yet captured here; revisit when the
/// matching gates extend to globals.
///
/// Duplicated rather than imported so `lpm-global` stays lower-layer
/// and can't accidentally pull in the broader workspace / manifest
/// dependency graph. The serde shape (field names + renames +
/// `skip_serializing_if`) is intentionally byte-compatible with the
/// project-level binding so a snapshot stored here deserializes into
/// the project-shape binding cleanly when the inner install pipeline
/// reads the synthetic package.json.
///
/// `ProvenanceSnapshot` lives in `lpm-common` (re-exported from
/// `lpm-workspace`) specifically so both bindings can share that
/// type without `lpm-global` needing to depend on `lpm-workspace`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct TrustedDependencyBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    #[serde(
        default,
        rename = "scriptHash",
        skip_serializing_if = "Option::is_none"
    )]
    pub script_hash: Option<String>,
    /// Snapshot of the publisher identity tuple captured at the moment
    /// this binding was approved. The
    /// install-time drift gate compares this against the candidate
    /// version's freshly-fetched provenance to detect publisher drift
    /// across the approval boundary. `None` means the binding pre-dates
    /// provenance capture (legacy upgrade path) OR the approved version
    /// had no attestation; both cases degrade to "cannot detect drift"
    /// and the other strict-gate dimensions still fire on their own.
    ///
    /// Non-breaking via `#[serde(default, skip_serializing_if)]`:
    /// Older entries on disk that pre-date this field round-trip unchanged.
    #[serde(
        default,
        rename = "provenanceAtApproval",
        skip_serializing_if = "Option::is_none"
    )]
    pub provenance_at_approval: Option<lpm_common::ProvenanceSnapshot>,
}

pub const SCHEMA_VERSION: u32 = 1;
pub const FILENAME: &str = "trusted-dependencies.json";

/// Top-level shape of `~/.lpm/global/trusted-dependencies.json`.
///
/// `BTreeMap` (rather than `HashMap`) so on-disk JSON ordering is
/// deterministic. Important for diffability and for tests that assert
/// the full file contents round-trip unchanged.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalTrustedDependencies {
    pub schema_version: u32,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted: BTreeMap<String, TrustedDependencyBinding>,
}

impl Default for GlobalTrustedDependencies {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            trusted: BTreeMap::new(),
        }
    }
}

/// Base key format used internally and by consumers: `"name@version"`.
/// Artifact-qualified siblings append `#artifact-id` when needed.
pub fn rich_key(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

fn artifact_key(
    name: &str,
    version: &str,
    integrity: Option<&str>,
    script_hash: Option<&str>,
) -> String {
    format!(
        "{}#{}",
        rich_key(name, version),
        lpm_common::artifact_binding_id(integrity, script_hash),
    )
}

fn parse_rich_key(key: &str) -> Option<(&str, &str)> {
    let coordinate = key
        .split_once('#')
        .map_or(key, |(coordinate, _)| coordinate);
    coordinate.rsplit_once('@')
}

fn key_matches_coordinate(key: &str, name: &str, version: &str) -> bool {
    matches!(parse_rich_key(key), Some((candidate_name, candidate_version)) if candidate_name == name && candidate_version == version)
}

fn binding_matches(
    binding: &TrustedDependencyBinding,
    integrity: Option<&str>,
    script_hash: Option<&str>,
) -> bool {
    binding.integrity.as_deref() == integrity && binding.script_hash.as_deref() == script_hash
}

/// Query result. Mirrors the project-level `TrustMatch` shape so the
/// install pipeline can branch uniformly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustMatch {
    /// Rich entry exists with integrity + scriptHash matching the query.
    /// Script execution allowed.
    Strict,
    /// Rich entry exists for this `name@version` but at least one of
    /// integrity / scriptHash differs from the query. Script execution
    /// BLOCKED; caller surfaces binding drift to the user.
    BindingDrift { stored: TrustedDependencyBinding },
    /// No matching entry. Script execution blocked; user must run
    /// `lpm approve-scripts --global` to opt in.
    NotTrusted,
}

impl GlobalTrustedDependencies {
    /// Strict query for a `(name, version, integrity, script_hash)`
    /// tuple. Mirrors `TrustedDependencies::matches_strict` from
    /// lpm-workspace's project-level counterpart, scoped to the global
    /// trust file.
    pub fn matches_strict(
        &self,
        name: &str,
        version: &str,
        integrity: Option<&str>,
        script_hash: Option<&str>,
    ) -> TrustMatch {
        let mut candidates: Vec<_> = self
            .trusted
            .iter()
            .filter(|(key, _)| key_matches_coordinate(key, name, version))
            .collect();
        if candidates.is_empty() {
            return TrustMatch::NotTrusted;
        }
        candidates.sort_by_key(|(left, _)| *left);
        if candidates
            .iter()
            .any(|(_, binding)| binding_matches(binding, integrity, script_hash))
        {
            return TrustMatch::Strict;
        }
        TrustMatch::BindingDrift {
            stored: candidates[0].1.clone(),
        }
    }

    /// Insert or overwrite a strict trust binding for the given artifact.
    /// Used by `lpm approve-scripts --global`'s
    /// write path when the user approves a previously-blocked package.
    ///
    /// Both `integrity` and `script_hash` are optional because the
    /// blocked-set capture may have missed one (e.g. a registry
    /// response that lacked the SRI). Approving anyway is a deliberate
    /// user choice — the strict query degrades to drift-detection for
    /// any missing field pair.
    ///
    /// Legacy two-field shortcut for tests
    /// and any caller that genuinely doesn't want to capture provenance.
    /// Production `--global` write paths should use [`Self::insert_binding`]
    /// to persist a richer binding (including `provenance_at_approval`).
    pub fn insert_strict(
        &mut self,
        name: &str,
        version: &str,
        integrity: Option<String>,
        script_hash: Option<String>,
    ) {
        self.insert_binding(
            name,
            version,
            TrustedDependencyBinding {
                integrity,
                script_hash,
                provenance_at_approval: None,
            },
        );
    }

    /// Insert or overwrite a fully populated artifact binding. A missing
    /// incoming provenance snapshot preserves the prior snapshot for the
    /// same artifact; a fresh snapshot replaces it. Used by
    /// `lpm approve-scripts --global` to persist `provenance_at_approval`
    /// alongside `integrity` and `script_hash` so the install-time
    /// drift gate has a reference snapshot to compare future versions
    /// against.
    pub fn insert_binding(
        &mut self,
        name: &str,
        version: &str,
        mut binding: TrustedDependencyBinding,
    ) {
        let existing_key = self.trusted.iter().find_map(|(key, existing)| {
            (key_matches_coordinate(key, name, version)
                && binding_matches(
                    existing,
                    binding.integrity.as_deref(),
                    binding.script_hash.as_deref(),
                ))
            .then(|| key.clone())
        });
        if binding.provenance_at_approval.is_none()
            && let Some(existing) = existing_key.as_ref().and_then(|key| self.trusted.get(key))
        {
            binding.provenance_at_approval = existing.provenance_at_approval.clone();
        }
        let key = existing_key.unwrap_or_else(|| {
            let base = rich_key(name, version);
            if self.trusted.contains_key(&base) {
                artifact_key(
                    name,
                    version,
                    binding.integrity.as_deref(),
                    binding.script_hash.as_deref(),
                )
            } else {
                base
            }
        });
        self.trusted.insert(key, binding);
    }

    /// Remove a trust binding. Used on `uninstall -g <pkg>` to sweep
    /// trust rows for the uninstalled install's transitive deps.
    ///
    /// Safe to call for bindings that don't exist — returns `false`
    /// silently. The caller (uninstall) iterates candidates without
    /// knowing which are actually trusted.
    pub fn remove(&mut self, name: &str, version: &str) -> bool {
        let previous_len = self.trusted.len();
        self.trusted
            .retain(|key, _| !key_matches_coordinate(key, name, version));
        self.trusted.len() != previous_len
    }

    /// Bulk-remove trust bindings. Returns the count of unique `(name, version)`
    /// coordinates from `entries` that were actually present and removed
    /// (entries that weren't in the map are silently skipped — idempotent).
    pub fn remove_many(&mut self, entries: &[(&str, &str)]) -> usize {
        if entries.is_empty() || self.trusted.is_empty() {
            return 0;
        }
        let mut targets: std::collections::HashMap<(&str, &str), usize> =
            std::collections::HashMap::with_capacity(entries.len());
        for &entry in entries {
            let next_idx = targets.len();
            targets.entry(entry).or_insert(next_idx);
        }
        let mut hits = vec![false; targets.len()];
        self.trusted.retain(|key, _| {
            if let Some(coord) = parse_rich_key(key)
                && let Some(&idx) = targets.get(&coord)
            {
                hits[idx] = true;
                return false;
            }
            true
        });
        hits.into_iter().filter(|&hit| hit).count()
    }

    /// Return the set of distinct `(name, version)` coordinates present in `self.trusted`.
    pub fn trusted_coordinates(&self) -> std::collections::HashSet<(&str, &str)> {
        let mut coords = std::collections::HashSet::with_capacity(self.trusted.len());
        for key in self.trusted.keys() {
            if let Some(coord) = parse_rich_key(key) {
                coords.insert(coord);
            }
        }
        coords
    }
}

/// Read the global trusted-deps file. Missing file is NOT an error —
/// returns the default (empty) struct. This matches the project-level
/// behaviour where a `package.json` without `lpm.trustedDependencies`
/// is semantically equivalent to an empty list.
///
/// Schema version mismatches currently return `default()` with a debug
/// log. A future release that introduces a non-backward-compatible
/// schema change would rewrite this to migrate or hard-error; for v1
/// forward-compat via serde's `default` + `skip_serializing_if` is
/// sufficient.
pub fn read_for(root: &LpmRoot) -> Result<GlobalTrustedDependencies, LpmError> {
    read_at(&root.global_trusted_deps())
}

/// Lower-level read against a specific path. Useful for tests and
/// recovery paths that read from a non-default location (e.g. a
/// backup file during a migration).
pub fn read_at(path: &Path) -> Result<GlobalTrustedDependencies, LpmError> {
    // Windows long-path support — no-op on POSIX.
    let path = lpm_common::as_extended_path(path);
    let path = path.as_path();
    // Cap the read before any bytes are buffered. A bloated trust
    // file collapses to the same "missing state" shape callers
    // already handle (default empty list, recoverable from the
    // next `lpm approve-scripts --global` write).
    let bytes =
        match lpm_common::read_capped_state_file(path, lpm_common::STATE_FILE_SIZE_CAP_BYTES) {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(GlobalTrustedDependencies::default()),
            Err(e) => return Err(LpmError::Io(e)),
        };
    let value: GlobalTrustedDependencies = serde_json::from_slice(&bytes).map_err(|e| {
        LpmError::Global(format!(
            "{} is malformed: {e}. Delete it to reset the global trust list, \
                 or fix the JSON manually.",
            path.display()
        ))
    })?;
    if value.schema_version > SCHEMA_VERSION {
        return Err(LpmError::Global(format!(
            "{} was written by a newer lpm (schema {}); this binary only understands \
             schema up to {}. Upgrade lpm or use a compatible binary.",
            path.display(),
            value.schema_version,
            SCHEMA_VERSION,
        )));
    }
    Ok(value)
}

/// Write atomically. Serialized body is pretty-printed with a
/// trailing newline for diffability — an operator doing `git log -p`
/// on a checked-in `.lpm/global/` will see clean JSON diffs.
pub fn write_for(root: &LpmRoot, value: &GlobalTrustedDependencies) -> Result<(), LpmError> {
    write_at(&root.global_trusted_deps(), value)
}

pub fn write_at(path: &Path, value: &GlobalTrustedDependencies) -> Result<(), LpmError> {
    // Windows long-path support — no-op on POSIX.
    let path = lpm_common::as_extended_path(path);
    let path = path.as_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut body = serde_json::to_string_pretty(value)
        .map_err(|e| LpmError::Internal(format!("serialize trusted-deps: {e}")))?;
    body.push('\n');
    lpm_common::write_file_atomic_with_options(
        path,
        body.as_bytes(),
        lpm_common::AtomicWriteOptions::new()
            .unix_mode(0o600)
            .sync_file(),
    )
    .map_err(LpmError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn binding(integ: Option<&str>, script: Option<&str>) -> TrustedDependencyBinding {
        TrustedDependencyBinding {
            integrity: integ.map(String::from),
            script_hash: script.map(String::from),
            provenance_at_approval: None,
        }
    }

    fn provenance_snap(publisher: &str, workflow_path: &str) -> lpm_common::ProvenanceSnapshot {
        lpm_common::ProvenanceSnapshot {
            present: true,
            publisher: Some(publisher.into()),
            workflow_path: Some(workflow_path.into()),
            workflow_ref: Some("refs/tags/v1.0.0".into()),
            attestation_cert_sha256: Some("sha256-cert".into()),
        }
    }

    #[test]
    fn default_is_empty_at_current_schema_version() {
        let d = GlobalTrustedDependencies::default();
        assert_eq!(d.schema_version, SCHEMA_VERSION);
        assert!(d.trusted.is_empty());
    }

    #[test]
    fn rich_key_format_is_stable() {
        assert_eq!(rich_key("eslint", "9.24.0"), "eslint@9.24.0");
        // Scoped names round-trip without special handling.
        assert_eq!(
            rich_key("@lpm.dev/owner.tool", "1.0.0"),
            "@lpm.dev/owner.tool@1.0.0"
        );
    }

    #[test]
    fn read_missing_file_returns_default() {
        let tmp = TempDir::new().unwrap();
        let out = read_at(&tmp.path().join("absent.json")).unwrap();
        assert_eq!(out, GlobalTrustedDependencies::default());
    }

    #[test]
    fn round_trip_preserves_all_entries() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-esb".into()),
            Some("sha256-scr".into()),
        );
        gtd.insert_strict("sharp", "0.33.0", None, None);
        write_at(&path, &gtd).unwrap();
        let read = read_at(&path).unwrap();
        assert_eq!(read, gtd);
    }

    #[test]
    fn serialized_body_is_pretty_printed_json_with_trailing_newline() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("x", "1.0.0", Some("sha512-a".into()), None);
        write_at(&path, &gtd).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let body = String::from_utf8(bytes).unwrap();
        assert!(body.ends_with('\n'), "file must end with a newline");
        assert!(body.contains("  "), "body must be pretty-printed");
    }

    #[test]
    fn matches_strict_returns_strict_for_exact_binding() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-e".into()),
            Some("sha256-s".into()),
        );
        let m = gtd.matches_strict("esbuild", "0.25.1", Some("sha512-e"), Some("sha256-s"));
        assert_eq!(m, TrustMatch::Strict);
    }

    #[test]
    fn matches_strict_returns_not_trusted_for_missing_entry() {
        let gtd = GlobalTrustedDependencies::default();
        let m = gtd.matches_strict("ghost", "1.0.0", Some("a"), Some("b"));
        assert_eq!(m, TrustMatch::NotTrusted);
    }

    #[test]
    fn matches_strict_returns_binding_drift_on_integrity_mismatch() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-STORED".into()),
            Some("sha256-same".into()),
        );
        let m = gtd.matches_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-QUERIED"),
            Some("sha256-same"),
        );
        match m {
            TrustMatch::BindingDrift { stored } => {
                assert_eq!(stored.integrity.as_deref(), Some("sha512-STORED"));
            }
            other => panic!("expected BindingDrift, got {other:?}"),
        }
    }

    #[test]
    fn matches_strict_returns_binding_drift_on_script_hash_mismatch() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-same".into()),
            Some("sha256-STORED".into()),
        );
        let m = gtd.matches_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-same"),
            Some("sha256-QUERIED"),
        );
        assert!(matches!(m, TrustMatch::BindingDrift { .. }));
    }

    /// Version-specific trust: approving 0.25.1 does NOT implicitly
    /// trust 0.25.2. Pins the version-bound trust model for
    /// the global analogue.
    #[test]
    fn matches_strict_version_bound_does_not_leak_across_versions() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("esbuild", "0.25.1", Some("a".into()), Some("b".into()));
        let m = gtd.matches_strict("esbuild", "0.25.2", Some("a"), Some("b"));
        assert_eq!(m, TrustMatch::NotTrusted);
    }

    /// Missing stored integrity counts as drift against a queried
    /// present value. The pre-schema-aware approval case: we
    /// had no SRI at approve time, but the install pipeline now has
    /// one. Surfaced as drift so the user can re-approve with the
    /// richer binding.
    #[test]
    fn matches_strict_missing_stored_field_against_present_query_is_drift() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("esbuild", "0.25.1", None, Some("sha256-s".into()));
        let m = gtd.matches_strict("esbuild", "0.25.1", Some("sha512-e"), Some("sha256-s"));
        assert!(matches!(m, TrustMatch::BindingDrift { .. }));
    }

    #[test]
    fn insert_strict_reapproval_does_not_duplicate_the_artifact_binding() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict(
            "x",
            "1.0.0",
            Some("sha512-x".into()),
            Some("sha256-s".into()),
        );
        gtd.insert_strict(
            "x",
            "1.0.0",
            Some("sha512-x".into()),
            Some("sha256-s".into()),
        );
        let b = gtd.trusted.get("x@1.0.0").unwrap();
        assert_eq!(b.integrity.as_deref(), Some("sha512-x"));
        assert_eq!(b.script_hash.as_deref(), Some("sha256-s"));
        assert_eq!(gtd.trusted.len(), 1);
    }

    #[test]
    fn insert_strict_retains_distinct_same_coordinate_artifacts() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        let mut trust = GlobalTrustedDependencies::default();
        trust.insert_strict(
            "native-addon",
            "1.0.0",
            Some("sha512-artifact-a".into()),
            Some("sha256-script-a".into()),
        );
        trust.insert_strict(
            "native-addon",
            "1.0.0",
            Some("sha512-artifact-b".into()),
            Some("sha256-script-b".into()),
        );
        write_at(&path, &trust).unwrap();
        let trust = read_at(&path).unwrap();

        assert_eq!(trust.trusted.len(), 2);
        assert_eq!(
            trust.matches_strict(
                "native-addon",
                "1.0.0",
                Some("sha512-artifact-a"),
                Some("sha256-script-a"),
            ),
            TrustMatch::Strict,
        );
        assert_eq!(
            trust.matches_strict(
                "native-addon",
                "1.0.0",
                Some("sha512-artifact-b"),
                Some("sha256-script-b"),
            ),
            TrustMatch::Strict,
        );
    }

    #[test]
    fn remove_returns_true_when_entry_existed() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("x", "1.0.0", None, None);
        assert!(gtd.remove("x", "1.0.0"));
        assert!(gtd.trusted.is_empty());
    }

    #[test]
    fn remove_returns_false_for_missing_entry() {
        let mut gtd = GlobalTrustedDependencies::default();
        assert!(!gtd.remove("ghost", "1.0.0"));
    }

    /// M76: bulk-prune helper drops only the listed entries and
    /// returns the count actually removed. Pin both the selectivity
    /// (other entries survive) and the count contract so the
    /// uninstall envelope's `trust_entries_pruned` field stays
    /// honest.
    #[test]
    fn remove_many_drops_only_listed_entries_returns_count() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("a", "1.0.0", None, None);
        gtd.insert_strict("b", "2.0.0", None, None);
        gtd.insert_strict("c", "3.0.0", None, None);
        let removed = gtd.remove_many(&[("a", "1.0.0"), ("c", "3.0.0")]);
        assert_eq!(removed, 2);
        assert!(!gtd.trusted.contains_key("a@1.0.0"));
        assert!(gtd.trusted.contains_key("b@2.0.0"));
        assert!(!gtd.trusted.contains_key("c@3.0.0"));
    }

    /// M76: recovery may replay the prune after a successful
    /// in-tx prune; the second invocation must be a no-op (count = 0)
    /// rather than an error. Same shape as the existing
    /// [`Self::remove`] idempotency contract.
    #[test]
    fn remove_many_is_idempotent_for_absent_entries() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("a", "1.0.0", None, None);
        // First call drops the present entry.
        assert_eq!(gtd.remove_many(&[("a", "1.0.0"), ("ghost", "9.9.9")]), 1);
        // Second call finds nothing — returns 0, doesn't error.
        assert_eq!(gtd.remove_many(&[("a", "1.0.0"), ("ghost", "9.9.9")]), 0);
        assert!(gtd.trusted.is_empty());
    }

    /// M76: empty input must be safe (no-op, count = 0). Recovery's
    /// replay path passes whatever the Intent stored, which is empty
    /// for installs and upgrades — the common case must not panic.
    #[test]
    fn remove_many_empty_input_returns_zero() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("a", "1.0.0", None, None);
        assert_eq!(gtd.remove_many(&[]), 0);
        assert_eq!(gtd.trusted.len(), 1);
    }

    #[test]
    fn read_malformed_json_returns_script_error_naming_path() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        std::fs::write(&path, b"not json {{{").unwrap();
        let err = read_at(&path).unwrap_err();
        assert!(
            err.to_string().contains("is malformed"),
            "error must name the malformed-json case: {err}"
        );
    }

    #[test]
    fn read_newer_schema_version_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        let future = serde_json::json!({
            "schema_version": SCHEMA_VERSION + 1,
            "trusted": {}
        });
        std::fs::write(&path, serde_json::to_vec_pretty(&future).unwrap()).unwrap();
        let err = read_at(&path).unwrap_err();
        assert!(err.to_string().contains("newer lpm"));
    }

    /// Pre-existing file with no `trusted` field deserializes as empty
    /// via `serde(default)`. Protects against a future refactor that
    /// drops the attribute.
    #[test]
    fn read_file_without_trusted_field_deserializes_as_empty() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        std::fs::write(&path, br#"{"schema_version": 1}"#).unwrap();
        let read = read_at(&path).unwrap();
        assert!(read.trusted.is_empty());
    }

    #[test]
    fn read_for_uses_global_trusted_deps_path() {
        let tmp = TempDir::new().unwrap();
        let root = LpmRoot::from_dir(tmp.path());
        // Defaults to empty when the file doesn't exist.
        assert!(read_for(&root).unwrap().trusted.is_empty());

        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("x", "1.0.0", None, None);
        write_for(&root, &gtd).unwrap();

        let round_tripped = read_for(&root).unwrap();
        assert_eq!(round_tripped.trusted.len(), 1);
    }

    /// Silent use of unused field helper to suppress borrow-checker
    /// warning. `binding` is only used by the drift tests above —
    /// suppressing the "unused" warning for consistency.
    #[test]
    fn binding_helper_is_equivalent_to_manual_construction() {
        let a = binding(Some("i"), Some("s"));
        let b = TrustedDependencyBinding {
            integrity: Some("i".into()),
            script_hash: Some("s".into()),
            provenance_at_approval: None,
        };
        assert_eq!(a, b);
    }

    // ── provenance_at_approval round-trip + insert_binding ──

    /// A binding with a full provenance snapshot must round-trip
    /// through the on-disk JSON unchanged. Drives the drift gate via
    /// `synthesize_pkg_json`'s `serde_json::to_value(binding)`.
    #[test]
    fn round_trip_preserves_provenance_at_approval() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_binding(
            "esbuild",
            "0.25.1",
            TrustedDependencyBinding {
                integrity: Some("sha512-e".into()),
                script_hash: Some("sha256-s".into()),
                provenance_at_approval: Some(provenance_snap(
                    "github:evanw/esbuild",
                    ".github/workflows/release.yml",
                )),
            },
        );
        write_at(&path, &gtd).unwrap();
        let read = read_at(&path).unwrap();
        assert_eq!(read, gtd);
        let snap = read.trusted["esbuild@0.25.1"]
            .provenance_at_approval
            .as_ref()
            .expect("provenance must round-trip");
        assert_eq!(snap.publisher.as_deref(), Some("github:evanw/esbuild"));
    }

    /// Old on-disk entries (no `provenanceAtApproval` field)
    /// must deserialize cleanly with `provenance_at_approval = None`.
    /// Additive `serde(default)` is the load-bearing guarantee here.
    #[test]
    fn read_old_schema_without_provenance_defaults_to_none() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        let body = r#"{
            "schema_version": 1,
            "trusted": {
                "esbuild@0.25.1": {
                    "integrity": "sha512-e",
                    "scriptHash": "sha256-s"
                }
            }
        }"#;
        std::fs::write(&path, body).unwrap();
        let read = read_at(&path).unwrap();
        let bind = &read.trusted["esbuild@0.25.1"];
        assert_eq!(bind.integrity.as_deref(), Some("sha512-e"));
        assert_eq!(bind.script_hash.as_deref(), Some("sha256-s"));
        assert!(bind.provenance_at_approval.is_none());
    }

    #[test]
    fn insert_binding_updates_provenance_for_the_same_artifact() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_binding(
            "esbuild",
            "0.25.1",
            TrustedDependencyBinding {
                integrity: Some("sha512-e".into()),
                script_hash: Some("sha256-s".into()),
                provenance_at_approval: None,
            },
        );
        let new = TrustedDependencyBinding {
            integrity: Some("sha512-e".into()),
            script_hash: Some("sha256-s".into()),
            provenance_at_approval: Some(provenance_snap(
                "github:evanw/esbuild",
                ".github/workflows/release.yml",
            )),
        };
        gtd.insert_binding("esbuild", "0.25.1", new.clone());
        assert_eq!(gtd.trusted.len(), 1);
        assert_eq!(gtd.trusted["esbuild@0.25.1"], new);
    }

    #[test]
    fn insert_binding_preserves_verified_provenance_when_same_artifact_observation_is_missing() {
        let prior = provenance_snap("github:evanw/esbuild", ".github/workflows/release.yml");
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_binding(
            "esbuild",
            "0.25.1",
            TrustedDependencyBinding {
                integrity: Some("sha512-e".into()),
                script_hash: Some("sha256-s".into()),
                provenance_at_approval: Some(prior.clone()),
            },
        );

        gtd.insert_binding(
            "esbuild",
            "0.25.1",
            TrustedDependencyBinding {
                integrity: Some("sha512-e".into()),
                script_hash: Some("sha256-s".into()),
                provenance_at_approval: None,
            },
        );

        assert_eq!(
            gtd.trusted["esbuild@0.25.1"].provenance_at_approval,
            Some(prior),
        );
    }

    /// `matches_strict` is the aggregate-filter query and the post-
    /// install-banner query. Neither consumes `provenance_at_approval`
    /// — drift comparison happens against the project-shape binding
    /// inside the inner install pipeline. Pin that contract: two
    /// otherwise-identical bindings that differ only in
    /// `provenance_at_approval` must both report `Strict`.
    #[test]
    fn matches_strict_ignores_provenance_at_approval() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_binding(
            "esbuild",
            "0.25.1",
            TrustedDependencyBinding {
                integrity: Some("sha512-e".into()),
                script_hash: Some("sha256-s".into()),
                provenance_at_approval: Some(provenance_snap(
                    "github:evanw/esbuild",
                    ".github/workflows/release.yml",
                )),
            },
        );
        let m = gtd.matches_strict("esbuild", "0.25.1", Some("sha512-e"), Some("sha256-s"));
        assert_eq!(m, TrustMatch::Strict);
    }

    /// A bloated `trusted-dependencies.json` must collapse to the
    /// default-empty trust list without buffering or parsing the
    /// payload. Matches the "missing state" fall-through that other
    /// callers of `read_capped_state_file` rely on.
    #[test]
    fn read_over_cap_file_returns_default_empty_trust_list() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        // Cap is 16 MB; write 17 MB of zeros so the cap fires.
        let body = vec![
            b'x';
            (lpm_common::STATE_FILE_SIZE_CAP_BYTES as usize).saturating_add(1024 * 1024)
        ];
        std::fs::write(&path, &body).unwrap();
        let read = read_at(&path).expect("over-cap must not be an error");
        assert_eq!(read, GlobalTrustedDependencies::default());
    }

    /// The trust file lists private package names + approval hashes
    /// and drives lifecycle-script authorization. Owner-only perms
    /// keep it from leaking what global packages a user has trusted
    /// on a shared host.
    #[cfg(unix)]
    #[test]
    fn write_creates_file_with_0o600_perms() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict(
            "x",
            "1.0.0",
            Some("sha512-e".into()),
            Some("sha256-s".into()),
        );
        write_at(&path, &gtd).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0o600, got 0o{mode:o}");
    }

    /// Successful writes must not leave a `*.json.tmp.<pid>` straggler
    /// behind. Pins the rename-then-clean-up contract and guards
    /// against a future refactor that breaks the same-FS rename arm.
    #[test]
    fn write_leaves_no_tempfile_on_success() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(FILENAME);
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict("x", "1.0.0", None, None);
        write_at(&path, &gtd).unwrap();
        let prefix = format!("{FILENAME}.tmp.");
        let leaks: Vec<_> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            .collect();
        assert!(leaks.is_empty(), "tempfile leaked: {leaks:?}");
    }

    #[test]
    fn remove_many_handles_duplicates_and_multi_artifact_keys_in_single_pass() {
        let mut gtd = GlobalTrustedDependencies::default();
        gtd.insert_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-a".into()),
            Some("sha256-1".into()),
        );
        gtd.insert_strict(
            "esbuild",
            "0.25.1",
            Some("sha512-b".into()),
            Some("sha256-2".into()),
        );
        gtd.insert_strict("sharp", "0.33.0", Some("sha512-c".into()), None);
        gtd.insert_strict("@scope/pkg", "2.0.0", Some("sha512-d".into()), None);
        assert_eq!(gtd.trusted.len(), 4);

        let removed = gtd.remove_many(&[
            ("esbuild", "0.25.1"),
            ("esbuild", "0.25.1"),
            ("@scope/pkg", "2.0.0"),
            ("missing", "1.0.0"),
        ]);

        assert_eq!(removed, 2);
        assert_eq!(gtd.trusted.len(), 1);
        assert!(gtd.trusted.contains_key("sharp@0.33.0"));
    }
}
