//!
//!
//! Patches are unified diffs (GNU patch format) generated from the
//! difference between a clean store copy of a package and a user-edited
//! staging copy. Apply runs against the linker's freshly-materialized
//! `node_modules` tree, with strict (no-fuzz) hunk matching and
//! integrity binding to the original store entry.
//!
//! ## Threats this engine defends against
//!
//! - **Store drift.** The patch declares an `originalIntegrity` SRI;
//!   if the store entry's `.integrity` no longer matches, the patch is
//!   refused with a clear error. The user must regenerate the patch
//!   against the new baseline.
//! - **Fuzzy hunks.** `diffy::apply` is used in strict mode (its
//!   default — fuzzy is opt-in). A hunk that doesn't match exactly is
//!   a hard failure.
//! - **Shared-inode mutation.** Current v2/v3 virtual-store link entries
//!   use independent writable inodes, but legacy or externally-created
//!   layouts can still contain hardlinks. The apply path atomically
//!   replaces each changed file so patch application cannot write
//!   through a shared inode.
//! - **Internal-file tampering.** The store contains LPM-internal
//!   sentinels (`.integrity`, `.lpm-security.json`) that the linker
//!   copies into `node_modules`. The patch engine never produces or
//!   accepts patches that mention these — `copy_store_to_staging` and
//!   `generate_patch` filter them out, and `apply_patch` defends in
//!   depth by erroring on any patch chunk that names them. Renames
//!   reject sentinel paths at both endpoints.
//! - **Renames.** Git-style `rename from`/`rename to` headers are
//!   recognized in both rename-only and rename+edit chunks. Renames
//!   bind to `originalIntegrity` via the whole-tree drift gate; no
//!   per-file old/new hash binding is needed (the whole-tree SRI
//!   trips on any divergence). LPM's own `generate_patch` still emits
//!   add+delete pairs rather than rename headers; this matters only
//!   when a git-aware tool (or hand-edited patch) is consumed.
//!
//! ## Why no fast-path skip
//!
//! `lpm install` runs the apply pass on every install, even on the
//! lockfile fast path. Reasons:
//! 1. The linker may have re-materialized fresh package bytes that do
//!    not include the patch.
//! 2. The linker may have skipped re-linking entirely (marker present)
//!    but a previous apply might have been rolled back.
//! 3. A user might `rm -rf node_modules/foo/...` between installs.
//!
//! Re-applying is safe because the apply step is byte-level idempotent:
//! every file write is preceded by a content comparison; if the
//! destination already matches the post-patch bytes, the write is
//! skipped. Costs one extra read per patched file per install — small
//! relative to linker work.

use diffy::Patch;
use lpm_common::LpmError;
use lpm_linker::MaterializedPackage;
use lpm_lockfile::{LockedPackage, Lockfile};
use lpm_store::PackageStore;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Files written by LPM into the store directory itself, NOT part of
/// the upstream package tarball. The patch workflow filters them out
/// of staging copies, generated diffs, and apply targets so the user
/// can never accidentally include them in a patch.
///
/// If the store gains new internal sentinels in the future, add them
/// here AND ensure they live at the top level of the package directory
/// (the filter only matches the file basename at the top level).
///
/// See `lpm-store`'s extraction paths for the `.integrity` and
/// `.lpm-security.json` write sites.
pub const STORE_INTERNAL_FILES: &[&str] = &[
    ".integrity",
    ".lpm-security.json",
    ".lpm-object-integrity",
    ".lpm-tree-snapshot.json",
];

const PATCH_MAX_TREE_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const PATCH_MAX_CHANGED_FILE_BYTES: u64 = 256 * 1024 * 1024;
const PATCH_MAX_TREE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const PATCH_MAX_PREPARED_BYTES: u64 = 512 * 1024 * 1024;
const PATCH_MAX_FILES: usize = 100_000;
const PATCH_MAX_DEPTH: usize = 256;
const PATCH_MAX_OPERATIONS: usize = PATCH_MAX_FILES;
const FILE_COMPARE_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct DiffTreeLimits {
    source_file_bytes: u64,
    tree_bytes: u64,
    files: usize,
    depth: usize,
}

const DIFF_TREE_LIMITS: DiffTreeLimits = DiffTreeLimits {
    source_file_bytes: PATCH_MAX_TREE_FILE_BYTES,
    tree_bytes: PATCH_MAX_TREE_BYTES,
    files: PATCH_MAX_FILES,
    depth: PATCH_MAX_DEPTH,
};

/// The breadcrumb file `lpm patch` writes at the staging-dir root so
/// `lpm patch-commit` can recover `(name, version, store_path)` without
/// re-parsing the staging dir. Always excluded from generated patches.
pub const STAGING_BREADCRUMB_FILE: &str = ".lpm-patch.json";

// ── Key parsing ───────────────────────────────────────────────────────

/// Parsed representation of a persisted `lpm.patchedDependencies` key.
#[derive(Debug, Clone)]
pub enum ParsedPatchKey {
    /// Exact canonical pin (`lodash@4.17.21`).
    Exact { name: String, version: String },
    /// Semver range (`lodash@^4.17.0`, `lodash@4.x`, `@scope/pkg@>=1.0.0 <2.0.0`).
    Range {
        name: String,
        range: String,
        req: lpm_semver::VersionReq,
    },
    /// Unversioned package name (`lodash`, `@scope/pkg`).
    Unversioned { name: String },
}

impl ParsedPatchKey {
    pub fn name(&self) -> &str {
        match self {
            Self::Exact { name, .. } | Self::Range { name, .. } | Self::Unversioned { name } => {
                name
            }
        }
    }

    pub fn is_exact(&self) -> bool {
        matches!(self, Self::Exact { .. })
    }

    pub fn matches(&self, name: &str, version: &str) -> bool {
        if self.name() != name {
            return false;
        }
        match self {
            Self::Exact {
                version: target, ..
            } => target == version,
            Self::Range { req, .. } => {
                lpm_semver::Version::parse(version).is_ok_and(|parsed| req.matches(&parsed))
            }
            Self::Unversioned { .. } => true,
        }
    }
}

/// Parse a persisted `lpm.patchedDependencies` key accepting exact pins,
/// semver ranges, or bare unversioned package names.
///
/// Rejects empty keys, dist-tags (`latest`, `next`, etc.), leading-`v` exact
/// pins (`foo@v1.2.3`), and malformed package names or ranges.
pub fn parse_persisted_patch_key(key: &str) -> Result<ParsedPatchKey, LpmError> {
    if key.is_empty() {
        return Err(LpmError::Patch(
            "patch key is empty (expected `name`, `name@version`, or `name@range`)".into(),
        ));
    }
    let at = key.rfind('@');
    let bare = matches!(at, None | Some(0));
    if bare {
        if key.starts_with('@') && !key.contains('/') {
            return Err(LpmError::Patch(format!(
                "`lpm.patchedDependencies` key {key:?} is a malformed scoped name (expected `@scope/name`)"
            )));
        }
        validate_patch_package_name(key).map_err(|reason| {
            LpmError::Patch(format!(
                "`lpm.patchedDependencies` key {key:?} has an invalid package name {reason}"
            ))
        })?;
        return Ok(ParsedPatchKey::Unversioned {
            name: key.to_string(),
        });
    }
    let (name, spec) = split_name_version(key).map_err(LpmError::Patch)?;
    validate_patch_package_name(&name).map_err(|reason| {
        LpmError::Patch(format!(
            "`lpm.patchedDependencies` key {key:?} has an invalid package name {reason}"
        ))
    })?;
    let trimmed_spec = spec.trim();
    if trimmed_spec.is_empty() {
        return Err(LpmError::Patch(format!(
            "patch key {key:?} has an empty version or range segment"
        )));
    }
    if trimmed_spec.starts_with(['v', 'V'])
        && trimmed_spec[1..].starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(LpmError::Patch(format!(
            "patch key {key:?} uses a leading `v` prefix ({spec:?}); use canonical semver (e.g. `{name}@{}`)",
            &trimmed_spec[1..]
        )));
    }
    if let Ok(parsed) = lpm_semver::Version::parse(trimmed_spec) {
        let canonical = parsed.to_string();
        if canonical != spec {
            return Err(LpmError::Patch(format!(
                "patch key {key:?} version {spec:?} is not canonical; expected {canonical:?}"
            )));
        }
        return Ok(ParsedPatchKey::Exact {
            name,
            version: canonical,
        });
    }
    if let Ok(req) = lpm_semver::VersionReq::parse(trimmed_spec) {
        return Ok(ParsedPatchKey::Range {
            name,
            range: spec,
            req,
        });
    }
    if is_dist_tag(trimmed_spec) {
        return Err(LpmError::Patch(format!(
            "patch key {key:?} uses a dist-tag ({spec:?}); dist-tags are not allowed in `lpm.patchedDependencies`"
        )));
    }
    Err(LpmError::Patch(format!(
        "patch key {key:?} has invalid version or range segment {spec:?}"
    )))
}

/// Validate a persisted `lpm.patchedDependencies` entry against its key kind.
pub fn validate_patch_entry(
    key: &str,
    entry: &lpm_workspace::PatchedDependencyEntry,
) -> Result<ParsedPatchKey, LpmError> {
    let parsed = parse_persisted_patch_key(key)?;
    match &parsed {
        ParsedPatchKey::Exact { .. } => {
            if entry
                .original_integrity
                .as_deref()
                .is_none_or(str::is_empty)
            {
                return Err(LpmError::Patch(format!(
                    "exact patch key {key:?} requires non-empty `originalIntegrity` in package.json"
                )));
            }
        }
        ParsedPatchKey::Range { .. } | ParsedPatchKey::Unversioned { .. } => {
            if entry.original_integrity.is_some() {
                return Err(LpmError::Patch(format!(
                    "range or unversioned patch key {key:?} must not set `originalIntegrity` in package.json; per-version integrities are recorded in lpm.lock"
                )));
            }
        }
    }
    Ok(parsed)
}

struct NamePatchBucket<'a, T> {
    exact: std::collections::HashMap<&'a str, (&'a str, &'a ParsedPatchKey, &'a T)>,
    ranges: Vec<(&'a str, &'a ParsedPatchKey, &'a T)>,
    unversioned: Option<(&'a str, &'a ParsedPatchKey, &'a T)>,
}

impl<'a, T> Default for NamePatchBucket<'a, T> {
    fn default() -> Self {
        Self {
            exact: std::collections::HashMap::new(),
            ranges: Vec::new(),
            unversioned: None,
        }
    }
}

/// Name-indexed lookup table over parsed `patchedDependencies` entries.
///
/// Gives O(1) package-name rejection and O(1) exact-version lookup instead of
/// scanning every patch selector per package in the dependency graph.
pub struct PatchIndex<'a, T> {
    by_name: std::collections::HashMap<&'a str, NamePatchBucket<'a, T>>,
}

impl<'a, T> PatchIndex<'a, T> {
    pub fn build(entries: &'a [(String, ParsedPatchKey, T)]) -> Self {
        let mut by_name: std::collections::HashMap<&'a str, NamePatchBucket<'a, T>> =
            std::collections::HashMap::with_capacity(entries.len());
        for (key, parsed, value) in entries {
            let bucket = by_name.entry(parsed.name()).or_default();
            match parsed {
                ParsedPatchKey::Exact { version, .. } => {
                    bucket
                        .exact
                        .insert(version.as_str(), (key.as_str(), parsed, value));
                }
                ParsedPatchKey::Range { .. } => {
                    bucket.ranges.push((key.as_str(), parsed, value));
                }
                ParsedPatchKey::Unversioned { .. } => {
                    bucket.unversioned = Some((key.as_str(), parsed, value));
                }
            }
        }
        Self { by_name }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    #[inline]
    pub fn contains_name(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    /// Resolve the winning patch selector for `(name, version)`.
    ///
    /// Priority: `Exact > Range > Unversioned`.
    /// Returns [`LpmError::Ambiguous`] if two or more range selectors match
    /// without an exact override.
    pub fn resolve(
        &self,
        name: &str,
        version: &str,
    ) -> Result<Option<(&'a str, &'a ParsedPatchKey, &'a T)>, LpmError> {
        self.resolve_with_overlap_dedup(name, version, |_, _, _, _| false)
    }

    /// Resolve the winning patch selector for `(name, version)`, allowing
    /// callers such as lockfile-less `lpm deploy` to deterministically pick the
    /// first matching range selector when all overlapping range selectors carry
    /// identical patch content.
    pub fn resolve_with_overlap_dedup(
        &self,
        name: &str,
        version: &str,
        is_identical_overlap: impl Fn(&str, &T, &str, &T) -> bool,
    ) -> Result<Option<(&'a str, &'a ParsedPatchKey, &'a T)>, LpmError> {
        let Some(bucket) = self.by_name.get(name) else {
            return Ok(None);
        };
        if let Some(&hit) = bucket.exact.get(version) {
            return Ok(Some(hit));
        }
        if !bucket.ranges.is_empty()
            && let Ok(parsed_version) = lpm_semver::Version::parse(version)
        {
            let mut matched: Option<(&'a str, &'a ParsedPatchKey, &'a T)> = None;
            let mut ambiguous_keys: Vec<&'a str> = Vec::new();
            for &(key, parsed, value) in &bucket.ranges {
                let ParsedPatchKey::Range { req, .. } = parsed else {
                    continue;
                };
                if !req.matches(&parsed_version) {
                    continue;
                }
                if let Some((first_key, _, first_value)) = matched {
                    if !is_identical_overlap(first_key, first_value, key, value) {
                        if ambiguous_keys.is_empty() {
                            ambiguous_keys.push(first_key);
                        }
                        ambiguous_keys.push(key);
                    }
                } else {
                    matched = Some((key, parsed, value));
                }
            }
            if !ambiguous_keys.is_empty() {
                ambiguous_keys.sort_unstable();
                return Err(LpmError::Ambiguous(format!(
                    "ambiguous overlapping range patches for {name}@{version}: {}",
                    ambiguous_keys.join(", ")
                )));
            }
            if let Some(hit) = matched {
                return Ok(Some(hit));
            }
        }
        Ok(bucket.unversioned)
    }

    /// Return all matching selectors for `(name, version)` sorted by key.
    /// Used by infallible cache fingerprinting so overlapping ranges never
    /// silently collapse to "unpatched".
    pub fn all_matching(
        &self,
        name: &str,
        version: &str,
    ) -> Vec<(&'a str, &'a ParsedPatchKey, &'a T)> {
        let Some(bucket) = self.by_name.get(name) else {
            return Vec::new();
        };
        if let Some(&hit) = bucket.exact.get(version) {
            return vec![hit];
        }
        let mut out = Vec::new();
        if !bucket.ranges.is_empty()
            && let Ok(parsed_version) = lpm_semver::Version::parse(version)
        {
            for &(key, parsed, value) in &bucket.ranges {
                if let ParsedPatchKey::Range { req, .. } = parsed
                    && req.matches(&parsed_version)
                {
                    out.push((key, parsed, value));
                }
            }
        }
        if !out.is_empty() {
            out.sort_unstable_by_key(|(key, _, _)| *key);
            return out;
        }
        bucket.unversioned.into_iter().collect()
    }
}

/// Resolve the winning patch selector for a concrete `(name, version)` pair.
///
/// Priority: `Exact > Range > Unversioned`.
/// If two or more range selectors match the same `(name, version)` without an
/// exact override, returns an ambiguity error.
pub fn resolve_patch_for_package<'a, T>(
    parsed_entries: &'a [(String, ParsedPatchKey, T)],
    name: &str,
    version: &str,
) -> Result<Option<(&'a str, &'a ParsedPatchKey, &'a T)>, LpmError> {
    PatchIndex::build(parsed_entries).resolve(name, version)
}

/// Parse an exact-version patch key like `"lodash@4.17.21"` or
/// `"@types/node@20.10.0"` into `(name, version)`.
///
/// **Errors:**
/// - Empty input.
/// - Missing `@` separator.
/// - Empty name or version segment.
/// - Anything that isn't an exact `lpm_semver::Version` — range
///   syntax (`^4.0.0`, `4.x`), dist-tags (`latest`), wildcards, etc.
///   The author-time `parse_patch_selector` accepts those; this
///   parser does not.
pub fn parse_patch_key(key: &str) -> Result<(String, String), LpmError> {
    if key.is_empty() {
        return Err(LpmError::Patch(
            "patch key is empty (expected `name@exact-version`)".into(),
        ));
    }
    let (name, version) = split_name_version(key).map_err(LpmError::Patch)?;
    validate_patch_package_name(&name).map_err(|reason| {
        LpmError::Patch(format!(
            "`lpm.patchedDependencies` key {key:?} has an invalid package name {reason}"
        ))
    })?;
    let parsed = lpm_semver::Version::parse(&version).map_err(|_| {
        LpmError::Patch(format!(
            "patch key {key:?} version {version:?} is not an exact pin; \
             `lpm.patchedDependencies` keys must be exact (e.g. `name@1.2.3`). \
             Author with `lpm patch {name}@<exact-version>`."
        ))
    })?;
    let canonical_version = parsed.to_string();
    if canonical_version != version {
        return Err(LpmError::Patch(format!(
            "patch key {key:?} version {version:?} is not canonical; expected {canonical_version:?}"
        )));
    }
    Ok((name, canonical_version))
}

/// Split `name@version` into `(name, version)`, validating both halves
/// are non-empty. Used by both [`parse_patch_key`] (persisted keys,
/// exact-pin only) and [`parse_patch_selector`] (CLI input, range or
/// dist-tag allowed), so it returns only the message: a persisted key
/// reports it as a patch error, a command-line selector as an invalid
/// argument.
fn split_name_version(key: &str) -> Result<(String, String), String> {
    // Scoped names start with `@` and contain `/`. The version
    // separator is the LAST `@` in the key.
    let at = key.rfind('@').ok_or_else(|| {
        format!("patch key {key:?} missing version separator — expected `name@version`")
    })?;
    if at == 0 {
        return Err(format!(
            "patch key {key:?} missing version segment after `@`"
        ));
    }
    let name = key[..at].to_string();
    let version = key[at + 1..].to_string();
    if name.is_empty() || version.is_empty() {
        return Err(format!(
            "patch key {key:?} has empty name or version segment"
        ));
    }
    Ok((name, version))
}

/// Why `name` isn't a valid package name, as `"<name>": <reason>`, to
/// follow an "invalid package name" label.
fn validate_patch_package_name(name: &str) -> Result<(), String> {
    Lockfile::validate_package_name_and_version(name, "0.0.0")
        .map_err(|error| format!("{name:?}: {error}"))
}

fn invalid_selector_package_name(reason: String) -> String {
    format!("invalid package name {reason}")
}

// ── Selector parsing (Slice A — CLI input) ────────────────────────────

/// A `lpm patch <selector>` CLI input, parsed but not yet resolved. The
/// author-time path accepts more shapes than the persisted-key parser
/// — bare names and ranges resolve to an exact pin from the project
/// lockfile, then the exact pin is written to `lpm.patchedDependencies`.
///
/// **What is NOT in scope:** dist-tags (`latest`, `next`, `beta`,
/// `canary`, `rc`, any pure-alphabetic version token). The selector
/// path never consults the registry; mapping `latest` to "any installed
/// version" would silently overload a registry contract. Dist-tags are
/// rejected at parse time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchSelector {
    /// Bare package name like `lodash` or `@types/node` — resolve from
    /// the project lockfile.
    BareName(String),
    /// Exact pin like `lodash@4.17.21` — already final.
    Exact { name: String, version: String },
    /// Semver range like `lodash@^4.0.0` or `lodash@4.x` — resolve
    /// against the lockfile.
    Range { name: String, range: String },
}

impl PatchSelector {
    pub fn name(&self) -> &str {
        match self {
            Self::BareName(name) => name,
            Self::Exact { name, .. } | Self::Range { name, .. } => name,
        }
    }
}

/// Parse a `lpm patch <input>` CLI argument. Accepts:
/// - Bare names: `lodash`, `@types/node` → [`PatchSelector::BareName`]
/// - Exact pins: `lodash@4.17.21`, `@types/node@20.10.0` →
///   [`PatchSelector::Exact`]
/// - Semver ranges: `lodash@^4.0.0`, `lodash@4.x`, `lodash@1 - 2`,
///   `lodash@1 || 2` → [`PatchSelector::Range`]
///
/// Rejects:
/// - Empty input
/// - Empty name or version segment
/// - Dist-tags: `latest`, `next`, `beta`, etc. → see `is_dist_tag`
///
/// `parse_patch_key` (the persisted-key parser) stays strict and only
/// accepts `Exact`-shape inputs.
///
/// The argument parser runs this on `lpm patch` and `lpm patch-remove`
/// arguments, so its error is the message clap shows for an invalid value.
pub fn parse_patch_selector(input: &str) -> Result<PatchSelector, String> {
    if input.is_empty() {
        return Err(
            "patch selector is empty (expected `name`, `name@version`, or `name@range`)".into(),
        );
    }
    // Bare name: no `@` separator, or a single leading `@` (scoped
    // name without version). We distinguish by checking whether
    // `rfind('@')` returns 0 (leading-only) or None (no `@` at all).
    let at = input.rfind('@');
    let bare = match at {
        None => true,
        Some(0) => true, // scoped name like "@types/node" without version
        Some(_) => false,
    };
    if bare {
        // Reject input that starts with `@` but has no slash — that's
        // a malformed scoped name.
        if input.starts_with('@') && !input.contains('/') {
            return Err(format!(
                "patch selector {input:?} is a malformed scoped name (expected `@scope/name`)"
            ));
        }
        validate_patch_package_name(input).map_err(invalid_selector_package_name)?;
        return Ok(PatchSelector::BareName(input.to_string()));
    }
    let (name, version) = split_name_version(input)?;
    validate_patch_package_name(&name).map_err(invalid_selector_package_name)?;
    // Exact pin.
    if let Ok(parsed) = lpm_semver::Version::parse(&version) {
        return Ok(PatchSelector::Exact {
            name,
            version: parsed.to_string(),
        });
    }
    // Semver range. `VersionReq::parse` accepts everything node-semver
    // accepts — including the syntaxes we list in the docstring.
    if lpm_semver::VersionReq::parse(&version).is_ok() {
        return Ok(PatchSelector::Range {
            name,
            range: version,
        });
    }
    // Neither — likely a dist-tag or malformed input.
    if is_dist_tag(&version) {
        return Err(format!(
            "patch selector {input:?} uses a dist-tag ({version:?}); \
             `lpm patch` does not consult the registry. \
             Use a version (`{name}@<version>`) or semver range (`{name}@^<version>`)."
        ));
    }
    Err(format!(
        "patch selector {input:?} has invalid version segment {version:?}; \
         expected a version, semver range, or bare name"
    ))
}

/// Is `v` a non-semver token like `latest`, `next`, `beta` that npm
/// treats as a dist-tag? Used by `parse_patch_selector` to produce a
/// clearer error than the generic "invalid version segment".
///
/// The well-known dist-tags from npm conventions plus a catch-all for
/// any pure-alphabetic token (since semver parsing would reject those
/// anyway).
fn is_dist_tag(v: &str) -> bool {
    if matches!(
        v,
        "latest" | "next" | "beta" | "canary" | "rc" | "alpha" | "dev" | "experimental"
    ) {
        return true;
    }
    !v.is_empty()
        && v.chars()
            .all(|c| c.is_ascii_alphabetic() || c == '-' || c == '_')
}

/// Resolve a [`PatchSelector`] against the project lockfile, producing
/// the exact `(name, version)` that will be written as the persisted
/// key. Pure function — no I/O, no lock, no registry access.
///
/// Disambiguation rules for LPM's source-aware lockfile:
///
/// - **0 matches** → user-facing "not installed" error pointing at
///   `lpm install <name>` as the next step.
/// - **1 match** → return its `(name, version)`.
/// - **N matches, all the same `PackageKey` triple** → the same
///   physical package is referenced from multiple dep edges (e.g., a
///   hoisted root + transitive duplicates). Return the shared version
///   silently — this is the legitimate "transitive duplicate" case.
/// - **N matches, distinct versions or distinct source_ids** →
///   list-and-exit. Print every `name@version` (with source URL when
///   it differs) and return an error pointing the user at a more
///   precise selector.
///
/// **Cross-source collisions are unrecoverable here.** A
/// `(name, version)` that appears under two distinct `source_id`s (e.g.
/// registry + tarball-URL — see `PackageKey` regression coverage at
/// `lpm-lockfile/src/lib.rs`'s
/// `find_package_by_key_disambiguates_cross_source_collisions`) is a
/// failure mode of the persisted-key shape, which is `name@version`
/// only and does not carry `source_id`. Rather than silently pick one
/// side, refuse with an explicit "this codebase has multiple sources for
/// X" error.
///
/// Range selectors filter the candidate set by `lpm_semver::VersionReq::matches`
/// before disambiguation runs.
pub fn resolve_patch_selector(
    lockfile: &Lockfile,
    selector: &PatchSelector,
) -> Result<(String, String), LpmError> {
    let name = selector.name();
    let range_filter: Option<lpm_semver::VersionReq> = match selector {
        PatchSelector::Range { range, .. } => Some(
            lpm_semver::VersionReq::parse(range)
                .map_err(|e| LpmError::Internal(format!("range {range:?} failed to parse: {e}")))?,
        ),
        _ => None,
    };

    // Collect every locked package matching the name (and the range,
    // if applicable). Preserve insertion order so the list-and-exit
    // output is deterministic (the lockfile is already sorted).
    let mut matches: Vec<&LockedPackage> = Vec::new();
    for pkg in lockfile
        .packages
        .iter()
        .chain(lockfile.workspace_packages.values())
    {
        if pkg.name != name {
            continue;
        }
        if let Some(req) = &range_filter {
            let Ok(v) = lpm_semver::Version::parse(&pkg.version) else {
                continue;
            };
            if !req.matches(&v) {
                continue;
            }
        }
        matches.push(pkg);
    }

    match matches.len() {
        0 => {
            let detail = match selector {
                PatchSelector::Range { range, .. } => {
                    format!("no installed version of {name} matches {range:?}")
                }
                _ => format!("{name} is not installed in this project"),
            };
            Err(LpmError::NotFound(format!(
                "{detail}; run `lpm install {name}` first, or pass an exact pin"
            )))
        }
        1 => Ok((matches[0].name.clone(), matches[0].version.clone())),
        _ => {
            // Bucket by the full (name, version, source_id) triple.
            // If every match shares the SAME triple, this is the
            // legitimate transitive-duplicate case (one physical
            // package referenced from multiple dep edges).
            let first_key = matches[0].package_key();
            if matches.iter().all(|p| p.package_key() == first_key) {
                return Ok((matches[0].name.clone(), matches[0].version.clone()));
            }
            // Bucket by version to detect the "multiple versions" vs
            // "single version, multiple sources" failure modes.
            let mut by_version: BTreeMap<String, Vec<&LockedPackage>> = BTreeMap::new();
            for pkg in &matches {
                by_version.entry(pkg.version.clone()).or_default().push(pkg);
            }
            let multiple_versions = by_version.len() > 1;
            let mut listing = String::new();
            for (version, pkgs) in &by_version {
                if pkgs.len() == 1 {
                    listing.push_str(&format!("  - {name}@{version}\n"));
                } else {
                    // Same version, multiple sources — list each source
                    // explicitly so the user can act on it.
                    listing.push_str(&format!("  - {name}@{version} (multiple sources):\n"));
                    for pkg in pkgs {
                        let src = pkg.source.as_deref().unwrap_or("<unknown>");
                        listing.push_str(&format!("      {src}\n"));
                    }
                }
            }
            let hint = if multiple_versions {
                format!(
                    "specify a precise version: `lpm patch {name}@<version>` \
                     (or narrow with `lpm patch {name}@^<version>`)"
                )
            } else {
                // Single version under multiple sources — the persisted-key
                // shape can't distinguish them. Refuse rather than silently
                // pick one.
                format!(
                    "this project has multiple sources for `{name}@{}`. \
                     `lpm.patchedDependencies` keys are `name@version` \
                     only and cannot distinguish sources — pin to a \
                     single source in your manifest, then retry",
                    matches[0].version
                )
            };
            Err(LpmError::Ambiguous(format!(
                "patch selector matches multiple packages:\n{listing}{hint}"
            )))
        }
    }
}

// ── Staging copy ──────────────────────────────────────────────────────

/// Recursively COPY (never link) a store package into `dest`, EXCLUDING
/// LPM internal sentinels. Used by `lpm patch` to seed the staging
/// directory. Always produces a fresh inode tree so user edits never
/// reach the store.
///
/// A recursive APFS clone provides independent copy-on-write inodes.
/// Other filesystems fall back to a regular recursive copy.
pub fn copy_store_to_staging(store_path: &Path, dest: &Path) -> Result<(), LpmError> {
    if !store_path.exists() {
        return Err(LpmError::Store(format!(
            "store path {store_path:?} does not exist"
        )));
    }
    if !store_path.is_dir() {
        return Err(LpmError::Store(format!(
            "store path {store_path:?} is not a directory"
        )));
    }
    let filtered = validate_staging_source(store_path)?;
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(LpmError::Io)?;
    }
    if lpm_linker::clone_directory_tree_cow(store_path, dest) {
        for relative in filtered {
            let cloned = dest.join(relative);
            let metadata = std::fs::symlink_metadata(&cloned).map_err(LpmError::Io)?;
            if metadata.is_dir() {
                std::fs::remove_dir_all(cloned).map_err(LpmError::Io)?;
            } else {
                std::fs::remove_file(cloned).map_err(LpmError::Io)?;
            }
        }
        return Ok(());
    }
    copy_dir_filtered(store_path, dest)
}

fn validate_staging_source(root: &Path) -> Result<Vec<PathBuf>, LpmError> {
    let mut filtered = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut total_bytes = 0u64;
    let mut files = 0usize;
    while let Some((directory, depth)) = pending.pop() {
        if depth > PATCH_MAX_DEPTH {
            return Err(LpmError::Patch(format!(
                "patch tree exceeds the maximum depth of {PATCH_MAX_DEPTH}"
            )));
        }
        for entry in std::fs::read_dir(&directory).map_err(LpmError::Io)? {
            let entry = entry.map_err(LpmError::Io)?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(LpmError::Io)?;
            if file_type.is_symlink() {
                return Err(LpmError::Patch(format!(
                    "store entry contains symlink {path:?}; symlinks are not supported by the patch workflow"
                )));
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if STORE_INTERNAL_FILES.contains(&name.as_ref()) || name == STAGING_BREADCRUMB_FILE {
                filtered.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
            } else if file_type.is_dir() {
                pending.push((path, depth + 1));
            } else if file_type.is_file() {
                let size = entry.metadata().map_err(LpmError::Io)?.len();
                if size > PATCH_MAX_TREE_FILE_BYTES {
                    return Err(LpmError::Patch(format!(
                        "patch source file {path:?} exceeds the {PATCH_MAX_TREE_FILE_BYTES}-byte limit"
                    )));
                }
                total_bytes = total_bytes.checked_add(size).ok_or_else(|| {
                    LpmError::Internal("patch tree byte count overflowed".to_string())
                })?;
                if total_bytes > PATCH_MAX_TREE_BYTES {
                    return Err(LpmError::Patch(format!(
                        "patch tree exceeds the {PATCH_MAX_TREE_BYTES}-byte aggregate limit"
                    )));
                }
                files += 1;
                if files > PATCH_MAX_FILES {
                    return Err(LpmError::Patch(format!(
                        "patch tree exceeds the {PATCH_MAX_FILES}-file limit"
                    )));
                }
            } else {
                return Err(LpmError::Patch(format!(
                    "{path:?} is not a regular file; only regular files are supported by the patch workflow"
                )));
            }
        }
    }
    Ok(filtered)
}

fn copy_dir_filtered(src: &Path, dst: &Path) -> Result<(), LpmError> {
    std::fs::create_dir_all(dst).map_err(LpmError::Io)?;
    for entry in std::fs::read_dir(src).map_err(LpmError::Io)? {
        let entry = entry.map_err(LpmError::Io)?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Exclude store sentinels and the staging breadcrumb at every
        // depth. The store extractor only writes them at the package
        // root, but a global filter is cheap and prevents accidental
        // inclusion if the layout ever changes.
        if STORE_INTERNAL_FILES.contains(&name_str.as_ref()) || name_str == STAGING_BREADCRUMB_FILE
        {
            continue;
        }

        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let file_type = entry.file_type().map_err(LpmError::Io)?;
        if file_type.is_symlink() {
            // Symlinks in the store are not supported by the patch
            // workflow. The store extractor doesn't typically produce
            // symlinks but we're explicit about the policy.
            return Err(LpmError::Patch(format!(
                "store entry contains symlink {src_path:?}; symlinks are not \
                 supported by the patch workflow"
            )));
        } else if file_type.is_dir() {
            copy_dir_filtered(&src_path, &dst_path)?;
        } else {
            std::fs::copy(&src_path, &dst_path).map_err(LpmError::Io)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::symlink_metadata(&dst_path)
                    .map_err(LpmError::Io)?
                    .permissions()
                    .mode()
                    & 0o7777;
                if (mode & 0o200) == 0 {
                    std::fs::set_permissions(
                        &dst_path,
                        std::fs::Permissions::from_mode(mode | 0o200),
                    )
                    .map_err(LpmError::Io)?;
                }
            }
        }
    }
    Ok(())
}

// ── Patch generation ──────────────────────────────────────────────────

/// Result of `generate_patch` — the unified diff text plus stats.
#[derive(Debug, Clone)]
pub struct GeneratedPatch {
    /// Concatenated unified diff. Empty if no text files differ.
    pub diff: String,
    /// Number of files with text diffs (modifications, additions, deletions).
    pub files_changed: usize,
    /// Files where binary content differs. hard-errors on
    /// `patch-commit` if this is non-empty.
    pub binary_files_differ: Vec<String>,
    /// Total `+` lines across all hunks.
    pub insertions: usize,
    /// Total `-` lines across all hunks.
    pub deletions: usize,
}

/// Generate a unified diff from `original_dir` (the store baseline) to
/// `edited_dir` (the user's staging tree). See module docs for filter
/// rules.
pub fn generate_patch(original_dir: &Path, edited_dir: &Path) -> Result<GeneratedPatch, LpmError> {
    if !original_dir.is_dir() {
        return Err(LpmError::Patch(format!(
            "patch baseline {original_dir:?} is not a directory"
        )));
    }
    if !edited_dir.is_dir() {
        return Err(LpmError::Patch(format!(
            "patch staging {edited_dir:?} is not a directory"
        )));
    }
    let original_files = walk_files_for_diff(original_dir)?;
    let edited_files = walk_files_for_diff(edited_dir)?;

    let mut diff = String::new();
    let mut files_changed = 0;
    let mut insertions = 0;
    let mut deletions = 0;
    let mut binary_files_differ: Vec<String> = Vec::new();
    let mut left_buffer = vec![0u8; FILE_COMPARE_BUFFER_BYTES];
    let mut right_buffer = vec![0u8; FILE_COMPARE_BUFFER_BYTES];
    let mut orig_path = PathBuf::with_capacity(original_dir.as_os_str().len() + 64);
    let mut edit_path = PathBuf::with_capacity(edited_dir.as_os_str().len() + 64);

    let mut orig_idx = 0usize;
    let mut edit_idx = 0usize;
    while orig_idx < original_files.len() || edit_idx < edited_files.len() {
        let (rel, orig_size, edit_size) =
            match (original_files.get(orig_idx), edited_files.get(edit_idx)) {
                (Some((o_rel, o_size)), Some((e_rel, e_size))) => match o_rel.cmp(e_rel) {
                    std::cmp::Ordering::Less => {
                        orig_idx += 1;
                        (o_rel.as_path(), Some(*o_size), None)
                    }
                    std::cmp::Ordering::Greater => {
                        edit_idx += 1;
                        (e_rel.as_path(), None, Some(*e_size))
                    }
                    std::cmp::Ordering::Equal => {
                        orig_idx += 1;
                        edit_idx += 1;
                        (o_rel.as_path(), Some(*o_size), Some(*e_size))
                    }
                },
                (Some((o_rel, o_size)), None) => {
                    orig_idx += 1;
                    (o_rel.as_path(), Some(*o_size), None)
                }
                (None, Some((e_rel, e_size))) => {
                    edit_idx += 1;
                    (e_rel.as_path(), None, Some(*e_size))
                }
                (None, None) => break,
            };
        let in_orig = orig_size.is_some();
        let in_edit = edit_size.is_some();
        orig_path.clear();
        orig_path.push(original_dir);
        orig_path.push(rel);
        edit_path.clear();
        edit_path.push(edited_dir);
        edit_path.push(rel);

        if let (Some(o_size), Some(e_size)) = (orig_size, edit_size)
            && o_size == e_size
            && files_equal_streaming_known_size(
                &orig_path,
                &edit_path,
                &mut left_buffer,
                &mut right_buffer,
            )?
        {
            continue;
        }

        let orig_bytes = if in_orig {
            lpm_common::read_file_capped(&orig_path, PATCH_MAX_CHANGED_FILE_BYTES)
                .map_err(LpmError::from)?
        } else {
            Vec::new()
        };
        let edit_bytes = if in_edit {
            lpm_common::read_file_capped(&edit_path, PATCH_MAX_CHANGED_FILE_BYTES)
                .map_err(LpmError::from)?
        } else {
            Vec::new()
        };

        // Binary detection: NUL byte in either side that's actually
        // in the diff (the file got modified).
        if has_nul(&orig_bytes) || has_nul(&edit_bytes) {
            binary_files_differ.push(rel.to_string_lossy().to_string());
            continue;
        }

        let orig_text = std::str::from_utf8(&orig_bytes).map_err(|_| {
            LpmError::Patch(format!(
                "patch baseline {orig_path:?} is not UTF-8 (use a text editor)"
            ))
        })?;
        let edit_text = std::str::from_utf8(&edit_bytes).map_err(|_| {
            LpmError::Patch(format!(
                "patch staging {edit_path:?} is not UTF-8 (use a text editor)"
            ))
        })?;

        // Filenames in the unified diff use git-style `a/` and `b/`
        // prefixes. For added files, original is `/dev/null`; for
        // deleted, modified is `/dev/null`.
        let mut opts = diffy::DiffOptions::default();
        let rel_str = rel
            .to_str()
            .ok_or_else(|| LpmError::Patch(format!("patch filename {rel:?} is not valid UTF-8")))?
            .replace(std::path::MAIN_SEPARATOR, "/");
        validate_apply_path(&rel_str, Path::new("generated patch"))?;
        if in_orig {
            opts.set_original_filename(format!("a/{rel_str}"));
        } else {
            opts.set_original_filename("/dev/null".to_string());
        }
        if in_edit {
            opts.set_modified_filename(format!("b/{rel_str}"));
        } else {
            opts.set_modified_filename("/dev/null".to_string());
        }
        let patch = opts.create_patch(orig_text, edit_text);
        let patch_start = diff.len();
        write!(&mut diff, "{patch}")
            .map_err(|error| LpmError::Internal(format!("failed to format patch: {error}")))?;
        if diff.len() == patch_start {
            continue;
        }
        let (patch_insertions, patch_deletions) = count_hunk_changes(&diff[patch_start..]);
        insertions += patch_insertions;
        deletions += patch_deletions;
        if !diff.ends_with('\n') {
            diff.push('\n');
        }
        if diff.len() as u64 > crate::patch_fs::PATCH_FILE_SIZE_CAP_BYTES {
            return Err(LpmError::Patch(format!(
                "generated patch exceeds the {}-byte limit",
                crate::patch_fs::PATCH_FILE_SIZE_CAP_BYTES
            )));
        }
        files_changed += 1;
    }

    Ok(GeneratedPatch {
        diff,
        files_changed,
        binary_files_differ,
        insertions,
        deletions,
    })
}

fn walk_files_for_diff(root: &Path) -> Result<Vec<(PathBuf, u64)>, LpmError> {
    walk_files_for_diff_with_limits(root, DIFF_TREE_LIMITS)
}

fn walk_files_for_diff_with_limits(
    root: &Path,
    limits: DiffTreeLimits,
) -> Result<Vec<(PathBuf, u64)>, LpmError> {
    let mut out = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0usize)];
    let mut total_bytes = 0u64;
    while let Some((directory, depth)) = pending.pop() {
        if depth > limits.depth {
            return Err(LpmError::Patch(format!(
                "patch tree exceeds the maximum depth of {}",
                limits.depth
            )));
        }
        for entry in std::fs::read_dir(&directory).map_err(LpmError::Io)? {
            let entry = entry.map_err(LpmError::Io)?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if STORE_INTERNAL_FILES.contains(&name_str.as_ref())
                || name_str == STAGING_BREADCRUMB_FILE
            {
                continue;
            }
            let path = entry.path();
            let file_type = entry.file_type().map_err(LpmError::Io)?;
            if file_type.is_symlink() {
                return Err(LpmError::Patch(format!(
                    "{path:?} is a symlink; symlinks are not supported by the patch workflow"
                )));
            }
            if file_type.is_dir() {
                pending.push((path, depth + 1));
                continue;
            }
            if !file_type.is_file() {
                return Err(LpmError::Patch(format!(
                    "{path:?} is not a regular file; only regular files are supported by the patch workflow"
                )));
            }
            let size = entry.metadata().map_err(LpmError::Io)?.len();
            if size > limits.source_file_bytes {
                return Err(LpmError::Patch(format!(
                    "patch source file {path:?} exceeds the {}-byte limit",
                    limits.source_file_bytes
                )));
            }
            total_bytes = total_bytes.checked_add(size).ok_or_else(|| {
                LpmError::Internal("patch tree byte count overflowed".to_string())
            })?;
            if total_bytes > limits.tree_bytes {
                return Err(LpmError::Patch(format!(
                    "patch tree exceeds the {}-byte aggregate limit",
                    limits.tree_bytes
                )));
            }
            if out.len() >= limits.files {
                return Err(LpmError::Patch(format!(
                    "patch tree exceeds the {}-file limit",
                    limits.files
                )));
            }
            out.push((path.strip_prefix(root).unwrap_or(&path).to_path_buf(), size));
        }
    }
    out.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(out)
}

fn read_full_chunk(reader: &mut impl Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn files_equal_streaming_known_size(
    left: &Path,
    right: &Path,
    left_buffer: &mut [u8],
    right_buffer: &mut [u8],
) -> Result<bool, LpmError> {
    let mut left = std::fs::File::open(left).map_err(LpmError::Io)?;
    let mut right = std::fs::File::open(right).map_err(LpmError::Io)?;
    loop {
        let left_read = read_full_chunk(&mut left, left_buffer).map_err(LpmError::Io)?;
        let right_read = read_full_chunk(&mut right, right_buffer).map_err(LpmError::Io)?;
        if left_read != right_read || left_buffer[..left_read] != right_buffer[..right_read] {
            return Ok(false);
        }
        if left_read == 0 {
            return Ok(true);
        }
    }
}

fn count_hunk_changes(text: &str) -> (usize, usize) {
    let mut in_hunk = false;
    let mut insertions = 0;
    let mut deletions = 0;
    for line in text.lines() {
        if line.starts_with("@@") {
            in_hunk = true;
        } else if in_hunk {
            match line.as_bytes().first() {
                Some(b'+') => insertions += 1,
                Some(b'-') => deletions += 1,
                _ => {}
            }
        }
    }
    (insertions, deletions)
}

fn has_nul(bytes: &[u8]) -> bool {
    bytes.contains(&0)
}

// ── Multi-file patch splitter ─────────────────────────────────────────

/// Split a multi-file unified diff into per-file `&str` slices. Each
/// returned slice is the full per-file section; modify / add / delete
/// chunks are parseable as a single `diffy::Patch<'_, str>`, while
/// rename-only chunks carry no `---`/`+++` lines and must be classified
/// from their `rename from`/`rename to` headers directly (see
/// `classify_patch_op`).
///
/// Boundaries:
/// - `^diff --git ` always starts a new file section (git emits this
///   for every file, including rename-only sections that have no
///   `---`/`+++` headers).
/// - `^--- ` starts a new file section, EXCEPT when the splitter is
///   inside an open `diff --git` section AND the `---` line is the
///   current section's own old-side header (i.e., the path matches
///   either an absent `rename from` or the existing one — the
///   rename+edit case).
/// - The mixed-format case where a rename-only `diff --git` section
///   is followed by a plain `---/+++` chunk for a DIFFERENT file: the
///   `---` path mismatch against `rename from` is the signal that the
///   prior section ended. Without this rule the two sections collapse
///   into one chunk.
///
/// Hunk line counts are tracked, so a deleted content line beginning
/// with `-- ` is not mistaken for a new `---` file header.
pub fn split_multi_file_patch(text: &str) -> Vec<&str> {
    match split_multi_file_patch_with_limit(text, None) {
        Ok(chunks) => chunks,
        Err(()) => unreachable!("unbounded patch splitting cannot exceed its operation limit"),
    }
}

fn split_multi_file_patch_with_limit(
    text: &str,
    operation_limit: Option<usize>,
) -> Result<Vec<&str>, ()> {
    let mut boundaries: Vec<usize> = Vec::new();
    let mut byte = 0usize;
    // `in_git_header` is set by `diff --git ` and cleared once we've
    // resolved whether the next `---` line is the section's own
    // old-side header or a new section's boundary. `current_rename_from`
    // captures the most recent `rename from <path>` header (None when
    // no rename header has been seen in the current `diff --git`
    // section) — used to decide whether a `---` inside a git header is
    // the same file (rename+edit) or a new file (mixed git→plain).
    let mut in_git_header = false;
    let mut current_rename_from: Option<&str> = None;
    let mut hunk_remaining: Option<(usize, usize)> = None;
    for line in text.split_inclusive('\n') {
        if let Some((old_remaining, new_remaining)) = hunk_remaining.as_mut() {
            match line.as_bytes().first() {
                Some(b' ') => {
                    *old_remaining = old_remaining.saturating_sub(1);
                    *new_remaining = new_remaining.saturating_sub(1);
                }
                Some(b'-') => *old_remaining = old_remaining.saturating_sub(1),
                Some(b'+') => *new_remaining = new_remaining.saturating_sub(1),
                Some(b'\\') => {}
                _ => hunk_remaining = None,
            }
            if matches!(hunk_remaining, Some((0, 0))) {
                hunk_remaining = None;
            }
            byte += line.len();
            continue;
        }
        if line.starts_with("diff --git ") {
            if operation_limit.is_some_and(|limit| boundaries.len() >= limit) {
                return Err(());
            }
            boundaries.push(byte);
            in_git_header = true;
            current_rename_from = None;
        } else if let Some(rest) = line.strip_prefix("rename from ") {
            current_rename_from = Some(rest.trim_end_matches(['\r', '\n']));
        } else if line.starts_with("--- ") {
            // A `--- ` line is a new file boundary EXCEPT:
            //   (a) we're inside an open `diff --git` section with no
            //       rename headers — this is the section's own
            //       old-side header.
            //   (b) we're inside an open `diff --git` section WITH a
            //       prior `rename from` and the `---` path matches it
            //       — rename+edit's old-side header.
            // The mismatch case under (b) is the mixed git→plain
            // boundary.
            let emit_boundary = if !in_git_header {
                true
            } else if let Some(rf) = current_rename_from {
                let path = line
                    .trim_end_matches(['\r', '\n'])
                    .strip_prefix("--- ")
                    .unwrap_or("");
                let stripped = path.strip_prefix("a/").unwrap_or(path);
                stripped != rf
            } else {
                false
            };
            if emit_boundary {
                if operation_limit.is_some_and(|limit| boundaries.len() >= limit) {
                    return Err(());
                }
                boundaries.push(byte);
                current_rename_from = None;
            }
            in_git_header = false;
        } else if line.starts_with("@@") {
            in_git_header = false;
            hunk_remaining = parse_hunk_line_counts(line);
        }
        byte += line.len();
    }

    if boundaries.is_empty() {
        return Ok(Vec::new());
    }

    let mut chunks = Vec::with_capacity(boundaries.len());
    for (i, &start) in boundaries.iter().enumerate() {
        let end = boundaries.get(i + 1).copied().unwrap_or(text.len());
        chunks.push(&text[start..end]);
    }
    Ok(chunks)
}

fn parse_hunk_line_counts(line: &str) -> Option<(usize, usize)> {
    let ranges = line.strip_prefix("@@ -")?;
    let (old_range, rest) = ranges.split_once(" +")?;
    let new_range = rest.split_once(" @@")?.0;
    Some((
        parse_unified_range_count(old_range)?,
        parse_unified_range_count(new_range)?,
    ))
}

fn parse_unified_range_count(range: &str) -> Option<usize> {
    match range.split_once(',') {
        Some((_, count)) => count.parse().ok(),
        None => Some(1),
    }
}

// ── Apply ─────────────────────────────────────────────────────────────

/// Result of applying one `lpm.patchedDependencies` entry. Recorded in
/// the install JSON output and the patch state file.
#[derive(Debug, Clone)]
pub struct AppliedPatch {
    pub selector: String,
    pub name: String,
    pub version: String,
    pub patch_path: PathBuf,
    /// SRI integrity hash (`sha512-...`) of the store baseline the
    /// patch was authored against. Mirrored verbatim from
    /// `lpm.patchedDependencies[<key>].originalIntegrity`. Recorded
    /// here so the install pipeline can plumb it into
    /// `.lpm/patch-state.json` and `lpm graph --why <pkg>` can surface
    /// the real hash instead of a placeholder string.
    pub original_integrity: String,
    pub locations_patched: Vec<PathBuf>,
    pub files_modified: usize,
    pub files_added: usize,
    pub files_deleted: usize,
    pub output_digests: Vec<crate::patch_state::PatchedOutputDigest>,
}

impl AppliedPatch {
    /// Did this apply pass actually write any files this run? Returns
    /// `false` for idempotent reruns where every file already had the
    /// expected post-patch bytes. The install pipeline filters
    /// per-run summaries on this so a no-op rerun doesn't print
    /// "Applied 1 patch" with zero files.
    pub fn touched_anything(&self) -> bool {
        self.files_modified + self.files_added + self.files_deleted > 0
    }
}

/// Decoded operation kind for one patch chunk. Carries the parsed
/// `diffy::Patch` for hunk-bearing variants; `Rename` is hunk-less and
/// stores only the `from`/`to` paths.
#[derive(Debug)]
enum PatchOp<'a> {
    /// Read store baseline, apply hunks, write to destination.
    Modify {
        rel_path: String,
        patch: Patch<'a, str>,
    },
    /// Apply against empty input, write the result as a new file.
    Add {
        rel_path: String,
        patch: Patch<'a, str>,
    },
    /// Unlink the destination file. Store baseline must still exist
    /// (otherwise the drift gate would have already failed). The
    /// classifier discards the diffy `Patch` body after extracting the
    /// path — there are no hunks to re-apply on the destination.
    Delete {
        rel_path: String,
        patch: Patch<'a, str>,
    },
    /// Move the destination file from `from` to `to`. Bytes are read
    /// from the store baseline at `from` (not from the existing
    /// destination, which may already be mid-rename). No hunk apply.
    Rename { from: String, to: String },
    /// Move the destination file AND apply hunks to the moved bytes.
    /// Single variant rather than a `Rename + Modify` two-pass so the
    /// byte-comparison idempotency short-circuit can precede any write
    /// (the contract from the module docs: every file write is preceded
    /// by a content comparison; a two-pass decomposition would re-read
    /// + re-write the destination on idempotent reruns).
    RenameWithEdit {
        from: String,
        to: String,
        hunks: Patch<'a, str>,
    },
}

#[derive(Debug)]
enum ValidatedPatchOp<'a> {
    Modify {
        rel_path: PathBuf,
        patch: Patch<'a, str>,
    },
    Add {
        rel_path: PathBuf,
        patch: Patch<'a, str>,
    },
    Delete {
        rel_path: PathBuf,
        patch: Patch<'a, str>,
    },
    Rename {
        from: PathBuf,
        to: PathBuf,
    },
    RenameWithEdit {
        from: PathBuf,
        to: PathBuf,
        hunks: Patch<'a, str>,
    },
}

#[derive(Debug)]
enum PreparedPatchOp {
    Modify {
        rel_path: PathBuf,
        bytes: Vec<u8>,
        mode_hint: Option<u32>,
    },
    Add {
        rel_path: PathBuf,
        bytes: Vec<u8>,
    },
    Delete {
        rel_path: PathBuf,
    },
    Rename {
        from: PathBuf,
        to: PathBuf,
        bytes: Vec<u8>,
        mode_hint: Option<u32>,
    },
}

fn classify_patch_op(chunk: &str) -> Result<PatchOp<'_>, LpmError> {
    // Pre-scan for git rename-detection headers. These appear BEFORE
    // any `---`/`+++`/`@@` lines, in the per-file header block that
    // follows `diff --git`. Hunk content lines start with one of
    // ` `, `+`, `-`, `\`, so a line beginning with literal
    // `rename from ` or `rename to ` is unambiguously a header.
    let mut rename_from: Option<String> = None;
    let mut rename_to: Option<String> = None;
    let mut has_hunks = false;
    for line in chunk.lines() {
        if let Some(rest) = line.strip_prefix("rename from ") {
            rename_from = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("rename to ") {
            rename_to = Some(rest.to_string());
        } else if line.starts_with("@@") {
            has_hunks = true;
        }
    }

    match (rename_from, rename_to) {
        (Some(from), Some(to)) => {
            if from == to {
                return Err(LpmError::Patch(format!(
                    "patch chunk has identical `rename from`/`rename to` paths ({from}); \
                     this is malformed — generators must omit no-op renames"
                )));
            }
            if has_hunks {
                let hunks = Patch::from_str(chunk).map_err(|e| {
                    LpmError::Patch(format!(
                        "patch chunk has rename+edit headers but hunks failed to parse: {e}"
                    ))
                })?;
                return Ok(PatchOp::RenameWithEdit { from, to, hunks });
            }
            return Ok(PatchOp::Rename { from, to });
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(LpmError::Patch(
                "patch chunk has only one of `rename from`/`rename to` — both required".into(),
            ));
        }
        (None, None) => {}
    }

    // No rename headers — must be a regular modify/add/delete chunk.
    let patch = Patch::from_str(chunk)
        .map_err(|e| LpmError::Patch(format!("patch chunk parse error: {e}")))?;
    let original = patch.original();
    let modified = patch.modified();
    let strip = |s: &str| -> String {
        s.strip_prefix("a/")
            .or_else(|| s.strip_prefix("b/"))
            .unwrap_or(s)
            .to_string()
    };
    let is_null = |s: Option<&str>| -> bool { matches!(s, Some("/dev/null") | None) };

    match (is_null(original), is_null(modified)) {
        (true, true) => Err(LpmError::Patch(
            "patch chunk has /dev/null on both sides".into(),
        )),
        (true, false) => Ok(PatchOp::Add {
            rel_path: strip(modified.unwrap()),
            patch,
        }),
        (false, true) => Ok(PatchOp::Delete {
            rel_path: strip(original.unwrap()),
            patch,
        }),
        (false, false) => {
            let o = strip(original.unwrap());
            let m = strip(modified.unwrap());
            if o != m {
                return Err(LpmError::Patch(format!(
                    "patch chunk has filename mismatch ({o} → {m}) without \
                     `rename from`/`rename to` headers; regenerate with a git-aware tool"
                )));
            }
            Ok(PatchOp::Modify { rel_path: m, patch })
        }
    }
}

fn validate_patch_op<'a>(
    op: PatchOp<'a>,
    patch_file: &Path,
) -> Result<ValidatedPatchOp<'a>, LpmError> {
    match op {
        PatchOp::Modify { rel_path, patch } => Ok(ValidatedPatchOp::Modify {
            rel_path: validate_apply_path(&rel_path, patch_file)?,
            patch,
        }),
        PatchOp::Add { rel_path, patch } => Ok(ValidatedPatchOp::Add {
            rel_path: validate_apply_path(&rel_path, patch_file)?,
            patch,
        }),
        PatchOp::Delete { rel_path, patch } => Ok(ValidatedPatchOp::Delete {
            rel_path: validate_apply_path(&rel_path, patch_file)?,
            patch,
        }),
        PatchOp::Rename { from, to } => {
            let from = validate_apply_path(&from, patch_file)?;
            let to = validate_apply_path(&to, patch_file)?;
            if from == to {
                return Err(LpmError::Patch(format!(
                    "patch file {patch_file:?} contains a rename whose normalized paths are identical"
                )));
            }
            Ok(ValidatedPatchOp::Rename { from, to })
        }
        PatchOp::RenameWithEdit { from, to, hunks } => {
            let from = validate_apply_path(&from, patch_file)?;
            let to = validate_apply_path(&to, patch_file)?;
            if from == to {
                return Err(LpmError::Patch(format!(
                    "patch file {patch_file:?} contains a rename whose normalized paths are identical"
                )));
            }
            Ok(ValidatedPatchOp::RenameWithEdit { from, to, hunks })
        }
    }
}

fn validate_apply_path(raw: &str, patch_file: &Path) -> Result<PathBuf, LpmError> {
    if raw.is_empty()
        || raw.starts_with(['/', '\\'])
        || raw.contains('\\')
        || raw.chars().any(char::is_control)
    {
        return Err(illegal_patch_path(patch_file, raw));
    }
    let mut relative = PathBuf::new();
    for component in raw.split('/') {
        if component == "." {
            continue;
        }
        if component.is_empty()
            || component == ".."
            || crate::patch_fs::is_windows_forbidden_component(component)
            || component.ends_with(['.', ' '])
        {
            return Err(illegal_patch_path(patch_file, raw));
        }
        if STORE_INTERNAL_FILES
            .iter()
            .any(|internal| component.eq_ignore_ascii_case(internal))
        {
            return Err(LpmError::Patch(format!(
                "patch file {patch_file:?} attempts to modify LPM-internal file {raw}; refusing to apply"
            )));
        }
        relative.push(component);
    }
    crate::patch_fs::validate_relative_path(&relative)
        .map_err(|_| illegal_patch_path(patch_file, raw))?;
    Ok(relative)
}

fn illegal_patch_path(patch_file: &Path, raw: &str) -> LpmError {
    LpmError::Patch(format!(
        "patch file {patch_file:?} contains illegal path {raw}; refusing to apply"
    ))
}

/// Verify that the store entry's recorded SRI matches the
/// `originalIntegrity` recorded in `package.json`. Hard-errors on
/// mismatch — this is the drift gate.
///
/// Resolves the
/// baseline via [`lpm_store::find_installed_package_baseline`], which
/// prefers the v2/v3 virtual stores (link's `meta.source_sri`) and falls
/// back to v1's per-package `.integrity` sentinel. Pre-fix this
/// function read directly from `store.package_dir(name, version)/.integrity`
/// (v1-only) and silently failed under the virtual store with "store entry ...
/// missing .integrity" even though the package was fully linked in
/// `node_modules/`.
pub fn verify_original_integrity(
    store: &PackageStore,
    name: &str,
    version: &str,
    expected_integrity: &str,
) -> Result<(), LpmError> {
    let lpm_root = store.lpm_root()?;
    let baseline = lpm_store::find_installed_package_baseline_by_identity(
        &lpm_root,
        name,
        version,
        Some(expected_integrity),
    )?;
    let baseline = match baseline {
        Some(baseline) => baseline,
        None => {
            if let Some(other) =
                lpm_store::find_installed_package_baseline(&lpm_root, name, version)?
            {
                return Err(LpmError::Patch(format!(
                    "patch baseline drift for {name}@{version}: stored integrity {} does not match package.json originalIntegrity {expected_integrity}. Regenerate the patch with `lpm patch {name}@{version}`.",
                    other.integrity
                )));
            }
            return Err(LpmError::NotFound(format!(
                "no installed store entry for {name}@{version} — cannot verify patch baseline. Run `lpm install {name}@{version}` first."
            )));
        }
    };
    if baseline.integrity != expected_integrity {
        return Err(LpmError::Patch(format!(
            "patch baseline drift for {name}@{version}: stored integrity {} does not match package.json originalIntegrity {expected_integrity}. Regenerate the patch with `lpm patch {name}@{version}`.",
            baseline.integrity
        )));
    }
    Ok(())
}

/// Apply a single `lpm.patchedDependencies` entry's patch file to every
/// physical destination of the target package.
///
/// `locations` is the slice of [`MaterializedPackage`]s filtered to
/// entries where `name == this_name && version == this_version`. The
/// patch engine does NOT walk `node_modules/` — see status doc
/// F-V4 for the rationale.
///
/// Errors are hard install failures — never warnings.
pub fn apply_patch(
    locations: &[&MaterializedPackage],
    patch_file: &Path,
    expected_integrity: &str,
    store: &PackageStore,
    name: &str,
    version: &str,
) -> Result<AppliedPatch, LpmError> {
    let parent = patch_file
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name_component = patch_file
        .file_name()
        .ok_or_else(|| LpmError::Patch(format!("patch file {patch_file:?} has no file name")))?;
    let root = crate::patch_fs::SafeRoot::open(parent)
        .and_then(|root| {
            root.read_regular_file(
                Path::new(name_component),
                crate::patch_fs::PATCH_FILE_SIZE_CAP_BYTES,
            )
        })
        .map_err(|error| {
            LpmError::Patch(format!(
                "patch file {patch_file:?} unreadable: {}",
                crate::patch_fs::error_detail(&error)
            ))
        })?;
    apply_patch_bytes(
        locations,
        patch_file,
        &root,
        expected_integrity,
        store,
        name,
        version,
    )
}

pub fn apply_patch_bytes(
    locations: &[&MaterializedPackage],
    patch_file: &Path,
    patch_bytes: &[u8],
    expected_integrity: &str,
    store: &PackageStore,
    name: &str,
    version: &str,
) -> Result<AppliedPatch, LpmError> {
    if locations.is_empty() {
        return Err(LpmError::NotFound(format!(
            "{name}@{version} declared in lpm.patchedDependencies but \
             not present in node_modules — re-run `lpm install`"
        )));
    }

    let lpm_root = store.lpm_root()?;
    let baseline = lpm_store::find_installed_package_baseline_by_identity(
        &lpm_root,
        name,
        version,
        Some(expected_integrity),
    )?
    .ok_or_else(|| {
        LpmError::Patch(format!(
            "patch baseline drift for {name}@{version}: no installed store entry with integrity \
             {expected_integrity} — cannot apply patch. The baseline may have changed; \
             regenerate it with `lpm patch {name}@{version}`."
        ))
    })?;

    apply_patch_bytes_from_baseline(locations, patch_file, patch_bytes, &baseline, name, version)
}

pub fn apply_patch_bytes_from_baseline(
    locations: &[&MaterializedPackage],
    patch_file: &Path,
    patch_bytes: &[u8],
    baseline: &lpm_store::InstalledPackageBaseline,
    name: &str,
    version: &str,
) -> Result<AppliedPatch, LpmError> {
    apply_patch_bytes_from_baseline_with_before_write(
        locations,
        patch_file,
        patch_bytes,
        baseline,
        name,
        version,
        || Ok(()),
    )
}

pub fn apply_patch_bytes_from_baseline_with_before_write<F>(
    locations: &[&MaterializedPackage],
    patch_file: &Path,
    patch_bytes: &[u8],
    baseline: &lpm_store::InstalledPackageBaseline,
    name: &str,
    version: &str,
    mut on_before_first_write: F,
) -> Result<AppliedPatch, LpmError>
where
    F: FnMut() -> Result<(), LpmError>,
{
    if locations.is_empty() {
        return Err(LpmError::Internal(format!(
            "{name}@{version} has no patch destinations"
        )));
    }
    let prepared = prepare_patch_bytes(
        &baseline.pristine_dir,
        patch_file,
        patch_bytes,
        name,
        version,
    )?;

    let mut destination_roots = Vec::with_capacity(locations.len());
    for location in locations {
        destination_roots.push(crate::patch_fs::SafeRoot::open(&location.destination)?);
    }
    preflight_destinations(&destination_roots, &prepared)?;

    let mut notified_write = false;
    let mut notify_write = || -> Result<(), LpmError> {
        if !notified_write {
            on_before_first_write()?;
            notified_write = true;
        }
        Ok(())
    };

    let mut files_modified = 0;
    let mut files_added = 0;
    let mut files_deleted = 0;
    for root in &destination_roots {
        for op in &prepared {
            match op {
                PreparedPatchOp::Modify {
                    rel_path,
                    bytes,
                    mode_hint,
                } => {
                    if !root.regular_file_equals(rel_path, bytes)? {
                        notify_write()?;
                        root.write_regular_file(rel_path, bytes, *mode_hint)?;
                        files_modified += 1;
                    }
                }
                PreparedPatchOp::Add { rel_path, bytes } => {
                    if !root.regular_file_equals(rel_path, bytes)? {
                        notify_write()?;
                        root.write_regular_file(rel_path, bytes, None)?;
                        files_added += 1;
                    }
                }
                PreparedPatchOp::Delete { rel_path } => {
                    if root.regular_file_exists(rel_path)? {
                        notify_write()?;
                        if root.remove_regular_file(rel_path)? {
                            files_deleted += 1;
                        }
                    }
                }
                PreparedPatchOp::Rename {
                    from,
                    to,
                    bytes,
                    mode_hint,
                } => {
                    if !root.regular_file_equals(to, bytes)? {
                        notify_write()?;
                        root.write_regular_file(to, bytes, *mode_hint)?;
                        files_added += 1;
                    }
                    if root.regular_file_exists(from)? {
                        notify_write()?;
                        if root.remove_regular_file(from)? {
                            files_deleted += 1;
                        }
                    }
                }
            }
        }
    }

    Ok(AppliedPatch {
        selector: format!("{name}@{version}"),
        name: name.to_string(),
        version: version.to_string(),
        patch_path: patch_file.to_path_buf(),
        original_integrity: baseline.integrity.clone(),
        locations_patched: locations.iter().map(|m| m.destination.clone()).collect(),
        files_modified,
        files_added,
        files_deleted,
        output_digests: output_digests_from_prepared(&prepared),
    })
}

/// Compute expected post-patch file digests for a patch against its pristine
/// baseline without mutating any destination directory.
pub fn expected_patch_output_digests(
    baseline_dir: &Path,
    patch_file: &Path,
    patch_bytes: &[u8],
    name: &str,
    version: &str,
) -> Result<Vec<crate::patch_state::PatchedOutputDigest>, LpmError> {
    let prepared = prepare_patch_bytes(baseline_dir, patch_file, patch_bytes, name, version)?;
    Ok(output_digests_from_prepared(&prepared))
}

fn output_digests_from_prepared(
    prepared: &[PreparedPatchOp],
) -> Vec<crate::patch_state::PatchedOutputDigest> {
    let mut final_by_path: BTreeMap<String, Option<String>> = BTreeMap::new();
    for op in prepared {
        match op {
            PreparedPatchOp::Modify {
                rel_path, bytes, ..
            }
            | PreparedPatchOp::Add { rel_path, bytes } => {
                final_by_path.insert(
                    rel_path.to_string_lossy().into_owned(),
                    Some(crate::patch_fs::sha256_bytes(bytes)),
                );
            }
            PreparedPatchOp::Delete { rel_path } => {
                final_by_path.insert(rel_path.to_string_lossy().into_owned(), None);
            }
            PreparedPatchOp::Rename {
                from, to, bytes, ..
            } => {
                final_by_path.insert(from.to_string_lossy().into_owned(), None);
                final_by_path.insert(
                    to.to_string_lossy().into_owned(),
                    Some(crate::patch_fs::sha256_bytes(bytes)),
                );
            }
        }
    }
    final_by_path
        .into_iter()
        .map(|(rel_path, sha256)| crate::patch_state::PatchedOutputDigest { rel_path, sha256 })
        .collect()
}

/// Check that an authored artifact satisfies the same contract as installation.
pub fn validate_authored_patch(
    baseline_dir: &Path,
    patch_file: &Path,
    patch_bytes: &[u8],
    name: &str,
    version: &str,
) -> Result<(), LpmError> {
    prepare_patch_bytes(baseline_dir, patch_file, patch_bytes, name, version).map(|_| ())
}

fn prepare_patch_bytes(
    baseline_dir: &Path,
    patch_file: &Path,
    patch_bytes: &[u8],
    name: &str,
    version: &str,
) -> Result<Vec<PreparedPatchOp>, LpmError> {
    let patch_text = std::str::from_utf8(patch_bytes)
        .map_err(|_| LpmError::Patch(format!("patch file {patch_file:?} is not valid UTF-8")))?;
    let chunks = split_multi_file_patch_with_limit(patch_text, Some(PATCH_MAX_OPERATIONS))
        .map_err(|()| {
            LpmError::Patch(format!(
                "patch file {patch_file:?} exceeds the {PATCH_MAX_OPERATIONS}-operation limit"
            ))
        })?;
    if chunks.is_empty() {
        return Err(LpmError::Patch(format!(
            "patch file {patch_file:?} contains no file diffs"
        )));
    }

    let mut validated = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        validate_chunk_header_paths(chunk, patch_file)?;
        let op = classify_patch_op(chunk).map_err(|error| {
            LpmError::Patch(format!(
                "patch file {patch_file:?} parse error in chunk: {}",
                crate::patch_fs::error_detail(&error)
            ))
        })?;
        validated.push(validate_patch_op(op, patch_file)?);
    }
    validate_nonoverlapping_operations(&validated, patch_file)?;

    let baseline_root = crate::patch_fs::SafeRoot::open(baseline_dir).map_err(|error| {
        LpmError::Patch(format!(
            "patch baseline for {name}@{version} is unavailable or unsafe: {}",
            crate::patch_fs::error_detail(&error)
        ))
    })?;
    let prepared = prepare_patch_ops(validated, &baseline_root, patch_file, name, version)?;

    Ok(prepared)
}

fn prepare_patch_ops(
    operations: Vec<ValidatedPatchOp<'_>>,
    baseline: &crate::patch_fs::SafeRoot,
    patch_file: &Path,
    name: &str,
    version: &str,
) -> Result<Vec<PreparedPatchOp>, LpmError> {
    let mut prepared = Vec::with_capacity(operations.len());
    let mut prepared_bytes = 0u64;
    for operation in operations {
        match operation {
            ValidatedPatchOp::Modify { rel_path, patch } => {
                let baseline_bytes = read_baseline_bytes(baseline, &rel_path, name, version)?;
                let baseline_text = std::str::from_utf8(&baseline_bytes).map_err(|_| {
                    LpmError::Patch(format!(
                        "patch baseline {} for {name}@{version} is not UTF-8",
                        rel_path.display()
                    ))
                })?;
                let patched = diffy::apply(baseline_text, &patch).map_err(|error| {
                    LpmError::Patch(format!(
                        "patch hunk failed for {name}@{version} {}: {error} — regenerate the patch or fix the upstream",
                        rel_path.display()
                    ))
                })?;
                let mode_hint = baseline.regular_file_mode(&rel_path)?;
                account_prepared_bytes(&mut prepared_bytes, patched.len(), patch_file)?;
                prepared.push(PreparedPatchOp::Modify {
                    rel_path,
                    bytes: patched.into_bytes(),
                    mode_hint,
                });
            }
            ValidatedPatchOp::Add { rel_path, patch } => {
                if baseline.regular_file_exists(&rel_path)? {
                    return Err(LpmError::Patch(format!(
                        "patch adds {} but the store baseline already contains it; the patch may be stale (regenerate with `lpm patch {name}@{version}`)",
                        rel_path.display()
                    )));
                }
                let patched = diffy::apply("", &patch).map_err(|error| {
                    LpmError::Patch(format!(
                        "patch add hunk failed for {name}@{version} {}: {error}",
                        rel_path.display()
                    ))
                })?;
                account_prepared_bytes(&mut prepared_bytes, patched.len(), patch_file)?;
                prepared.push(PreparedPatchOp::Add {
                    rel_path,
                    bytes: patched.into_bytes(),
                });
            }
            ValidatedPatchOp::Delete { rel_path, patch } => {
                let baseline_bytes = read_baseline_bytes(baseline, &rel_path, name, version)?;
                let baseline_text = std::str::from_utf8(&baseline_bytes).map_err(|_| {
                    LpmError::Patch(format!(
                        "patch delete baseline {} for {name}@{version} is not UTF-8",
                        rel_path.display()
                    ))
                })?;
                let patched = diffy::apply(baseline_text, &patch).map_err(|error| {
                    LpmError::Patch(format!(
                        "patch hunk failed for {name}@{version} delete {}: {error} — regenerate the patch or fix the upstream",
                        rel_path.display()
                    ))
                })?;
                if !patched.is_empty() {
                    return Err(LpmError::Patch(format!(
                        "patch delete for {name}@{version} {} does not remove the complete baseline file",
                        rel_path.display()
                    )));
                }
                prepared.push(PreparedPatchOp::Delete { rel_path });
            }
            ValidatedPatchOp::Rename { from, to } => {
                ensure_rename_target_absent(baseline, &to, name, version)?;
                let bytes = read_baseline_bytes(baseline, &from, name, version)?;
                let mode_hint = baseline.regular_file_mode(&from)?;
                account_prepared_bytes(&mut prepared_bytes, bytes.len(), patch_file)?;
                prepared.push(PreparedPatchOp::Rename {
                    from,
                    to,
                    bytes,
                    mode_hint,
                });
            }
            ValidatedPatchOp::RenameWithEdit { from, to, hunks } => {
                ensure_rename_target_absent(baseline, &to, name, version)?;
                let baseline_bytes = read_baseline_bytes(baseline, &from, name, version)?;
                let baseline_text = std::str::from_utf8(&baseline_bytes).map_err(|_| {
                    LpmError::Patch(format!(
                        "patch rename baseline {} for {name}@{version} is not UTF-8",
                        from.display()
                    ))
                })?;
                let patched = diffy::apply(baseline_text, &hunks).map_err(|error| {
                    LpmError::Patch(format!(
                        "patch hunk failed for {name}@{version} rename {} → {}: {error} — regenerate the patch or fix the upstream",
                        from.display(),
                        to.display()
                    ))
                })?;
                let mode_hint = baseline.regular_file_mode(&from)?;
                account_prepared_bytes(&mut prepared_bytes, patched.len(), patch_file)?;
                prepared.push(PreparedPatchOp::Rename {
                    from,
                    to,
                    bytes: patched.into_bytes(),
                    mode_hint,
                });
            }
        }
    }
    if prepared.is_empty() {
        return Err(LpmError::Patch(format!(
            "patch file {patch_file:?} contains no applicable operations"
        )));
    }
    Ok(prepared)
}

fn account_prepared_bytes(
    total: &mut u64,
    additional: usize,
    patch_file: &Path,
) -> Result<(), LpmError> {
    *total = total
        .checked_add(additional as u64)
        .ok_or_else(|| LpmError::Internal("prepared patch byte count overflowed".to_string()))?;
    if *total > PATCH_MAX_PREPARED_BYTES {
        return Err(LpmError::Patch(format!(
            "patch file {patch_file:?} expands beyond the {PATCH_MAX_PREPARED_BYTES}-byte prepared-output limit"
        )));
    }
    Ok(())
}

fn validate_nonoverlapping_operations(
    operations: &[ValidatedPatchOp<'_>],
    patch_file: &Path,
) -> Result<(), LpmError> {
    let mut claimed = HashSet::with_capacity(operations.len().saturating_mul(2));
    for operation in operations {
        let paths: &[&Path] = match operation {
            ValidatedPatchOp::Modify { rel_path, .. }
            | ValidatedPatchOp::Add { rel_path, .. }
            | ValidatedPatchOp::Delete { rel_path, .. } => &[rel_path.as_path()],
            ValidatedPatchOp::Rename { from, to }
            | ValidatedPatchOp::RenameWithEdit { from, to, .. } => &[from.as_path(), to.as_path()],
        };
        for path in paths {
            if !claimed.insert(*path) {
                return Err(LpmError::Patch(format!(
                    "patch file {patch_file:?} contains multiple operations for {}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

fn validate_chunk_header_paths(chunk: &str, patch_file: &Path) -> Result<(), LpmError> {
    for line in chunk.lines() {
        if line.starts_with("@@") {
            break;
        }
        let raw = if let Some(rest) = line
            .strip_prefix("--- ")
            .or_else(|| line.strip_prefix("+++ "))
        {
            header_file_name(rest, patch_file)?
        } else if let Some(rest) = line
            .strip_prefix("rename from ")
            .or_else(|| line.strip_prefix("rename to "))
        {
            std::borrow::Cow::Borrowed(rest)
        } else {
            continue;
        };
        if raw == "/dev/null" {
            continue;
        }
        let raw = raw
            .strip_prefix("a/")
            .or_else(|| raw.strip_prefix("b/"))
            .unwrap_or(&raw);
        validate_apply_path(raw, patch_file)?;
    }
    Ok(())
}

/// The path a `---` or `+++` header names, read as diffy reads it to apply
/// the patch: up to a tab, as `diff -u` puts the file's time after one, and
/// unquoted where git quotes it.
fn header_file_name<'a>(
    rest: &'a str,
    patch_file: &Path,
) -> Result<std::borrow::Cow<'a, str>, LpmError> {
    let name = rest.split_once('\t').map_or(rest, |(name, _)| name);
    let Some(quoted) = name
        .strip_prefix('"')
        .and_then(|name| name.strip_suffix('"'))
    else {
        return Ok(std::borrow::Cow::Borrowed(name));
    };
    let mut unquoted = String::with_capacity(quoted.len());
    let mut chars = quoted.chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            unquoted.push(character);
            continue;
        }
        unquoted.push(match chars.next() {
            Some('n') => '\n',
            Some('t') => '\t',
            Some('0') => '\0',
            Some('r') => '\r',
            Some('"') => '"',
            Some('\\') => '\\',
            _ => return Err(illegal_patch_path(patch_file, name)),
        });
    }
    Ok(std::borrow::Cow::Owned(unquoted))
}

fn read_baseline_bytes(
    baseline: &crate::patch_fs::SafeRoot,
    relative: &Path,
    name: &str,
    version: &str,
) -> Result<Vec<u8>, LpmError> {
    ensure_baseline_file_exists(baseline, relative, name, version, "references")?;
    baseline
        .read_regular_file(relative, PATCH_MAX_CHANGED_FILE_BYTES)
        .map_err(|error| {
            LpmError::Patch(format!(
                "patch baseline {} for {name}@{version} is unreadable: {}",
                relative.display(),
                crate::patch_fs::error_detail(&error)
            ))
        })
}

fn ensure_baseline_file_exists(
    baseline: &crate::patch_fs::SafeRoot,
    relative: &Path,
    name: &str,
    version: &str,
    verb: &str,
) -> Result<(), LpmError> {
    if baseline.regular_file_exists(relative)? {
        return Ok(());
    }
    Err(LpmError::Patch(format!(
        "patch {verb} {} but the store baseline has no such file; the patch may be stale (regenerate with `lpm patch {name}@{version}`)",
        relative.display()
    )))
}

fn ensure_rename_target_absent(
    baseline: &crate::patch_fs::SafeRoot,
    relative: &Path,
    name: &str,
    version: &str,
) -> Result<(), LpmError> {
    if !baseline.regular_file_exists(relative)? {
        return Ok(());
    }
    Err(LpmError::Patch(format!(
        "patch renames a file to {}, but the store baseline for {name}@{version} already contains that path",
        relative.display()
    )))
}

fn preflight_destinations(
    roots: &[crate::patch_fs::SafeRoot],
    operations: &[PreparedPatchOp],
) -> Result<(), LpmError> {
    for root in roots {
        for operation in operations {
            match operation {
                PreparedPatchOp::Modify { rel_path, .. }
                | PreparedPatchOp::Add { rel_path, .. }
                | PreparedPatchOp::Delete { rel_path } => {
                    let _ = root.regular_file_exists(rel_path)?;
                }
                PreparedPatchOp::Rename { from, to, .. } => {
                    let _ = root.regular_file_exists(from)?;
                    let _ = root.regular_file_exists(to)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── parse_patch_key contracts ────────────────────────────────────

    #[test]
    fn parse_key_unscoped_exact() {
        assert_eq!(
            parse_patch_key("lodash@4.17.21").unwrap(),
            ("lodash".to_string(), "4.17.21".to_string())
        );
    }

    #[test]
    fn parse_key_scoped_exact() {
        assert_eq!(
            parse_patch_key("@types/node@20.10.0").unwrap(),
            ("@types/node".to_string(), "20.10.0".to_string())
        );
    }

    #[test]
    fn parse_key_prerelease_exact() {
        assert_eq!(
            parse_patch_key("foo@1.0.0-rc.1").unwrap(),
            ("foo".to_string(), "1.0.0-rc.1".to_string())
        );
    }

    #[test]
    fn parse_key_missing_at_separator() {
        let err = parse_patch_key("lodash").unwrap_err();
        assert!(
            matches!(&err, LpmError::Patch(message) if message.contains("missing version separator")),
            "{err:?}"
        );
    }

    #[test]
    fn parse_key_empty_version() {
        let err = parse_patch_key("lodash@").unwrap_err();
        assert!(format!("{err}").contains("empty"));
    }

    #[test]
    fn parse_key_only_scope() {
        let err = parse_patch_key("@only-scope").unwrap_err();
        // No `@<version>` after scope name; rfind finds `@` at index 0.
        assert!(
            format!("{err}").contains("missing version segment")
                || format!("{err}").contains("empty")
        );
    }

    /// **Slice A contract.** `parse_patch_key` is the PERSISTED-key
    /// parser — it accepts only exact pins. Range syntax in a
    /// persisted key means the manifest was hand-edited (or produced
    /// by an out-of-band tool); the author-time `lpm patch` flow
    /// resolves ranges to exact pins before writing.
    ///
    /// The error wording deliberately points users at `lpm patch
    /// <name>@<exact>` rather than the legacy "range support isn't
    /// available yet" — because ranges ARE supported now, just as CLI
    /// input, not as persisted keys.
    #[test]
    fn parse_key_rejects_caret_range() {
        let err = parse_patch_key("lodash@^4.17.0").unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("not an exact pin"),
            "error must point user at exact-pin requirement; got: {msg}"
        );
        assert!(
            msg.contains("lpm patch lodash@"),
            "error must hint at the author-time fix; got: {msg}"
        );
    }

    #[test]
    fn parse_key_rejects_x_wildcard() {
        let err = parse_patch_key("lodash@4.x").unwrap_err();
        assert!(format!("{err}").contains("not an exact pin"));
    }

    #[test]
    fn parse_key_rejects_tilde_range() {
        assert!(parse_patch_key("lodash@~4.17.0").is_err());
    }

    #[test]
    fn parse_key_rejects_star() {
        assert!(parse_patch_key("lodash@*").is_err());
    }

    #[test]
    fn parse_key_rejects_or_range() {
        assert!(parse_patch_key("lodash@1.0.0 || 2.0.0").is_err());
    }

    #[test]
    fn parse_key_rejects_latest_magic_string() {
        assert!(parse_patch_key("lodash@latest").is_err());
    }

    #[test]
    fn parse_key_rejects_noncanonical_exact_version() {
        let error = parse_patch_key("lodash@v4.17.21").unwrap_err();
        assert!(format!("{error}").contains("canonical"));
    }

    #[test]
    fn a_persisted_key_with_an_unsafe_package_name_is_a_patch_error_naming_the_key() {
        let error = parse_patch_key("../escape@1.0.0").unwrap_err();
        assert!(
            matches!(&error, LpmError::Patch(message)
            if message.starts_with(
                "`lpm.patchedDependencies` key \"../escape@1.0.0\" has an invalid package name \"../escape\": "
            )),
            "{error:?}"
        );
    }

    // ── parse_patch_selector contracts (Slice A — CLI input) ─────────

    #[test]
    fn parse_selector_bare_name() {
        assert_eq!(
            parse_patch_selector("lodash").unwrap(),
            PatchSelector::BareName("lodash".to_string())
        );
    }

    #[test]
    fn parse_selector_bare_scoped_name() {
        assert_eq!(
            parse_patch_selector("@types/node").unwrap(),
            PatchSelector::BareName("@types/node".to_string())
        );
    }

    #[test]
    fn parse_selector_exact() {
        assert_eq!(
            parse_patch_selector("lodash@4.17.21").unwrap(),
            PatchSelector::Exact {
                name: "lodash".to_string(),
                version: "4.17.21".to_string(),
            }
        );
    }

    #[test]
    fn parse_selector_scoped_exact() {
        assert_eq!(
            parse_patch_selector("@types/node@20.10.0").unwrap(),
            PatchSelector::Exact {
                name: "@types/node".to_string(),
                version: "20.10.0".to_string(),
            }
        );
    }

    #[test]
    fn parse_selector_prerelease_exact() {
        assert_eq!(
            parse_patch_selector("foo@1.0.0-rc.1").unwrap(),
            PatchSelector::Exact {
                name: "foo".to_string(),
                version: "1.0.0-rc.1".to_string(),
            }
        );
    }

    #[test]
    fn parse_selector_caret_range() {
        assert_eq!(
            parse_patch_selector("lodash@^4.0.0").unwrap(),
            PatchSelector::Range {
                name: "lodash".to_string(),
                range: "^4.0.0".to_string(),
            }
        );
    }

    #[test]
    fn parse_selector_tilde_range() {
        assert_eq!(
            parse_patch_selector("lodash@~4.17.0").unwrap(),
            PatchSelector::Range {
                name: "lodash".to_string(),
                range: "~4.17.0".to_string(),
            }
        );
    }

    #[test]
    fn parse_selector_x_wildcard() {
        match parse_patch_selector("lodash@4.x").unwrap() {
            PatchSelector::Range { name, range } => {
                assert_eq!(name, "lodash");
                assert_eq!(range, "4.x");
            }
            other => panic!("expected Range for `4.x`, got {other:?}"),
        }
    }

    #[test]
    fn parse_selector_or_range() {
        match parse_patch_selector("lodash@1.0.0 || 2.0.0").unwrap() {
            PatchSelector::Range { range, .. } => assert!(range.contains("||")),
            other => panic!("expected Range for disjunction, got {other:?}"),
        }
    }

    #[test]
    fn parse_selector_hyphen_range() {
        match parse_patch_selector("lodash@1.0.0 - 2.0.0").unwrap() {
            PatchSelector::Range { .. } => {}
            other => panic!("expected Range for hyphen, got {other:?}"),
        }
    }

    #[test]
    fn parse_selector_greater_than_range() {
        match parse_patch_selector("lodash@>=4.17.0").unwrap() {
            PatchSelector::Range { .. } => {}
            other => panic!("expected Range, got {other:?}"),
        }
    }

    /// `latest`, `next`, `beta` etc. are dist-tags; the selector path
    /// never consults the registry. Reject with a clear message
    /// pointing users at a version / range instead.
    #[test]
    fn parse_selector_rejects_latest() {
        let err = parse_patch_selector("lodash@latest").unwrap_err();
        let msg = err;
        assert!(msg.contains("dist-tag"), "got: {msg}");
        assert!(msg.contains("latest"), "got: {msg}");
    }

    #[test]
    fn parse_selector_rejects_next() {
        let err = parse_patch_selector("react@next").unwrap_err();
        assert!(err.contains("dist-tag"));
    }

    #[test]
    fn parse_selector_rejects_beta_dist_tag() {
        let err = parse_patch_selector("vue@beta").unwrap_err();
        assert!(err.contains("dist-tag"));
    }

    #[test]
    fn parse_selector_rejects_empty() {
        let err = parse_patch_selector("").unwrap_err();
        assert!(err.contains("empty"));
    }

    #[test]
    fn parse_selector_rejects_empty_version_segment() {
        let err = parse_patch_selector("lodash@").unwrap_err();
        let msg = err;
        assert!(msg.contains("empty"), "got: {msg}");
    }

    #[test]
    fn parse_selector_rejects_malformed_scoped_name() {
        // `@malformed` with no `/` is not a valid scoped name.
        let err = parse_patch_selector("@malformed").unwrap_err();
        assert!(err.contains("malformed scoped name"));
    }

    #[test]
    fn parse_selector_rejects_unsafe_package_name() {
        let error = parse_patch_selector("../escape@1.0.0").unwrap_err();
        assert!(
            error.starts_with("invalid package name \"../escape\": "),
            "{error}"
        );
    }

    // ── resolve_patch_selector contracts (Slice A — pure resolver) ───

    /// Build a synthetic `LockedPackage` for resolver tests. `source`
    /// is the source URL — defaults to a registry source.
    fn lockfile_with(packages: &[(&str, &str, &str)]) -> Lockfile {
        let mut lf = Lockfile::new_with_resolver("test");
        for (name, version, source) in packages {
            lf.add_package(LockedPackage {
                instance_id: None,
                dependency_targets: std::collections::BTreeMap::new(),
                peer_targets: std::collections::BTreeMap::new(),
                name: name.to_string(),
                version: version.to_string(),
                source: Some(source.to_string()),
                ..Default::default()
            });
        }
        lf
    }

    const NPM: &str = "registry+https://registry.npmjs.org";
    const LPM: &str = "registry+https://lpm.dev";

    #[test]
    fn resolve_selector_unique_match() {
        let lf = lockfile_with(&[("lodash", "4.17.21", NPM)]);
        let sel = PatchSelector::BareName("lodash".to_string());
        let (name, version) = resolve_patch_selector(&lf, &sel).unwrap();
        assert_eq!(name, "lodash");
        assert_eq!(version, "4.17.21");
    }

    #[test]
    fn resolve_selector_range_filters_to_unique() {
        let lf = lockfile_with(&[
            ("lodash", "3.10.0", NPM),
            ("lodash", "4.17.21", NPM),
            ("lodash", "5.0.0", NPM),
        ]);
        let sel = PatchSelector::Range {
            name: "lodash".to_string(),
            range: "^4.0.0".to_string(),
        };
        let (name, version) = resolve_patch_selector(&lf, &sel).unwrap();
        assert_eq!(name, "lodash");
        assert_eq!(version, "4.17.21");
    }

    /// Multiple lockfile entries with the SAME `PackageKey` triple
    /// (single physical package referenced from multiple dep edges)
    /// resolve silently to that shared version.
    #[test]
    fn resolve_selector_multi_same_packagekey_silent() {
        // Two entries with the same name/version/source — represents
        // the legitimate "hoisted root + transitive duplicate" case.
        let lf = lockfile_with(&[("lodash", "4.17.21", NPM), ("lodash", "4.17.21", NPM)]);
        let sel = PatchSelector::BareName("lodash".to_string());
        let (name, version) = resolve_patch_selector(&lf, &sel).unwrap();
        assert_eq!(name, "lodash");
        assert_eq!(version, "4.17.21");
    }

    /// Multiple DISTINCT versions → list-and-exit with a precise-version
    /// hint.
    #[test]
    fn resolve_selector_multi_distinct_versions_errors_with_list() {
        let lf = lockfile_with(&[("lodash", "3.10.0", NPM), ("lodash", "4.17.21", NPM)]);
        let sel = PatchSelector::BareName("lodash".to_string());
        let err = resolve_patch_selector(&lf, &sel).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("multiple packages"), "got: {msg}");
        assert!(msg.contains("lodash@3.10.0"), "got: {msg}");
        assert!(msg.contains("lodash@4.17.21"), "got: {msg}");
        assert!(msg.contains("specify a precise version"), "got: {msg}");
    }

    /// **Cross-source collision** — same `(name, version)` under two
    /// distinct `source_id`s. The persisted-key shape can't distinguish them,
    /// so the selector refuses rather than silently picking one.
    ///
    /// Mirrors the regression coverage at
    /// `lpm-lockfile/src/lib.rs::find_package_by_key_disambiguates_cross_source_collisions`.
    #[test]
    fn resolve_selector_cross_source_collision_errors() {
        let lf = lockfile_with(&[("react", "19.0.0", NPM), ("react", "19.0.0", LPM)]);
        let sel = PatchSelector::Exact {
            name: "react".to_string(),
            version: "19.0.0".to_string(),
        };
        let err = resolve_patch_selector(&lf, &sel).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("multiple sources"),
            "error must surface the cross-source collision; got: {msg}"
        );
        assert!(
            msg.contains(NPM),
            "error must list each source URL; got: {msg}"
        );
        assert!(
            msg.contains(LPM),
            "error must list each source URL; got: {msg}"
        );
        assert!(
            msg.contains("cannot distinguish sources"),
            "error must explain why the resolver refuses; got: {msg}"
        );
    }

    #[test]
    fn resolve_selector_zero_matches_clear_error() {
        let lf = lockfile_with(&[("other-pkg", "1.0.0", NPM)]);
        let sel = PatchSelector::BareName("missing-pkg".to_string());
        let err = resolve_patch_selector(&lf, &sel).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("missing-pkg"), "got: {msg}");
        assert!(msg.contains("lpm install"), "got: {msg}");
    }

    #[test]
    fn resolve_selector_range_zero_matches_clear_error() {
        let lf = lockfile_with(&[("lodash", "3.10.0", NPM)]);
        let sel = PatchSelector::Range {
            name: "lodash".to_string(),
            range: "^5.0.0".to_string(),
        };
        let err = resolve_patch_selector(&lf, &sel).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("matches"), "got: {msg}");
        assert!(msg.contains("^5.0.0"), "got: {msg}");
    }

    #[test]
    fn parse_selector_normalizes_v_prefixed_exact_version() {
        assert_eq!(
            parse_patch_selector("lodash@v4.17.21").unwrap(),
            PatchSelector::Exact {
                name: "lodash".to_string(),
                version: "4.17.21".to_string(),
            }
        );
    }

    // ── copy_store_to_staging contracts ──────────────────────────────

    #[test]
    fn copy_store_excludes_internal_sentinels() {
        let store = tempfile::tempdir().unwrap();
        let src = store.path().join("lodash@4.17.21");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("package.json"), r#"{"name":"lodash"}"#).unwrap();
        std::fs::write(src.join("lodash.js"), "module.exports = {}").unwrap();
        // Plant the sentinels
        std::fs::write(src.join(".integrity"), "sha512-baseline").unwrap();
        std::fs::write(src.join(".lpm-security.json"), "{}").unwrap();
        std::fs::write(src.join(".lpm-object-integrity"), "sha512-object").unwrap();
        std::fs::write(src.join(".lpm-tree-snapshot.json"), "{}").unwrap();

        let dest_root = tempfile::tempdir().unwrap();
        let dest = dest_root.path().join("lodash");
        copy_store_to_staging(&src, &dest).unwrap();

        // The package files came over
        assert!(dest.join("package.json").exists());
        assert!(dest.join("lodash.js").exists());
        // Sentinels did NOT
        assert!(
            !dest.join(".integrity").exists(),
            ".integrity must be filtered from staging"
        );
        assert!(
            !dest.join(".lpm-security.json").exists(),
            ".lpm-security.json must be filtered from staging"
        );
        assert!(
            !dest.join(".lpm-object-integrity").exists(),
            ".lpm-object-integrity must be filtered from staging"
        );
        assert!(
            !dest.join(".lpm-tree-snapshot.json").exists(),
            ".lpm-tree-snapshot.json must be filtered from staging"
        );
    }

    #[test]
    fn copy_store_writes_separate_inodes_safe_to_edit() {
        // Editing the staging copy must NEVER mutate the source.
        let store = tempfile::tempdir().unwrap();
        let src = store.path().join("foo");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.js"), "ORIGINAL").unwrap();

        let dest_root = tempfile::tempdir().unwrap();
        let dest = dest_root.path().join("foo");
        copy_store_to_staging(&src, &dest).unwrap();

        // Modify the staging copy
        std::fs::write(dest.join("a.js"), "EDITED").unwrap();

        // Source must be unchanged
        assert_eq!(
            std::fs::read_to_string(src.join("a.js")).unwrap(),
            "ORIGINAL",
            "editing staging mutated the store source — F-V2 trap"
        );
    }

    #[test]
    fn copy_store_handles_nested_dirs() {
        let store = tempfile::tempdir().unwrap();
        let src = store.path().join("foo");
        std::fs::create_dir_all(src.join("lib/inner")).unwrap();
        std::fs::write(src.join("lib/inner/x.js"), "x").unwrap();
        let dest_root = tempfile::tempdir().unwrap();
        let dest = dest_root.path().join("foo");
        copy_store_to_staging(&src, &dest).unwrap();
        assert_eq!(
            std::fs::read_to_string(dest.join("lib/inner/x.js")).unwrap(),
            "x"
        );
    }

    #[test]
    fn copy_rejects_source_file_larger_than_patch_limit() {
        let source = tempfile::tempdir().unwrap();
        let oversized = source.path().join("oversized.bin");
        let file = std::fs::File::create(&oversized).unwrap();
        file.set_len(PATCH_MAX_TREE_FILE_BYTES + 1).unwrap();
        let destination_parent = tempfile::tempdir().unwrap();
        let destination = destination_parent.path().join("staging");

        let error = copy_store_to_staging(source.path(), &destination).unwrap_err();

        assert!(format!("{error}").contains("exceeds"));
    }

    // ── generate_patch contracts ─────────────────────────────────────

    fn write(path: &Path, content: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
    }

    fn test_diff_tree_limits() -> DiffTreeLimits {
        DiffTreeLimits {
            source_file_bytes: 10,
            tree_bytes: 20,
            files: 2,
            depth: 1,
        }
    }

    #[test]
    fn diff_tree_walk_rejects_file_larger_than_limit() {
        let tree = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(tree.path().join("large.js")).unwrap();
        file.set_len(11).unwrap();

        let error =
            walk_files_for_diff_with_limits(tree.path(), test_diff_tree_limits()).unwrap_err();

        assert!(format!("{error}").contains("source file"));
    }

    #[test]
    fn diff_tree_walk_rejects_aggregate_bytes_larger_than_limit() {
        let tree = tempfile::tempdir().unwrap();
        std::fs::write(tree.path().join("a.js"), [0; 6]).unwrap();
        std::fs::write(tree.path().join("b.js"), [0; 6]).unwrap();
        let limits = DiffTreeLimits {
            tree_bytes: 10,
            ..test_diff_tree_limits()
        };

        let error = walk_files_for_diff_with_limits(tree.path(), limits).unwrap_err();

        assert!(format!("{error}").contains("aggregate"));
    }

    #[test]
    fn diff_tree_walk_rejects_more_files_than_limit() {
        let tree = tempfile::tempdir().unwrap();
        for name in ["a.js", "b.js", "c.js"] {
            std::fs::write(tree.path().join(name), []).unwrap();
        }

        let error =
            walk_files_for_diff_with_limits(tree.path(), test_diff_tree_limits()).unwrap_err();

        assert!(format!("{error}").contains("file limit"));
    }

    #[test]
    fn diff_tree_walk_rejects_directory_deeper_than_limit() {
        let tree = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tree.path().join("one/two")).unwrap();
        std::fs::write(tree.path().join("one/two/file.js"), []).unwrap();

        let error =
            walk_files_for_diff_with_limits(tree.path(), test_diff_tree_limits()).unwrap_err();

        assert!(format!("{error}").contains("maximum depth"));
    }

    #[test]
    fn generate_patch_returns_empty_when_no_changes() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(&a.path().join("x.js"), "same\n");
        write(&b.path().join("x.js"), "same\n");
        let result = generate_patch(a.path(), b.path()).unwrap();
        assert!(result.diff.is_empty());
        assert_eq!(result.files_changed, 0);
    }

    #[test]
    fn generate_patch_modify_produces_unified_diff() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(&a.path().join("x.js"), "line1\nline2\nline3\n");
        write(&b.path().join("x.js"), "line1\nlineTWO\nline3\n");
        let result = generate_patch(a.path(), b.path()).unwrap();
        assert!(!result.diff.is_empty());
        assert_eq!(result.files_changed, 1);
        assert!(result.diff.contains("--- a/x.js"));
        assert!(result.diff.contains("+++ b/x.js"));
        assert!(result.diff.contains("-line2"));
        assert!(result.diff.contains("+lineTWO"));
        assert_eq!(result.insertions, 1);
        assert_eq!(result.deletions, 1);
    }

    #[test]
    fn generate_patch_addition_uses_dev_null_header() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(&b.path().join("new.js"), "brand new\n");
        let result = generate_patch(a.path(), b.path()).unwrap();
        assert_eq!(result.files_changed, 1);
        assert!(result.diff.contains("--- /dev/null"));
        assert!(result.diff.contains("+++ b/new.js"));
        assert!(result.diff.contains("+brand new"));
    }

    #[test]
    fn generate_patch_deletion_uses_dev_null_header() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(&a.path().join("doomed.js"), "rip\n");
        let result = generate_patch(a.path(), b.path()).unwrap();
        assert_eq!(result.files_changed, 1);
        assert!(result.diff.contains("--- a/doomed.js"));
        assert!(result.diff.contains("+++ /dev/null"));
        assert!(result.diff.contains("-rip"));
    }

    #[test]
    fn generate_patch_excludes_store_internal_files() {
        // Even if `.integrity` differs between the trees, it's filtered.
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(&a.path().join(".integrity"), "sha512-A");
        write(&b.path().join(".integrity"), "sha512-B");
        write(&a.path().join("real.js"), "x");
        write(&b.path().join("real.js"), "x");
        let result = generate_patch(a.path(), b.path()).unwrap();
        assert!(
            result.diff.is_empty(),
            ".integrity drift must NOT appear in the diff"
        );
        assert_eq!(result.files_changed, 0);
    }

    #[test]
    fn generate_patch_records_binary_files_separately() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        // NUL byte makes it binary
        std::fs::write(a.path().join("logo.bin"), b"hello\x00world").unwrap();
        std::fs::write(b.path().join("logo.bin"), b"hello\x00WORLD").unwrap();
        let result = generate_patch(a.path(), b.path()).unwrap();
        assert!(result.diff.is_empty());
        assert_eq!(result.binary_files_differ, vec!["logo.bin".to_string()]);
    }

    #[test]
    fn generate_patch_handles_nested_paths() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        write(&a.path().join("lib/util/inner.js"), "old\n");
        write(&b.path().join("lib/util/inner.js"), "new\n");
        let result = generate_patch(a.path(), b.path()).unwrap();
        assert_eq!(result.files_changed, 1);
        assert!(result.diff.contains("--- a/lib/util/inner.js"));
    }

    // ── split_multi_file_patch contracts ─────────────────────────────

    #[test]
    fn split_single_file_patch_returns_one_chunk() {
        let text = "--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+new\n";
        let chunks = split_multi_file_patch(text);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0], text);
    }

    #[test]
    fn split_two_file_patch_returns_two_chunks() {
        let text = "--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+new\n--- a/y.js\n+++ b/y.js\n@@ -1 +1 @@\n-foo\n+bar\n";
        let chunks = split_multi_file_patch(text);
        assert_eq!(chunks.len(), 2);
        assert!(chunks[0].starts_with("--- a/x.js"));
        assert!(chunks[1].starts_with("--- a/y.js"));
        // Each chunk parses as a complete diffy::Patch
        assert!(Patch::from_str(chunks[0]).is_ok());
        assert!(Patch::from_str(chunks[1]).is_ok());
    }

    #[test]
    fn split_rejects_more_file_sections_than_limit() {
        let text = concat!(
            "--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+new\n",
            "--- a/y.js\n+++ b/y.js\n@@ -1 +1 @@\n-old\n+new\n",
            "--- a/z.js\n+++ b/z.js\n@@ -1 +1 @@\n-old\n+new\n",
        );

        assert!(split_multi_file_patch_with_limit(text, Some(2)).is_err());
    }

    #[test]
    fn split_no_dashes_returns_empty() {
        let text = "this is not a patch";
        assert!(split_multi_file_patch(text).is_empty());
    }

    #[test]
    fn split_handles_dash_dash_in_hunk_body() {
        // A line whose CONTENT contains "---" but doesn't START with
        // it must not be treated as a header. Hunk content lines start
        // with ` `, `+`, `-`, or `\`.
        let text = "--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+new --- not a header\n";
        let chunks = split_multi_file_patch(text);
        assert_eq!(chunks.len(), 1);
    }

    #[test]
    fn split_keeps_deleted_content_starting_with_two_dashes_inside_hunk() {
        let text = "--- a/x.js\n+++ b/x.js\n@@ -1 +0,0 @@\n--- marker\n";
        let chunks = split_multi_file_patch(text);
        assert_eq!(chunks, vec![text]);
        assert!(Patch::from_str(chunks[0]).is_ok());
    }

    /// Git rename-only chunks have no `---`/`+++` lines — only
    /// `diff --git`, `similarity index`, `rename from`, `rename to`.
    /// Pre-Slice-B these collapsed into the previous chunk because the
    /// splitter only recognized `^--- ` as a boundary.
    #[test]
    fn split_multi_file_patch_recognizes_diff_git_boundary_for_rename_only() {
        let text = "diff --git a/old.js b/new.js\n\
                    similarity index 100%\n\
                    rename from old.js\n\
                    rename to new.js\n";
        let chunks = split_multi_file_patch(text);
        assert_eq!(chunks.len(), 1, "rename-only chunk must produce one slice");
        assert!(chunks[0].starts_with("diff --git "));
        assert!(chunks[0].contains("rename from old.js"));
        assert!(chunks[0].contains("rename to new.js"));
    }

    /// A multi-file git patch with one rename-only file followed by a
    /// rename+edit file must produce two distinct slices.
    #[test]
    fn split_multi_file_patch_handles_mixed_rename_and_rename_edit_chunks() {
        let text = "diff --git a/a.js b/aa.js\n\
                    similarity index 100%\n\
                    rename from a.js\n\
                    rename to aa.js\n\
                    diff --git a/b.js b/bb.js\n\
                    similarity index 80%\n\
                    rename from b.js\n\
                    rename to bb.js\n\
                    --- a/b.js\n\
                    +++ b/bb.js\n\
                    @@ -1 +1 @@\n\
                    -old\n\
                    +new\n";
        let chunks = split_multi_file_patch(text);
        assert_eq!(chunks.len(), 2);
        assert!(chunks[0].contains("rename to aa.js"));
        assert!(chunks[0].contains("rename from a.js"));
        assert!(
            !chunks[0].contains("aa.js\n@@"),
            "chunk 0 must not bleed into chunk 1"
        );
        assert!(chunks[1].contains("rename to bb.js"));
        assert!(chunks[1].contains("@@ -1 +1 @@"));
    }

    /// `--- a/X` immediately following a `diff --git` line is the file's
    /// own old-side header, NOT a new file boundary. Without this rule,
    /// every git-style patch would over-slice into duplicate chunks.
    #[test]
    fn split_multi_file_patch_keeps_dash_after_diff_git_in_same_chunk() {
        let text = "diff --git a/x.js b/x.js\n\
                    --- a/x.js\n\
                    +++ b/x.js\n\
                    @@ -1 +1 @@\n\
                    -old\n\
                    +new\n";
        let chunks = split_multi_file_patch(text);
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].starts_with("diff --git "));
        assert!(chunks[0].contains("--- a/x.js"));
    }

    /// Mixed-format patch regression: a git rename-only section
    /// followed by a plain `---`/`+++` chunk
    /// for a DIFFERENT file must produce two chunks. Pre-fix the
    /// state-machine kept `in_git_header` true after the rename-only
    /// section (no `@@` to clear it), so the plain `--- a/x.js` got
    /// suppressed as the rename-only section's "own" header and the
    /// two sections collapsed into one chunk.
    ///
    /// The fix: track `rename from` and compare against the `---`
    /// path. Path mismatch → emit boundary.
    #[test]
    fn split_multi_file_patch_mixed_rename_only_then_plain() {
        let text = concat!(
            "diff --git a/old.js b/new.js\n",
            "similarity index 100%\n",
            "rename from old.js\n",
            "rename to new.js\n",
            "--- a/x.js\n",
            "+++ b/x.js\n",
            "@@ -1 +1 @@\n",
            "-old\n",
            "+new\n",
        );
        let chunks = split_multi_file_patch(text);
        assert_eq!(
            chunks.len(),
            2,
            "rename-only section + plain chunk for a different file must produce 2 chunks; \
             got chunks:\n{:?}",
            chunks
        );
        assert!(chunks[0].starts_with("diff --git "));
        assert!(chunks[0].contains("rename from old.js"));
        assert!(chunks[0].contains("rename to new.js"));
        assert!(
            !chunks[0].contains("--- a/x.js"),
            "first chunk must not bleed the plain section's old-side header"
        );
        assert!(chunks[1].starts_with("--- a/x.js"));
        assert!(chunks[1].contains("@@ -1 +1 @@"));
    }

    /// Companion to the mixed-format test: a rename+edit chunk where
    /// the `---` path DOES match `rename from` must stay as one chunk
    /// (not be over-sliced by the new path-mismatch rule).
    #[test]
    fn split_multi_file_patch_rename_with_edit_path_matches_stays_one_chunk() {
        let text = concat!(
            "diff --git a/old.js b/new.js\n",
            "similarity index 60%\n",
            "rename from old.js\n",
            "rename to new.js\n",
            "--- a/old.js\n",
            "+++ b/new.js\n",
            "@@ -1 +1 @@\n",
            "-old content\n",
            "+new content\n",
        );
        let chunks = split_multi_file_patch(text);
        assert_eq!(chunks.len(), 1, "rename+edit must remain a single chunk");
        assert!(chunks[0].contains("rename from old.js"));
        assert!(chunks[0].contains("--- a/old.js"));
        assert!(chunks[0].contains("@@ -1 +1 @@"));
    }

    // ── classify_patch_op contracts ──────────────────────────────────

    #[test]
    fn classify_modify() {
        let op = classify_patch_op("--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+new\n").unwrap();
        match op {
            PatchOp::Modify { rel_path, .. } => assert_eq!(rel_path, "x.js"),
            other => panic!("expected Modify, got {other:?}"),
        }
    }

    #[test]
    fn classify_add() {
        let op =
            classify_patch_op("--- /dev/null\n+++ b/new.js\n@@ -0,0 +1 @@\n+brand new\n").unwrap();
        match op {
            PatchOp::Add { rel_path, .. } => assert_eq!(rel_path, "new.js"),
            other => panic!("expected Add, got {other:?}"),
        }
    }

    #[test]
    fn classify_delete() {
        let op =
            classify_patch_op("--- a/doomed.js\n+++ /dev/null\n@@ -1 +0,0 @@\n-rip\n").unwrap();
        match op {
            PatchOp::Delete { rel_path, .. } => assert_eq!(rel_path, "doomed.js"),
            other => panic!("expected Delete, got {other:?}"),
        }
    }

    /// Filename mismatch without `rename from`/`rename to` headers is
    /// a malformed patch (git would have emitted rename headers for a
    /// real rename). The classifier rejects it with a clear pointer at
    /// a git-aware regenerate path.
    #[test]
    fn classify_filename_mismatch_without_rename_headers_is_rejected() {
        let err =
            classify_patch_op("--- a/old.js\n+++ b/new.js\n@@ -1 +1 @@\n-x\n+x\n").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("filename mismatch"), "got: {msg}");
        assert!(msg.contains("rename from"), "got: {msg}");
    }

    /// Rename-only chunk: both rename headers, no `@@` hunk. The
    /// classifier returns `PatchOp::Rename` without parsing hunks via
    /// `diffy::Patch::from_str` (which would fail on a header-less
    /// chunk).
    #[test]
    fn classify_rename_only() {
        let op = classify_patch_op(
            "diff --git a/old.js b/new.js\n\
             similarity index 100%\n\
             rename from old.js\n\
             rename to new.js\n",
        )
        .unwrap();
        match op {
            PatchOp::Rename { from, to } => {
                assert_eq!(from, "old.js");
                assert_eq!(to, "new.js");
            }
            other => panic!("expected Rename, got {other:?}"),
        }
    }

    /// Rename + edit chunk: both rename headers AND `@@` hunks. The
    /// classifier returns a single `PatchOp::RenameWithEdit` (not a
    /// `Rename + Modify` two-pass — see classifier docs for why).
    #[test]
    fn classify_rename_with_edit() {
        let chunk = concat!(
            "diff --git a/old.js b/new.js\n",
            "similarity index 60%\n",
            "rename from old.js\n",
            "rename to new.js\n",
            "--- a/old.js\n",
            "+++ b/new.js\n",
            "@@ -1 +1 @@\n",
            "-old\n",
            "+new\n",
        );
        let op = classify_patch_op(chunk).unwrap();
        match op {
            PatchOp::RenameWithEdit { from, to, .. } => {
                assert_eq!(from, "old.js");
                assert_eq!(to, "new.js");
            }
            other => panic!("expected RenameWithEdit, got {other:?}"),
        }
    }

    /// A `rename from`/`rename to` pair with identical paths is
    /// malformed — generators never emit it. Rejecting at classify
    /// time avoids the apply loop accidentally deleting the destination
    /// after writing it (since `nm_file_from == nm_file_to`).
    #[test]
    fn classify_rejects_identical_rename_from_to() {
        let err = classify_patch_op(
            "diff --git a/x.js b/x.js\n\
             similarity index 100%\n\
             rename from x.js\n\
             rename to x.js\n",
        )
        .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("identical"), "got: {msg}");
    }

    /// Partial rename headers (only one of `rename from`/`rename to`)
    /// is malformed. Generators emit both as a pair.
    #[test]
    fn classify_rejects_partial_rename_headers() {
        let err = classify_patch_op(
            "diff --git a/old.js b/new.js\n\
             similarity index 100%\n\
             rename from old.js\n",
        )
        .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("rename from") || msg.contains("rename to"),
            "got: {msg}"
        );
    }

    // ── verify_original_integrity contracts ──────────────────────────

    fn make_store_with_integrity(name: &str, version: &str, integrity: &str) -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        let store_dir = home
            .path()
            .join(".lpm")
            .join("store")
            .join("v1")
            .join(format!("{}@{}", name.replace(['/', '\\'], "+"), version));
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::write(store_dir.join("package.json"), r#"{"name":"x"}"#).unwrap();
        std::fs::write(store_dir.join(".integrity"), integrity).unwrap();
        home
    }

    fn fixture_store(home: &tempfile::TempDir) -> PackageStore {
        PackageStore::at(home.path().join(".lpm").join("store"))
    }

    #[test]
    fn verify_integrity_passes_on_match() {
        let home = make_store_with_integrity("lodash", "4.17.21", "sha512-aaa");
        let store = fixture_store(&home);
        assert!(verify_original_integrity(&store, "lodash", "4.17.21", "sha512-aaa").is_ok());
    }

    #[test]
    fn verify_integrity_fails_on_mismatch() {
        let home = make_store_with_integrity("lodash", "4.17.21", "sha512-aaa");
        let store = fixture_store(&home);
        let err =
            verify_original_integrity(&store, "lodash", "4.17.21", "sha512-DIFFERENT").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("drift"));
        assert!(msg.contains("sha512-aaa"));
        assert!(msg.contains("sha512-DIFFERENT"));
    }

    fn assert_integrity_passes_on_virtual_link_entry(store_version: &str, source_sri: &str) {
        use lpm_common::Timestamp;
        use lpm_store::v2::{LINK_META_SCHEMA_VERSION, LinkMeta};

        let home = tempfile::tempdir().unwrap();
        let virtual_store =
            lpm_store::v2::Store::at(home.path().join(".lpm").join("store").join(store_version));
        let link_dir = home
            .path()
            .join(".lpm")
            .join("store")
            .join(store_version)
            .join("links")
            .join("lodash@4.17.21+abcdef0123456789");
        let pkg_dir = link_dir.join("node_modules").join("lodash");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("package.json"), r#"{"name":"lodash"}"#).unwrap();
        let object_dir = virtual_store.paths().object_dir(source_sri).unwrap();
        std::fs::create_dir_all(&object_dir).unwrap();
        std::fs::write(object_dir.join("package.json"), r#"{"name":"lodash"}"#).unwrap();

        let now = Timestamp::now();
        let sidecar: LinkMeta = serde_json::from_value(serde_json::json!({
            "schema": LINK_META_SCHEMA_VERSION,
            "graph_key": "lodash@4.17.21+abcdef0123456789",
            "graph_key_digest_hex": "abcdef0123456789".repeat(4),
            "name": "lodash",
            "version": "4.17.21",
            "source_sri": source_sri,
            "object_path": "objects/sha512-zzz",
            "deps": [],
            "platform": { "os": "test", "cpu": "test", "libc": null },
            "created_at": now,
            "last_referenced_at": now,
        }))
        .unwrap();
        sidecar.write_to(&link_dir).unwrap();

        let store = fixture_store(&home);
        assert!(
            verify_original_integrity(&store, "lodash", "4.17.21", source_sri).is_ok(),
            "{store_version} sidecar baseline must satisfy the drift gate"
        );
        let err =
            verify_original_integrity(&store, "lodash", "4.17.21", "sha512-OTHER").unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("drift"),
            "error must mark this as drift: {msg}"
        );
        assert!(
            msg.contains(source_sri),
            "drift error must surface the {store_version} baseline SRI: {msg}"
        );
    }

    #[test]
    fn verify_integrity_passes_on_default_v2_link_entry() {
        let integrity = lpm_store::compute_sri_hash(b"v2 baseline");
        assert_integrity_passes_on_virtual_link_entry("v2", &integrity);
    }

    #[test]
    fn verify_integrity_passes_on_experimental_v3_link_entry() {
        let integrity = lpm_store::compute_sri_hash(b"v3 baseline");
        assert_integrity_passes_on_virtual_link_entry("v3", &integrity);
    }

    #[test]
    fn verify_integrity_fails_when_no_store_entry_resolvable() {
        // A v1 dir present but missing `.integrity` is treated as "no resolvable
        // baseline", the same outcome as all supported stores being empty,
        // because `find_installed_package_baseline` only returns Some when an
        // integrity is recoverable. The user-facing error
        // wording remains independent of the selected store version.
        let home = tempfile::tempdir().unwrap();
        let store_dir = home
            .path()
            .join(".lpm")
            .join("store")
            .join("v1")
            .join("lodash@4.17.21");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::write(store_dir.join("package.json"), r#"{"name":"lodash"}"#).unwrap();
        let store = fixture_store(&home);
        let err = verify_original_integrity(&store, "lodash", "4.17.21", "sha512-x").unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("no installed store entry"),
            "expected version-independent error wording; got: {msg}"
        );
        assert!(
            msg.contains("lpm install"),
            "error must point user at the fix; got: {msg}"
        );
    }

    // ── apply_patch contracts ────────────────────────────────────────

    /// Build a `MaterializedPackage` whose destination is a fresh
    /// directory containing the given files. Used to drive the apply
    /// loop without needing the linker.
    fn fake_materialized(
        name: &str,
        version: &str,
        files: &[(&str, &[u8])],
    ) -> (tempfile::TempDir, MaterializedPackage) {
        let dir = tempfile::tempdir().unwrap();
        for (rel, bytes) in files {
            let p = dir.path().join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&p, bytes).unwrap();
        }
        let m = MaterializedPackage {
            instance_id: None,
            name: name.to_string(),
            version: version.to_string(),
            analysis_source: None,
            destination: dir.path().to_path_buf(),
        };
        (dir, m)
    }

    /// Set up a fixture HOME with a store entry containing the given
    /// files plus a `.integrity` file. Returns (home, store, integrity).
    fn fake_store_entry(
        name: &str,
        version: &str,
        files: &[(&str, &[u8])],
    ) -> (tempfile::TempDir, PackageStore, String) {
        let home = tempfile::tempdir().unwrap();
        let safe = name.replace(['/', '\\'], "+");
        let store_dir = home
            .path()
            .join(".lpm")
            .join("store")
            .join("v1")
            .join(format!("{safe}@{version}"));
        std::fs::create_dir_all(&store_dir).unwrap();
        for (rel, bytes) in files {
            let p = store_dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&p, bytes).unwrap();
        }
        let integrity = "sha512-fixture-baseline".to_string();
        std::fs::write(store_dir.join(".integrity"), &integrity).unwrap();
        let store = fixture_store(&home);
        (home, store, integrity)
    }

    fn write_patch(content: &str) -> tempfile::NamedTempFile {
        use std::io::Write;
        let mut f = tempfile::Builder::new()
            .suffix(".patch")
            .tempfile()
            .unwrap();
        f.write_all(content.as_bytes()).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn apply_modify_writes_patched_content() {
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("x.js", b"line1\nline2\nline3\n")]);
        let (_dir, m) =
            fake_materialized("lodash", "4.17.21", &[("x.js", b"line1\nline2\nline3\n")]);
        let patch = write_patch(
            "--- a/x.js\n+++ b/x.js\n@@ -1,3 +1,3 @@\n line1\n-line2\n+lineTWO\n line3\n",
        );

        let result =
            apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        assert_eq!(result.files_modified, 1);
        assert_eq!(result.files_added, 0);
        assert_eq!(result.files_deleted, 0);
        let written = std::fs::read_to_string(m.destination.join("x.js")).unwrap();
        assert_eq!(written, "line1\nlineTWO\nline3\n");
    }

    #[test]
    fn apply_reads_header_paths_up_to_a_gnu_diff_timestamp() {
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("x.js", b"line1\nline2\nline3\n")]);
        let (_dir, m) =
            fake_materialized("lodash", "4.17.21", &[("x.js", b"line1\nline2\nline3\n")]);
        // `diff -u` puts each file's time after a tab.
        let patch = write_patch(
            "--- a/x.js\t2026-05-08 16:47:54\n+++ b/x.js\t2026-05-08 16:47:54\n\
             @@ -1,3 +1,3 @@\n line1\n-line2\n+lineTWO\n line3\n",
        );

        let result =
            apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        assert_eq!(result.files_modified, 1);
        let written = std::fs::read_to_string(m.destination.join("x.js")).unwrap();
        assert_eq!(written, "line1\nlineTWO\nline3\n");
    }

    #[test]
    fn apply_reads_quoted_header_paths_as_git_writes_them() {
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("x.js", b"line1\nline2\nline3\n")]);
        let (_dir, m) =
            fake_materialized("lodash", "4.17.21", &[("x.js", b"line1\nline2\nline3\n")]);
        let patch = write_patch(
            "--- \"a/x.js\"\n+++ \"b/x.js\"\n@@ -1,3 +1,3 @@\n line1\n-line2\n+lineTWO\n line3\n",
        );

        let result =
            apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        assert_eq!(result.files_modified, 1);
    }

    #[test]
    fn apply_rejects_illegal_header_paths_behind_a_timestamp_or_quotes() {
        let (_home, store, integrity) = fake_store_entry("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("x.js", b"a\n")]);
        for header in [
            "--- a/../escape.js\t2026-05-08 16:47:54\n+++ b/../escape.js\t2026-05-08 16:47:54\n",
            "--- \"a/x\\tb.js\"\n+++ \"b/x\\tb.js\"\n",
            "--- \"a/x\\q.js\"\n+++ \"b/x\\q.js\"\n",
        ] {
            let patch = write_patch(&format!("{header}@@ -1 +1 @@\n-a\n+b\n"));

            let err = apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21")
                .unwrap_err();
            assert!(
                format!("{err}").contains("illegal path"),
                "{header:?}: {err}"
            );
        }
    }

    #[test]
    fn apply_accepts_deleted_content_that_resembles_a_patch_header() {
        let (_home, store, integrity) = fake_store_entry(
            "pkg",
            "1.0.0",
            &[("x.js", b"-- ../ordinary-content\nkeep\n")],
        );
        let (_dir, materialized) = fake_materialized(
            "pkg",
            "1.0.0",
            &[("x.js", b"-- ../ordinary-content\nkeep\n")],
        );
        let patch =
            write_patch("--- a/x.js\n+++ b/x.js\n@@ -1,2 +1 @@\n--- ../ordinary-content\n keep\n");

        apply_patch(
            &[&materialized],
            patch.path(),
            &integrity,
            &store,
            "pkg",
            "1.0.0",
        )
        .unwrap();

        assert_eq!(
            std::fs::read_to_string(materialized.destination.join("x.js")).unwrap(),
            "keep\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn apply_modify_preserves_executable_mode() {
        use std::os::unix::fs::PermissionsExt;

        let (_home, store, integrity) =
            fake_store_entry("tool", "1.0.0", &[("bin/tool", b"#!/bin/sh\necho old\n")]);
        let (_dir, m) =
            fake_materialized("tool", "1.0.0", &[("bin/tool", b"#!/bin/sh\necho old\n")]);
        let destination = m.destination.join("bin/tool");
        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o755)).unwrap();
        let patch = write_patch(
            "--- a/bin/tool\n+++ b/bin/tool\n@@ -1,2 +1,2 @@\n #!/bin/sh\n-echo old\n+echo new\n",
        );

        apply_patch(&[&m], patch.path(), &integrity, &store, "tool", "1.0.0").unwrap();

        assert_eq!(
            std::fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[test]
    fn apply_is_idempotent() {
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("x.js", b"a\nb\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("x.js", b"a\nb\n")]);
        let patch = write_patch("--- a/x.js\n+++ b/x.js\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n");

        let r1 = apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        assert_eq!(r1.files_modified, 1);
        // Second apply finds the destination already matches; nothing
        // happens. Most importantly, it doesn't error.
        let r2 = apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        assert_eq!(r2.files_modified, 0);
        // Bytes unchanged after the second pass.
        let written = std::fs::read_to_string(m.destination.join("x.js")).unwrap();
        assert_eq!(written, "a\nB\n");
    }

    #[test]
    fn apply_handles_add_op() {
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("x.js", b"existing\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("x.js", b"existing\n")]);
        let patch = write_patch("--- /dev/null\n+++ b/new.js\n@@ -0,0 +1 @@\n+brand new\n");

        let result =
            apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        assert_eq!(result.files_added, 1);
        let written = std::fs::read_to_string(m.destination.join("new.js")).unwrap();
        assert_eq!(written, "brand new\n");
    }

    #[test]
    fn apply_handles_delete_op() {
        // Store baseline still has the file (drift gate passed); apply
        // unlinks the destination copy.
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("doomed.js", b"rip\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("doomed.js", b"rip\n")]);
        let patch = write_patch("--- a/doomed.js\n+++ /dev/null\n@@ -1 +0,0 @@\n-rip\n");

        let result =
            apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        assert_eq!(result.files_deleted, 1);
        assert!(
            !m.destination.join("doomed.js").exists(),
            "delete op must unlink the file"
        );
    }

    #[test]
    fn apply_delete_rejects_hunk_that_does_not_match_baseline() {
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("doomed.js", b"real baseline\n")]);
        let (_dir, materialized) =
            fake_materialized("lodash", "4.17.21", &[("doomed.js", b"real baseline\n")]);
        let patch =
            write_patch("--- a/doomed.js\n+++ /dev/null\n@@ -1 +0,0 @@\n-unrelated content\n");

        let error = apply_patch(
            &[&materialized],
            patch.path(),
            &integrity,
            &store,
            "lodash",
            "4.17.21",
        )
        .unwrap_err();

        assert!(format!("{error}").contains("hunk failed"));
        assert_eq!(
            std::fs::read_to_string(materialized.destination.join("doomed.js")).unwrap(),
            "real baseline\n"
        );
    }

    #[test]
    fn apply_rename_rejects_existing_baseline_destination() {
        let (_home, store, integrity) = fake_store_entry(
            "pkg",
            "1.0.0",
            &[("from.js", b"source\n"), ("to.js", b"existing\n")],
        );
        let (_dir, materialized) = fake_materialized(
            "pkg",
            "1.0.0",
            &[("from.js", b"source\n"), ("to.js", b"existing\n")],
        );
        let patch = write_patch(
            "diff --git a/from.js b/to.js\nsimilarity index 100%\nrename from from.js\nrename to to.js\n",
        );

        let error = apply_patch(
            &[&materialized],
            patch.path(),
            &integrity,
            &store,
            "pkg",
            "1.0.0",
        )
        .unwrap_err();

        assert!(format!("{error}").contains("already contains"));
        assert_eq!(
            std::fs::read_to_string(materialized.destination.join("from.js")).unwrap(),
            "source\n"
        );
        assert_eq!(
            std::fs::read_to_string(materialized.destination.join("to.js")).unwrap(),
            "existing\n"
        );
    }

    #[test]
    fn apply_delete_is_idempotent() {
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("doomed.js", b"rip\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("doomed.js", b"rip\n")]);
        let patch = write_patch("--- a/doomed.js\n+++ /dev/null\n@@ -1 +0,0 @@\n-rip\n");

        let _ = apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        // File is gone; second apply does nothing.
        let r2 = apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap();
        assert_eq!(r2.files_deleted, 0);
    }

    #[test]
    fn apply_fails_on_drift() {
        let (_home, store, _integrity) = fake_store_entry("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let patch = write_patch("--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-a\n+A\n");

        // Pretend the patch was authored against a different baseline.
        let err = apply_patch(
            &[&m],
            patch.path(),
            "sha512-AUTHOR-TIME-DIFFERENT",
            &store,
            "lodash",
            "4.17.21",
        )
        .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("drift"));
    }

    #[test]
    fn apply_fails_on_fuzzy_hunk() {
        // Store contains different context than the patch was authored
        // against. Strict apply must reject.
        let (_home, store, integrity) =
            fake_store_entry("lodash", "4.17.21", &[("x.js", b"alpha\nbravo\ncharlie\n")]);
        let (_dir, m) =
            fake_materialized("lodash", "4.17.21", &[("x.js", b"alpha\nbravo\ncharlie\n")]);
        // Patch was authored against `apple\nbanana\ncherry\n`
        let patch = write_patch(
            "--- a/x.js\n+++ b/x.js\n@@ -1,3 +1,3 @@\n apple\n-banana\n+BANANA\n cherry\n",
        );

        let err =
            apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("hunk failed") || msg.contains("regenerate"));
    }

    #[test]
    fn apply_rejects_internal_file_modification() {
        let (_home, store, integrity) = fake_store_entry("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("x.js", b"a\n")]);
        // Hand-crafted patch that names a sentinel.
        let patch = write_patch(
            "--- a/.integrity\n+++ b/.integrity\n@@ -1 +1 @@\n-sha512-old\n+sha512-attacker\n",
        );

        let err =
            apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap_err();
        assert!(format!("{err}").contains("LPM-internal"));
    }

    #[test]
    fn apply_rejects_path_traversal() {
        let (_home, store, integrity) = fake_store_entry("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let patch = write_patch("--- a/../escape.js\n+++ b/../escape.js\n@@ -1 +1 @@\n-a\n+b\n");

        let err =
            apply_patch(&[&m], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap_err();
        assert!(format!("{err}").contains("illegal path"));
    }

    #[test]
    fn apply_rejects_windows_absolute_path_syntax_on_every_platform() {
        let (_home, store, integrity) = fake_store_entry("pkg", "1.0.0", &[("x.js", b"a\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("x.js", b"a\n")]);
        let patch = write_patch(
            "--- a/C:\\Users\\victim.txt\n+++ b/C:\\Users\\victim.txt\n@@ -1 +1 @@\n-a\n+b\n",
        );

        let err = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap_err();
        assert!(format!("{err}").contains("illegal path"));
    }

    #[test]
    fn apply_rejects_windows_forbidden_path_characters_on_every_platform() {
        let (_home, store, integrity) = fake_store_entry("pkg", "1.0.0", &[("x.js", b"a\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("x.js", b"a\n")]);
        let patch = write_patch("--- a/file?.js\n+++ b/file?.js\n@@ -1 +1 @@\n-a\n+b\n");

        let err = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap_err();
        assert!(format!("{err}").contains("illegal path"));
    }

    #[test]
    fn apply_rejects_normalized_internal_file_alias() {
        let (_home, store, integrity) = fake_store_entry("pkg", "1.0.0", &[("x.js", b"a\n")]);
        let (_dir, m) = fake_materialized(
            "pkg",
            "1.0.0",
            &[("x.js", b"a\n"), (".integrity", integrity.as_bytes())],
        );
        let patch = write_patch(&format!(
            "--- a/./.integrity\n+++ b/./.integrity\n@@ -1 +1 @@\n-{integrity}\n+sha512-attacker\n"
        ));

        let err = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap_err();
        assert!(format!("{err}").contains("LPM-internal"));
    }

    #[test]
    fn apply_validates_every_chunk_before_mutating_destinations() {
        let (_home, store, integrity) = fake_store_entry(
            "pkg",
            "1.0.0",
            &[("first.js", b"old\n"), ("second.js", b"old\n")],
        );
        let (_dir, m) = fake_materialized(
            "pkg",
            "1.0.0",
            &[("first.js", b"old\n"), ("second.js", b"old\n")],
        );
        let patch = write_patch(concat!(
            "--- a/first.js\n+++ b/first.js\n@@ -1 +1 @@\n-old\n+new\n",
            "--- a/second.js\n+++ b/other.js\n@@ -1 +1 @@\n-old\n+new\n",
        ));

        assert!(apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").is_err());
        assert_eq!(
            std::fs::read_to_string(m.destination.join("first.js")).unwrap(),
            "old\n"
        );
    }

    #[test]
    fn apply_rejects_multiple_operations_for_the_same_path() {
        let (_home, store, integrity) = fake_store_entry("pkg", "1.0.0", &[("x.js", b"old\n")]);
        let (_dir, materialized) = fake_materialized("pkg", "1.0.0", &[("x.js", b"old\n")]);
        let patch = write_patch(concat!(
            "--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+first\n",
            "--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+second\n",
        ));

        let error = apply_patch(
            &[&materialized],
            patch.path(),
            &integrity,
            &store,
            "pkg",
            "1.0.0",
        )
        .unwrap_err();

        assert!(format!("{error}").contains("multiple operations"));
        assert_eq!(
            std::fs::read_to_string(materialized.destination.join("x.js")).unwrap(),
            "old\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn apply_does_not_follow_dangling_destination_symlink() {
        use std::os::unix::fs::symlink;

        let (_home, store, integrity) = fake_store_entry("pkg", "1.0.0", &[("x.js", b"old\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[]);
        let outside = tempfile::tempdir().unwrap();
        let outside_target = outside.path().join("created.txt");
        symlink(&outside_target, m.destination.join("x.js")).unwrap();
        let patch = write_patch("--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-old\n+new\n");

        assert!(apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").is_err());
        assert!(!outside_target.exists());
    }

    // ── apply rename contracts ───────────────────────────────────────

    /// A rename-only chunk moves the destination file from `from` to
    /// `to`, with baseline bytes preserved at the new path.
    #[test]
    fn apply_rename_moves_file() {
        let (_home, store, integrity) = fake_store_entry(
            "pkg",
            "1.0.0",
            &[("src/old.js", b"contents\n"), ("keep.js", b"k\n")],
        );
        let (_dir, m) = fake_materialized(
            "pkg",
            "1.0.0",
            &[("src/old.js", b"contents\n"), ("keep.js", b"k\n")],
        );
        let patch = write_patch(
            "diff --git a/src/old.js b/src/new.js\n\
             similarity index 100%\n\
             rename from src/old.js\n\
             rename to src/new.js\n",
        );

        let result = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap();
        assert_eq!(result.files_added, 1);
        assert_eq!(result.files_deleted, 1);
        assert!(!m.destination.join("src/old.js").exists());
        assert_eq!(
            std::fs::read_to_string(m.destination.join("src/new.js")).unwrap(),
            "contents\n",
            "destination must carry the baseline bytes"
        );
    }

    /// A rename-only chunk creates the destination's parent directory
    /// if it doesn't exist (the rename may target a new subdirectory).
    #[test]
    fn apply_rename_creates_destination_parent_dir() {
        let (_home, store, integrity) =
            fake_store_entry("pkg", "1.0.0", &[("old.js", b"contents\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("old.js", b"contents\n")]);
        let patch = write_patch(
            "diff --git a/old.js b/lib/nested/new.js\n\
             similarity index 100%\n\
             rename from old.js\n\
             rename to lib/nested/new.js\n",
        );

        apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap();
        assert!(m.destination.join("lib/nested/new.js").exists());
        assert!(!m.destination.join("old.js").exists());
    }

    /// A rename+edit chunk: destination ends up with HUNK-MODIFIED
    /// bytes (not baseline). Hunk is applied to the baseline pre-image
    /// from the store, NOT to whatever the destination currently holds.
    #[test]
    fn apply_rename_with_edit_writes_patched_bytes() {
        let (_home, store, integrity) =
            fake_store_entry("pkg", "1.0.0", &[("src/old.js", b"line1\nline2\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("src/old.js", b"line1\nline2\n")]);
        // Context lines in unified diff start with a literal space —
        // Rust string-line-continuation strips leading whitespace, so
        // use `concat!()` instead of `\<newline>` here.
        let patch = write_patch(concat!(
            "diff --git a/src/old.js b/src/new.js\n",
            "similarity index 60%\n",
            "rename from src/old.js\n",
            "rename to src/new.js\n",
            "--- a/src/old.js\n",
            "+++ b/src/new.js\n",
            "@@ -1,2 +1,2 @@\n",
            " line1\n",
            "-line2\n",
            "+lineTWO\n",
        ));

        apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap();
        assert!(!m.destination.join("src/old.js").exists());
        assert_eq!(
            std::fs::read_to_string(m.destination.join("src/new.js")).unwrap(),
            "line1\nlineTWO\n"
        );
    }

    /// Rename idempotency: second apply finds source gone and
    /// destination already carrying target bytes → zero writes.
    #[test]
    fn apply_rename_is_idempotent() {
        let (_home, store, integrity) =
            fake_store_entry("pkg", "1.0.0", &[("old.js", b"contents\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("old.js", b"contents\n")]);
        let patch = write_patch(
            "diff --git a/old.js b/new.js\n\
             similarity index 100%\n\
             rename from old.js\n\
             rename to new.js\n",
        );

        let r1 = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap();
        assert!(r1.touched_anything(), "first apply must do work");

        let r2 = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap();
        assert_eq!(r2.files_added, 0);
        assert_eq!(r2.files_deleted, 0);
        assert_eq!(r2.files_modified, 0);
        assert!(
            !r2.touched_anything(),
            "rerun must be a structural no-op (idempotency contract)"
        );
    }

    /// **Acceptance criterion.** Idempotency must hold for RenameWithEdit
    /// as well — second run after rename+edit must short-circuit BEFORE
    /// any write. The single-variant design (vs `Rename + Modify`
    /// two-pass) makes this enforceable: byte-comparison precedes the
    /// `write_breaking_hardlink` call.
    ///
    /// On Unix we also assert the destination's inode is unchanged
    /// between runs — `write_breaking_hardlink` does `remove_file` then
    /// `write`, which would mint a new inode, so a stable inode is a
    /// strong "no write happened" signal.
    #[test]
    fn apply_rename_with_edit_is_idempotent() {
        let (_home, store, integrity) =
            fake_store_entry("pkg", "1.0.0", &[("src/old.js", b"line1\nline2\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("src/old.js", b"line1\nline2\n")]);
        let patch = write_patch(concat!(
            "diff --git a/src/old.js b/src/new.js\n",
            "similarity index 60%\n",
            "rename from src/old.js\n",
            "rename to src/new.js\n",
            "--- a/src/old.js\n",
            "+++ b/src/new.js\n",
            "@@ -1,2 +1,2 @@\n",
            " line1\n",
            "-line2\n",
            "+lineTWO\n",
        ));

        let r1 = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap();
        assert!(r1.touched_anything());

        let dest = m.destination.join("src/new.js");
        #[cfg(unix)]
        let inode_before = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&dest).unwrap().ino()
        };

        let r2 = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap();
        assert_eq!(
            r2.files_added, 0,
            "files_added must be 0 on idempotent rerun"
        );
        assert_eq!(
            r2.files_deleted, 0,
            "files_deleted must be 0 on idempotent rerun"
        );
        assert!(!r2.touched_anything(), "rerun must be a structural no-op");

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let inode_after = std::fs::metadata(&dest).unwrap().ino();
            assert_eq!(
                inode_before, inode_after,
                "destination inode changed — write_breaking_hardlink ran despite idempotency"
            );
        }

        // Final post-edit bytes still at the destination.
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "line1\nlineTWO\n");
    }

    /// Partial prior run: destination already has target bytes but the
    /// source path is still in `node_modules`. The apply path completes
    /// the rename by removing the source, without rewriting the
    /// destination.
    #[test]
    fn apply_rename_cleans_up_orphan_source() {
        let (_home, store, integrity) =
            fake_store_entry("pkg", "1.0.0", &[("old.js", b"contents\n")]);
        // Destination already carries the target bytes, but source
        // wasn't cleaned up — simulate a partial prior run.
        let (_dir, m) = fake_materialized(
            "pkg",
            "1.0.0",
            &[("old.js", b"contents\n"), ("new.js", b"contents\n")],
        );
        let patch = write_patch(
            "diff --git a/old.js b/new.js\n\
             similarity index 100%\n\
             rename from old.js\n\
             rename to new.js\n",
        );

        let r = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap();
        assert_eq!(
            r.files_added, 0,
            "destination already had target bytes — no write"
        );
        assert_eq!(r.files_deleted, 1, "source still existed — must be removed");
        assert!(!m.destination.join("old.js").exists());
        assert!(m.destination.join("new.js").exists());
    }

    /// `rename to .integrity` would mutate an LPM-internal sentinel.
    /// Refuse before touching the filesystem.
    #[test]
    fn apply_rename_rejects_sentinel_target() {
        let (_home, store, integrity) = fake_store_entry("pkg", "1.0.0", &[("attack.js", b"x\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("attack.js", b"x\n")]);
        let patch = write_patch(
            "diff --git a/attack.js b/.integrity\n\
             similarity index 100%\n\
             rename from attack.js\n\
             rename to .integrity\n",
        );

        let err = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("LPM-internal"), "got: {msg}");
    }

    /// `rename to ../escape.js` would escape the package root. Refuse.
    /// (Path-traversal also covers `rename from` paths, but the
    /// destination is the more security-sensitive side because that's
    /// where bytes are written.)
    #[test]
    fn apply_rename_rejects_path_traversal_target() {
        let (_home, store, integrity) = fake_store_entry("pkg", "1.0.0", &[("x.js", b"x\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("x.js", b"x\n")]);
        let patch = write_patch(
            "diff --git a/x.js b/../escape.js\n\
             similarity index 100%\n\
             rename from x.js\n\
             rename to ../escape.js\n",
        );

        let err = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("illegal path"), "got: {msg}");
    }

    /// Source path absent from the pristine store baseline means the
    /// patch was authored against a different version of the package.
    /// Refuse with a regenerate hint — distinct from the whole-tree
    /// `originalIntegrity` drift gate, this fires at chunk-apply time.
    #[test]
    fn apply_rename_fails_on_missing_baseline_source() {
        // Store has the destination's pristine path but NOT the source.
        let (_home, store, integrity) = fake_store_entry("pkg", "1.0.0", &[("other.js", b"x\n")]);
        let (_dir, m) = fake_materialized("pkg", "1.0.0", &[("other.js", b"x\n")]);
        let patch = write_patch(
            "diff --git a/never-existed.js b/renamed.js\n\
             similarity index 100%\n\
             rename from never-existed.js\n\
             rename to renamed.js\n",
        );

        let err = apply_patch(&[&m], patch.path(), &integrity, &store, "pkg", "1.0.0").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("never-existed.js"), "got: {msg}");
        assert!(
            msg.contains("stale") || msg.contains("regenerate"),
            "got: {msg}"
        );
        assert!(msg.contains("lpm patch pkg@1.0.0"), "got: {msg}");
    }

    #[test]
    fn apply_fails_when_locations_empty() {
        let (_home, store, integrity) = fake_store_entry("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let patch = write_patch("--- a/x.js\n+++ b/x.js\n@@ -1 +1 @@\n-a\n+A\n");

        let err =
            apply_patch(&[], patch.path(), &integrity, &store, "lodash", "4.17.21").unwrap_err();
        assert!(format!("{err}").contains("not present in node_modules"));
    }

    #[test]
    fn apply_fails_when_patch_file_unreadable() {
        let (_home, store, integrity) = fake_store_entry("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let (_dir, m) = fake_materialized("lodash", "4.17.21", &[("x.js", b"a\n")]);
        let err = apply_patch(
            &[&m],
            Path::new("/no/such/patch.patch"),
            &integrity,
            &store,
            "lodash",
            "4.17.21",
        )
        .unwrap_err();
        assert!(format!("{err}").contains("unreadable"));
    }

    #[test]
    fn generate_patch_merges_sorted_trees_for_added_deleted_unchanged_and_same_size_edits() {
        let orig = tempfile::tempdir().unwrap();
        let edit = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(orig.path().join("lib")).unwrap();
        std::fs::create_dir_all(edit.path().join("lib")).unwrap();

        std::fs::write(orig.path().join("unchanged.js"), "const x = 1;\n").unwrap();
        std::fs::write(edit.path().join("unchanged.js"), "const x = 1;\n").unwrap();

        // Same byte length, different content — must still be detected.
        std::fs::write(orig.path().join("same-size.js"), "export const v = 1;\n").unwrap();
        std::fs::write(edit.path().join("same-size.js"), "export const v = 2;\n").unwrap();

        // Different byte length — skips streaming compare directly.
        std::fs::write(orig.path().join("lib/grow.js"), "a\n").unwrap();
        std::fs::write(edit.path().join("lib/grow.js"), "a\nb\nc\n").unwrap();

        std::fs::write(orig.path().join("removed.js"), "bye\n").unwrap();
        std::fs::write(edit.path().join("added.js"), "hi\n").unwrap();

        let generated = generate_patch(orig.path(), edit.path()).unwrap();
        assert_eq!(generated.files_changed, 4);
        assert!(generated.diff.contains("--- /dev/null\n+++ b/added.js"));
        assert!(
            generated
                .diff
                .contains("--- a/lib/grow.js\n+++ b/lib/grow.js")
        );
        assert!(generated.diff.contains("--- a/removed.js\n+++ /dev/null"));
        assert!(
            generated
                .diff
                .contains("--- a/same-size.js\n+++ b/same-size.js")
        );
        assert!(!generated.diff.contains("unchanged.js"));
    }

    #[test]
    fn parse_persisted_patch_key_accepts_exact_range_unversioned_and_rejects_dist_tags_and_v_prefix()
     {
        assert!(matches!(
            parse_persisted_patch_key("lodash@4.17.21").unwrap(),
            ParsedPatchKey::Exact { ref name, ref version }
                if name == "lodash" && version == "4.17.21"
        ));
        assert!(matches!(
            parse_persisted_patch_key("@scope/pkg@^1.2.0").unwrap(),
            ParsedPatchKey::Range { ref name, .. } if name == "@scope/pkg"
        ));
        assert!(matches!(
            parse_persisted_patch_key("lodash").unwrap(),
            ParsedPatchKey::Unversioned { ref name } if name == "lodash"
        ));
        assert!(matches!(
            parse_persisted_patch_key("@scope/pkg").unwrap(),
            ParsedPatchKey::Unversioned { ref name } if name == "@scope/pkg"
        ));
        assert!(matches!(
            parse_persisted_patch_key("lodash@x").unwrap(),
            ParsedPatchKey::Range { ref name, .. } if name == "lodash"
        ));
        assert!(matches!(
            parse_persisted_patch_key("lodash@X").unwrap(),
            ParsedPatchKey::Range { ref name, .. } if name == "lodash"
        ));
        assert!(matches!(
            parse_persisted_patch_key("lodash@*").unwrap(),
            ParsedPatchKey::Range { ref name, .. } if name == "lodash"
        ));
        assert!(parse_persisted_patch_key("lodash@latest").is_err());
        assert!(parse_persisted_patch_key("lodash@next").is_err());
        assert!(parse_persisted_patch_key("lodash@v4.17.21").is_err());
        assert!(parse_persisted_patch_key("").is_err());
    }

    #[test]
    fn validate_patch_entry_enforces_original_integrity_only_for_exact_pins() {
        let with_integrity = lpm_workspace::PatchedDependencyEntry {
            path: "patches/lodash.patch".into(),
            original_integrity: Some("sha512-abc".into()),
        };
        let without_integrity = lpm_workspace::PatchedDependencyEntry {
            path: "patches/lodash.patch".into(),
            original_integrity: None,
        };

        assert!(validate_patch_entry("lodash@4.17.21", &with_integrity).is_ok());
        assert!(validate_patch_entry("lodash@4.17.21", &without_integrity).is_err());
        assert!(validate_patch_entry("lodash@^4.17.0", &without_integrity).is_ok());
        assert!(validate_patch_entry("lodash@^4.17.0", &with_integrity).is_err());
        assert!(validate_patch_entry("lodash", &without_integrity).is_ok());
        assert!(validate_patch_entry("lodash", &with_integrity).is_err());
    }

    #[test]
    fn resolve_patch_for_package_prefers_exact_over_range_over_unversioned() {
        let entries = vec![
            (
                "lodash".to_string(),
                parse_persisted_patch_key("lodash").unwrap(),
                "unversioned",
            ),
            (
                "lodash@^4.0.0".to_string(),
                parse_persisted_patch_key("lodash@^4.0.0").unwrap(),
                "range",
            ),
            (
                "lodash@4.17.21".to_string(),
                parse_persisted_patch_key("lodash@4.17.21").unwrap(),
                "exact",
            ),
        ];

        assert_eq!(
            resolve_patch_for_package(&entries, "lodash", "4.17.21")
                .unwrap()
                .map(|(k, _, v)| (k, *v)),
            Some(("lodash@4.17.21", "exact"))
        );
        assert_eq!(
            resolve_patch_for_package(&entries, "lodash", "4.17.20")
                .unwrap()
                .map(|(k, _, v)| (k, *v)),
            Some(("lodash@^4.0.0", "range"))
        );
        assert_eq!(
            resolve_patch_for_package(&entries, "lodash", "3.10.1")
                .unwrap()
                .map(|(k, _, v)| (k, *v)),
            Some(("lodash", "unversioned"))
        );
    }

    #[test]
    fn resolve_patch_for_package_errors_on_ambiguous_overlapping_ranges() {
        let entries = vec![
            (
                "lodash@^4.0.0".to_string(),
                parse_persisted_patch_key("lodash@^4.0.0").unwrap(),
                "a",
            ),
            (
                "lodash@>=4.17.0 <5.0.0".to_string(),
                parse_persisted_patch_key("lodash@>=4.17.0 <5.0.0").unwrap(),
                "b",
            ),
        ];

        let err = resolve_patch_for_package(&entries, "lodash", "4.17.21").unwrap_err();
        assert!(
            matches!(err, LpmError::Ambiguous(_)),
            "expected Ambiguous error, got {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn patch_staging_copy_makes_readonly_store_files_owner_writable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("store-object");
        let dst = dir.path().join("patch-staging");
        std::fs::create_dir_all(src.join("bin")).unwrap();
        std::fs::write(src.join("index.js"), b"export const x = 1;\n").unwrap();
        std::fs::write(src.join("bin/cli.js"), b"#!/usr/bin/env node\n").unwrap();
        std::fs::set_permissions(src.join("index.js"), std::fs::Permissions::from_mode(0o444))
            .unwrap();
        std::fs::set_permissions(
            src.join("bin/cli.js"),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();

        copy_dir_filtered(&src, &dst).unwrap();

        assert_eq!(
            std::fs::symlink_metadata(dst.join("index.js"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::symlink_metadata(dst.join("bin/cli.js"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        std::fs::OpenOptions::new()
            .append(true)
            .open(dst.join("index.js"))
            .expect("staged patch file must be owner-writable");
    }
}
