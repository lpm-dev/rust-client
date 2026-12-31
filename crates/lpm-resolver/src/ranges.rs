//! Convert npm semver range syntax into PubGrub's `Ranges<NpmVersion>`.
//!
//! Strategy: We can't decompose node_semver::Range into intervals directly
//! (internal structure is private). Instead, we store the parsed range and
//! implement PubGrub's `VersionSet` trait using `Range::satisfies()`.
//!
//! This means our `NpmVersionSet` wraps `node_semver::Range` and delegates
//! all containment checks to it. For set operations (intersection, union, complement),
//! we compose the ranges using node_semver's built-in methods where possible,
//! and fall back to our own logic where needed.

use crate::npm_version::NpmVersion;
use std::fmt;
use version_ranges::Ranges;

#[derive(Clone, Debug)]
struct DistTagSpec {
    primary: String,
    union_with_semver: bool,
    extra: Box<[String]>,
}

/// An npm version range that can be used directly with known version lists.
///
/// Since PubGrub's `VersionSet` requires interval-based operations (complement,
/// intersection) that node_semver::Range doesn't expose cleanly, we use a
/// practical approach: when building `Ranges<NpmVersion>`, we filter a known
/// list of available versions through the npm range predicate.
///
/// This is called by the DependencyProvider when it knows the available versions.
#[derive(Clone, Debug)]
pub struct NpmRange {
    raw: String,
    parsed: lpm_semver::CompactRange,
    dist_tags: Option<Box<DistTagSpec>>,
}

impl NpmRange {
    #[inline]
    pub fn exact(version: NpmVersion) -> Self {
        let raw = version.to_string();
        Self {
            raw,
            parsed: lpm_semver::CompactRange::exact(version.into_semver()),
            dist_tags: None,
        }
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return Ok(NpmRange {
                raw: "*".to_string(),
                parsed: lpm_semver::CompactRange::any(),
                dist_tags: None,
            });
        }
        if trimmed == "latest" {
            return Ok(NpmRange {
                raw: "latest".to_string(),
                parsed: lpm_semver::CompactRange::any(),
                dist_tags: Some(Box::new(DistTagSpec {
                    primary: "latest".to_string(),
                    union_with_semver: false,
                    extra: Box::new([]),
                })),
            });
        }
        let mut parsed = lpm_semver::CompactRange::parse(trimmed).map_err(|error| {
            match crate::spec_without_url_secrets(trimmed) {
                std::borrow::Cow::Borrowed(_) => format!("invalid range '{input}': {error}"),
                // The semver error repeats the input.
                std::borrow::Cow::Owned(shown) => format!(
                    "invalid range '{shown}': {}",
                    error.to_string().replace(trimmed, &shown)
                ),
            }
        })?;
        // Promote loose exact-version forms (`= 1.2.3`, `v1.2.3`, `1.2.3alpha`) that
        // fell through to `node-semver` into `CompactRange::exact` so `exact_version_ref()`
        // stays O(1) without storing a duplicate `Option<NpmVersion>`.
        if parsed.exact_version().is_none() {
            let exact_raw = trimmed.strip_prefix('=').map_or(trimmed, str::trim_start);
            if let Some(exact) = NpmVersion::parse_exact_candidate(exact_raw) {
                parsed = lpm_semver::CompactRange::exact(exact.into_semver());
            }
        }
        Ok(NpmRange {
            raw: trimmed.to_string(),
            parsed,
            dist_tags: None,
        })
    }

    pub fn parse_registry_spec(input: &str) -> Result<Self, String> {
        match Self::parse(input) {
            Ok(range) => Ok(range),
            Err(error) => {
                let trimmed = input.trim();
                if is_valid_dist_tag(trimmed) {
                    return Ok(Self {
                        raw: trimmed.to_string(),
                        parsed: lpm_semver::CompactRange::any(),
                        dist_tags: Some(Box::new(DistTagSpec {
                            primary: trimmed.to_string(),
                            union_with_semver: false,
                            extra: Box::new([]),
                        })),
                    });
                }
                if let Some(union_range) = try_parse_semver_dist_tag_union(trimmed) {
                    return Ok(union_range);
                }
                Err(error)
            }
        }
    }

    /// Whether this range fell back to `node_semver::Range` instead of the
    /// zero-allocation fast path.
    #[inline]
    pub fn is_fallback(&self) -> bool {
        self.parsed.is_fallback()
    }

    /// Whether this range is an unconstrained wildcard (`*`, `x`, `X`, or `""`)
    /// with no dist-tag constraint.
    #[inline]
    pub fn is_wildcard(&self) -> bool {
        self.dist_tags.is_none() && self.parsed.is_any()
    }

    /// Returns `true` when every version satisfying `self` is guaranteed to
    /// satisfy `other`. Fails closed (`false`) for dist-tags or fallback ranges.
    #[inline]
    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.dist_tags.is_none()
            && other.dist_tags.is_none()
            && self.parsed.is_subset_of(&other.parsed)
    }

    /// Returns `true` when no version can satisfy both `self` and `other`.
    /// Fails closed (`false`) for dist-tags or fallback ranges.
    #[inline]
    pub fn is_disjoint_from(&self, other: &Self) -> bool {
        self.dist_tags.is_none()
            && other.dist_tags.is_none()
            && self.parsed.is_disjoint_from(&other.parsed)
    }

    /// Check if a version satisfies this range.
    #[inline]
    pub fn satisfies(&self, version: &NpmVersion) -> bool {
        self.parsed.matches(version.as_semver())
    }

    pub fn satisfies_with_dist_tag(
        &self,
        version: &NpmVersion,
        tagged_version: Option<&NpmVersion>,
    ) -> bool {
        let Some(spec) = self.dist_tags.as_deref() else {
            return self.satisfies(version);
        };
        if spec.union_with_semver {
            if self.satisfies(version) {
                return true;
            }
            return tagged_version == Some(version);
        }
        if spec.extra.is_empty() && spec.primary == "latest" {
            tagged_version == Some(version)
                || (self.satisfies(version)
                    && tagged_version.is_none_or(|latest| version <= latest))
        } else {
            tagged_version == Some(version)
        }
    }

    pub fn satisfies_with_dist_tag_lookup<'a>(
        &self,
        version: &NpmVersion,
        lookup: impl Fn(&str) -> Option<&'a NpmVersion>,
    ) -> bool {
        let Some(spec) = self.dist_tags.as_deref() else {
            return self.satisfies(version);
        };
        if spec.union_with_semver && self.satisfies(version) {
            return true;
        }
        let primary = lookup(spec.primary.as_str());
        let primary_matches = if spec.union_with_semver {
            primary == Some(version)
        } else {
            self.satisfies_with_dist_tag(version, primary)
        };
        if primary_matches {
            return true;
        }
        for tag in &spec.extra {
            if lookup(tag.as_str()) == Some(version) {
                return true;
            }
        }
        false
    }

    /// Given a list of all available versions, return a `Ranges<NpmVersion>`
    /// that contains exactly the versions satisfying this npm range.
    ///
    /// This converts the predicate-based npm range into PubGrub's interval-based
    /// `Ranges` by building intervals around matching versions.
    pub fn to_pubgrub_ranges(&self, available_versions: &[NpmVersion]) -> Ranges<NpmVersion> {
        self.to_pubgrub_ranges_with_dist_tag(available_versions, None)
    }

    pub fn to_pubgrub_ranges_with_dist_tag(
        &self,
        available_versions: &[NpmVersion],
        tagged_version: Option<&NpmVersion>,
    ) -> Ranges<NpmVersion> {
        if self.raw == "*" {
            return Ranges::full();
        }

        let _span = tracing::debug_span!(
            "to_pubgrub_ranges",
            range = %self.raw,
            n_versions = available_versions.len(),
        )
        .entered();
        let _prof = crate::profile::to_pubgrub_ranges::start();

        // Collect matching versions and build Ranges from sorted singleton
        // intervals in one pass. The old code did repeated `union(&singleton)`
        // which is O(n²) — each union scans the accumulated interval list.
        //
        // available_versions is sorted descending (newest first). We reverse
        // to ascending for sorted interval construction. `Ranges::from_iter`
        // with pre-sorted non-overlapping intervals is O(n).
        use std::ops::Bound::Included;
        let prerelease_only = (self.is_wildcard() || self.is_latest_tag())
            && !available_versions.is_empty()
            && !available_versions.iter().any(|v| !v.is_prerelease());
        available_versions
            .iter()
            .rev()
            .filter(|version| {
                self.satisfies_with_dist_tag(version, tagged_version)
                    || (prerelease_only
                        && version.is_prerelease()
                        && (self.is_wildcard()
                            || tagged_version.is_none_or(|latest| *version <= latest)))
            })
            .map(|v| (Included(v.clone()), Included(v.clone())))
            .collect()
    }

    /// Whether this range and `other` can both be satisfied by at least one
    /// common version under npm semver discrete-boundary and prerelease-tuple
    /// rules. Returns `true` conservatively for dist-tags or exotic ranges
    /// that cannot be intersected statically.
    pub fn ranges_overlap(&self, other: &Self) -> bool {
        if self.dist_tags.is_some() || other.dist_tags.is_some() {
            return true;
        }
        if let Some(exact) = self.exact_version_ref() {
            return other.satisfies(exact);
        }
        if let Some(exact) = other.exact_version_ref() {
            return self.satisfies(exact);
        }
        let left_alts: Vec<&str> = self.raw.split("||").map(str::trim).collect();
        let right_alts: Vec<&str> = other.raw.split("||").map(str::trim).collect();
        for &left_raw in &left_alts {
            let Ok(left_range) = lpm_semver::parse_node_semver_range(left_raw) else {
                return true;
            };
            let left_pre = extract_prerelease_witnesses(left_raw);
            for &right_raw in &right_alts {
                let Ok(right_range) = lpm_semver::parse_node_semver_range(right_raw) else {
                    return true;
                };
                let Some(inter) = left_range.intersect(&right_range) else {
                    continue;
                };
                if let Some(min_ver) = inter.min_version() {
                    if let Ok(candidate) = NpmVersion::parse(&min_ver.to_string()) {
                        if self.satisfies(&candidate) && other.satisfies(&candidate) {
                            return true;
                        }
                        if candidate.is_prerelease()
                            && let Ok(stable_floor) = NpmVersion::parse(&format!(
                                "{}.{}.{}",
                                min_ver.major, min_ver.minor, min_ver.patch
                            ))
                            && self.satisfies(&stable_floor)
                            && other.satisfies(&stable_floor)
                        {
                            return true;
                        }
                    } else {
                        if min_ver.is_prerelease()
                            && let Ok(stable_floor) = NpmVersion::parse(&format!(
                                "{}.{}.{}",
                                min_ver.major, min_ver.minor, min_ver.patch
                            ))
                            && self.satisfies(&stable_floor)
                            && other.satisfies(&stable_floor)
                        {
                            return true;
                        }
                        if try_overflow_bump_witnesses(min_ver.major, min_ver.minor, self, other) {
                            return true;
                        }
                    }
                }
                let right_pre = extract_prerelease_witnesses(right_raw);
                for candidate in left_pre.iter().chain(right_pre.iter()) {
                    if self.satisfies(candidate) && other.satisfies(candidate) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Create a `Ranges<NpmVersion>` using heuristic bounds (no available version list).
    ///
    /// This is less precise but works when we don't know the full version list yet.
    /// Used as a fallback — the exact approach with `to_pubgrub_ranges` is preferred.
    pub fn to_pubgrub_ranges_heuristic(&self) -> Ranges<NpmVersion> {
        if self.raw == "*" || self.dist_tags.is_some() {
            return Ranges::full();
        }

        if let Some(min) = self.parsed.min_version() {
            Ranges::higher_than(NpmVersion::from_semver(min))
        } else {
            Ranges::full()
        }
    }

    pub fn raw(&self) -> &str {
        &self.raw
    }

    pub fn is_latest_tag(&self) -> bool {
        self.dist_tags.as_deref().is_some_and(|spec| {
            spec.primary == "latest" && !spec.union_with_semver && spec.extra.is_empty()
        })
    }

    pub fn dist_tag(&self) -> Option<&str> {
        self.dist_tags.as_deref().map(|spec| spec.primary.as_str())
    }

    pub fn is_dist_tag_union_with_semver(&self) -> bool {
        self.dist_tags
            .as_deref()
            .is_some_and(|spec| spec.union_with_semver)
    }

    #[inline]
    pub fn exact_version(&self) -> Option<NpmVersion> {
        self.exact_version_ref().cloned()
    }

    #[inline]
    pub fn exact_version_ref(&self) -> Option<&NpmVersion> {
        if self.dist_tags.is_some() {
            return None;
        }
        self.parsed.exact_version().map(NpmVersion::from_semver_ref)
    }

    /// Narrow a descending-sorted version slice to a sound subslice containing
    /// every version that can satisfy this range.
    #[inline]
    pub fn narrow_descending<'a>(&self, descending: &'a [NpmVersion]) -> &'a [NpmVersion] {
        match self.dist_tags.as_deref() {
            None => self
                .parsed
                .narrow_descending_by(descending, NpmVersion::as_semver),
            Some(spec)
                if !spec.union_with_semver && spec.extra.is_empty() && spec.primary == "latest" =>
            {
                self.parsed
                    .narrow_descending_by(descending, NpmVersion::as_semver)
            }
            Some(_) => descending,
        }
    }

    /// Narrow a descending-sorted version slice using the resolved dist-tag
    /// target (when this range names a dist-tag).
    #[inline]
    pub fn narrow_descending_with_dist_tag<'a>(
        &self,
        descending: &'a [NpmVersion],
        tagged_version: Option<&NpmVersion>,
    ) -> &'a [NpmVersion] {
        let Some(spec) = self.dist_tags.as_deref() else {
            return self
                .parsed
                .narrow_descending_by(descending, NpmVersion::as_semver);
        };
        if spec.union_with_semver || !spec.extra.is_empty() {
            return descending;
        }
        if spec.primary == "latest" {
            self.parsed
                .narrow_descending_by(descending, NpmVersion::as_semver)
        } else {
            match tagged_version {
                Some(target) => match descending.binary_search_by(|v| target.cmp(v)) {
                    Ok(idx) => &descending[idx..=idx],
                    Err(_) => &[],
                },
                None => &[],
            }
        }
    }
}

fn is_union_dist_tag_branch(branch: &str) -> bool {
    let bytes = branch.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    if matches!(first, b'v' | b'V' | b'x' | b'X')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'x' | b'X'))
    {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn try_parse_semver_dist_tag_union(trimmed: &str) -> Option<NpmRange> {
    if !trimmed.contains("||") {
        return None;
    }
    let mut semver_branches = Vec::new();
    let mut tag_branches = Vec::new();
    for raw_branch in trimmed.split("||") {
        let branch = raw_branch.trim();
        if branch.is_empty() {
            return None;
        }
        if lpm_semver::CompactRange::parse(branch).is_ok() {
            semver_branches.push(branch);
        } else if is_union_dist_tag_branch(branch) {
            tag_branches.push(branch.to_string());
        } else {
            return None;
        }
    }
    if tag_branches.is_empty() {
        return None;
    }
    let (parsed, union_with_semver) = if semver_branches.is_empty() {
        (lpm_semver::CompactRange::any(), false)
    } else {
        let joined = semver_branches.join(" || ");
        (lpm_semver::CompactRange::parse(&joined).ok()?, true)
    };
    let mut tags = tag_branches.into_iter();
    let primary = tags.next()?;
    let extra: Box<[String]> = tags.collect::<Vec<_>>().into_boxed_slice();
    Some(NpmRange {
        raw: trimmed.to_string(),
        parsed,
        dist_tags: Some(Box::new(DistTagSpec {
            primary,
            union_with_semver,
            extra,
        })),
    })
}

fn is_valid_dist_tag(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
                )
        })
}

/// Parsed npm-alias declaration.
///
/// pnpm/yarn/npm allow `"local_name": "npm:<target_name>@<range>"` in
/// `dependencies`. The local_name is the node_modules folder name the
/// consumer sees; the target_name is the package actually fetched from
/// the registry. See
/// <https://docs.npmjs.com/cli/v9/configuring-npm/package-json#alias-notation>.
///
/// Alias grammar:
///   `npm:` <target_name> `@` <range>
/// where target_name can be a plain or scoped package (`foo` or
/// `@scope/foo`) and range is any valid npm semver range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmAlias {
    /// The registry-canonical package name (what to fetch + how to key
    /// the store entry).
    pub target: String,
    /// The inner range that the target must satisfy.
    pub range: String,
}

/// **R3 / B2 defense-in-depth.** True when `range_str` is a
/// `workspace:` specifier. The `workspace:` protocol is a manifest-
/// level opt-in for "this dep lives in the workspace, not the
/// registry"; resolution happens upstream in [`crate::specifier`] +
/// `lpm-workspace` which rewrite such deps before either resolver arm
/// runs. If a raw `workspace:<rest>` reaches the resolver — through a
/// future refactor that drops the upstream layer, a hand-edited
/// manifest, or a malformed cache entry — the caller deserves a
/// specific diagnostic rather than the opaque semver-parse failure
/// that `NpmRange::parse("workspace:*")` would otherwise produce.
///
/// Lifted to `crate::ranges` so both resolver arms (greedy/fused +
/// pubgrub) consult the same predicate.
pub fn is_workspace_specifier(range_str: &str) -> bool {
    range_str.trim_start().starts_with("workspace:")
}

/// Detect + parse the `npm:<target>@<range>` alias syntax. Returns
/// `None` for any non-alias range string (so the caller can fall
/// through to the regular semver parser).
///
/// The parser is permissive about what counts as a "valid" target +
/// range — those are re-validated downstream via `NpmRange::parse` and
/// `is_valid_dep_name`. This keeps the alias detection a single, cheap
/// prefix-and-split with no dependency on the regex/semver machinery.
pub fn parse_npm_alias(raw: &str) -> Option<NpmAlias> {
    let (target, range) = parse_npm_alias_ref(raw)?;
    Some(NpmAlias {
        target: target.to_string(),
        range: range.to_string(),
    })
}

/// Zero-allocation version of [`parse_npm_alias`], returning `(target, range)`.
#[inline]
pub(crate) fn parse_npm_alias_ref(raw: &str) -> Option<(&str, &str)> {
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix("npm:")?;

    if body.is_empty() {
        return None;
    }

    match body.rfind('@') {
        Some(0) | None => Some((body, "*")),
        Some(at_pos) => {
            let target = &body[..at_pos];
            let range = &body[at_pos + 1..];
            if target.is_empty() {
                return None;
            }
            Some((target, if range.is_empty() { "*" } else { range }))
        }
    }
}

impl fmt::Display for NpmRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.raw)
    }
}

fn try_overflow_bump_witnesses(major: u64, minor: u64, left: &NpmRange, right: &NpmRange) -> bool {
    let mut constructed_any = false;
    if major <= node_semver::MAX_SAFE_INTEGER
        && let Some(next_minor) = minor
            .checked_add(1)
            .filter(|&m| m <= node_semver::MAX_SAFE_INTEGER)
        && let Ok(witness) = NpmVersion::parse(&format!("{major}.{next_minor}.0"))
    {
        constructed_any = true;
        if left.satisfies(&witness) && right.satisfies(&witness) {
            return true;
        }
    }
    if let Some(next_major) = major
        .checked_add(1)
        .filter(|&m| m <= node_semver::MAX_SAFE_INTEGER)
        && let Ok(witness) = NpmVersion::parse(&format!("{next_major}.0.0"))
    {
        constructed_any = true;
        if left.satisfies(&witness) && right.satisfies(&witness) {
            return true;
        }
    }
    // If integer-limit overflow prevented constructing any valid witness,
    // fall back conservatively rather than falsely reporting disjoint ranges.
    !constructed_any
}

fn extract_prerelease_witnesses(alternative: &str) -> Vec<NpmVersion> {
    let mut witnesses = Vec::new();
    for token in alternative.split_whitespace() {
        let operand = token
            .trim_start_matches(['<', '>', '=', '~', '^'])
            .trim_start_matches('v');
        if !operand.contains('-') {
            continue;
        }
        let Ok(ver) = NpmVersion::parse(operand) else {
            continue;
        };
        if !ver.is_prerelease() {
            continue;
        }
        let raw_ver = ver.to_string();
        witnesses.push(ver);
        if let Some((core, pre)) = raw_ver.split_once('-') {
            if let Ok(sub) = NpmVersion::parse(&format!("{core}-{pre}.0")) {
                witnesses.push(sub);
            }
            if let Ok(floor) = NpmVersion::parse(&format!("{core}-0")) {
                witnesses.push(floor);
            }
            if let Some((head, tail)) = pre.rsplit_once('.')
                && let Ok(num) = tail.parse::<u64>()
                && let Some(next_num) = num.checked_add(1)
                && let Ok(bumped) = NpmVersion::parse(&format!("{core}-{head}.{next_num}"))
            {
                witnesses.push(bumped);
            } else if let Ok(num) = pre.parse::<u64>()
                && let Some(next_num) = num.checked_add(1)
                && let Ok(bumped) = NpmVersion::parse(&format!("{core}-{next_num}"))
            {
                witnesses.push(bumped);
            }
        }
    }
    witnesses
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> NpmVersion {
        NpmVersion::parse(s).unwrap()
    }

    fn versions(strs: &[&str]) -> Vec<NpmVersion> {
        strs.iter().map(|s| v(s)).collect()
    }

    #[test]
    fn an_invalid_range_is_named_without_its_url_secrets() {
        for (input, shown) in [
            (
                "github:https://example.invalid/x?sig=a'lpm-test-token",
                "invalid range 'github:https://example.invalid/x'",
            ),
            (
                "https:lpm-test-user:lpm-test/secret@example.invalid/x.tgz",
                "invalid range '…'",
            ),
            (
                "lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
                "invalid range '…'",
            ),
        ] {
            let error = NpmRange::parse(input).unwrap_err();
            assert!(error.starts_with(shown), "{input}: {error}");
            for secret in ["lpm-test-user", "secret", "lpm-test-token"] {
                assert!(!error.contains(secret), "{input}: {error}");
            }
        }
    }

    #[test]
    fn an_invalid_range_without_url_secrets_is_named_as_written() {
        let error = NpmRange::parse(" not a range! ").unwrap_err();
        assert!(
            error.starts_with("invalid range ' not a range! ': "),
            "{error}"
        );
    }

    #[test]
    fn star_satisfies_all() {
        let r = NpmRange::parse("*").unwrap();
        assert!(r.satisfies(&v("0.0.1")));
        assert!(r.satisfies(&v("999.0.0")));
    }

    #[test]
    fn caret_range() {
        let r = NpmRange::parse("^1.2.3").unwrap();
        assert!(r.satisfies(&v("1.2.3")));
        assert!(r.satisfies(&v("1.9.9")));
        assert!(!r.satisfies(&v("2.0.0")));
        assert!(!r.satisfies(&v("1.2.2")));
    }

    #[test]
    fn tilde_range() {
        let r = NpmRange::parse("~1.2.3").unwrap();
        assert!(r.satisfies(&v("1.2.3")));
        assert!(r.satisfies(&v("1.2.9")));
        assert!(!r.satisfies(&v("1.3.0")));
    }

    #[test]
    fn or_range() {
        let r = NpmRange::parse("^1.0.0 || ^2.0.0").unwrap();
        assert!(r.satisfies(&v("1.5.0")));
        assert!(r.satisfies(&v("2.5.0")));
        assert!(!r.satisfies(&v("3.0.0")));
    }

    #[test]
    fn to_pubgrub_with_known_versions() {
        let r = NpmRange::parse("^1.0.0").unwrap();
        let avail = versions(&["0.9.0", "1.0.0", "1.5.0", "2.0.0"]);
        let ranges = r.to_pubgrub_ranges(&avail);

        assert!(ranges.contains(&v("1.0.0")));
        assert!(ranges.contains(&v("1.5.0")));
        assert!(!ranges.contains(&v("0.9.0")));
        assert!(!ranges.contains(&v("2.0.0")));
    }

    #[test]
    fn empty_is_wildcard() {
        let r = NpmRange::parse("").unwrap();
        assert!(r.satisfies(&v("1.0.0")));
    }

    #[test]
    fn latest_matches_any_version_without_a_tag_target() {
        let r = NpmRange::parse("latest").unwrap();
        assert!(r.satisfies(&v("1.0.0")));
        assert_eq!(r.raw(), "latest");
    }

    #[test]
    fn latest_bound_excludes_semver_greater_versions() {
        let r = NpmRange::parse("latest").unwrap();
        let avail = versions(&["3.0.0", "3.1.0", "4.0.0"]);
        let latest = v("3.1.0");
        let ranges = r.to_pubgrub_ranges_with_dist_tag(&avail, Some(&latest));

        assert!(ranges.contains(&v("3.0.0")));
        assert!(ranges.contains(&v("3.1.0")));
        assert!(!ranges.contains(&v("4.0.0")));
    }

    #[test]
    fn custom_dist_tag_is_only_accepted_as_a_registry_spec() {
        assert!(NpmRange::parse("legacy").is_err());
        let range = NpmRange::parse_registry_spec("legacy").expect("valid custom dist-tag");
        let tagged = v("1.2.3");

        assert_eq!(range.dist_tag(), Some("legacy"));
        assert!(range.satisfies_with_dist_tag(&tagged, Some(&tagged)));
        assert!(!range.satisfies_with_dist_tag(&v("2.0.0"), Some(&tagged)));
    }

    #[test]
    fn registry_spec_rejects_non_url_safe_malformed_range() {
        assert!(NpmRange::parse_registry_spec("~X0^.00").is_err());
    }

    #[test]
    fn malformed_wildcard_range_returns_error() {
        assert!(NpmRange::parse("=xx").is_err());
        assert!(NpmRange::parse("^1.0.0 ||=*3").is_err());
        assert!(NpmRange::parse("~X0^.00").is_err());
    }

    #[test]
    fn wildcard_range_operators_are_valid_in_compound_ranges() {
        let or_with_caret_wildcard = NpmRange::parse("^x || ^1.0.0").unwrap();
        assert!(or_with_caret_wildcard.satisfies(&v("0.0.9")));
        assert!(or_with_caret_wildcard.satisfies(&v("4.2.0")));

        let compound_with_wildcard_identity = NpmRange::parse(">=1.0.0 ~x").unwrap();
        assert!(!compound_with_wildcard_identity.satisfies(&v("0.9.9")));
        assert!(compound_with_wildcard_identity.satisfies(&v("1.0.0")));
        assert!(compound_with_wildcard_identity.satisfies(&v("4.2.0")));
    }

    // === npm alias parsing ===

    #[test]
    fn alias_plain_package() {
        let a = parse_npm_alias("npm:strip-ansi@^6.0.1").expect("alias must parse");
        assert_eq!(a.target, "strip-ansi");
        assert_eq!(a.range, "^6.0.1");
    }

    #[test]
    fn alias_scoped_package_splits_on_last_at() {
        let a = parse_npm_alias("npm:@types/node@^20.0.0").expect("scoped alias must parse");
        assert_eq!(a.target, "@types/node");
        assert_eq!(a.range, "^20.0.0");
    }

    #[test]
    fn alias_exact_version() {
        let a = parse_npm_alias("npm:lodash@4.17.21").expect("exact-version alias must parse");
        assert_eq!(a.target, "lodash");
        assert_eq!(a.range, "4.17.21");
    }

    #[test]
    fn alias_latest_tag() {
        let a = parse_npm_alias("npm:foo@latest").expect("dist-tag alias must parse");
        assert_eq!(a.target, "foo");
        assert_eq!(a.range, "latest");
    }

    #[test]
    fn alias_wildcard_range() {
        let a = parse_npm_alias("npm:foo@*").expect("wildcard alias must parse");
        assert_eq!(a.target, "foo");
        assert_eq!(a.range, "*");
    }

    #[test]
    fn alias_bare_target_defaults_to_wildcard() {
        // Some tooling lets you write just `npm:foo` — treated as `*`.
        let a = parse_npm_alias("npm:foo").expect("bare alias must parse");
        assert_eq!(a.target, "foo");
        assert_eq!(a.range, "*");
    }

    #[test]
    fn alias_or_range() {
        let a = parse_npm_alias("npm:foo@^1.0.0 || ^2.0.0").expect("alias with OR must parse");
        assert_eq!(a.target, "foo");
        assert_eq!(a.range, "^1.0.0 || ^2.0.0");
    }

    #[test]
    fn non_alias_returns_none() {
        assert!(parse_npm_alias("^1.0.0").is_none());
        assert!(parse_npm_alias("1.2.3").is_none());
        assert!(parse_npm_alias("*").is_none());
        assert!(parse_npm_alias("latest").is_none());
        assert!(parse_npm_alias("workspace:*").is_none());
        assert!(parse_npm_alias("file:../foo").is_none());
        assert!(parse_npm_alias("git+https://...").is_none());
    }

    #[test]
    fn alias_with_whitespace_is_trimmed() {
        let a = parse_npm_alias("  npm:foo@^1.0.0  ").expect("whitespace-padded alias must parse");
        assert_eq!(a.target, "foo");
        assert_eq!(a.range, "^1.0.0");
    }

    #[test]
    fn alias_empty_range_defaults_to_wildcard() {
        // `npm:foo@` — trailing `@` with no range behaves like bare target.
        let a = parse_npm_alias("npm:foo@").expect("empty-range alias must parse");
        assert_eq!(a.target, "foo");
        assert_eq!(a.range, "*");
    }

    #[test]
    fn alias_empty_body_returns_none() {
        assert!(parse_npm_alias("npm:").is_none());
    }

    #[test]
    fn spaced_equality_ranges_preserve_exact_version_fast_path() {
        for raw in ["=1.2.3", "= 1.2.3", "=\t1.2.3", "1.2.3"] {
            let parsed = NpmRange::parse(raw).expect("valid exact range");
            assert_eq!(
                parsed.exact_version().map(|v| v.to_string()).as_deref(),
                Some("1.2.3"),
                "expected exact version 1.2.3 for {raw:?}"
            );
        }
        let multi = NpmRange::parse("= 1.2.3 || 2.0.0").expect("valid OR range");
        assert_eq!(multi.exact_version(), None);
    }

    #[test]
    fn narrow_descending_retains_non_latest_dist_tag_target() {
        let versions = vec![
            NpmVersion::parse("2.0.0-beta.1").unwrap(),
            NpmVersion::parse("1.5.0").unwrap(),
            NpmVersion::parse("1.0.0").unwrap(),
        ];
        let beta_range = NpmRange::parse_registry_spec("beta").expect("valid dist-tag range");
        let beta_target = &versions[0];

        assert_eq!(
            beta_range.narrow_descending(&versions).len(),
            versions.len(),
            "narrow_descending without dist-tag target must remain sound"
        );
        assert_eq!(
            beta_range.narrow_descending_with_dist_tag(&versions, Some(beta_target)),
            std::slice::from_ref(beta_target),
            "narrow_descending_with_dist_tag must locate the covered non-latest dist-tag version"
        );
        assert!(
            beta_range
                .narrow_descending_with_dist_tag(&versions, None)
                .is_empty()
        );
    }

    #[test]
    fn parse_registry_spec_accepts_semver_union_with_dist_tag_branch() {
        let range = NpmRange::parse_registry_spec(">=3.0.0 || >=4.0.0 || insiders")
            .expect("peer union containing a dist-tag branch must parse");
        let v2 = NpmVersion::parse("2.9.0").unwrap();
        let v3 = NpmVersion::parse("3.4.0").unwrap();
        let v4 = NpmVersion::parse("4.1.0").unwrap();
        let insiders = NpmVersion::parse("0.0.0-insiders.123").unwrap();

        assert!(!range.satisfies_with_dist_tag(&v2, None));
        assert!(range.satisfies_with_dist_tag(&v3, None));
        assert!(range.satisfies_with_dist_tag(&v4, None));
        assert!(range.satisfies_with_dist_tag(&insiders, Some(&insiders)));
        assert!(!range.satisfies_with_dist_tag(&insiders, None));

        for malformed in [
            "^1.0.0 || =*3",
            ">= || 1",
            "^1.0.0 || 1.2.3.4",
            "^1.0.0 || ~X0^.00",
        ] {
            assert!(
                NpmRange::parse_registry_spec(malformed).is_err(),
                "malformed union {malformed:?} must still fail"
            );
        }
    }

    #[test]
    fn union_with_dist_tag_never_returns_exact_version_and_matches_exact_latest() {
        let exact_union = NpmRange::parse_registry_spec("1.0.0 || insiders").unwrap();
        assert!(
            exact_union.exact_version_ref().is_none(),
            "exact version unioned with a dist-tag must not look like a pinned exact version"
        );

        let latest_union = NpmRange::parse_registry_spec("^19.0.0 || latest").unwrap();
        let old = NpmVersion::parse("0.14.0").unwrap();
        let latest = NpmVersion::parse("18.2.0").unwrap();
        let next = NpmVersion::parse("19.1.0").unwrap();
        assert!(
            !latest_union.satisfies_with_dist_tag(&old, Some(&latest)),
            "latest branch in a union must match latest exactly, not arbitrary older versions"
        );
        assert!(latest_union.satisfies_with_dist_tag(&latest, Some(&latest)));
        assert!(latest_union.satisfies_with_dist_tag(&next, Some(&latest)));

        let v_tag = NpmRange::parse_registry_spec("^3.0.0 || v2-next")
            .expect("real-world dist-tags like v2-next must parse in unions");
        let v2_next = NpmVersion::parse("2.0.0-next.1").unwrap();
        assert!(v_tag.satisfies_with_dist_tag(&v2_next, Some(&v2_next)));
    }

    #[test]
    fn wildcard_and_latest_match_prerelease_only_packages_without_regressing_stable_packages() {
        let star = NpmRange::parse("*").unwrap();
        let empty = NpmRange::parse("").unwrap();
        let latest = NpmRange::parse_registry_spec("latest").unwrap();
        let caret = NpmRange::parse("^1.0.0").unwrap();
        assert!(star.is_wildcard());
        assert!(empty.is_wildcard());
        assert!(!latest.is_wildcard());
        assert!(!caret.is_wildcard());

        let alpha = NpmVersion::parse("11.37.2-alpha.1").unwrap();
        let alpha_older = NpmVersion::parse("11.37.2-alpha.0").unwrap();
        let stable = NpmVersion::parse("1.0.0").unwrap();

        // Standard node-semver range semantics remain unchanged for `NpmRange::satisfies`;
        // explicit `latest` matches a prerelease only when `dist-tags.latest` points to it.
        assert!(!star.satisfies(&alpha));
        assert!(latest.satisfies_with_dist_tag(&alpha, Some(&alpha)));
        assert!(!latest.satisfies_with_dist_tag(&alpha, Some(&stable)));

        // Prerelease-only package: `*` and `latest` match prereleases.
        let prerelease_only = crate::provider::CachedPackageInfo::from_manifest_versions(
            None,
            true,
            true,
            std::collections::HashSet::new(),
            std::collections::HashSet::new(),
            true,
            Some(alpha.clone()),
            vec![
                crate::provider::ManifestVersion {
                    version: alpha.clone(),
                    dependencies: Vec::new(),
                    peer_dependencies: Vec::new(),
                    node_engine: None,
                    platform: None,
                    dist: crate::provider::CachedDistInfo::default(),
                },
                crate::provider::ManifestVersion {
                    version: alpha_older.clone(),
                    dependencies: Vec::new(),
                    peer_dependencies: Vec::new(),
                    node_engine: None,
                    platform: None,
                    dist: crate::provider::CachedDistInfo::default(),
                },
            ],
        );
        assert!(prerelease_only.range_satisfies(&star, &alpha));
        assert!(prerelease_only.range_satisfies(&empty, &alpha_older));
        assert!(prerelease_only.range_satisfies(&latest, &alpha));
        assert!(prerelease_only.range_satisfies(&latest, &alpha_older));
        assert!(!prerelease_only.range_satisfies(&caret, &alpha));

        // Mixed package with stable version + newer prerelease: `*` must NOT pick prerelease.
        let mixed = crate::provider::CachedPackageInfo::from_manifest_versions(
            None,
            true,
            true,
            std::collections::HashSet::new(),
            std::collections::HashSet::new(),
            true,
            Some(stable.clone()),
            vec![
                crate::provider::ManifestVersion {
                    version: alpha.clone(),
                    dependencies: Vec::new(),
                    peer_dependencies: Vec::new(),
                    node_engine: None,
                    platform: None,
                    dist: crate::provider::CachedDistInfo::default(),
                },
                crate::provider::ManifestVersion {
                    version: stable.clone(),
                    dependencies: Vec::new(),
                    peer_dependencies: Vec::new(),
                    node_engine: None,
                    platform: None,
                    dist: crate::provider::CachedDistInfo::default(),
                },
            ],
        );
        assert!(mixed.range_satisfies(&star, &stable));
        assert!(!mixed.range_satisfies(&star, &alpha));

        // Even if dist-tags.latest is moved to a prerelease on a package that has
        // stable versions, `*` must NOT silently downgrade/select the prerelease.
        let mixed_prerelease_latest = crate::provider::CachedPackageInfo::from_manifest_versions(
            None,
            true,
            true,
            std::collections::HashSet::new(),
            std::collections::HashSet::new(),
            true,
            Some(alpha.clone()),
            vec![
                crate::provider::ManifestVersion {
                    version: alpha.clone(),
                    dependencies: Vec::new(),
                    peer_dependencies: Vec::new(),
                    node_engine: None,
                    platform: None,
                    dist: crate::provider::CachedDistInfo::default(),
                },
                crate::provider::ManifestVersion {
                    version: stable.clone(),
                    dependencies: Vec::new(),
                    peer_dependencies: Vec::new(),
                    node_engine: None,
                    platform: None,
                    dist: crate::provider::CachedDistInfo::default(),
                },
            ],
        );
        assert!(mixed_prerelease_latest.range_satisfies(&star, &stable));
        assert!(!mixed_prerelease_latest.range_satisfies(&star, &alpha));

        // PubGrub fallback must also match prerelease-only packages for `""`, `"x"`, and tagless `"latest"`.
        let x_range = NpmRange::parse("x").unwrap();
        let avail = vec![alpha.clone(), alpha_older];
        assert!(
            empty
                .to_pubgrub_ranges_with_dist_tag(&avail, None)
                .contains(&alpha)
        );
        assert!(
            x_range
                .to_pubgrub_ranges_with_dist_tag(&avail, None)
                .contains(&alpha)
        );
        assert!(
            latest
                .to_pubgrub_ranges_with_dist_tag(&avail, None)
                .contains(&alpha)
        );
    }

    #[test]
    fn latest_dist_tag_selects_prerelease_latest_while_preserving_stable_fallback() {
        let latest = NpmRange::parse_registry_spec("latest").unwrap();
        let star = NpmRange::parse("*").unwrap();
        let stable = NpmVersion::parse("0.17.4").unwrap();
        let prerelease_latest = NpmVersion::parse("1.0.0-beta.15").unwrap();
        let newer_prerelease = NpmVersion::parse("2.0.0-alpha.1").unwrap();

        assert!(
            latest.satisfies_with_dist_tag(&prerelease_latest, Some(&prerelease_latest)),
            "explicit latest tag pointing to a prerelease must satisfy that prerelease"
        );
        assert!(
            latest.satisfies_with_dist_tag(&stable, Some(&prerelease_latest)),
            "older stable version must remain eligible for cooldown fallback under latest"
        );
        assert!(
            !latest.satisfies_with_dist_tag(&newer_prerelease, Some(&prerelease_latest)),
            "untagged newer prerelease must not satisfy latest"
        );
        assert!(
            !latest.satisfies_with_dist_tag(&prerelease_latest, Some(&stable)),
            "prerelease must not satisfy latest when latest points to a stable release"
        );
        assert!(
            !star.satisfies(&prerelease_latest),
            "plain wildcard `*` must still reject prereleases"
        );
    }

    #[test]
    fn ranges_overlap_enforces_discrete_boundaries_and_prerelease_tuple_eligibility() {
        let caret_18_1 = NpmRange::parse("^18.1.0").unwrap();
        let pre_18_2 = NpmRange::parse(">=18.2.0-beta.1 <18.2.0").unwrap();
        assert!(
            !pre_18_2.ranges_overlap(&caret_18_1) && !caret_18_1.ranges_overlap(&pre_18_2),
            "prerelease-only window on 18.2.0 has no version admissible by ^18.1.0"
        );

        let pre_18_2_wide = NpmRange::parse(">=18.2.0-alpha.1 <19.0.0").unwrap();
        assert!(
            pre_18_2_wide.ranges_overlap(&caret_18_1) && caret_18_1.ranges_overlap(&pre_18_2_wide),
            ">=18.2.0-alpha.1 <19.0.0 and ^18.1.0 overlap at stable 18.2.0"
        );
        assert!(
            pre_18_2.ranges_overlap(&pre_18_2_wide),
            "two ranges sharing the 18.2.0 prerelease tuple must overlap"
        );

        let pre_18_2_strict = NpmRange::parse(">18.2.0-beta.1 <18.2.0").unwrap();
        assert!(
            pre_18_2_strict.ranges_overlap(&pre_18_2_wide),
            "strict prerelease lower bound with shared tuple must overlap"
        );

        let lt_18_1_2 = NpmRange::parse("<18.1.2").unwrap();
        let gt_18_1_1 = NpmRange::parse(">18.1.1").unwrap();
        assert!(
            !lt_18_1_2.ranges_overlap(&gt_18_1_1) && !gt_18_1_1.ranges_overlap(&lt_18_1_2),
            "discrete empty gap between >18.1.1 and <18.1.2 has no shared version"
        );

        let lt_18_1_3 = NpmRange::parse("<18.1.3").unwrap();
        assert!(
            lt_18_1_3.ranges_overlap(&gt_18_1_1),
            ">18.1.1 and <18.1.3 overlap at 18.1.2"
        );

        let union_left = NpmRange::parse(">=18.2.0-beta.1 <18.2.0 || ^19.0.0").unwrap();
        let union_right = NpmRange::parse("^18.1.0 || ^19.0.0").unwrap();
        assert!(
            union_left.ranges_overlap(&union_right),
            "union ranges must check all OR alternatives and match at ^19.0.0"
        );
    }

    #[test]
    fn ranges_overlap_handles_integer_limit_overflow_witnesses() {
        let caret_1_0 = NpmRange::parse("^1.0.0").unwrap();
        let gt_max_patch = NpmRange::parse(">1.0.900719925474099").unwrap();
        assert!(
            gt_max_patch.ranges_overlap(&caret_1_0) && caret_1_0.ranges_overlap(&gt_max_patch),
            ">1.0.900719925474099 and ^1.0.0 both accept 1.1.0"
        );

        let gte_1_0 = NpmRange::parse(">=1.0.0").unwrap();
        let gt_max_minor_patch = NpmRange::parse(">1.900719925474099.900719925474099").unwrap();
        assert!(
            gt_max_minor_patch.ranges_overlap(&gte_1_0)
                && gte_1_0.ranges_overlap(&gt_max_minor_patch),
            ">1.900719925474099.900719925474099 and >=1.0.0 both accept 2.0.0"
        );

        let gt_all_max =
            NpmRange::parse(">900719925474099.900719925474099.900719925474099").unwrap();
        assert!(
            gt_all_max.ranges_overlap(&gte_1_0) && gte_1_0.ranges_overlap(&gt_all_max),
            "overflow preventing witness construction must conservatively return true"
        );

        // Values above node_semver::MAX_SAFE_INTEGER are rejected at parse time.
        assert!(NpmRange::parse(">1.0.9007199254740991").is_err());

        // Empty intersections with no lower bound (`min_version() == None`) must
        // return false even when the other side contains a MAX_SAFE_INTEGER bound.
        let empty_or_high =
            NpmRange::parse("<0.0.0 || >=900719925474099.900719925474099.0").unwrap();
        let below_high = NpmRange::parse("<900719925474099.900719925474099.0").unwrap();
        assert!(
            !empty_or_high.ranges_overlap(&below_high)
                && !below_high.ranges_overlap(&empty_or_high),
            "<0.0.0 || >=MAX.MAX.0 and <MAX.MAX.0 share no version"
        );

        // A MAX_LENGTH prerelease lower bound whose `.0` successor exceeds MAX_LENGTH
        // still overlaps `<1.2.4` at the stable floor `1.2.3`.
        let long_pre = format!(">1.2.3-{}", "a".repeat(249));
        let gt_long_pre = NpmRange::parse(&long_pre).unwrap();
        let lt_1_2_4 = NpmRange::parse("<1.2.4").unwrap();
        assert!(
            gt_long_pre.ranges_overlap(&lt_1_2_4) && lt_1_2_4.ranges_overlap(&gt_long_pre),
            "long prerelease lower bound near MAX_LENGTH overlaps <1.2.4 at stable floor 1.2.3"
        );
    }
}
