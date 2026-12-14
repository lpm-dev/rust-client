use lpm_common::LpmError;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;
use std::sync::Arc;

/// Maximum normalized prerelease length stored inline without heap allocation.
/// Chosen so `Version` packs cleanly into 32 bytes (2.25× smaller than `node_semver::Version`).
const MAX_INLINE_PRE_LEN: usize = 18;

/// npm-compatible version increment target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionBump {
    Patch,
    Minor,
    Major,
    PrePatch,
    PreMinor,
    PreMajor,
    Prerelease,
    Exact(String),
}

impl VersionBump {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
            Self::PrePatch => "prepatch",
            Self::PreMinor => "preminor",
            Self::PreMajor => "premajor",
            Self::Prerelease => "prerelease",
            Self::Exact(version) => version,
        }
    }
}

impl FromStr for VersionBump {
    type Err = LpmError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Ok(match input {
            "patch" => Self::Patch,
            "minor" => Self::Minor,
            "major" => Self::Major,
            "prepatch" => Self::PrePatch,
            "preminor" => Self::PreMinor,
            "premajor" => Self::PreMajor,
            "prerelease" => Self::Prerelease,
            exact => {
                Version::parse(exact)?;
                Self::Exact(exact.to_string())
            }
        })
    }
}

#[derive(Debug, Clone)]
enum VersionRepr {
    /// Plain `major.minor.patch` where components fit in `u32` (no prerelease or build).
    Release { major: u32, minor: u32, patch: u32 },
    /// `major.minor.patch-<pre>` where core fits in `u32`, build is empty, and normalized `<pre>` is `1..=18` UTF-8 bytes (ASCII for canonical parses).
    InlinePre {
        major: u32,
        minor: u32,
        patch: u32,
        len: u8,
        bytes: [u8; MAX_INLINE_PRE_LEN],
    },
    /// `major.minor.patch-<pre>` where core fits in `u32`, build is empty, and normalized `<pre>` exceeds 18 bytes.
    /// Allocates an exact-sized `Arc<str>` (`16 + pre.len()` bytes) instead of a fixed-size `HeapVersion`.
    HeapPre {
        major: u32,
        minor: u32,
        patch: u32,
        pre: Arc<str>,
    },
    /// Build metadata or core components exceeding `u32::MAX`.
    Heap(Arc<HeapVersion>),
}

/// Maximum combined prerelease+build length stored inline inside `HeapVersion`
/// so medium canary/experimental tags (e.g. `experimental-6230622a1-20230525`)
/// stay a single `Arc` allocation instead of two.
const MAX_HEAP_INLINE_TAIL_LEN: usize = 44;

#[derive(Debug, Clone)]
enum HeapTail {
    Inline {
        len: u8,
        bytes: [u8; MAX_HEAP_INLINE_TAIL_LEN],
    },
    Overflow(Box<str>),
}

impl HeapTail {
    fn from_parts(pre: &str, build: &str) -> Self {
        let total = pre.len() + build.len();
        if total <= MAX_HEAP_INLINE_TAIL_LEN {
            let mut bytes = [0u8; MAX_HEAP_INLINE_TAIL_LEN];
            bytes[..pre.len()].copy_from_slice(pre.as_bytes());
            bytes[pre.len()..total].copy_from_slice(build.as_bytes());
            Self::Inline {
                len: total as u8,
                bytes,
            }
        } else {
            let mut combined = String::with_capacity(total);
            combined.push_str(pre);
            combined.push_str(build);
            Self::Overflow(combined.into_boxed_str())
        }
    }

    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Inline { len, bytes } => {
                std::str::from_utf8(&bytes[..usize::from(*len)]).unwrap_or("")
            }
            Self::Overflow(boxed) => boxed,
        }
    }
}

#[derive(Debug, Clone)]
struct HeapVersion {
    major: u64,
    minor: u64,
    patch: u64,
    /// Normalized prerelease (`&tail[..pre_len]`) followed by normalized build (`&tail[pre_len..]`).
    tail: HeapTail,
    pre_len: u32,
    has_build: bool,
}

/// A parsed semantic version.
///
/// Supports the full semver 2.0.0 spec plus npm extensions:
/// - Pre-release: `1.0.0-alpha.1`
/// - Build metadata: `1.0.0+build.456`
///
/// Stored compactly in 32 bytes with zero heap allocations for all stable
/// versions and short prereleases (up to 18 ASCII bytes). Equality, ordering,
/// and hashing ignore build metadata per semver 2.0.0 and `node-semver`.
#[derive(Debug, Clone)]
pub struct Version {
    repr: VersionRepr,
}

const _: () = assert!(std::mem::size_of::<Version>() == 32);

impl Version {
    /// Construct a plain release version `major.minor.patch`.
    #[inline]
    pub fn new(major: u64, minor: u64, patch: u64) -> Self {
        if let (Ok(maj), Ok(min), Ok(pat)) = (
            u32::try_from(major),
            u32::try_from(minor),
            u32::try_from(patch),
        ) {
            return Self {
                repr: VersionRepr::Release {
                    major: maj,
                    minor: min,
                    patch: pat,
                },
            };
        }
        Self {
            repr: VersionRepr::Heap(Arc::new(HeapVersion {
                major,
                minor,
                patch,
                tail: HeapTail::from_parts("", ""),
                pre_len: 0,
                has_build: false,
            })),
        }
    }

    /// Parse a version string.
    ///
    /// Accepts standard semver (`1.2.3`) and npm's optional `v` prefix (`v1.2.3`).
    /// Partial versions such as `1.2` are ranges, not exact versions, and are rejected.
    pub fn parse(input: &str) -> Result<Self, LpmError> {
        if let Some(version) = parse_canonical(input) {
            return Ok(version);
        }
        let inner = node_semver::Version::parse(input)
            .map_err(|e| LpmError::InvalidVersion(format!("{input}: {e}")))?;
        Ok(Self::from_node_semver(inner))
    }

    /// Fast-path exact-version parse that skips full `node_semver` work when the
    /// leading byte cannot start an exact npm version string.
    #[inline]
    pub fn parse_exact_candidate(input: &str) -> Option<Self> {
        let first = *input.as_bytes().first()?;
        if !first.is_ascii_digit() && first != b'v' && first != b'V' {
            return None;
        }
        if let Some(version) = parse_canonical(input) {
            return Some(version);
        }
        node_semver::Version::parse(input)
            .ok()
            .map(Self::from_node_semver)
    }

    /// Convert an existing `node_semver::Version` into the compact representation.
    pub fn from_node_semver(version: node_semver::Version) -> Self {
        let pre_str = format_node_identifiers(&version.pre_release);
        let build_str = format_node_identifiers(&version.build);
        Self::from_normalized_parts(
            version.major,
            version.minor,
            version.patch,
            &pre_str,
            &build_str,
        )
    }

    /// Materialize a `node_semver::Version` for rare interop / complex range fallback.
    pub fn to_node_semver(&self) -> node_semver::Version {
        let pre = self.pre_str();
        let build = self.build_str();
        node_semver::Version {
            major: self.major(),
            minor: self.minor(),
            patch: self.patch(),
            pre_release: if pre.is_empty() {
                Vec::new()
            } else {
                parse_node_identifiers(pre)
            },
            build: if build.is_empty() {
                Vec::new()
            } else {
                parse_node_identifiers(build)
            },
        }
    }

    pub(crate) fn from_normalized_parts(
        major: u64,
        minor: u64,
        patch: u64,
        pre: &str,
        build: &str,
    ) -> Self {
        if let (Ok(maj), Ok(min), Ok(pat)) = (
            u32::try_from(major),
            u32::try_from(minor),
            u32::try_from(patch),
        ) && build.is_empty()
        {
            if pre.is_empty() {
                return Self {
                    repr: VersionRepr::Release {
                        major: maj,
                        minor: min,
                        patch: pat,
                    },
                };
            }
            if pre.len() <= MAX_INLINE_PRE_LEN {
                let mut bytes = [0u8; MAX_INLINE_PRE_LEN];
                bytes[..pre.len()].copy_from_slice(pre.as_bytes());
                return Self {
                    repr: VersionRepr::InlinePre {
                        major: maj,
                        minor: min,
                        patch: pat,
                        len: pre.len() as u8,
                        bytes,
                    },
                };
            }
            return Self {
                repr: VersionRepr::HeapPre {
                    major: maj,
                    minor: min,
                    patch: pat,
                    pre: Arc::from(pre),
                },
            };
        }
        Self {
            repr: VersionRepr::Heap(Arc::new(HeapVersion {
                major,
                minor,
                patch,
                tail: HeapTail::from_parts(pre, build),
                pre_len: u32::try_from(pre.len()).expect("prerelease length fits u32"),
                has_build: !build.is_empty(),
            })),
        }
    }

    #[inline]
    pub fn major(&self) -> u64 {
        match &self.repr {
            VersionRepr::Release { major, .. }
            | VersionRepr::InlinePre { major, .. }
            | VersionRepr::HeapPre { major, .. } => u64::from(*major),
            VersionRepr::Heap(heap) => heap.major,
        }
    }

    #[inline]
    pub fn minor(&self) -> u64 {
        match &self.repr {
            VersionRepr::Release { minor, .. }
            | VersionRepr::InlinePre { minor, .. }
            | VersionRepr::HeapPre { minor, .. } => u64::from(*minor),
            VersionRepr::Heap(heap) => heap.minor,
        }
    }

    #[inline]
    pub fn patch(&self) -> u64 {
        match &self.repr {
            VersionRepr::Release { patch, .. }
            | VersionRepr::InlinePre { patch, .. }
            | VersionRepr::HeapPre { patch, .. } => u64::from(*patch),
            VersionRepr::Heap(heap) => heap.patch,
        }
    }

    /// Returns the normalized prerelease portion (without leading `-`), or `""` if none.
    #[inline]
    pub fn pre_str(&self) -> &str {
        match &self.repr {
            VersionRepr::Release { .. } => "",
            VersionRepr::InlinePre { len, bytes, .. } => {
                // `bytes[..len]` is copied directly from a validated UTF-8 `&str`
                // (ASCII for canonical parses).
                std::str::from_utf8(&bytes[..usize::from(*len)]).unwrap_or("")
            }
            VersionRepr::HeapPre { pre, .. } => pre,
            VersionRepr::Heap(heap) => &heap.tail.as_str()[..heap.pre_len as usize],
        }
    }

    /// Returns a copy of this version with build metadata stripped (reusing compact
    /// `Release`/`InlinePre`/`HeapPre` representations when build metadata was the
    /// only reason for `Heap`).
    #[inline]
    pub(crate) fn without_build(&self) -> Self {
        if !self.has_build() {
            return self.clone();
        }
        Self::from_normalized_parts(self.major(), self.minor(), self.patch(), self.pre_str(), "")
    }

    /// Returns the normalized build metadata portion (without leading `+`), or `""` if none.
    #[inline]
    pub fn build_str(&self) -> &str {
        match &self.repr {
            VersionRepr::Release { .. }
            | VersionRepr::InlinePre { .. }
            | VersionRepr::HeapPre { .. } => "",
            VersionRepr::Heap(heap) => &heap.tail.as_str()[heap.pre_len as usize..],
        }
    }

    /// Returns `true` if this version carries build metadata (`+...`).
    #[inline]
    pub fn has_build(&self) -> bool {
        match &self.repr {
            VersionRepr::Release { .. }
            | VersionRepr::InlinePre { .. }
            | VersionRepr::HeapPre { .. } => false,
            VersionRepr::Heap(heap) => heap.has_build,
        }
    }

    /// Returns the pre-release identifiers, if any.
    /// e.g., `1.0.0-beta.1` → `["beta", "1"]`
    pub fn pre_release(&self) -> Vec<String> {
        let pre = self.pre_str();
        if pre.is_empty() {
            Vec::new()
        } else {
            pre.split('.').map(str::to_owned).collect()
        }
    }

    /// Returns the build metadata, if any.
    /// e.g., `1.0.0+build.456` → `["build", "456"]`
    pub fn build_metadata(&self) -> Vec<String> {
        let build = self.build_str();
        if build.is_empty() {
            Vec::new()
        } else {
            build.split('.').map(str::to_owned).collect()
        }
    }

    /// Whether this is a pre-release version (has pre-release identifiers).
    #[inline]
    pub fn is_prerelease(&self) -> bool {
        match &self.repr {
            VersionRepr::Release { .. } => false,
            VersionRepr::InlinePre { .. } | VersionRepr::HeapPre { .. } => true,
            VersionRepr::Heap(heap) => heap.pre_len > 0,
        }
    }

    /// Compare `(major, minor, patch)` tuples without inspecting prerelease or build.
    #[inline]
    pub fn same_core(&self, other: &Self) -> bool {
        self.major() == other.major()
            && self.minor() == other.minor()
            && self.patch() == other.patch()
    }

    /// Increment this version using npm's `npm version` semantics.
    pub fn bump(&self, bump: &VersionBump) -> Result<Self, LpmError> {
        let checked_inc = |component: u64, name: &str| -> Result<u64, LpmError> {
            component.checked_add(1).ok_or_else(|| {
                LpmError::InvalidVersion(format!("{name} version component is too large to bump"))
            })
        };
        match bump {
            VersionBump::Patch => {
                if self.is_prerelease() {
                    Version::parse(&format!(
                        "{}.{}.{}",
                        self.major(),
                        self.minor(),
                        self.patch()
                    ))
                } else {
                    Version::parse(&format!(
                        "{}.{}.{}",
                        self.major(),
                        self.minor(),
                        checked_inc(self.patch(), "patch")?
                    ))
                }
            }
            VersionBump::Minor => {
                if self.is_prerelease() && self.patch() == 0 {
                    Version::parse(&format!("{}.{}.0", self.major(), self.minor()))
                } else {
                    Version::parse(&format!(
                        "{}.{}.0",
                        self.major(),
                        checked_inc(self.minor(), "minor")?
                    ))
                }
            }
            VersionBump::Major => {
                if self.is_prerelease() && self.minor() == 0 && self.patch() == 0 {
                    Version::parse(&format!("{}.0.0", self.major()))
                } else {
                    Version::parse(&format!("{}.0.0", checked_inc(self.major(), "major")?))
                }
            }
            VersionBump::PrePatch => Version::parse(&format!(
                "{}.{}.{}-0",
                self.major(),
                self.minor(),
                checked_inc(self.patch(), "patch")?
            )),
            VersionBump::PreMinor => Version::parse(&format!(
                "{}.{}.0-0",
                self.major(),
                checked_inc(self.minor(), "minor")?
            )),
            VersionBump::PreMajor => {
                Version::parse(&format!("{}.0.0-0", checked_inc(self.major(), "major")?))
            }
            VersionBump::Prerelease => {
                if self.is_prerelease() {
                    let pre = increment_prerelease(self.pre_release())?;
                    Version::parse(&format!(
                        "{}.{}.{}-{}",
                        self.major(),
                        self.minor(),
                        self.patch(),
                        pre.join(".")
                    ))
                } else {
                    Version::parse(&format!(
                        "{}.{}.{}-0",
                        self.major(),
                        self.minor(),
                        checked_inc(self.patch(), "patch")?
                    ))
                }
            }
            VersionBump::Exact(version) => Version::parse(version),
        }
    }
}

/// Parses `MAJOR.MINOR.PATCH[-PRERELEASE][+BUILD]` written in ASCII exactly
/// as `node-semver` does, including its leading zeros, length limit, integer
/// ceiling and identifier typing, without running its general parser.
/// Anything outside that form, such as a `v` prefix or whitespace, is left to
/// `node-semver`.
pub(crate) fn parse_canonical(input: &str) -> Option<Version> {
    if input.len() > node_semver::MAX_LENGTH {
        return None;
    }
    let (core, build_opt) = match input.split_once('+') {
        Some((core, build)) => (core, Some(build)),
        None => (input, None),
    };
    let (release, pre_opt) = match core.split_once('-') {
        Some((release, pre_release)) => (release, Some(pre_release)),
        None => (core, None),
    };
    let mut components = release.as_bytes().split(|byte| *byte == b'.');
    let major = release_component(components.next()?)?;
    let minor = release_component(components.next()?)?;
    let patch = release_component(components.next()?)?;
    if components.next().is_some() {
        return None;
    }

    if pre_opt.is_none() && build_opt.is_none() {
        return Some(Version::new(major, minor, patch));
    }

    let pre = match pre_opt {
        Some(raw) => normalize_identifiers_cow(raw)?,
        None => std::borrow::Cow::Borrowed(""),
    };
    let build = match build_opt {
        Some(raw) => normalize_identifiers_cow(raw)?,
        None => std::borrow::Cow::Borrowed(""),
    };

    Some(Version::from_normalized_parts(
        major,
        minor,
        patch,
        pre.as_ref(),
        build.as_ref(),
    ))
}

#[inline]
fn release_component(digits: &[u8]) -> Option<u64> {
    let value = parse_ascii_u64(digits)?;
    (value <= node_semver::MAX_SAFE_INTEGER).then_some(value)
}

#[inline]
pub(crate) fn parse_ascii_u64(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &byte in digits {
        let digit = byte.wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(value)
}

/// Validates a dot-separated identifier list and canonicalizes numeric
/// identifiers with leading zeros (matching `node-semver`'s `Identifier::Numeric`
/// display and equality). Borrows `list` directly with zero stack buffer
/// initialization when already canonical.
fn normalize_identifiers_cow(list: &str) -> Option<std::borrow::Cow<'_, str>> {
    let mut needs_rewrite = false;
    for segment in list.split('.') {
        let bytes = segment.as_bytes();
        if bytes.is_empty()
            || !bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return None;
        }
        if bytes.len() > 1 && bytes[0] == b'0' && parse_ascii_u64(bytes).is_some() {
            needs_rewrite = true;
        }
    }
    if !needs_rewrite {
        return Some(std::borrow::Cow::Borrowed(list));
    }

    let mut out = String::with_capacity(list.len());
    for (idx, segment) in list.split('.').enumerate() {
        if idx > 0 {
            out.push('.');
        }
        let bytes = segment.as_bytes();
        if bytes.len() > 1 && bytes[0] == b'0' && parse_ascii_u64(bytes).is_some() {
            let trimmed = bytes
                .iter()
                .position(|&b| b != b'0')
                .map_or(&segment[segment.len() - 1..], |pos| &segment[pos..]);
            out.push_str(trimmed);
        } else {
            out.push_str(segment);
        }
    }
    Some(std::borrow::Cow::Owned(out))
}

fn format_node_identifiers(ids: &[node_semver::Identifier]) -> String {
    if ids.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for (idx, id) in ids.iter().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        match id {
            node_semver::Identifier::Numeric(n) => {
                use fmt::Write as _;
                let _ = write!(out, "{n}");
            }
            node_semver::Identifier::AlphaNumeric(s) => {
                // Canonicalize manually-constructed all-digit identifiers with leading zeros
                // so `Eq`, `Ord`, and `Hash` stay mutually consistent.
                let bytes = s.as_bytes();
                if bytes.len() > 1 && bytes[0] == b'0' && parse_ascii_u64(bytes).is_some() {
                    let trimmed = bytes
                        .iter()
                        .position(|&b| b != b'0')
                        .map_or(&s[s.len() - 1..], |pos| &s[pos..]);
                    out.push_str(trimmed);
                } else {
                    out.push_str(s);
                }
            }
        }
    }
    out
}

fn parse_node_identifiers(list: &str) -> Vec<node_semver::Identifier> {
    list.split('.')
        .map(|segment| match parse_ascii_u64(segment.as_bytes()) {
            Some(n) => node_semver::Identifier::Numeric(n),
            None => node_semver::Identifier::AlphaNumeric(segment.to_owned()),
        })
        .collect()
}

fn compare_prerelease(left: &str, right: &str) -> Ordering {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (false, false) => {}
    }
    if left == right {
        return Ordering::Equal;
    }
    let mut left_parts = left.split('.');
    let mut right_parts = right.split('.');
    loop {
        match (left_parts.next(), right_parts.next()) {
            (Some(a), Some(b)) => {
                if a == b {
                    continue;
                }
                let ord = match (parse_ascii_u64(a.as_bytes()), parse_ascii_u64(b.as_bytes())) {
                    (Some(na), Some(nb)) => na.cmp(&nb),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => a.cmp(b),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => return Ordering::Equal,
        }
    }
}

fn increment_prerelease(mut identifiers: Vec<String>) -> Result<Vec<String>, LpmError> {
    for identifier in identifiers.iter_mut().rev() {
        if let Ok(number) = identifier.parse::<u64>() {
            let next = number.checked_add(1).ok_or_else(|| {
                LpmError::InvalidVersion(
                    "prerelease numeric identifier is too large to increment".into(),
                )
            })?;
            *identifier = next.to_string();
            return Ok(identifiers);
        }
    }
    identifiers.push("0".to_string());
    Ok(identifiers)
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major(), self.minor(), self.patch())?;
        let pre = self.pre_str();
        if !pre.is_empty() {
            write!(f, "-{pre}")?;
        }
        let build = self.build_str();
        if !build.is_empty() {
            write!(f, "+{build}")?;
        }
        Ok(())
    }
}

impl PartialEq for Version {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.major() == other.major()
            && self.minor() == other.minor()
            && self.patch() == other.patch()
            && self.pre_str() == other.pre_str()
    }
}

impl Eq for Version {}

impl PartialOrd for Version {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.major()
            .cmp(&other.major())
            .then_with(|| self.minor().cmp(&other.minor()))
            .then_with(|| self.patch().cmp(&other.patch()))
            .then_with(|| compare_prerelease(self.pre_str(), other.pre_str()))
    }
}

impl Hash for Version {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.major().hash(state);
        self.minor().hash(state);
        self.patch().hash(state);
        self.pre_str().hash(state);
    }
}

impl Serialize for Version {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Version::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_version() {
        let v = Version::parse("1.2.3").unwrap();
        assert_eq!(v.major(), 1);
        assert_eq!(v.minor(), 2);
        assert_eq!(v.patch(), 3);
        assert!(!v.is_prerelease());
    }

    #[test]
    fn parse_prerelease() {
        let v = Version::parse("1.0.0-beta.1").unwrap();
        assert!(v.is_prerelease());
        assert_eq!(v.pre_release(), vec!["beta", "1"]);
    }

    #[test]
    fn parse_build_metadata() {
        let v = Version::parse("1.0.0+build.456").unwrap();
        assert_eq!(v.build_metadata(), vec!["build", "456"]);
        assert!(!v.is_prerelease());
    }

    #[test]
    fn parse_prerelease_and_build() {
        let v = Version::parse("1.0.0-alpha.1+build.123").unwrap();
        assert!(v.is_prerelease());
        assert_eq!(v.pre_release(), vec!["alpha", "1"]);
        assert_eq!(v.build_metadata(), vec!["build", "123"]);
    }

    #[test]
    fn version_comparison() {
        let v1 = Version::parse("1.0.0").unwrap();
        let v2 = Version::parse("1.0.1").unwrap();
        let v3 = Version::parse("2.0.0").unwrap();

        assert!(v1 < v2);
        assert!(v2 < v3);
        assert!(v1 < v3);
    }

    #[test]
    fn prerelease_is_less_than_release() {
        let pre = Version::parse("1.0.0-alpha").unwrap();
        let release = Version::parse("1.0.0").unwrap();
        assert!(pre < release);
    }

    #[test]
    fn version_equality() {
        let v1 = Version::parse("1.0.0").unwrap();
        let v2 = Version::parse("1.0.0").unwrap();
        assert_eq!(v1, v2);
    }

    #[test]
    fn display_format() {
        let v = Version::parse("1.2.3").unwrap();
        assert_eq!(v.to_string(), "1.2.3");
    }

    #[test]
    fn reject_invalid_version() {
        assert!(Version::parse("not-a-version").is_err());
    }

    #[test]
    fn serde_roundtrip() {
        let v = Version::parse("1.2.3-beta.1").unwrap();
        let json = serde_json::to_string(&v).unwrap();
        let parsed: Version = serde_json::from_str(&json).unwrap();
        assert_eq!(v, parsed);
    }

    #[test]
    fn bump_patch_releases_existing_prerelease() {
        let v = Version::parse("1.2.3-alpha.7").unwrap();
        assert_eq!(v.bump(&VersionBump::Patch).unwrap().to_string(), "1.2.3");
    }

    #[test]
    fn bump_prerelease_starts_next_patch_for_stable_version() {
        let v = Version::parse("1.2.3").unwrap();
        assert_eq!(
            v.bump(&VersionBump::Prerelease).unwrap().to_string(),
            "1.2.4-0"
        );
    }

    #[test]
    fn bump_prerelease_increments_numeric_identifier() {
        let v = Version::parse("1.2.3-alpha.7").unwrap();
        assert_eq!(
            v.bump(&VersionBump::Prerelease).unwrap().to_string(),
            "1.2.3-alpha.8"
        );
    }

    #[test]
    fn bump_prerelease_appends_numeric_identifier_when_missing() {
        let v = Version::parse("1.2.3-alpha.beta").unwrap();
        assert_eq!(
            v.bump(&VersionBump::Prerelease).unwrap().to_string(),
            "1.2.3-alpha.beta.0"
        );
    }

    #[test]
    fn bump_preminor_uses_numeric_prerelease_default() {
        let v = Version::parse("1.2.3").unwrap();
        assert_eq!(
            v.bump(&VersionBump::PreMinor).unwrap().to_string(),
            "1.3.0-0"
        );
    }

    #[test]
    fn bump_minor_releases_existing_minor_boundary_prerelease() {
        let v = Version::parse("1.3.0-0").unwrap();
        assert_eq!(v.bump(&VersionBump::Minor).unwrap().to_string(), "1.3.0");
    }

    #[test]
    fn bump_major_releases_existing_major_boundary_prerelease() {
        let v = Version::parse("2.0.0-0").unwrap();
        assert_eq!(v.bump(&VersionBump::Major).unwrap().to_string(), "2.0.0");
    }

    #[test]
    fn compact_version_representations_and_edge_cases_match_node_semver() {
        use std::collections::hash_map::DefaultHasher;

        assert_eq!(std::mem::size_of::<Version>(), 32);

        let max = node_semver::MAX_SAFE_INTEGER;
        let u32_over = u64::from(u32::MAX) + 1;
        let pre_18 = "a".repeat(MAX_INLINE_PRE_LEN);
        let pre_19 = "a".repeat(MAX_INLINE_PRE_LEN + 1);
        let pre_44 = "b".repeat(MAX_HEAP_INLINE_TAIL_LEN);
        let pre_45 = "b".repeat(MAX_HEAP_INLINE_TAIL_LEN + 1);

        let cases = [
            "0.0.0".to_owned(),
            "1.2.3".to_owned(),
            "01.002.0003".to_owned(),
            format!("1.2.3-{pre_18}"),
            format!("1.2.3-{pre_19}"),
            format!("1.2.3-{pre_44}"),
            format!("1.2.3-{pre_45}"),
            "1.2.3-canary.20260401.1".to_owned(),
            "1.2.3-0123.00+007.0".to_owned(),
            "1.2.3-123.0+999".to_owned(),
            "1.2.3-18446744073709551615".to_owned(),
            "1.2.3-18446744073709551616".to_owned(),
            "1.2.3-0000000000000000000018446744073709551616".to_owned(),
            "1.2.3--.-a.-".to_owned(),
            format!("{u32_over}.0.0"),
            format!("0.{u32_over}.0-rc.1"),
            format!("{max}.{max}.{max}"),
            "v1.2.3-alpha.1+sha.abc".to_owned(),
            "1.2.3alpha".to_owned(),
        ];

        let parsed: Vec<(Version, node_semver::Version)> = cases
            .iter()
            .map(|input| {
                let v = Version::parse(input).unwrap_or_else(|e| panic!("failed {input}: {e}"));
                let n = node_semver::Version::parse(input)
                    .unwrap_or_else(|e| panic!("node_semver failed {input}: {e}"));
                assert_eq!(v.to_string(), n.to_string(), "display {input}");
                assert_eq!(v.major(), n.major, "major {input}");
                assert_eq!(v.minor(), n.minor, "minor {input}");
                assert_eq!(v.patch(), n.patch, "patch {input}");
                assert_eq!(v.is_prerelease(), n.is_prerelease(), "pre {input}");
                assert_eq!(v.has_build(), !n.build.is_empty(), "build {input}");
                assert_eq!(v.to_node_semver(), n, "to_node_semver {input}");
                assert_eq!(
                    Version::from_node_semver(n.clone()),
                    v,
                    "from_node_semver {input}"
                );
                (v, n)
            })
            .collect();

        // Verify representation placement at inline/heap boundaries.
        assert!(matches!(parsed[1].0.repr, VersionRepr::Release { .. }));
        assert!(matches!(parsed[3].0.repr, VersionRepr::InlinePre { .. }));
        assert!(matches!(parsed[4].0.repr, VersionRepr::HeapPre { .. }));
        assert!(matches!(parsed[7].0.repr, VersionRepr::InlinePre { .. }));
        assert!(matches!(parsed[8].0.repr, VersionRepr::Heap(_)));

        // Pairwise Eq, Ord, and Hash consistency against node_semver::Version.
        for (va, na) in &parsed {
            for (vb, nb) in &parsed {
                assert_eq!(va == vb, na == nb, "eq {va} vs {vb}");
                assert_eq!(va.cmp(vb), na.cmp(nb), "ord {va} vs {vb}");
                if va == vb {
                    let mut ha = DefaultHasher::new();
                    let mut hb = DefaultHasher::new();
                    va.hash(&mut ha);
                    vb.hash(&mut hb);
                    assert_eq!(ha.finish(), hb.finish(), "hash {va} vs {vb}");
                }
            }
        }
    }

    #[test]
    fn from_node_semver_canonicalizes_manual_leading_zero_identifiers_for_eq_ord_hash() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let manual = Version::from_node_semver(node_semver::Version {
            major: 1,
            minor: 2,
            patch: 3,
            pre_release: vec![node_semver::Identifier::AlphaNumeric("01".to_string())],
            build: Vec::new(),
        });
        let numeric = Version::from_node_semver(node_semver::Version {
            major: 1,
            minor: 2,
            patch: 3,
            pre_release: vec![node_semver::Identifier::Numeric(1)],
            build: Vec::new(),
        });
        assert_eq!(manual, numeric);
        assert_eq!(manual.cmp(&numeric), Ordering::Equal);
        let mut h1 = DefaultHasher::new();
        let mut h2 = DefaultHasher::new();
        manual.hash(&mut h1);
        numeric.hash(&mut h2);
        assert_eq!(h1.finish(), h2.finish());
    }

    #[test]
    fn bump_returns_invalid_version_instead_of_overflowing_at_u64_max() {
        let max_major = Version::new(u64::MAX, 0, 0);
        assert!(max_major.bump(&VersionBump::Major).is_err());
        assert!(max_major.bump(&VersionBump::PreMajor).is_err());

        let max_minor = Version::new(0, u64::MAX, 0);
        assert!(max_minor.bump(&VersionBump::Minor).is_err());
        assert!(max_minor.bump(&VersionBump::PreMinor).is_err());

        let max_patch = Version::new(0, 0, u64::MAX);
        assert!(max_patch.bump(&VersionBump::Patch).is_err());
        assert!(max_patch.bump(&VersionBump::PrePatch).is_err());
        assert!(max_patch.bump(&VersionBump::Prerelease).is_err());
    }
}
