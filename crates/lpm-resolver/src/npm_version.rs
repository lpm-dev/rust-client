//! npm-compatible version type for PubGrub and the greedy resolver.
//!
//! Wraps `lpm_semver::Version` (32-byte compact representation with inline
//! short prereleases) to preserve npm ordering semantics (pre-release <
//! release, build metadata ignored in equality/ordering/hashing).

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

/// Version type compatible with PubGrub's `Ranges<V>`.
///
/// Wraps a compact parsed semver version with npm-compatible ordering.
/// Two versions are equal if they have the same major.minor.patch and pre-release
/// (build metadata is ignored per semver spec).
#[derive(Clone, Debug, Eq)]
#[repr(transparent)]
pub struct NpmVersion {
    inner: lpm_semver::Version,
}

const _: () = assert!(std::mem::size_of::<NpmVersion>() == 32);

impl NpmVersion {
    #[inline]
    pub fn new(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            inner: lpm_semver::Version::new(major, minor, patch),
        }
    }

    #[inline]
    pub fn parse(input: &str) -> Result<Self, String> {
        lpm_semver::Version::parse(input)
            .map(|inner| Self { inner })
            .map_err(|e| match e {
                lpm_common::LpmError::InvalidVersion(msg) => {
                    let prefix = format!("{input}: ");
                    let detail = msg.strip_prefix(&prefix).unwrap_or(&msg);
                    format!("invalid version '{input}': {detail}")
                }
                other => format!("invalid version '{input}': {other}"),
            })
    }

    #[inline]
    pub(crate) fn parse_exact_candidate(input: &str) -> Option<Self> {
        lpm_semver::Version::parse_exact_candidate(input).map(|inner| Self { inner })
    }

    #[inline]
    pub(crate) fn from_semver(inner: lpm_semver::Version) -> Self {
        Self { inner }
    }

    #[inline]
    pub(crate) fn from_semver_ref(inner: &lpm_semver::Version) -> &Self {
        // SAFETY: `NpmVersion` is `#[repr(transparent)]` over `lpm_semver::Version`.
        unsafe { &*(inner as *const lpm_semver::Version as *const Self) }
    }

    #[inline]
    pub(crate) fn as_semver(&self) -> &lpm_semver::Version {
        &self.inner
    }

    #[inline]
    pub(crate) fn into_semver(self) -> lpm_semver::Version {
        self.inner
    }

    #[inline]
    pub fn major(&self) -> u64 {
        self.inner.major()
    }

    #[inline]
    pub fn minor(&self) -> u64 {
        self.inner.minor()
    }

    #[inline]
    pub fn patch(&self) -> u64 {
        self.inner.patch()
    }

    #[inline]
    pub fn is_prerelease(&self) -> bool {
        self.inner.is_prerelease()
    }

    #[inline]
    pub(crate) fn has_build(&self) -> bool {
        self.inner.has_build()
    }

    pub fn to_node_semver(&self) -> node_semver::Version {
        self.inner.to_node_semver()
    }
}

impl fmt::Display for NpmVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

impl PartialEq for NpmVersion {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.inner == other.inner
    }
}

impl PartialOrd for NpmVersion {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NpmVersion {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        self.inner.cmp(&other.inner)
    }
}

impl Hash for NpmVersion {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.inner.hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_display() {
        let v = NpmVersion::parse("1.2.3").unwrap();
        assert_eq!(v.to_string(), "1.2.3");
        assert_eq!(v.major(), 1);
        assert_eq!(v.minor(), 2);
        assert_eq!(v.patch(), 3);
    }

    #[test]
    fn ordering() {
        let v1 = NpmVersion::parse("1.0.0").unwrap();
        let v2 = NpmVersion::parse("1.0.1").unwrap();
        let v3 = NpmVersion::parse("2.0.0").unwrap();
        assert!(v1 < v2);
        assert!(v2 < v3);
    }

    #[test]
    fn prerelease_less_than_release() {
        let pre = NpmVersion::parse("1.0.0-alpha").unwrap();
        let rel = NpmVersion::parse("1.0.0").unwrap();
        assert!(pre < rel);
    }

    #[test]
    fn equality_ignores_build() {
        let v1 = NpmVersion::parse("1.0.0+build1").unwrap();
        let v2 = NpmVersion::parse("1.0.0+build2").unwrap();
        // node_semver treats build metadata as irrelevant for comparison
        assert_eq!(v1, v2);
    }

    #[test]
    fn canonical_parsing_matches_node_semver() {
        let max = node_semver::MAX_SAFE_INTEGER;
        let mut inputs = vec![
            "0.0.0".to_owned(),
            "1.2.3".to_owned(),
            "01.002.0003".to_owned(),
            format!("{max}.{max}.{max}"),
            format!("{}.0.0", max + 1),
            format!("0.0.{}", u64::MAX),
            format!("0.0.{}0", u64::MAX),
            format!("{}1.2.3", "0".repeat(node_semver::MAX_LENGTH - 5)),
            format!("{}1.2.3", "0".repeat(node_semver::MAX_LENGTH - 4)),
            String::new(),
            "1".to_owned(),
            "1.2".to_owned(),
            "1.2.".to_owned(),
            ".1.2".to_owned(),
            "1..2".to_owned(),
            "1.2.3.4".to_owned(),
            "v1.2.3".to_owned(),
            "V1.2.3".to_owned(),
            "=1.2.3".to_owned(),
            " 1.2.3".to_owned(),
            "1.2.3 ".to_owned(),
            "1.2.3-0".to_owned(),
            "1.2.3+7".to_owned(),
            "1.2.3-rc.1+build.5".to_owned(),
            "1.2.3--".to_owned(),
            "1.2.3--a.-".to_owned(),
            "1.2.3-0123.00".to_owned(),
            "1.2.3-18446744073709551615".to_owned(),
            "1.2.3-18446744073709551616".to_owned(),
            "1.2.3-a..b".to_owned(),
            "1.2.3-a.".to_owned(),
            "1.2.3-".to_owned(),
            "1.2.3+".to_owned(),
            "1.2.3-+b".to_owned(),
            "1.2.3+b+c".to_owned(),
            "1.2.3+b-c.-".to_owned(),
            "1.2.3alpha".to_owned(),
            "1.2.3-canary-6230622a1-20230525".to_owned(),
            "19.0.0-experimental-6230622a1-20230525+sha.abc".to_owned(),
            "1.2.3-ı".to_owned(),
            "1.2.3-é".to_owned(),
            "1.2.3-a_b".to_owned(),
            "１.2.3".to_owned(),
            "1.2.3\n".to_owned(),
            "-1.2.3".to_owned(),
            "+1.2.3".to_owned(),
        ];
        let alphabet = b"0123456789.v-+ aZ";
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..200_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let len = (state % 13) as usize;
            let mut input = String::with_capacity(len);
            let mut bits = state;
            for _ in 0..len {
                input.push(char::from(
                    alphabet[(bits % alphabet.len() as u64) as usize],
                ));
                bits /= alphabet.len() as u64;
            }
            inputs.push(input);
        }

        let tokens = [
            "0",
            "1",
            "00",
            "07",
            "42",
            "900719925474099",
            "900719925474100",
            "18446744073709551616",
            ".",
            ".",
            ".",
            "-",
            "+",
            "rc",
            "Z9",
            "-x",
            "1a",
            " ",
            "v",
            "é",
        ];
        for _ in 0..200_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut bits = state;
            let count = 1 + (bits % 10) as usize;
            bits /= 10;
            let mut input = String::new();
            for _ in 0..count {
                input.push_str(tokens[(bits % tokens.len() as u64) as usize]);
                bits = bits.rotate_right(5) ^ state;
            }
            inputs.push(input);
        }

        for input in inputs {
            let expected = node_semver::Version::parse(&input).ok();
            let parsed = NpmVersion::parse(&input).ok();
            let actual = parsed.as_ref().map(NpmVersion::to_node_semver);
            assert_eq!(actual, expected, "{input:?}");
            if let (Some(ver), Some(exp)) = (parsed, expected) {
                assert_eq!(ver.to_string(), exp.to_string(), "display {input:?}");
                assert_eq!(ver.has_build(), !exp.build.is_empty(), "build {input:?}");
                assert_eq!(ver.is_prerelease(), exp.is_prerelease(), "pre {input:?}");
            }
        }
    }

    #[test]
    fn hash_consistency() {
        use std::collections::HashSet;
        let v1 = NpmVersion::parse("1.0.0").unwrap();
        let v2 = NpmVersion::parse("1.0.0").unwrap();
        let mut set = HashSet::new();
        set.insert(v1);
        assert!(set.contains(&v2));
    }

    #[test]
    fn parse_error_message_is_not_doubled() {
        let err = NpmVersion::parse("not-a-version").unwrap_err();
        assert!(
            err.starts_with("invalid version 'not-a-version': "),
            "unexpected error prefix: {err}"
        );
        assert!(
            !err.contains("invalid version: not-a-version"),
            "error message should not double the 'invalid version' prefix: {err}"
        );
    }
}
