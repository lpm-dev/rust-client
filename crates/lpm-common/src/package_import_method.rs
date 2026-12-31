use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub const PACKAGE_IMPORT_METHOD_KEY: &str = "package-import-method";
pub const ENV_PACKAGE_IMPORT_METHOD: &str = "LPM_PACKAGE_IMPORT_METHOD";
pub const PACKAGE_IMPORT_METHOD_VALUES: &[&str] = &["auto", "hardlink", "clone", "copy"];

/// How LPM materializes immutable store files into project `node_modules/`.
///
/// Ordered monotonically by isolation strength:
/// `Hardlink (0) < Auto (1) < Clone (2) < Copy (3)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackageImportMethod {
    Hardlink,
    #[default]
    Auto,
    Clone,
    Copy,
}

impl PackageImportMethod {
    /// Monotonic isolation rank: `Hardlink (0) < Auto (1) < Clone (2) < Copy (3)`.
    #[inline]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Hardlink => 0,
            Self::Auto => 1,
            Self::Clone => 2,
            Self::Copy => 3,
        }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hardlink => "hardlink",
            Self::Auto => "auto",
            Self::Clone => "clone",
            Self::Copy => "copy",
        }
    }

    /// Return the stricter (higher isolation rank) of `self` and `other`.
    #[inline]
    pub const fn stricter(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    /// Return `true` when `self` has strictly weaker isolation than `floor`.
    #[inline]
    pub const fn loosens(self, floor: Self) -> bool {
        self.rank() < floor.rank()
    }

    /// Return `true` when moving from `previous` to `next` tightens on-disk
    /// materialization guarantees enough to require detaching or restaging
    /// existing entries:
    /// - moving from a hardlink-allowing method (`Hardlink`/`Auto`) to a
    ///   non-hardlink method (`Clone`/`Copy`), or
    /// - moving from a reflink-allowing method (`Auto`/`Hardlink`/`Clone`) to
    ///   `Copy`.
    ///
    /// Moving between `Hardlink` and `Auto` does not tighten materialization
    /// guarantees because both permit read-only hardlinks.
    #[inline]
    pub const fn tightens_materialization(previous: Self, next: Self) -> bool {
        (previous.allows_hardlinks() && !next.allows_hardlinks())
            || (previous.allows_reflink() && !next.allows_reflink())
    }

    /// Parse a canonical configuration value (`auto | hardlink | clone | copy`).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            Some(Self::Auto)
        } else if trimmed.eq_ignore_ascii_case("hardlink") {
            Some(Self::Hardlink)
        } else if trimmed.eq_ignore_ascii_case("clone") {
            Some(Self::Clone)
        } else if trimmed.eq_ignore_ascii_case("copy") {
            Some(Self::Copy)
        } else {
            None
        }
    }

    /// Parse an `.npmrc` `package-import-method` value, also accepting pnpm's
    /// `"clone-or-copy"` alias as [`Self::Clone`].
    pub fn parse_npmrc(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("clone-or-copy") {
            return Some(Self::Clone);
        }
        Self::parse(trimmed)
    }

    /// Whether hardlinking read-only store files is allowed under this method.
    #[inline]
    pub const fn allows_hardlinks(self) -> bool {
        matches!(self, Self::Auto | Self::Hardlink)
    }

    /// Whether CoW reflinks / `clonefile` / ReFS block clones are allowed.
    #[inline]
    pub const fn allows_reflink(self) -> bool {
        !matches!(self, Self::Copy)
    }

    /// Whether Linux/Windows store objects should be extracted as read-only
    /// immutable files suitable for hardlinking.
    #[inline]
    pub const fn extracts_readonly_hardlink_objects(self) -> bool {
        self.allows_hardlinks()
    }
}

impl fmt::Display for PackageImportMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PackageImportMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            format!(
                "invalid `{PACKAGE_IMPORT_METHOD_KEY}` value '{s}'; must be one of: {}",
                PACKAGE_IMPORT_METHOD_VALUES.join(" | ")
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_rank_orders_hardlink_auto_clone_copy() {
        assert_eq!(PackageImportMethod::Hardlink.rank(), 0);
        assert_eq!(PackageImportMethod::Auto.rank(), 1);
        assert_eq!(PackageImportMethod::Clone.rank(), 2);
        assert_eq!(PackageImportMethod::Copy.rank(), 3);

        assert!(PackageImportMethod::Hardlink.loosens(PackageImportMethod::Auto));
        assert!(PackageImportMethod::Auto.loosens(PackageImportMethod::Clone));
        assert!(PackageImportMethod::Clone.loosens(PackageImportMethod::Copy));
        assert!(!PackageImportMethod::Copy.loosens(PackageImportMethod::Copy));
        assert!(!PackageImportMethod::Copy.loosens(PackageImportMethod::Auto));

        assert_eq!(
            PackageImportMethod::Auto.stricter(PackageImportMethod::Copy),
            PackageImportMethod::Copy
        );
        assert_eq!(
            PackageImportMethod::Clone.stricter(PackageImportMethod::Hardlink),
            PackageImportMethod::Clone
        );
    }

    #[test]
    fn parse_and_npmrc_alias_handle_valid_and_invalid_values() {
        assert_eq!(
            PackageImportMethod::parse("auto"),
            Some(PackageImportMethod::Auto)
        );
        assert_eq!(
            PackageImportMethod::parse(" HARDLINK "),
            Some(PackageImportMethod::Hardlink)
        );
        assert_eq!(
            PackageImportMethod::parse("Clone"),
            Some(PackageImportMethod::Clone)
        );
        assert_eq!(
            PackageImportMethod::parse("copy"),
            Some(PackageImportMethod::Copy)
        );
        assert_eq!(PackageImportMethod::parse("clone-or-copy"), None);
        assert_eq!(PackageImportMethod::parse("symlink"), None);
        assert_eq!(
            PackageImportMethod::parse_npmrc("clone-or-copy"),
            Some(PackageImportMethod::Clone)
        );
        assert_eq!(
            PackageImportMethod::parse_npmrc(" CLONE-OR-COPY "),
            Some(PackageImportMethod::Clone)
        );
        assert_eq!(PackageImportMethod::parse_npmrc("unknown"), None);
    }

    #[test]
    fn capability_helpers_match_import_method_contract() {
        assert!(PackageImportMethod::Hardlink.allows_hardlinks());
        assert!(PackageImportMethod::Auto.allows_hardlinks());
        assert!(!PackageImportMethod::Clone.allows_hardlinks());
        assert!(!PackageImportMethod::Copy.allows_hardlinks());

        assert!(PackageImportMethod::Hardlink.allows_reflink());
        assert!(PackageImportMethod::Auto.allows_reflink());
        assert!(PackageImportMethod::Clone.allows_reflink());
        assert!(!PackageImportMethod::Copy.allows_reflink());
    }
}
