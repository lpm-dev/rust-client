//! What code owns about companion records: each known feature's records and
//! minimum policy, the access class of every kind, and which versions this
//! client supports.

use crate::marker::Level;

/// The kind every key-dependent feature shares.
pub const SHARED_KEY_KIND: &str = "key";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownFeature {
    pub name: &'static str,
    /// Every kind the feature lists, in the order its marker entry lists them.
    pub kinds: &'static [&'static str],
    /// Kinds that must exist while the feature is active.
    pub required: &'static [&'static str],
    pub minimum: Level,
    pub supported_versions: &'static [u16],
}

/// Versions 1 and 2 have the same record. Releases 0.82.0 to 0.89.0 apply
/// version 1 but can share what they build with it, through the remote task
/// cache or CI emission, so this client writes version 2, which they refuse.
pub const OVERRIDES: KnownFeature = KnownFeature {
    name: "overrides",
    kinds: &["overrides"],
    required: &["overrides"],
    minimum: Level::Refuse,
    supported_versions: &[1, 2],
};

pub const HISTORY: KnownFeature = KnownFeature {
    name: "history",
    kinds: &["history-head", "history", SHARED_KEY_KIND],
    required: &["history-head", SHARED_KEY_KIND],
    minimum: Level::Ignore,
    supported_versions: &[1],
};

/// History turned off: an entry with no records, so clients that don't know
/// it read it as an unknown feature at `ignore` and keep it.
pub const HISTORY_OFF: KnownFeature = KnownFeature {
    name: "history-off",
    kinds: &["history-off"],
    required: &[],
    minimum: Level::Ignore,
    supported_versions: &[1],
};

const RELEASES: KnownFeature = KnownFeature {
    name: "releases",
    kinds: &["releases-head", "releases", SHARED_KEY_KIND],
    required: &["releases-head", SHARED_KEY_KIND],
    minimum: Level::Ignore,
    supported_versions: &[],
};

const DETAILS: KnownFeature = KnownFeature {
    name: "details",
    kinds: &["meta", "notes"],
    required: &[],
    minimum: Level::Ignore,
    supported_versions: &[],
};

pub const PROTECTED: KnownFeature = KnownFeature {
    name: "protected",
    kinds: &["protection", "brokered"],
    required: &["protection"],
    minimum: Level::Refuse,
    supported_versions: &[],
};

const KNOWN_FEATURES: [KnownFeature; 6] = [
    OVERRIDES,
    HISTORY,
    HISTORY_OFF,
    RELEASES,
    DETAILS,
    PROTECTED,
];

pub fn known_feature(name: &str) -> Option<&'static KnownFeature> {
    KNOWN_FEATURES.iter().find(|feature| feature.name == name)
}

/// Whether this build supports `version` of feature `name`.
///
/// `PROTECTED.supported_versions` stays empty in production builds until
/// end-to-end activation lands; test builds with `internal-test-protected-v1`
/// may opt into `protected` v1 via `LPM_INTERNAL_TEST_ACCEPT_PROTECTED_V1=1`.
#[inline]
pub fn is_supported_feature_version(name: &str, version: u16) -> bool {
    #[cfg(feature = "internal-test-protected-v1")]
    if name == PROTECTED.name
        && version == 1
        && std::env::var_os("LPM_INTERNAL_TEST_ACCEPT_PROTECTED_V1").as_deref()
            == Some(std::ffi::OsStr::new("1"))
    {
        return true;
    }
    known_feature(name).is_some_and(|known| known.supported_versions.contains(&version))
}

/// Whether a known feature lists `kind`.
pub fn is_known_kind(kind: &str) -> bool {
    KNOWN_FEATURES
        .iter()
        .any(|feature| feature.kinds.contains(&kind))
}

/// The known feature that alone may list `kind`, or `None` for `key`, which
/// any feature may list, and for kinds no known feature owns.
pub fn reserved_owner(kind: &str) -> Option<&'static str> {
    if kind == SHARED_KEY_KIND {
        return None;
    }
    KNOWN_FEATURES
        .iter()
        .find(|feature| feature.kinds.contains(&kind))
        .map(|feature| feature.name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessClass {
    /// Readable without CLI approval: the marker and ciphertext parts.
    Open,
    /// The same CLI approval as the project's values item.
    FollowsValues,
}

/// A record's access class. Every kind follows values, unknown kinds
/// included (including `protection` and `brokered`, matching older Vault
/// reconciliation), except the parts of `history` and `releases`, which are
/// ciphertext under `key`.
pub fn record_access_class(kind: &str, part: Option<u16>) -> AccessClass {
    if part.is_some() && matches!(kind, "history" | "releases") {
        AccessClass::Open
    } else {
        AccessClass::FollowsValues
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_kinds_are_reserved_to_their_feature_and_key_is_shared() {
        assert_eq!(reserved_owner("overrides"), Some("overrides"));
        assert_eq!(reserved_owner("history-head"), Some("history"));
        assert_eq!(reserved_owner("releases"), Some("releases"));
        assert_eq!(reserved_owner("notes"), Some("details"));
        assert_eq!(reserved_owner("history-off"), Some("history-off"));
        assert_eq!(reserved_owner("protection"), Some("protected"));
        assert_eq!(reserved_owner("brokered"), Some("protected"));
        assert_eq!(reserved_owner("key"), None);
        assert_eq!(reserved_owner("future-kind"), None);
    }

    #[test]
    fn only_history_and_release_parts_are_open() {
        assert_eq!(record_access_class("history", Some(0)), AccessClass::Open);
        assert_eq!(record_access_class("releases", Some(7)), AccessClass::Open);
        for (kind, part) in [
            ("history-head", None),
            ("key", None),
            ("overrides", None),
            ("protection", None),
            ("protection", Some(0)),
            ("brokered", None),
            ("meta", None),
            ("future", Some(1)),
            ("history", None),
        ] {
            assert_eq!(
                record_access_class(kind, part),
                AccessClass::FollowsValues,
                "{kind} {part:?}"
            );
        }
    }

    #[test]
    fn this_client_supports_overrides_one_and_two_and_history_and_history_off_one() {
        for feature in KNOWN_FEATURES {
            let expected: &[u16] = match feature.name {
                "overrides" => &[1, 2],
                "history" | "history-off" => &[1],
                _ => &[],
            };
            assert_eq!(feature.supported_versions, expected, "{}", feature.name);
        }
    }

    #[test]
    fn protected_v1_static_table_stays_dormant_across_feature_configurations() {
        assert!(
            PROTECTED.supported_versions.is_empty(),
            "PROTECTED.supported_versions must stay empty until the final stack PR"
        );
    }

    #[cfg(not(feature = "internal-test-protected-v1"))]
    #[test]
    fn protected_v1_env_var_is_inert_without_internal_test_feature() {
        let prev = std::env::var_os("LPM_INTERNAL_TEST_ACCEPT_PROTECTED_V1");
        // SAFETY: Unit test verifies the compile-time feature gate ignores the env var.
        unsafe {
            std::env::set_var("LPM_INTERNAL_TEST_ACCEPT_PROTECTED_V1", "1");
        }
        let accepted = is_supported_feature_version(PROTECTED.name, 1);
        unsafe {
            match prev {
                Some(v) => std::env::set_var("LPM_INTERNAL_TEST_ACCEPT_PROTECTED_V1", v),
                None => std::env::remove_var("LPM_INTERNAL_TEST_ACCEPT_PROTECTED_V1"),
            }
        }
        assert!(
            !accepted,
            "LPM_INTERNAL_TEST_ACCEPT_PROTECTED_V1 must have zero effect without internal-test-protected-v1"
        );
    }
}
