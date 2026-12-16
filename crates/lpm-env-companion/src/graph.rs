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
    supported_versions: &[1],
};

/// Recordless sentinel kind carried by the `brokered` feature marker entry.
/// The actual `brokered` mirror record is owned by `protected` so older CLIs'
/// `env repair --yes` accepts it even before Level 3 is enabled.
pub const BROKERED_SENTINEL_KIND: &str = "brokered-active";

pub const BROKERED: KnownFeature = KnownFeature {
    name: "brokered",
    kinds: &[BROKERED_SENTINEL_KIND],
    required: &[],
    minimum: Level::Refuse,
    supported_versions: &[1],
};

const KNOWN_FEATURES: [KnownFeature; 7] = [
    OVERRIDES,
    HISTORY,
    HISTORY_OFF,
    RELEASES,
    DETAILS,
    PROTECTED,
    BROKERED,
];

pub fn known_feature(name: &str) -> Option<&'static KnownFeature> {
    KNOWN_FEATURES.iter().find(|feature| feature.name == name)
}

/// Whether this build supports `version` of feature `name`.
#[inline]
pub fn is_supported_feature_version(name: &str, version: u16) -> bool {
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
        assert_eq!(reserved_owner(BROKERED_SENTINEL_KIND), Some("brokered"));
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
    fn this_client_supports_overrides_one_and_two_and_history_history_off_protected_and_brokered_one()
     {
        for feature in KNOWN_FEATURES {
            let expected: &[u16] = match feature.name {
                "overrides" => &[1, 2],
                "history" | "history-off" | "protected" | "brokered" => &[1],
                _ => &[],
            };
            assert_eq!(feature.supported_versions, expected, "{}", feature.name);
        }
    }

    #[test]
    fn protected_v1_and_brokered_v1_are_supported() {
        assert!(is_supported_feature_version(PROTECTED.name, 1));
        assert!(!is_supported_feature_version(PROTECTED.name, 2));
        assert!(!is_supported_feature_version(PROTECTED.name, 0));
        assert!(is_supported_feature_version(BROKERED.name, 1));
        assert!(!is_supported_feature_version(BROKERED.name, 2));
        assert!(!is_supported_feature_version(BROKERED.name, 0));
    }
}
