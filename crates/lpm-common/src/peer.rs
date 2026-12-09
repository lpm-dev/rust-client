use serde::{Deserialize, Serialize};

/// One resolved peer edge from a consumer's manifest-local name to an exact
/// provider identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct PeerEdge {
    /// Key used in the consumer's `peerDependencies` map and policy rules.
    pub local_name: String,
    /// Canonical package name used to locate the provider.
    pub target_name: String,
    /// Exact resolved provider version.
    pub target_version: String,
    /// Source identity for non-registry providers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_wrapper_id: Option<String>,
    /// The consumer declares the peer optional (`peerDependenciesMeta`), so
    /// the edge neither makes the provider required nor keeps it when
    /// optional dependencies are left out. It doesn't change which provider
    /// is linked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub optional: bool,
}

impl PeerEdge {
    #[inline]
    pub fn registry(
        local_name: impl Into<String>,
        target_name: impl Into<String>,
        target_version: impl Into<String>,
    ) -> Self {
        Self {
            local_name: local_name.into(),
            target_name: target_name.into(),
            target_version: target_version.into(),
            target_wrapper_id: None,
            optional: false,
        }
    }

    #[inline]
    #[must_use]
    pub fn optional(mut self, optional: bool) -> Self {
        self.optional = optional;
        self
    }

    /// Whether both edges link the same provider under the same name, which
    /// is all the linked tree depends on; whether the peer is optional isn't.
    #[inline]
    pub fn links_same_provider(&self, other: &Self) -> bool {
        let Self {
            local_name,
            target_name,
            target_version,
            target_wrapper_id,
            optional: _,
        } = self;
        *local_name == other.local_name
            && *target_name == other.target_name
            && *target_version == other.target_version
            && *target_wrapper_id == other.target_wrapper_id
    }
}
