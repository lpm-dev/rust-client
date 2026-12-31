//! Shadcn registry consumer adapter for `lpm add`.

pub mod adapter;
pub mod fetch;
pub mod resolver;
pub mod schema;
pub(crate) mod transform;
pub mod trust;
pub(crate) mod workspace;

pub(super) use adapter::deliver_resolved_shadcn_graph;
pub use fetch::{
    decoded_non_empty_fragment, redact_url_for_storage, validate_item_segment,
    validate_top_level_url,
};
pub use resolver::{
    ShadcnTarget, resolve_shadcn_graph_with_style, split_namespaced_dep, validate_namespace,
};
pub use trust::{AllowRegistryEnv, RegistryEnvTrust, configured_lpm_origins};
