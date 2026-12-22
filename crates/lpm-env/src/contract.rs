//! Monotonic composition of workspace dependency `envSchema` contracts.
//!
//! Composes environment variable requirements across internal workspace
//! dependencies without ever weakening security classifications (`secret`,
//! `client`, `ci`) or granting credential access across packages.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::Serialize;

use crate::{
    CiStorage, EmptyPolicy, EnvSchema, EnvVarRule, ScopeSelector, ScopedDefault, VarGroup,
    validate_schema,
};

const MAX_COMPOSED_VARS: usize = 4096;
const MAX_COMPOSED_GROUPS: usize = 128;
const MAX_COMPOSED_CLIENT_PREFIXES: usize = 32;
const MAX_REQUIRED_IN_SELECTORS: usize = 32;
const MAX_DEFAULTS_IN_SELECTORS: usize = 32;

/// One workspace package contributing an `envSchema` to a composed contract.
#[derive(Debug, Clone, Copy)]
pub struct EnvContractContributor<'a> {
    pub package_name: &'a str,
    pub member_path: &'a str,
    pub is_consumer: bool,
    pub schema: &'a EnvSchema,
}

/// Stable conflict error produced when two workspace packages declare
/// incompatible environment contracts for the same variable, group, or prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EnvContractConflict {
    pub code: &'static str,
    pub key: String,
    pub reason: String,
    pub packages: Vec<String>,
}

impl EnvContractConflict {
    fn new(key: impl Into<String>, reason: impl Into<String>, packages: Vec<String>) -> Self {
        Self {
            code: "env.contract_conflict",
            key: key.into(),
            reason: reason.into(),
            packages,
        }
    }
}

impl fmt::Display for EnvContractConflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.packages.is_empty() {
            write!(f, "{}: {} ({})", self.code, self.key, self.reason)
        } else {
            write!(
                f,
                "{}: {} declared by [{}] ({})",
                self.code,
                self.key,
                self.packages.join(", "),
                self.reason
            )
        }
    }
}

impl std::error::Error for EnvContractConflict {}

/// Result of composing a workspace package's `envSchema` with its internal
/// workspace dependency contracts.
#[derive(Debug, Clone, Default)]
pub struct ComposedEnvContract {
    pub schema: EnvSchema,
    pub var_origins: BTreeMap<String, Vec<String>>,
    pub group_origins: BTreeMap<String, Vec<String>>,
    pub contributing_packages: Vec<String>,
}

/// Compose one or more workspace package schemas monotonically.
///
/// Upstream dependencies should be supplied in deterministic order with
/// `is_consumer = false`, followed by the consuming package (if it has a local
/// schema) with `is_consumer = true`.
pub fn compose_env_contracts(
    contributors: &[EnvContractContributor<'_>],
) -> Result<ComposedEnvContract, EnvContractConflict> {
    let mut ordered: Vec<EnvContractContributor<'_>> = contributors.to_vec();
    ordered.sort_by(|a, b| {
        a.is_consumer
            .cmp(&b.is_consumer)
            .then_with(|| a.package_name.cmp(b.package_name))
            .then_with(|| a.member_path.cmp(b.member_path))
    });

    let mut vars: HashMap<String, EnvVarRule> = HashMap::new();
    let mut var_origins: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Tracks whether a variable was declared `required: true` without a local default
    // so another package's default cannot silently satisfy that requirement.
    let mut var_strictly_required: BTreeSet<String> = BTreeSet::new();
    let mut groups: HashMap<String, VarGroup> = HashMap::new();
    let mut group_origins: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut client_prefixes: Vec<String> = Vec::new();
    let mut seen_prefixes: BTreeSet<String> = BTreeSet::new();
    let mut inherited_client_keys: BTreeSet<String> = BTreeSet::new();
    let mut contributing_packages: BTreeSet<String> = BTreeSet::new();

    for contributor in &ordered {
        if contributor.schema.is_empty()
            && contributor.schema.client_prefixes.is_empty()
            && contributor.schema.groups.is_empty()
        {
            continue;
        }
        if !contributor.is_consumer {
            contributing_packages.insert(contributor.package_name.to_owned());
        }

        // Keep only the consumer's `clientPrefixes` on the composed schema so a
        // dependency's prefix never reclassifies undeclared consumer env vars as
        // public or conflicts with unrelated consumer secret keys.
        if contributor.is_consumer {
            for prefix in &contributor.schema.client_prefixes {
                if seen_prefixes.insert(prefix.clone()) {
                    if client_prefixes.len() >= MAX_COMPOSED_CLIENT_PREFIXES {
                        return Err(EnvContractConflict::new(
                            prefix.clone(),
                            format!(
                                "composed clientPrefixes exceeds maximum of {MAX_COMPOSED_CLIENT_PREFIXES}"
                            ),
                            vec![contributor.package_name.to_owned()],
                        ));
                    }
                    client_prefixes.push(prefix.clone());
                }
            }
        }

        let mut sorted_var_keys: Vec<&String> = contributor.schema.vars.keys().collect();
        sorted_var_keys.sort();
        for key in sorted_var_keys {
            let incoming = &contributor.schema.vars[key];
            if !contributor.is_consumer
                && incoming.client
                && (contributor.schema.has_client_prefix(key)
                    || contributor.schema.inherited_client_keys.contains(key))
            {
                inherited_client_keys.insert(key.clone());
            }
            let incoming_strict_req =
                incoming.required && incoming.default.is_none() && incoming.defaults_in.is_empty();
            if let Some(existing) = vars.get(key) {
                let origins = var_origins.entry(key.clone()).or_default();
                let mut packages = origins.clone();
                if !packages.iter().any(|p| p == contributor.package_name) {
                    packages.push(contributor.package_name.to_owned());
                }
                let lhs_strict_req = var_strictly_required.contains(key);
                let merged = merge_var_rule(
                    key,
                    existing,
                    incoming,
                    lhs_strict_req,
                    incoming_strict_req,
                    contributor.is_consumer,
                    &packages,
                )?;
                if merged.default.is_none()
                    && merged.defaults_in.is_empty()
                    && (lhs_strict_req || incoming_strict_req)
                {
                    var_strictly_required.insert(key.clone());
                } else if contributor.is_consumer
                    && (incoming.default.is_some() || !incoming.defaults_in.is_empty())
                {
                    var_strictly_required.remove(key);
                }
                vars.insert(key.clone(), merged);
                if !origins.iter().any(|p| p == contributor.package_name) {
                    origins.push(contributor.package_name.to_owned());
                }
            } else {
                if vars.len() >= MAX_COMPOSED_VARS {
                    return Err(EnvContractConflict::new(
                        key.clone(),
                        format!(
                            "composed envSchema exceeds maximum of {MAX_COMPOSED_VARS} variables"
                        ),
                        vec![contributor.package_name.to_owned()],
                    ));
                }
                if incoming_strict_req {
                    var_strictly_required.insert(key.clone());
                }
                vars.insert(key.clone(), incoming.clone());
                var_origins
                    .entry(key.clone())
                    .or_default()
                    .push(contributor.package_name.to_owned());
            }
        }

        let mut sorted_group_keys: Vec<&String> = contributor.schema.groups.keys().collect();
        sorted_group_keys.sort();
        for group_name in sorted_group_keys {
            let incoming = &contributor.schema.groups[group_name];
            if let Some(existing) = groups.get(group_name) {
                let origins = group_origins.entry(group_name.clone()).or_default();
                let mut packages = origins.clone();
                if !packages.iter().any(|p| p == contributor.package_name) {
                    packages.push(contributor.package_name.to_owned());
                }
                if !groups_equivalent(existing, incoming) {
                    return Err(EnvContractConflict::new(
                        group_name.clone(),
                        "conflicting variable group definition",
                        packages,
                    ));
                }
                if !origins.iter().any(|p| p == contributor.package_name) {
                    origins.push(contributor.package_name.to_owned());
                }
            } else {
                if groups.len() >= MAX_COMPOSED_GROUPS {
                    return Err(EnvContractConflict::new(
                        group_name.clone(),
                        format!(
                            "composed envSchema exceeds maximum of {MAX_COMPOSED_GROUPS} groups"
                        ),
                        vec![contributor.package_name.to_owned()],
                    ));
                }
                groups.insert(group_name.clone(), incoming.clone());
                group_origins
                    .entry(group_name.clone())
                    .or_default()
                    .push(contributor.package_name.to_owned());
            }
        }
    }

    let schema = EnvSchema {
        vars,
        client_prefixes,
        groups,
        inherited_client_keys,
    };

    let validation_errors = validate_schema(&schema);
    if let Some(first) = validation_errors.into_iter().next() {
        let group_key = first
            .key
            .strip_prefix("envSchema.groups.")
            .unwrap_or(&first.key);
        let packages = var_origins
            .get(&first.key)
            .or_else(|| group_origins.get(group_key))
            .cloned()
            .unwrap_or_else(|| contributing_packages.iter().cloned().collect());
        let reason = first.to_string();
        return Err(EnvContractConflict::new(first.key, reason, packages));
    }

    Ok(ComposedEnvContract {
        schema,
        var_origins,
        group_origins,
        contributing_packages: contributing_packages.into_iter().collect(),
    })
}

fn groups_equivalent(lhs: &VarGroup, rhs: &VarGroup) -> bool {
    if lhs.mode != rhs.mode || lhs.vars.len() != rhs.vars.len() {
        return false;
    }
    let lhs_set: BTreeSet<&str> = lhs.vars.iter().map(String::as_str).collect();
    let rhs_set: BTreeSet<&str> = rhs.vars.iter().map(String::as_str).collect();
    lhs_set == rhs_set
}

fn empty_policy_strictness(policy: EmptyPolicy) -> u8 {
    // `Missing` is the serde default; `Allow` explicitly passes empty strings
    // through to format/pattern/length validators; `Reject` always rejects empty.
    match policy {
        EmptyPolicy::Missing => 0,
        EmptyPolicy::Allow => 1,
        EmptyPolicy::Reject => 2,
    }
}

fn scope_selectors_equivalent(lhs: &ScopeSelector, rhs: &ScopeSelector) -> bool {
    fn sorted_strings(opt: &Option<Vec<String>>) -> Option<BTreeSet<&str>> {
        opt.as_ref()
            .map(|items| items.iter().map(String::as_str).collect())
    }
    fn sorted_stages(opt: &Option<Vec<crate::EnvStage>>) -> Option<BTreeSet<&'static str>> {
        opt.as_ref()
            .map(|items| items.iter().map(|s| s.as_str()).collect())
    }
    sorted_strings(&lhs.environment) == sorted_strings(&rhs.environment)
        && sorted_stages(&lhs.stage) == sorted_stages(&rhs.stage)
        && sorted_strings(&lhs.service) == sorted_strings(&rhs.service)
}

fn merge_var_rule(
    key: &str,
    lhs: &EnvVarRule,
    rhs: &EnvVarRule,
    lhs_strictly_required: bool,
    rhs_strictly_required: bool,
    rhs_is_consumer: bool,
    packages: &[String],
) -> Result<EnvVarRule, EnvContractConflict> {
    let secret = lhs.secret || rhs.secret;
    if lhs.client != rhs.client {
        return Err(EnvContractConflict::new(
            key,
            "conflicting client visibility across workspace contracts",
            packages.to_vec(),
        ));
    }
    let client = lhs.client;
    if secret && client {
        return Err(EnvContractConflict::new(
            key,
            "secret variable cannot be marked client-visible",
            packages.to_vec(),
        ));
    }

    let ci = match (lhs.ci, rhs.ci) {
        (Some(a), Some(b)) if a != b => {
            return Err(EnvContractConflict::new(
                key,
                "conflicting CI storage classification across workspace contracts",
                packages.to_vec(),
            ));
        }
        (a, b) => a.or(b),
    };
    if secret && ci == Some(CiStorage::Variable) {
        return Err(EnvContractConflict::new(
            key,
            "secret variable cannot use readable CI variable storage",
            packages.to_vec(),
        ));
    }

    let format = match (&lhs.format, &rhs.format) {
        (Some(a), Some(b)) if a != b => {
            return Err(EnvContractConflict::new(
                key,
                format!("conflicting formats ({a} vs {b})"),
                packages.to_vec(),
            ));
        }
        (a, b) => a.clone().or_else(|| b.clone()),
    };

    let pattern = match (&lhs.pattern, &rhs.pattern) {
        (Some(a), Some(b)) if a != b => {
            return Err(EnvContractConflict::new(
                key,
                "conflicting regex patterns across workspace contracts",
                packages.to_vec(),
            ));
        }
        (a, b) => a.clone().or_else(|| b.clone()),
    };

    let min = match (lhs.min, rhs.min) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let max = match (lhs.max, rhs.max) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    if let (Some(lo), Some(hi)) = (min, max)
        && lo > hi
    {
        return Err(EnvContractConflict::new(
            key,
            format!("incompatible numeric bounds (min {lo} > max {hi})"),
            packages.to_vec(),
        ));
    }

    let min_length = match (lhs.min_length, rhs.min_length) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let max_length = match (lhs.max_length, rhs.max_length) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    if let (Some(lo), Some(hi)) = (min_length, max_length)
        && lo > hi
    {
        return Err(EnvContractConflict::new(
            key,
            format!("incompatible length bounds (minLength {lo} > maxLength {hi})"),
            packages.to_vec(),
        ));
    }

    let protocols = match (&lhs.protocols, &rhs.protocols) {
        (Some(a), Some(b)) => {
            let rhs_set: BTreeSet<&str> = b.iter().map(String::as_str).collect();
            let intersection: Vec<String> = a
                .iter()
                .filter(|proto| rhs_set.contains(proto.as_str()))
                .cloned()
                .collect();
            if intersection.is_empty() {
                return Err(EnvContractConflict::new(
                    key,
                    "disjoint allowed URL protocols across workspace contracts",
                    packages.to_vec(),
                ));
            }
            Some(intersection)
        }
        (a, b) => a.clone().or_else(|| b.clone()),
    };

    let enum_values = match (&lhs.enum_values, &rhs.enum_values) {
        (Some(a), Some(b)) => {
            let rhs_set: BTreeSet<&str> = b.iter().map(String::as_str).collect();
            let intersection: Vec<String> = a
                .iter()
                .filter(|val| rhs_set.contains(val.as_str()))
                .cloned()
                .collect();
            if intersection.is_empty() {
                return Err(EnvContractConflict::new(
                    key,
                    "disjoint allowed enum values across workspace contracts",
                    packages.to_vec(),
                ));
            }
            Some(intersection)
        }
        (a, b) => a.clone().or_else(|| b.clone()),
    };

    // Consumer defaults override dependency defaults (unless secret).
    // A dependency's default never silently satisfies another package's strict
    // `required: true` declaration.
    let mut default = match (&lhs.default, &rhs.default) {
        (Some(a), Some(b)) if a != b => {
            if rhs_is_consumer {
                Some(b.clone())
            } else {
                return Err(EnvContractConflict::new(
                    key,
                    "conflicting default values across workspace contracts",
                    packages.to_vec(),
                ));
            }
        }
        (Some(a), None) => {
            if rhs_strictly_required {
                None
            } else {
                Some(a.clone())
            }
        }
        (None, Some(b)) => {
            if lhs_strictly_required && !rhs_is_consumer {
                None
            } else {
                Some(b.clone())
            }
        }
        (Some(a), Some(_)) => Some(a.clone()),
        (None, None) => None,
    };

    let required_when = match (&lhs.required_when, &rhs.required_when) {
        (Some(a), Some(b)) if a != b => {
            return Err(EnvContractConflict::new(
                key,
                "conflicting requiredWhen conditions across workspace contracts",
                packages.to_vec(),
            ));
        }
        (a, b) => a.clone().or_else(|| b.clone()),
    };

    let mut required_in = lhs.required_in.clone();
    for selector in &rhs.required_in {
        if !required_in
            .iter()
            .any(|existing| scope_selectors_equivalent(existing, selector))
        {
            if required_in.len() >= MAX_REQUIRED_IN_SELECTORS {
                return Err(EnvContractConflict::new(
                    key,
                    format!(
                        "composed requiredIn exceeds maximum of {MAX_REQUIRED_IN_SELECTORS} selectors"
                    ),
                    packages.to_vec(),
                ));
            }
            required_in.push(selector.clone());
        }
    }

    let mut defaults_in: Vec<ScopedDefault> = if rhs_strictly_required {
        Vec::new()
    } else {
        lhs.defaults_in.clone()
    };
    if !lhs_strictly_required || rhs_is_consumer {
        for entry in &rhs.defaults_in {
            if let Some(existing) = defaults_in
                .iter_mut()
                .find(|other| scope_selectors_equivalent(&other.when, &entry.when))
            {
                if existing.value != entry.value {
                    if rhs_is_consumer {
                        existing.value = entry.value.clone();
                    } else {
                        return Err(EnvContractConflict::new(
                            key,
                            "conflicting scoped defaults across workspace contracts",
                            packages.to_vec(),
                        ));
                    }
                }
            } else {
                if defaults_in.len() >= MAX_DEFAULTS_IN_SELECTORS {
                    return Err(EnvContractConflict::new(
                        key,
                        format!(
                            "composed defaultsIn exceeds maximum of {MAX_DEFAULTS_IN_SELECTORS} entries"
                        ),
                        packages.to_vec(),
                    ));
                }
                defaults_in.push(entry.clone());
            }
        }
    }

    if secret
        && (default.is_some()
            || !defaults_in.is_empty()
            || enum_values.is_some()
            || lhs.default.is_some()
            || rhs.default.is_some())
    {
        return Err(EnvContractConflict::new(
            key,
            "secret variable cannot declare literal defaults or enum values",
            packages.to_vec(),
        ));
    }
    if secret {
        default = None;
    }

    let empty = if empty_policy_strictness(rhs.empty) > empty_policy_strictness(lhs.empty) {
        rhs.empty
    } else {
        lhs.empty
    };

    let description = if rhs_is_consumer {
        rhs.description.clone().or_else(|| lhs.description.clone())
    } else {
        lhs.description.clone().or_else(|| rhs.description.clone())
    };

    Ok(EnvVarRule {
        required: lhs.required || rhs.required,
        format,
        pattern,
        enum_values,
        default,
        secret,
        client,
        ci,
        min,
        max,
        min_length,
        max_length,
        protocols,
        required_when,
        required_in,
        defaults_in,
        description,
        empty,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{VarFormat, VarGroupMode};

    fn schema_with_var(key: &str, rule: EnvVarRule) -> EnvSchema {
        let mut vars = HashMap::new();
        vars.insert(key.to_owned(), rule);
        EnvSchema {
            vars,
            ..Default::default()
        }
    }

    #[test]
    fn monotonic_composition_tightens_bounds_and_intersects_protocols_and_tracks_origins() {
        let db = schema_with_var(
            "DATABASE_URL",
            EnvVarRule {
                required: true,
                format: Some(VarFormat::Url),
                secret: true,
                protocols: Some(vec!["postgres".into(), "postgresql".into()]),
                min_length: Some(12),
                ..Default::default()
            },
        );
        let web = schema_with_var(
            "DATABASE_URL",
            EnvVarRule {
                required: false,
                format: Some(VarFormat::Url),
                secret: false,
                protocols: Some(vec!["postgresql".into(), "https".into()]),
                min_length: Some(20),
                max_length: Some(256),
                description: Some("Primary app database".into()),
                ..Default::default()
            },
        );

        let composed = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/db",
                member_path: "packages/db",
                is_consumer: false,
                schema: &db,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &web,
            },
        ])
        .expect("compatible workspace contracts must compose");

        let rule = &composed.schema.vars["DATABASE_URL"];
        assert!(rule.required, "required must tighten monotonically");
        assert!(rule.secret, "secret must never be weakened by consumer");
        assert_eq!(
            rule.protocols.as_deref(),
            Some(&["postgresql".to_string()][..])
        );
        assert_eq!(rule.min_length, Some(20));
        assert_eq!(rule.max_length, Some(256));
        assert_eq!(rule.description.as_deref(), Some("Primary app database"));
        assert_eq!(
            composed.var_origins["DATABASE_URL"],
            vec!["@acme/db".to_string(), "@acme/web".to_string()]
        );
        assert_eq!(composed.contributing_packages, vec!["@acme/db".to_string()]);
    }

    #[test]
    fn composition_rejects_secret_weakening_into_client_or_default() {
        let auth = schema_with_var(
            "JWT_SECRET",
            EnvVarRule {
                required: true,
                secret: true,
                ..Default::default()
            },
        );
        let web_with_default = schema_with_var(
            "JWT_SECRET",
            EnvVarRule {
                default: Some("dev-insecure".into()),
                ..Default::default()
            },
        );

        let err = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/auth",
                member_path: "packages/auth",
                is_consumer: false,
                schema: &auth,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &web_with_default,
            },
        ])
        .expect_err("consumer default must not weaken dependency secret");

        assert_eq!(err.code, "env.contract_conflict");
        assert_eq!(err.key, "JWT_SECRET");
        assert_eq!(err.packages, vec!["@acme/auth", "@acme/web"]);
    }

    #[test]
    fn composition_rejects_disjoint_protocols_and_incompatible_numeric_bounds() {
        let a = schema_with_var(
            "API_URL",
            EnvVarRule {
                format: Some(VarFormat::Url),
                protocols: Some(vec!["https".into()]),
                ..Default::default()
            },
        );
        let b = schema_with_var(
            "API_URL",
            EnvVarRule {
                format: Some(VarFormat::Url),
                protocols: Some(vec!["postgres".into()]),
                ..Default::default()
            },
        );
        let err = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &a,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &b,
            },
        ])
        .expect_err("disjoint protocols must fail");
        assert_eq!(err.code, "env.contract_conflict");
        assert!(err.reason.contains("protocols"));

        let min_high = schema_with_var(
            "POOL_MAX",
            EnvVarRule {
                format: Some(VarFormat::Integer),
                min: Some(20),
                ..Default::default()
            },
        );
        let max_low = schema_with_var(
            "POOL_MAX",
            EnvVarRule {
                format: Some(VarFormat::Integer),
                max: Some(10),
                ..Default::default()
            },
        );
        let err = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &min_high,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &max_low,
            },
        ])
        .expect_err("inverted bounds must fail");
        assert_eq!(err.code, "env.contract_conflict");
        assert!(err.reason.contains("numeric bounds"));
    }

    #[test]
    fn composition_rejects_conflicting_group_definitions() {
        let mut a = EnvSchema::default();
        a.vars.insert("A".into(), EnvVarRule::default());
        a.vars.insert("B".into(), EnvVarRule::default());
        a.groups.insert(
            "auth".into(),
            VarGroup {
                mode: VarGroupMode::AllOrNone,
                vars: vec!["A".into(), "B".into()],
            },
        );

        let mut b = EnvSchema::default();
        b.vars.insert("A".into(), EnvVarRule::default());
        b.vars.insert("B".into(), EnvVarRule::default());
        b.groups.insert(
            "auth".into(),
            VarGroup {
                mode: VarGroupMode::ExactlyOne,
                vars: vec!["A".into(), "B".into()],
            },
        );

        let err = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &a,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &b,
            },
        ])
        .expect_err("conflicting group mode must fail");
        assert_eq!(err.code, "env.contract_conflict");
        assert_eq!(err.key, "auth");
    }

    #[test]
    fn composition_keeps_only_consumer_client_prefixes_and_lets_consumer_override_default() {
        let mut dep = schema_with_var(
            "PORT",
            EnvVarRule {
                format: Some(VarFormat::Port),
                default: Some("4000".into()),
                ..Default::default()
            },
        );
        dep.client_prefixes = vec!["APP_".into()];

        let mut consumer = schema_with_var(
            "PORT",
            EnvVarRule {
                format: Some(VarFormat::Port),
                default: Some("3000".into()),
                ..Default::default()
            },
        );
        consumer.vars.insert(
            "APP_SIGNING_KEY".into(),
            EnvVarRule {
                required: true,
                secret: true,
                ..Default::default()
            },
        );

        let composed = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/ui",
                member_path: "packages/ui",
                is_consumer: false,
                schema: &dep,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &consumer,
            },
        ])
        .expect("consumer default and secret APP_ key must compose cleanly");

        assert!(
            composed.schema.client_prefixes.is_empty(),
            "dependency clientPrefixes must not leak onto consumer schema"
        );
        assert_eq!(
            composed.schema.vars["PORT"].default.as_deref(),
            Some("3000")
        );
        assert!(composed.schema.vars["APP_SIGNING_KEY"].secret);
    }

    #[test]
    fn dependency_default_never_silently_satisfies_strict_required_and_empty_allow_survives() {
        let dep_default = schema_with_var(
            "REGION",
            EnvVarRule {
                default: Some("us-dev".into()),
                ..Default::default()
            },
        );
        let consumer_req = schema_with_var(
            "REGION",
            EnvVarRule {
                required: true,
                ..Default::default()
            },
        );
        let composed = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/lib",
                member_path: "packages/lib",
                is_consumer: false,
                schema: &dep_default,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &consumer_req,
            },
        ])
        .unwrap();
        assert!(composed.schema.vars["REGION"].required);
        assert_eq!(composed.schema.vars["REGION"].default, None);

        let dep_allow = schema_with_var(
            "COUNT",
            EnvVarRule {
                format: Some(VarFormat::Integer),
                empty: EmptyPolicy::Allow,
                ..Default::default()
            },
        );
        let consumer_desc = schema_with_var(
            "COUNT",
            EnvVarRule {
                description: Some("item count".into()),
                ..Default::default()
            },
        );
        let composed_empty = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/lib",
                member_path: "packages/lib",
                is_consumer: false,
                schema: &dep_allow,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &consumer_desc,
            },
        ])
        .unwrap();
        assert_eq!(
            composed_empty.schema.vars["COUNT"].empty,
            EmptyPolicy::Allow
        );
    }

    #[test]
    fn reordered_scope_selectors_deduplicate_without_conflict() {
        let a = schema_with_var(
            "API_KEY",
            EnvVarRule {
                required_in: vec![ScopeSelector {
                    environment: Some(vec!["production".into(), "staging".into()]),
                    stage: None,
                    service: None,
                }],
                ..Default::default()
            },
        );
        let b = schema_with_var(
            "API_KEY",
            EnvVarRule {
                required_in: vec![ScopeSelector {
                    environment: Some(vec!["staging".into(), "production".into()]),
                    stage: None,
                    service: None,
                }],
                ..Default::default()
            },
        );
        let composed = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &a,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &b,
            },
        ])
        .expect("reordered identical selectors must deduplicate cleanly");
        assert_eq!(composed.schema.vars["API_KEY"].required_in.len(), 1);
    }
}
