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

    let mut var_entries: BTreeMap<String, Vec<(&str, bool, &EnvVarRule)>> = BTreeMap::new();
    let mut var_origins: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut groups: HashMap<String, VarGroup> = HashMap::new();
    let mut group_origins: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut client_prefixes: Vec<String> = Vec::new();
    let mut seen_prefixes: BTreeSet<String> = BTreeSet::new();
    let mut inherited_client_keys: BTreeSet<String> = BTreeSet::new();
    let mut contributing_packages: BTreeSet<String> = BTreeSet::new();
    let mut strict_closure = false;

    for contributor in &ordered {
        if contributor.schema.is_empty()
            && contributor.schema.client_prefixes.is_empty()
            && contributor.schema.groups.is_empty()
            && !contributor.schema.strict_closure
        {
            continue;
        }
        strict_closure |= contributor.schema.strict_closure;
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
            if !var_entries.contains_key(key) && var_entries.len() >= MAX_COMPOSED_VARS {
                return Err(EnvContractConflict::new(
                    key.clone(),
                    format!("composed envSchema exceeds maximum of {MAX_COMPOSED_VARS} variables"),
                    vec![contributor.package_name.to_owned()],
                ));
            }
            var_entries.entry(key.clone()).or_default().push((
                contributor.package_name,
                contributor.is_consumer,
                incoming,
            ));
            let origins = var_origins.entry(key.clone()).or_default();
            if !origins.iter().any(|p| p == contributor.package_name) {
                origins.push(contributor.package_name.to_owned());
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

    let mut vars: HashMap<String, EnvVarRule> = HashMap::with_capacity(var_entries.len());
    for (key, entries) in var_entries {
        let packages = var_origins.get(&key).cloned().unwrap_or_default();
        let merged = merge_var_entries(&key, &entries, &packages)?;
        vars.insert(key, merged);
    }

    let schema = EnvSchema {
        vars,
        client_prefixes,
        groups,
        inherited_client_keys,
        strict_closure,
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CanonicalSelector<'a> {
    stages: u8,
    environment: Option<Vec<&'a str>>,
    service: Option<Vec<&'a str>>,
}

impl<'a> CanonicalSelector<'a> {
    fn new(selector: &'a ScopeSelector) -> Self {
        fn canonical_names<'b>(opt: &'b Option<Vec<String>>) -> Option<Vec<&'b str>> {
            opt.as_ref().map(|items| {
                let mut names: Vec<&'b str> = items.iter().map(String::as_str).collect();
                names.sort_unstable();
                names.dedup();
                names
            })
        }
        let stages = selector.stage.as_ref().map_or(31, |stages| {
            stages
                .iter()
                .fold(0u8, |mask, stage| mask | (1u8 << (*stage as u8)))
        });
        Self {
            stages,
            environment: canonical_names(&selector.environment),
            service: canonical_names(&selector.service),
        }
    }

    fn overlaps(&self, other: &Self) -> bool {
        fn sorted_intersects(lhs: &[&str], rhs: &[&str]) -> bool {
            let (mut i, mut j) = (0, 0);
            while i < lhs.len() && j < rhs.len() {
                match lhs[i].cmp(rhs[j]) {
                    std::cmp::Ordering::Equal => return true,
                    std::cmp::Ordering::Less => i += 1,
                    std::cmp::Ordering::Greater => j += 1,
                }
            }
            false
        }
        self.stages & other.stages != 0
            && match (&self.environment, &other.environment) {
                (Some(a), Some(b)) => sorted_intersects(a, b),
                _ => true,
            }
            && match (&self.service, &other.service) {
                (Some(a), Some(b)) => sorted_intersects(a, b),
                _ => true,
            }
    }
}

fn is_unconditionally_strict_without_global_default(rule: &EnvVarRule) -> bool {
    rule.default.is_none() && (rule.required || rule.required_when.is_some())
}

fn merge_var_entries(
    key: &str,
    entries: &[(&str, bool, &EnvVarRule)],
    packages: &[String],
) -> Result<EnvVarRule, EnvContractConflict> {
    if entries.len() == 1 {
        let mut rule = entries[0].2.clone();
        // Never inherit readable CI variable storage or explicit `secret: false`
        // masking opt-out from a dependency without explicit consumer authorization.
        if !entries[0].1 {
            if rule.ci == Some(CiStorage::Variable) {
                rule.ci = None;
            }
            rule.secret_explicitly_false = false;
        }
        return Ok(rule);
    }

    let first_client = entries[0].2.client;
    if entries.iter().any(|(_, _, r)| r.client != first_client) {
        return Err(EnvContractConflict::new(
            key,
            "conflicting client visibility across workspace contracts",
            packages.to_vec(),
        ));
    }
    let client = first_client;
    let secret = entries.iter().any(|(_, _, r)| r.secret);
    if secret && client {
        return Err(EnvContractConflict::new(
            key,
            "secret variable cannot be marked client-visible",
            packages.to_vec(),
        ));
    }

    let consumer_rule = entries
        .iter()
        .find(|(_, is_c, _)| *is_c)
        .map(|(_, _, r)| *r);
    let any_secret_ci = entries
        .iter()
        .any(|(_, _, r)| r.ci == Some(CiStorage::Secret));
    let ci = match consumer_rule.and_then(|r| r.ci) {
        Some(CiStorage::Variable) => {
            if secret {
                return Err(EnvContractConflict::new(
                    key,
                    "secret variable cannot use readable CI variable storage",
                    packages.to_vec(),
                ));
            }
            if any_secret_ci {
                return Err(EnvContractConflict::new(
                    key,
                    "conflicting CI storage classification across workspace contracts",
                    packages.to_vec(),
                ));
            }
            Some(CiStorage::Variable)
        }
        Some(CiStorage::Secret) => Some(CiStorage::Secret),
        None if any_secret_ci => Some(CiStorage::Secret),
        // Never promote `ci` to readable `Variable` from a dependency alone.
        None => None,
    };

    let mut format = None;
    for (_, _, r) in entries {
        if let Some(f) = &r.format {
            if let Some(existing) = &format {
                if existing != f {
                    return Err(EnvContractConflict::new(
                        key,
                        format!("conflicting formats ({existing} vs {f})"),
                        packages.to_vec(),
                    ));
                }
            } else {
                format = Some(f.clone());
            }
        }
    }

    let mut pattern: Option<String> = None;
    for (_, _, r) in entries {
        if let Some(p) = &r.pattern {
            if let Some(existing) = &pattern {
                if existing != p {
                    return Err(EnvContractConflict::new(
                        key,
                        "conflicting regex patterns across workspace contracts",
                        packages.to_vec(),
                    ));
                }
            } else {
                pattern = Some(p.clone());
            }
        }
    }

    let min = entries.iter().filter_map(|(_, _, r)| r.min).max();
    let max = entries.iter().filter_map(|(_, _, r)| r.max).min();
    if let (Some(lo), Some(hi)) = (min, max)
        && lo > hi
    {
        return Err(EnvContractConflict::new(
            key,
            format!("incompatible numeric bounds (min {lo} > max {hi})"),
            packages.to_vec(),
        ));
    }

    let min_length = entries.iter().filter_map(|(_, _, r)| r.min_length).max();
    let max_length = entries.iter().filter_map(|(_, _, r)| r.max_length).min();
    if let (Some(lo), Some(hi)) = (min_length, max_length)
        && lo > hi
    {
        return Err(EnvContractConflict::new(
            key,
            format!("incompatible length bounds (minLength {lo} > maxLength {hi})"),
            packages.to_vec(),
        ));
    }

    let mut protocols: Option<Vec<String>> = None;
    for (_, _, r) in entries {
        if let Some(incoming) = &r.protocols {
            match &mut protocols {
                Some(existing) => {
                    let incoming_set: BTreeSet<&str> =
                        incoming.iter().map(String::as_str).collect();
                    existing.retain(|proto| incoming_set.contains(proto.as_str()));
                    if existing.is_empty() {
                        return Err(EnvContractConflict::new(
                            key,
                            "disjoint allowed URL protocols across workspace contracts",
                            packages.to_vec(),
                        ));
                    }
                }
                None => protocols = Some(incoming.clone()),
            }
        }
    }

    let mut enum_values: Option<Vec<String>> = None;
    for (_, _, r) in entries {
        if let Some(incoming) = &r.enum_values {
            match &mut enum_values {
                Some(existing) => {
                    let incoming_set: BTreeSet<&str> =
                        incoming.iter().map(String::as_str).collect();
                    existing.retain(|val| incoming_set.contains(val.as_str()));
                    if existing.is_empty() {
                        return Err(EnvContractConflict::new(
                            key,
                            "disjoint allowed enum values across workspace contracts",
                            packages.to_vec(),
                        ));
                    }
                }
                None => enum_values = Some(incoming.clone()),
            }
        }
    }

    let any_default = entries.iter().any(|(_, _, r)| r.default.is_some());
    let any_defaults_in = entries.iter().any(|(_, _, r)| !r.defaults_in.is_empty());
    if secret && (any_default || any_defaults_in || enum_values.is_some()) {
        return Err(EnvContractConflict::new(
            key,
            "secret variable cannot declare literal defaults or enum values",
            packages.to_vec(),
        ));
    }

    let mut required_when = None;
    for (_, _, r) in entries {
        if let Some(w) = &r.required_when {
            if let Some(existing) = &required_when {
                if existing != w {
                    return Err(EnvContractConflict::new(
                        key,
                        "conflicting requiredWhen conditions across workspace contracts",
                        packages.to_vec(),
                    ));
                }
            } else {
                required_when = Some(w.clone());
            }
        }
    }

    let mut required_in: Vec<ScopeSelector> = Vec::new();
    let mut seen_required_in: std::collections::HashSet<CanonicalSelector<'_>> =
        std::collections::HashSet::new();
    let mut scoped_strict_by_owner: Vec<(usize, Vec<CanonicalSelector<'_>>)> = Vec::new();
    for (idx, (_, _, r)) in entries.iter().enumerate() {
        let mut owner_selectors = Vec::new();
        for selector in &r.required_in {
            let canonical = CanonicalSelector::new(selector);
            if r.default.is_none() {
                owner_selectors.push(canonical.clone());
            }
            if seen_required_in.insert(canonical) {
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
        if !owner_selectors.is_empty() {
            scoped_strict_by_owner.push((idx, owner_selectors));
        }
    }

    // Order-independent default resolution:
    // - Consumer explicit `default` overrides any dependency defaults.
    // - Without a consumer override, conflicting dependency defaults always fail
    //   independently of package sort order.
    // - A foreign global default never silently satisfies another package's
    //   `required` or `requiredWhen` declaration without its own global default,
    //   and raises a conflict against a foreign scoped `requiredIn` so the
    //   consumer explicitly resolves it without silently losing defaults in
    //   unrelated scopes.
    let any_unconditional_strict = entries
        .iter()
        .any(|(_, _, r)| is_unconditionally_strict_without_global_default(r));
    let default = if let Some(c_def) = consumer_rule.and_then(|r| r.default.as_ref()) {
        Some(c_def.clone())
    } else {
        let mut dep_defaults: BTreeSet<&str> = BTreeSet::new();
        for (_, is_c, r) in entries {
            if !*is_c && let Some(d) = r.default.as_deref() {
                dep_defaults.insert(d);
            }
        }
        if dep_defaults.len() > 1 {
            return Err(EnvContractConflict::new(
                key,
                "conflicting default values across workspace contracts",
                packages.to_vec(),
            ));
        }
        if let Some(dep_default) = dep_defaults.into_iter().next() {
            if any_unconditional_strict {
                None
            } else if !scoped_strict_by_owner.is_empty() {
                return Err(EnvContractConflict::new(
                    key,
                    "dependency default conflicts with scoped requiredIn requirement across workspace contracts",
                    packages.to_vec(),
                ));
            } else {
                Some(dep_default.to_owned())
            }
        } else {
            None
        }
    };

    // Order-independent scoped defaults using O(1) canonical-selector lookup:
    // - Detect conflicting dependency scoped defaults for any selector not
    //   explicitly overridden by the consumer.
    // - Block a dependency's scoped default if another contributor is
    //   unconditionally strict (`required` or `requiredWhen` without global
    //   default), or has a `requiredIn` selector that overlaps this default's
    //   scope. Non-overlapping scopes stay intact.
    let consumer_scoped_selectors: std::collections::HashSet<CanonicalSelector<'_>> = consumer_rule
        .map(|c| {
            c.defaults_in
                .iter()
                .map(|entry| CanonicalSelector::new(&entry.when))
                .collect()
        })
        .unwrap_or_default();

    let mut merged_dep_scoped: Vec<(CanonicalSelector<'_>, Vec<usize>, &ScopedDefault)> =
        Vec::new();
    let mut dep_scoped_index: HashMap<CanonicalSelector<'_>, usize> = HashMap::new();
    for (owner_idx, (_, is_c, r)) in entries.iter().enumerate() {
        if *is_c {
            continue;
        }
        for entry in &r.defaults_in {
            let canonical = CanonicalSelector::new(&entry.when);
            if let Some(&slot_idx) = dep_scoped_index.get(&canonical) {
                let (_, owners, existing) = &mut merged_dep_scoped[slot_idx];
                if existing.value != entry.value && !consumer_scoped_selectors.contains(&canonical)
                {
                    return Err(EnvContractConflict::new(
                        key,
                        "conflicting scoped defaults across workspace contracts",
                        packages.to_vec(),
                    ));
                }
                if !owners.contains(&owner_idx) {
                    owners.push(owner_idx);
                }
            } else {
                let slot_idx = merged_dep_scoped.len();
                dep_scoped_index.insert(canonical.clone(), slot_idx);
                merged_dep_scoped.push((canonical, vec![owner_idx], entry));
            }
        }
    }

    let unconditional_strict_indices: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, (_, _, r))| {
            is_unconditionally_strict_without_global_default(r).then_some(idx)
        })
        .collect();

    let mut defaults_in: Vec<ScopedDefault> = Vec::new();
    let mut defaults_in_index: HashMap<CanonicalSelector<'_>, usize> = HashMap::new();
    for (canonical, owners, entry) in merged_dep_scoped {
        let blocked_by_unconditional = unconditional_strict_indices
            .iter()
            .any(|strict_idx| !owners.contains(strict_idx));
        if blocked_by_unconditional {
            continue;
        }
        let blocked_by_overlapping_required_in =
            scoped_strict_by_owner
                .iter()
                .any(|(strict_idx, req_selectors)| {
                    !owners.contains(strict_idx)
                        && req_selectors.iter().any(|req| req.overlaps(&canonical))
                });
        if blocked_by_overlapping_required_in {
            continue;
        }
        if defaults_in.len() >= MAX_DEFAULTS_IN_SELECTORS {
            return Err(EnvContractConflict::new(
                key,
                format!(
                    "composed defaultsIn exceeds maximum of {MAX_DEFAULTS_IN_SELECTORS} entries"
                ),
                packages.to_vec(),
            ));
        }
        let slot = defaults_in.len();
        defaults_in_index.insert(canonical, slot);
        defaults_in.push(entry.clone());
    }
    if let Some(consumer) = consumer_rule {
        for entry in &consumer.defaults_in {
            let canonical = CanonicalSelector::new(&entry.when);
            if let Some(&slot) = defaults_in_index.get(&canonical) {
                defaults_in[slot].value = entry.value.clone();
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
                let slot = defaults_in.len();
                defaults_in_index.insert(canonical, slot);
                defaults_in.push(entry.clone());
            }
        }
    }

    let empty = entries
        .iter()
        .map(|(_, _, r)| r.empty)
        .max_by_key(|p| empty_policy_strictness(*p))
        .unwrap_or_default();

    let description = consumer_rule
        .and_then(|r| r.description.clone())
        .or_else(|| {
            entries
                .iter()
                .filter(|(_, is_c, _)| !*is_c)
                .find_map(|(_, _, r)| r.description.clone())
        });

    let secret_explicitly_false =
        !secret && consumer_rule.is_some_and(EnvVarRule::is_explicitly_non_secret);

    Ok(EnvVarRule {
        required: entries.iter().any(|(_, _, r)| r.required),
        format,
        pattern,
        enum_values,
        default,
        secret,
        secret_explicitly_false,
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
    fn dependency_explicit_secret_false_is_never_inherited_by_consumer() {
        let dep_non_secret: EnvSchema =
            serde_json::from_str(r#"{"vars":{"DATABASE_URL":{"secret":false}}}"#).unwrap();
        assert!(dep_non_secret.is_explicitly_non_secret("DATABASE_URL"));

        // 1. Dependency-only rule (consumer omits DATABASE_URL): must NOT inherit explicit secret:false.
        let composed_dep_only = compose_env_contracts(&[EnvContractContributor {
            package_name: "@ws/dep",
            member_path: "packages/dep",
            is_consumer: false,
            schema: &dep_non_secret,
        }])
        .expect("compose dep-only");
        assert!(
            !composed_dep_only
                .schema
                .is_explicitly_non_secret("DATABASE_URL"),
            "dependency-only secret:false must not be inherited"
        );

        // 2. Dependency declares secret:false while consumer declares {required:true} (omits secret).
        let consumer_omitted: EnvSchema =
            serde_json::from_str(r#"{"vars":{"DATABASE_URL":{"required":true}}}"#).unwrap();
        let composed_merged = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@ws/dep",
                member_path: "packages/dep",
                is_consumer: false,
                schema: &dep_non_secret,
            },
            EnvContractContributor {
                package_name: "app",
                member_path: "apps/app",
                is_consumer: true,
                schema: &consumer_omitted,
            },
        ])
        .expect("compose merged");
        assert!(
            !composed_merged
                .schema
                .is_explicitly_non_secret("DATABASE_URL"),
            "dependency secret:false must not weaken consumer rule that omitted secret"
        );

        // 3. Consumer itself explicitly declares secret:false -> preserved when no dep marks secret:true.
        let dep_required: EnvSchema =
            serde_json::from_str(r#"{"vars":{"DATABASE_URL":{"required":true}}}"#).unwrap();
        let consumer_explicit_false: EnvSchema =
            serde_json::from_str(r#"{"vars":{"DATABASE_URL":{"secret":false}}}"#).unwrap();
        let composed_consumer_opt_out = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@ws/dep",
                member_path: "packages/dep",
                is_consumer: false,
                schema: &dep_required,
            },
            EnvContractContributor {
                package_name: "app",
                member_path: "apps/app",
                is_consumer: true,
                schema: &consumer_explicit_false,
            },
        ])
        .expect("compose consumer opt-out");
        assert!(
            composed_consumer_opt_out
                .schema
                .is_explicitly_non_secret("DATABASE_URL"),
            "consumer's own explicit secret:false should be preserved"
        );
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

    #[test]
    fn secret_conflicts_with_scoped_defaults_even_when_strictly_required() {
        let secret_req = schema_with_var(
            "JWT_SECRET",
            EnvVarRule {
                required: true,
                secret: true,
                ..Default::default()
            },
        );
        let scoped_default = schema_with_var(
            "JWT_SECRET",
            EnvVarRule {
                defaults_in: vec![ScopedDefault {
                    when: ScopeSelector {
                        environment: Some(vec!["development".into()]),
                        stage: None,
                        service: None,
                    },
                    value: "dev-jwt".into(),
                }],
                ..Default::default()
            },
        );
        let err = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &secret_req,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &scoped_default,
            },
        ])
        .expect_err("secret + defaultsIn must fail regardless of strict requirement");
        assert_eq!(err.code, "env.contract_conflict");
    }

    #[test]
    fn foreign_global_default_does_not_satisfy_required_in_or_scoped_default_requirement() {
        let dep_global = schema_with_var(
            "REGION",
            EnvVarRule {
                default: Some("us-dev".into()),
                ..Default::default()
            },
        );
        let dep_req_in = schema_with_var(
            "REGION",
            EnvVarRule {
                required_in: vec![ScopeSelector {
                    environment: Some(vec!["production".into()]),
                    stage: None,
                    service: None,
                }],
                ..Default::default()
            },
        );
        let err_req_in = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &dep_global,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &dep_req_in,
            },
        ])
        .expect_err("foreign global default must conflict with scoped requiredIn");
        assert_eq!(err_req_in.code, "env.contract_conflict");

        let consumer_scoped = schema_with_var(
            "REGION",
            EnvVarRule {
                required: true,
                defaults_in: vec![ScopedDefault {
                    when: ScopeSelector {
                        environment: Some(vec!["development".into()]),
                        stage: None,
                        service: None,
                    },
                    value: "local".into(),
                }],
                ..Default::default()
            },
        );
        let composed_scoped = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &dep_global,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &consumer_scoped,
            },
        ])
        .unwrap();
        assert_eq!(composed_scoped.schema.vars["REGION"].default, None);
        assert_eq!(composed_scoped.schema.vars["REGION"].defaults_in.len(), 1);
    }

    #[test]
    fn conflicting_dependency_defaults_are_order_independent_and_overridable_by_consumer() {
        let d1 = schema_with_var(
            "LOG_LEVEL",
            EnvVarRule {
                default: Some("info".into()),
                ..Default::default()
            },
        );
        let d2 = schema_with_var(
            "LOG_LEVEL",
            EnvVarRule {
                default: Some("debug".into()),
                ..Default::default()
            },
        );
        let strict = schema_with_var(
            "LOG_LEVEL",
            EnvVarRule {
                required: true,
                ..Default::default()
            },
        );
        let consumer_override = schema_with_var(
            "LOG_LEVEL",
            EnvVarRule {
                default: Some("warn".into()),
                ..Default::default()
            },
        );

        let err_strict_last = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &d1,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &d2,
            },
            EnvContractContributor {
                package_name: "@acme/c",
                member_path: "packages/c",
                is_consumer: false,
                schema: &strict,
            },
        ])
        .expect_err("conflicting dependency defaults must fail when strict sorts last");
        assert_eq!(err_strict_last.code, "env.contract_conflict");

        let err_strict_first = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/0",
                member_path: "packages/0",
                is_consumer: false,
                schema: &strict,
            },
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &d1,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &d2,
            },
        ])
        .expect_err("conflicting dependency defaults must also fail when strict sorts first");
        assert_eq!(err_strict_first.code, "env.contract_conflict");

        let resolved = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/a",
                member_path: "packages/a",
                is_consumer: false,
                schema: &d1,
            },
            EnvContractContributor {
                package_name: "@acme/b",
                member_path: "packages/b",
                is_consumer: false,
                schema: &d2,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &consumer_override,
            },
        ])
        .expect("consumer default must resolve conflicting dependency defaults");
        assert_eq!(
            resolved.schema.vars["LOG_LEVEL"].default.as_deref(),
            Some("warn")
        );
    }

    #[test]
    fn dependency_ci_variable_cannot_downgrade_consumer_or_dependency_only_storage() {
        let dep_var_only = schema_with_var(
            "DEPLOY_TOKEN",
            EnvVarRule {
                required: true,
                ci: Some(CiStorage::Variable),
                ..Default::default()
            },
        );
        let consumer_unset_ci = schema_with_var(
            "DEPLOY_TOKEN",
            EnvVarRule {
                required: true,
                ..Default::default()
            },
        );
        let consumer_explicit_var = schema_with_var(
            "DEPLOY_TOKEN",
            EnvVarRule {
                required: true,
                ci: Some(CiStorage::Variable),
                ..Default::default()
            },
        );

        let dep_only = compose_env_contracts(&[EnvContractContributor {
            package_name: "@acme/dep",
            member_path: "packages/dep",
            is_consumer: false,
            schema: &dep_var_only,
        }])
        .expect("dependency-only contract composes");
        assert_eq!(
            dep_only.schema.vars["DEPLOY_TOKEN"].ci, None,
            "dependency ci=variable must not propagate without consumer authorization"
        );

        let with_consumer_unset = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/dep",
                member_path: "packages/dep",
                is_consumer: false,
                schema: &dep_var_only,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &consumer_unset_ci,
            },
        ])
        .expect("consumer with unset ci composes safely");
        assert_eq!(
            with_consumer_unset.schema.vars["DEPLOY_TOKEN"].ci, None,
            "dependency ci=variable must not downgrade consumer default secret storage"
        );

        let with_consumer_explicit = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/dep",
                member_path: "packages/dep",
                is_consumer: false,
                schema: &dep_var_only,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &consumer_explicit_var,
            },
        ])
        .expect("consumer explicit ci=variable is honored when non-secret");
        assert_eq!(
            with_consumer_explicit.schema.vars["DEPLOY_TOKEN"].ci,
            Some(CiStorage::Variable)
        );
    }

    #[test]
    fn required_in_preserves_non_overlapping_scoped_defaults_and_conflicts_on_foreign_global_default()
     {
        let prod_scope = ScopeSelector {
            environment: Some(vec!["production".into()]),
            stage: None,
            service: None,
        };
        let dev_scope = ScopeSelector {
            environment: Some(vec!["development".into()]),
            stage: None,
            service: None,
        };

        let db = schema_with_var(
            "DATABASE_URL",
            EnvVarRule {
                required_in: vec![prod_scope.clone()],
                defaults_in: vec![ScopedDefault {
                    when: dev_scope,
                    value: "postgres://localhost/dev".into(),
                }],
                ..Default::default()
            },
        );
        let consumer_req_prod = schema_with_var(
            "DATABASE_URL",
            EnvVarRule {
                required_in: vec![prod_scope.clone()],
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
                schema: &consumer_req_prod,
            },
        ])
        .expect("non-overlapping development default must survive production requiredIn");
        assert_eq!(
            composed.schema.vars["DATABASE_URL"].defaults_in.len(),
            1,
            "development scoped default must be preserved"
        );
        assert_eq!(
            composed.schema.vars["DATABASE_URL"].defaults_in[0].value,
            "postgres://localhost/dev"
        );

        let dep_global_default = schema_with_var(
            "LOG_LEVEL",
            EnvVarRule {
                default: Some("info".into()),
                ..Default::default()
            },
        );
        let consumer_prod_req = schema_with_var(
            "LOG_LEVEL",
            EnvVarRule {
                required_in: vec![prod_scope],
                ..Default::default()
            },
        );
        let conflict = compose_env_contracts(&[
            EnvContractContributor {
                package_name: "@acme/logger",
                member_path: "packages/logger",
                is_consumer: false,
                schema: &dep_global_default,
            },
            EnvContractContributor {
                package_name: "@acme/web",
                member_path: "apps/web",
                is_consumer: true,
                schema: &consumer_prod_req,
            },
        ])
        .expect_err("foreign global default colliding with requiredIn must report conflict");
        assert_eq!(conflict.code, "env.contract_conflict");
    }
}
