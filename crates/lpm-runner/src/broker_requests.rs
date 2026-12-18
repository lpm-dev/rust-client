//! Declarative `lpm.json` `brokerRequests` parser, validator, and policy resolver.
//!
//! Top-level `brokerRequests` lets a repository or agent propose complete,
//! per-environment Through LPM scopes without ever supplying credentials,
//! private keys, or custom trust roots. Vault remains authoritative after the
//! human approves and saves a binding.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::inspect::{BrokerMetadataStatus, BrokeredMirrorSummary};
use crate::lpm_json::{
    LpmJsonConfig, MAX_BROKER_SUGGESTION_REASON_BYTES, is_known_broker_suggestion_action,
    is_known_broker_suggestion_preset,
};

pub const SUPPORTED_BROKER_REQUESTS_VERSION: u64 = 1;
pub const MAX_BROKER_REQUEST_HOSTS: usize = 16;
pub const MAX_BROKER_REQUEST_PATH_BYTES: usize = 512;

const ALLOWED_HTTP_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerRequestStatus {
    Prepared,
    MissingInput,
    Active,
    PendingScopeChange,
    Invalid,
}

impl BrokerRequestStatus {
    pub fn display_label(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::MissingInput => "missing input",
            Self::Active => "active",
            Self::PendingScopeChange => "pending scope change",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrokerRequestInspection {
    pub canonical_environment: String,
    pub status: BrokerRequestStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub placements_summary: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_policy_summary: Option<String>,
    pub is_broad_grant: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_inputs: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<String>,
}

struct PresetCatalogDefaults {
    hosts: &'static [&'static str],
    placements: &'static [&'static str],
    tenant_suffix: Option<&'static str>,
    denied_prefix: Option<&'static str>,
    default_allow_prefix: Option<&'static str>,
    is_admin_class: bool,
}

fn preset_catalog_defaults(preset_id: &str) -> Option<PresetCatalogDefaults> {
    Some(match preset_id {
        "stripe" => PresetCatalogDefaults {
            hosts: &["api.stripe.com"],
            placements: &["Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "openai" => PresetCatalogDefaults {
            hosts: &["api.openai.com"],
            placements: &["Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "anthropic" => PresetCatalogDefaults {
            hosts: &["api.anthropic.com"],
            placements: &["Header: x-api-key", "Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "supabase" => PresetCatalogDefaults {
            hosts: &[],
            placements: &["Authorization: Bearer", "Header: apikey"],
            tenant_suffix: Some(".supabase.co"),
            denied_prefix: Some("/functions/v1"),
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "github" => PresetCatalogDefaults {
            hosts: &["api.github.com"],
            placements: &["Authorization: Bearer", "Authorization: token"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "vercel" => PresetCatalogDefaults {
            hosts: &["api.vercel.com"],
            placements: &["Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "cloudflare" => PresetCatalogDefaults {
            hosts: &["api.cloudflare.com"],
            placements: &["Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "twilio" => PresetCatalogDefaults {
            hosts: &["api.twilio.com"],
            placements: &["HTTP Basic (password)"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: Some("/2010-04-01/Accounts"),
            is_admin_class: true,
        },
        "sendgrid" => PresetCatalogDefaults {
            hosts: &["api.sendgrid.com"],
            placements: &["Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "resend" => PresetCatalogDefaults {
            hosts: &["api.resend.com"],
            placements: &["Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "postmark" => PresetCatalogDefaults {
            hosts: &["api.postmarkapp.com"],
            placements: &["Header: x-postmark-server-token"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "mailgun" => PresetCatalogDefaults {
            hosts: &["api.mailgun.net", "api.eu.mailgun.net"],
            placements: &["HTTP Basic (password)"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "upstash" => PresetCatalogDefaults {
            hosts: &[],
            placements: &["Authorization: Bearer"],
            tenant_suffix: Some(".upstash.io"),
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "turso" => PresetCatalogDefaults {
            hosts: &[],
            placements: &["Authorization: Bearer"],
            tenant_suffix: Some(".turso.io"),
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "algolia" => PresetCatalogDefaults {
            hosts: &[],
            placements: &["Header: x-algolia-api-key"],
            tenant_suffix: Some(".algolia.net"),
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "sentry" => PresetCatalogDefaults {
            hosts: &["sentry.io", "us.sentry.io", "de.sentry.io"],
            placements: &["Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        "clerk" => PresetCatalogDefaults {
            hosts: &["api.clerk.com"],
            placements: &["Authorization: Bearer"],
            tenant_suffix: None,
            denied_prefix: None,
            default_allow_prefix: None,
            is_admin_class: false,
        },
        _ => return None,
    })
}

fn default_action_for_preset(preset_id: &str) -> &'static str {
    match preset_id {
        "cloudflare" => "read-dns-records",
        "postgresql" => "connect-read-only",
        _ => "use-api",
    }
}

pub fn normalize_cloudflare_zone_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_valid_hostname(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 253 || !raw.is_ascii() {
        return false;
    }
    if raw.starts_with('*') || raw.contains('*') || raw.contains("://") || raw.contains('/') {
        return false;
    }
    let lower = raw.to_ascii_lowercase();
    if lower != raw {
        return false;
    }
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return false;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn is_valid_single_label_tenant_host(host: &str, suffix: &str) -> bool {
    if !is_valid_hostname(host) || !host.ends_with(suffix) {
        return false;
    }
    let prefix = &host[..host.len() - suffix.len()];
    !prefix.is_empty() && !prefix.contains('.')
}

fn is_valid_http_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_query_param_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_path(path: &str) -> Result<String, String> {
    if !path.starts_with('/') || path.len() > MAX_BROKER_REQUEST_PATH_BYTES {
        return Err("restrictTo.path must start with '/' and be at most 512 bytes".to_owned());
    }
    if path
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'?' | b'#' | b'%' | b'\\'))
    {
        return Err("restrictTo.path contains disallowed characters".to_owned());
    }
    if path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err("restrictTo.path must not contain dot segments".to_owned());
    }
    Ok(path.to_owned())
}

struct ParsedRestrictTo {
    methods: Vec<String>,
    path: String,
    exact: bool,
}

fn parse_restrict_to(value: &serde_json::Value) -> Result<ParsedRestrictTo, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "restrictTo must be a JSON object".to_owned())?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "methods" | "path" | "match") {
            return Err(format!("restrictTo contains unknown field {key:?}"));
        }
    }
    let path_raw = obj
        .get("path")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "restrictTo.path must be a string".to_owned())?;
    let path = validate_path(path_raw)?;

    let exact = match obj.get("match") {
        None => false,
        Some(v) => match v.as_str() {
            Some("prefix") => false,
            Some("exact") => true,
            _ => return Err("restrictTo.match must be \"prefix\" or \"exact\"".to_owned()),
        },
    };

    let methods = match obj.get("methods") {
        None => Vec::new(),
        Some(v) => {
            let arr = v
                .as_array()
                .ok_or_else(|| "restrictTo.methods must be an array of HTTP methods".to_owned())?;
            if arr.is_empty() {
                return Err("restrictTo.methods must not be empty when specified".to_owned());
            }
            let mut set = BTreeSet::new();
            for item in arr {
                let method = item
                    .as_str()
                    .ok_or_else(|| "restrictTo.methods entries must be strings".to_owned())?;
                if !ALLOWED_HTTP_METHODS.contains(&method) {
                    return Err(format!(
                        "restrictTo.methods contains unsupported HTTP method {method:?}"
                    ));
                }
                set.insert(method.to_owned());
            }
            set.into_iter().collect()
        }
    };

    Ok(ParsedRestrictTo {
        methods,
        path,
        exact,
    })
}

fn format_path_rule(methods: &[String], path: &str, exact: bool) -> String {
    let path_part = if exact {
        format!("{path} (exact)")
    } else {
        path.to_owned()
    };
    if methods.is_empty() {
        path_part
    } else {
        format!("{} {path_part}", methods.join(","))
    }
}

fn parse_reason(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<String>, String> {
    match obj.get("reason") {
        None => Ok(None),
        Some(v) => {
            let text = v
                .as_str()
                .ok_or_else(|| "reason must be a string".to_owned())?;
            if text.len() > MAX_BROKER_SUGGESTION_REASON_BYTES
                || text.chars().any(lpm_broker_protocol::is_disallowed_ui_char)
            {
                return Err(format!(
                    "reason must be at most {MAX_BROKER_SUGGESTION_REASON_BYTES} bytes without control or bidi characters"
                ));
            }
            Ok((!text.is_empty()).then(|| text.to_owned()))
        }
    }
}

fn invalid_inspection(
    canonical_env: &str,
    diagnostic: String,
    preset_id: Option<String>,
    action: Option<String>,
) -> BrokerRequestInspection {
    BrokerRequestInspection {
        canonical_environment: canonical_env.to_owned(),
        status: BrokerRequestStatus::Invalid,
        kind: None,
        preset_id,
        action,
        hosts: Vec::new(),
        placements_summary: Vec::new(),
        path_policy_summary: None,
        is_broad_grant: false,
        missing_inputs: Vec::new(),
        reason: None,
        diagnostic: Some(diagnostic),
    }
}

fn canonicalize_request_env_name(raw_env: &str, config: &LpmJsonConfig) -> String {
    if raw_env == lpm_env::DEFAULT_ENVIRONMENT {
        return lpm_env::DEFAULT_ENVIRONMENT.to_owned();
    }
    lpm_env::resolver::resolve_canonical_name(raw_env, &config.env, config.environments.as_ref())
        .to_owned()
}

fn active_binding_matches_proposal(
    active: &BrokeredMirrorSummary,
    kind: &str,
    preset_id: Option<&str>,
    hosts: &[String],
    placements_summary: &[String],
    path_policy_summary: Option<&str>,
) -> bool {
    if active.kind != kind {
        return false;
    }
    if active.metadata_status != BrokerMetadataStatus::Authoritative {
        // Without authoritative Agent metadata we can only confirm the binding kind;
        // do not falsely flag a pending scope change while the Agent is offline.
        return true;
    }
    if kind == "postgresql" {
        return true;
    }
    if active.preset_id.as_deref() != preset_id {
        return false;
    }
    let mut active_hosts = active.hosts.clone().unwrap_or_default();
    let mut proposed_hosts = hosts.to_vec();
    active_hosts.sort();
    proposed_hosts.sort();
    if active_hosts != proposed_hosts {
        return false;
    }
    let mut active_placements = active.placements_summary.clone().unwrap_or_default();
    let mut proposed_placements = placements_summary.to_vec();
    active_placements.sort();
    proposed_placements.sort();
    if active_placements != proposed_placements {
        return false;
    }
    active.path_policy_summary.as_deref() == path_policy_summary
}

/// Evaluates `lpm.json` `brokerRequests` for `(canonical_env, key)`.
///
/// Returns `None` when `lpm.json` has no `brokerRequests` entry targeting this
/// `(canonical_env, key)` (and the envelope version itself is valid).
/// Returns `Some(BrokerRequestInspection)` with status `Prepared`, `MissingInput`,
/// `Active`, `PendingScopeChange`, or `Invalid`.
pub fn evaluate_broker_request(
    config: &LpmJsonConfig,
    canonical_env: &str,
    key: &str,
    public_cloudflare_zone_id: Option<&str>,
    active_binding: Option<&BrokeredMirrorSummary>,
) -> Option<BrokerRequestInspection> {
    let raw_requests = config.broker_requests.as_ref()?;
    let Some(root_obj) = raw_requests.as_object() else {
        return Some(invalid_inspection(
            canonical_env,
            "brokerRequests must be a JSON object".to_owned(),
            None,
            None,
        ));
    };
    for field in root_obj.keys() {
        if !matches!(field.as_str(), "version" | "environments") {
            return Some(invalid_inspection(
                canonical_env,
                format!("brokerRequests contains unknown field {field:?}"),
                None,
                None,
            ));
        }
    }
    let Some(version) = root_obj.get("version").and_then(serde_json::Value::as_u64) else {
        return Some(invalid_inspection(
            canonical_env,
            "brokerRequests.version must be integer 1".to_owned(),
            None,
            None,
        ));
    };
    if version != SUPPORTED_BROKER_REQUESTS_VERSION {
        return Some(invalid_inspection(
            canonical_env,
            format!(
                "unsupported brokerRequests version {version} (supported: {SUPPORTED_BROKER_REQUESTS_VERSION})"
            ),
            None,
            None,
        ));
    }
    let Some(envs_obj) = root_obj
        .get("environments")
        .and_then(serde_json::Value::as_object)
    else {
        return Some(invalid_inspection(
            canonical_env,
            "brokerRequests.environments must be a JSON object".to_owned(),
            None,
            None,
        ));
    };

    // Match canonical environment across aliases, rejecting duplicate canonical entries for this key.
    let mut matched_entries: Vec<(&str, &serde_json::Value)> = Vec::new();
    for (raw_env, env_val) in envs_obj {
        if canonicalize_request_env_name(raw_env, config) != canonical_env {
            continue;
        }
        let Some(env_map) = env_val.as_object() else {
            return Some(invalid_inspection(
                canonical_env,
                format!("brokerRequests.environments.{raw_env} must be a JSON object"),
                None,
                None,
            ));
        };
        if let Some(entry) = env_map.get(key) {
            matched_entries.push((raw_env.as_str(), entry));
        }
    }
    if matched_entries.is_empty() {
        return None;
    }
    if matched_entries.len() > 1 {
        return Some(invalid_inspection(
            canonical_env,
            format!(
                "duplicate brokerRequests entries resolve to canonical environment {canonical_env:?} for {key}"
            ),
            None,
            None,
        ));
    }
    let (_, entry_val) = matched_entries[0];
    let Some(entry_obj) = entry_val.as_object() else {
        return Some(invalid_inspection(
            canonical_env,
            format!("brokerRequests.{canonical_env}.{key} must be a JSON object"),
            None,
            None,
        ));
    };

    let reason = match parse_reason(entry_obj) {
        Ok(r) => r,
        Err(err) => {
            return Some(invalid_inspection(
                canonical_env,
                format!("brokerRequests.{canonical_env}.{key}: {err}"),
                None,
                None,
            ));
        }
    };

    // Custom HTTP request branch.
    if let Some(custom_val) = entry_obj.get("custom") {
        for field in entry_obj.keys() {
            if !matches!(field.as_str(), "custom" | "reason") {
                return Some(invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}: custom request cannot include field {field:?}"
                    ),
                    None,
                    None,
                ));
            }
        }
        return Some(evaluate_custom_request(
            canonical_env,
            key,
            custom_val,
            reason,
            active_binding,
        ));
    }

    // Built-in preset request branch.
    for field in entry_obj.keys() {
        if !matches!(
            field.as_str(),
            "presetId" | "action" | "host" | "restrictTo" | "reason"
        ) {
            return Some(invalid_inspection(
                canonical_env,
                format!("brokerRequests.{canonical_env}.{key} contains disallowed field {field:?}"),
                None,
                None,
            ));
        }
    }
    let Some(preset_id) = entry_obj
        .get("presetId")
        .and_then(serde_json::Value::as_str)
    else {
        return Some(invalid_inspection(
            canonical_env,
            format!("brokerRequests.{canonical_env}.{key} requires either presetId or custom"),
            None,
            None,
        ));
    };
    if !is_known_broker_suggestion_preset(preset_id) || preset_id == "prisma-accelerate" {
        return Some(invalid_inspection(
            canonical_env,
            format!(
                "brokerRequests.{canonical_env}.{key}.presetId {preset_id:?} is not a supported built-in broker preset"
            ),
            Some(preset_id.to_owned()),
            None,
        ));
    }
    let action = match entry_obj.get("action") {
        None => default_action_for_preset(preset_id).to_owned(),
        Some(v) => match v.as_str() {
            Some(s) if is_known_broker_suggestion_action(preset_id, s) => s.to_owned(),
            Some(s) => {
                return Some(invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}.action {s:?} is not a built-in action for preset {preset_id:?}"
                    ),
                    Some(preset_id.to_owned()),
                    Some(s.to_owned()),
                ));
            }
            None => {
                return Some(invalid_inspection(
                    canonical_env,
                    format!("brokerRequests.{canonical_env}.{key}.action must be a string"),
                    Some(preset_id.to_owned()),
                    None,
                ));
            }
        },
    };

    if preset_id == "postgresql" {
        if entry_obj.contains_key("restrictTo") || entry_obj.contains_key("host") {
            return Some(invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}: postgresql requests do not accept host or restrictTo"
                ),
                Some(preset_id.to_owned()),
                Some(action),
            ));
        }
        let path_summary = if action == "connect-read-only" {
            "Connect with a read-only role (database permissions come from the server role)"
                .to_owned()
        } else {
            "PostgreSQL proxy".to_owned()
        };
        let status = match active_binding {
            Some(active)
                if active_binding_matches_proposal(
                    active,
                    "postgresql",
                    Some("postgresql"),
                    &[],
                    &["PostgreSQL wire protocol".to_owned()],
                    Some(&path_summary),
                ) =>
            {
                BrokerRequestStatus::Active
            }
            Some(_) => BrokerRequestStatus::PendingScopeChange,
            None => BrokerRequestStatus::Prepared,
        };
        return Some(BrokerRequestInspection {
            canonical_environment: canonical_env.to_owned(),
            status,
            kind: Some("postgresql".to_owned()),
            preset_id: Some("postgresql".to_owned()),
            action: Some(action),
            hosts: Vec::new(),
            placements_summary: vec!["PostgreSQL wire protocol".to_owned()],
            path_policy_summary: Some(path_summary),
            is_broad_grant: false,
            missing_inputs: Vec::new(),
            reason,
            diagnostic: None,
        });
    }

    let Some(defaults) = preset_catalog_defaults(preset_id) else {
        return Some(invalid_inspection(
            canonical_env,
            format!("brokerRequests.{canonical_env}.{key}: unsupported preset {preset_id:?}"),
            Some(preset_id.to_owned()),
            Some(action),
        ));
    };

    // Host resolution (multi-tenant vs fixed catalog host).
    let mut missing_inputs = Vec::new();
    let hosts: Vec<String> = if let Some(suffix) = defaults.tenant_suffix {
        if let Some(raw_host) = entry_obj.get("host") {
            let Some(host_str) = raw_host.as_str() else {
                return Some(invalid_inspection(
                    canonical_env,
                    format!("brokerRequests.{canonical_env}.{key}.host must be a string"),
                    Some(preset_id.to_owned()),
                    Some(action),
                ));
            };
            let normalized = host_str.trim().to_ascii_lowercase();
            if !is_valid_single_label_tenant_host(&normalized, suffix) {
                return Some(invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}.host {host_str:?} must be a single-label hostname ending in {suffix}"
                    ),
                    Some(preset_id.to_owned()),
                    Some(action),
                ));
            }
            vec![normalized]
        } else {
            missing_inputs.push("host".to_owned());
            Vec::new()
        }
    } else {
        if entry_obj.contains_key("host") {
            return Some(invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}: fixed-host preset {preset_id:?} does not accept a custom host override"
                ),
                Some(preset_id.to_owned()),
                Some(action),
            ));
        }
        defaults.hosts.iter().map(|h| (*h).to_owned()).collect()
    };

    let placements_summary: Vec<String> = defaults
        .placements
        .iter()
        .map(|p| (*p).to_owned())
        .collect();

    // Cloudflare Read DNS records special case: exact GET on zone DNS records endpoint.
    if preset_id == "cloudflare" && action == "read-dns-records" {
        if entry_obj.contains_key("restrictTo") {
            return Some(invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}: cloudflare read-dns-records already locks to exact GET on the zone DNS records endpoint"
                ),
                Some(preset_id.to_owned()),
                Some(action),
            ));
        }
        let normalized_zone = public_cloudflare_zone_id.and_then(normalize_cloudflare_zone_id);
        let Some(zone) = normalized_zone else {
            return Some(BrokerRequestInspection {
                canonical_environment: canonical_env.to_owned(),
                status: BrokerRequestStatus::MissingInput,
                kind: Some("http".to_owned()),
                preset_id: Some(preset_id.to_owned()),
                action: Some(action),
                hosts,
                placements_summary,
                path_policy_summary: None,
                is_broad_grant: false,
                missing_inputs: vec!["CLOUDFLARE_ZONE_ID".to_owned()],
                reason,
                diagnostic: Some(
                    "Set a public 32-character hexadecimal CLOUDFLARE_ZONE_ID in this environment or enter it in LPM Vault."
                        .to_owned(),
                ),
            });
        };
        let path_summary = format!("allow GET /client/v4/zones/{zone}/dns_records (exact)");
        let status = match active_binding {
            Some(active)
                if active_binding_matches_proposal(
                    active,
                    "http",
                    Some(preset_id),
                    &hosts,
                    &placements_summary,
                    Some(&path_summary),
                ) =>
            {
                BrokerRequestStatus::Active
            }
            Some(_) => BrokerRequestStatus::PendingScopeChange,
            None => BrokerRequestStatus::Prepared,
        };
        return Some(BrokerRequestInspection {
            canonical_environment: canonical_env.to_owned(),
            status,
            kind: Some("http".to_owned()),
            preset_id: Some(preset_id.to_owned()),
            action: Some(action),
            hosts,
            placements_summary,
            path_policy_summary: Some(path_summary),
            is_broad_grant: false,
            missing_inputs: Vec::new(),
            reason,
            diagnostic: None,
        });
    }

    // Optional restrictTo narrowing.
    let (path_policy_summary, is_broad_grant) = if let Some(restrict_val) =
        entry_obj.get("restrictTo")
    {
        let parsed = match parse_restrict_to(restrict_val) {
            Ok(p) => p,
            Err(err) => {
                return Some(invalid_inspection(
                    canonical_env,
                    format!("brokerRequests.{canonical_env}.{key}: {err}"),
                    Some(preset_id.to_owned()),
                    Some(action),
                ));
            }
        };
        if defaults.is_admin_class && parsed.path == "/" {
            return Some(invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}: admin-class preset {preset_id:?} cannot allow catch-all '/'"
                ),
                Some(preset_id.to_owned()),
                Some(action),
            ));
        }
        if let Some(denied) = defaults.denied_prefix
            && (parsed.path == denied || parsed.path.starts_with(&format!("{denied}/")))
        {
            return Some(invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}: path {:?} is blocked by {preset_id:?} preset policy",
                    parsed.path
                ),
                Some(preset_id.to_owned()),
                Some(action),
            ));
        }
        (
            format!(
                "allow {}",
                format_path_rule(&parsed.methods, &parsed.path, parsed.exact)
            ),
            false,
        )
    } else if let Some(allow_prefix) = defaults.default_allow_prefix {
        (format!("allow {allow_prefix}"), false)
    } else if let Some(denied) = defaults.denied_prefix {
        (format!("deny {denied}"), true)
    } else {
        ("preset default (no extra denied paths)".to_owned(), true)
    };

    if !missing_inputs.is_empty() {
        return Some(BrokerRequestInspection {
            canonical_environment: canonical_env.to_owned(),
            status: BrokerRequestStatus::MissingInput,
            kind: Some("http".to_owned()),
            preset_id: Some(preset_id.to_owned()),
            action: Some(action),
            hosts,
            placements_summary,
            path_policy_summary: Some(path_policy_summary),
            is_broad_grant,
            missing_inputs,
            reason,
            diagnostic: Some(format!(
                "Provide the exact project hostname for {preset_id} before saving."
            )),
        });
    }

    let status = match active_binding {
        Some(active)
            if active_binding_matches_proposal(
                active,
                "http",
                Some(preset_id),
                &hosts,
                &placements_summary,
                Some(&path_policy_summary),
            ) =>
        {
            BrokerRequestStatus::Active
        }
        Some(_) => BrokerRequestStatus::PendingScopeChange,
        None => BrokerRequestStatus::Prepared,
    };

    Some(BrokerRequestInspection {
        canonical_environment: canonical_env.to_owned(),
        status,
        kind: Some("http".to_owned()),
        preset_id: Some(preset_id.to_owned()),
        action: Some(action),
        hosts,
        placements_summary,
        path_policy_summary: Some(path_policy_summary),
        is_broad_grant,
        missing_inputs: Vec::new(),
        reason,
        diagnostic: None,
    })
}

fn evaluate_custom_request(
    canonical_env: &str,
    key: &str,
    custom_val: &serde_json::Value,
    reason: Option<String>,
    active_binding: Option<&BrokeredMirrorSummary>,
) -> BrokerRequestInspection {
    let Some(custom_obj) = custom_val.as_object() else {
        return invalid_inspection(
            canonical_env,
            format!("brokerRequests.{canonical_env}.{key}.custom must be a JSON object"),
            None,
            None,
        );
    };
    for field in custom_obj.keys() {
        if !matches!(field.as_str(), "hosts" | "placement" | "restrictTo") {
            return invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}.custom contains disallowed field {field:?}"
                ),
                None,
                None,
            );
        }
    }

    let Some(hosts_arr) = custom_obj
        .get("hosts")
        .and_then(serde_json::Value::as_array)
    else {
        return invalid_inspection(
            canonical_env,
            format!("brokerRequests.{canonical_env}.{key}.custom.hosts must be a non-empty array"),
            None,
            None,
        );
    };
    if hosts_arr.is_empty() || hosts_arr.len() > MAX_BROKER_REQUEST_HOSTS {
        return invalid_inspection(
            canonical_env,
            format!(
                "brokerRequests.{canonical_env}.{key}.custom.hosts must have between 1 and {MAX_BROKER_REQUEST_HOSTS} hosts"
            ),
            None,
            None,
        );
    }
    let mut hosts_set = BTreeSet::new();
    for item in hosts_arr {
        let Some(raw_host) = item.as_str() else {
            return invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}.custom.hosts entries must be strings"
                ),
                None,
                None,
            );
        };
        let normalized = raw_host.trim().to_ascii_lowercase();
        if !is_valid_hostname(&normalized) {
            return invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}.custom.hosts contains invalid hostname {raw_host:?}"
                ),
                None,
                None,
            );
        }
        hosts_set.insert(normalized);
    }
    let hosts: Vec<String> = hosts_set.into_iter().collect();

    let Some(placement_obj) = custom_obj
        .get("placement")
        .and_then(serde_json::Value::as_object)
    else {
        return invalid_inspection(
            canonical_env,
            format!("brokerRequests.{canonical_env}.{key}.custom.placement must be a JSON object"),
            None,
            None,
        );
    };
    let Some(placement_kind) = placement_obj
        .get("kind")
        .and_then(serde_json::Value::as_str)
    else {
        return invalid_inspection(
            canonical_env,
            format!("brokerRequests.{canonical_env}.{key}.custom.placement.kind must be a string"),
            None,
            None,
        );
    };

    let placement_summary = match placement_kind {
        "bearer" => {
            if placement_obj.len() != 1 {
                return invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}.custom.placement has unexpected fields"
                    ),
                    None,
                    None,
                );
            }
            "Authorization: Bearer".to_owned()
        }
        "header" => {
            for field in placement_obj.keys() {
                if !matches!(field.as_str(), "kind" | "name") {
                    return invalid_inspection(
                        canonical_env,
                        format!(
                            "brokerRequests.{canonical_env}.{key}.custom.placement has unexpected field {field:?}"
                        ),
                        None,
                        None,
                    );
                }
            }
            let Some(name) = placement_obj
                .get("name")
                .and_then(serde_json::Value::as_str)
            else {
                return invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}.custom.placement.name is required"
                    ),
                    None,
                    None,
                );
            };
            let lower = name.trim().to_ascii_lowercase();
            if !is_valid_http_header_name(&lower) {
                return invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}.custom.placement.name {name:?} is invalid"
                    ),
                    None,
                    None,
                );
            }
            format!("Header: {lower}")
        }
        "basic-username" => {
            if placement_obj.len() != 1 {
                return invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}.custom.placement has unexpected fields"
                    ),
                    None,
                    None,
                );
            }
            "HTTP Basic (username)".to_owned()
        }
        "basic-password" => {
            for field in placement_obj.keys() {
                if !matches!(field.as_str(), "kind" | "username") {
                    return invalid_inspection(
                        canonical_env,
                        format!(
                            "brokerRequests.{canonical_env}.{key}.custom.placement has unexpected field {field:?}"
                        ),
                        None,
                        None,
                    );
                }
            }
            if let Some(u) = placement_obj.get("username") {
                let Some(s) = u.as_str() else {
                    return invalid_inspection(
                        canonical_env,
                        format!(
                            "brokerRequests.{canonical_env}.{key}.custom.placement.username must be a string"
                        ),
                        None,
                        None,
                    );
                };
                if s.len() > 128
                    || s.chars().any(lpm_broker_protocol::is_disallowed_ui_char)
                    || s.contains(':')
                {
                    return invalid_inspection(
                        canonical_env,
                        format!(
                            "brokerRequests.{canonical_env}.{key}.custom.placement.username is invalid"
                        ),
                        None,
                        None,
                    );
                }
            }
            "HTTP Basic (password)".to_owned()
        }
        "query" => {
            for field in placement_obj.keys() {
                if !matches!(field.as_str(), "kind" | "name" | "pathPrefix") {
                    return invalid_inspection(
                        canonical_env,
                        format!(
                            "brokerRequests.{canonical_env}.{key}.custom.placement has unexpected field {field:?}"
                        ),
                        None,
                        None,
                    );
                }
            }
            let Some(name) = placement_obj
                .get("name")
                .and_then(serde_json::Value::as_str)
            else {
                return invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}.custom.placement.name is required"
                    ),
                    None,
                    None,
                );
            };
            if !is_valid_query_param_name(name) {
                return invalid_inspection(
                    canonical_env,
                    format!(
                        "brokerRequests.{canonical_env}.{key}.custom.placement.name {name:?} is invalid"
                    ),
                    None,
                    None,
                );
            }
            if let Some(prefix_val) = placement_obj.get("pathPrefix") {
                let Some(prefix_str) = prefix_val.as_str() else {
                    return invalid_inspection(
                        canonical_env,
                        format!(
                            "brokerRequests.{canonical_env}.{key}.custom.placement.pathPrefix must be a string"
                        ),
                        None,
                        None,
                    );
                };
                if let Err(err) = validate_path(prefix_str) {
                    return invalid_inspection(
                        canonical_env,
                        format!(
                            "brokerRequests.{canonical_env}.{key}.custom.placement.pathPrefix: {err}"
                        ),
                        None,
                        None,
                    );
                }
            }
            format!("Query: {name}")
        }
        other => {
            return invalid_inspection(
                canonical_env,
                format!(
                    "brokerRequests.{canonical_env}.{key}.custom.placement.kind {other:?} is unsupported"
                ),
                None,
                None,
            );
        }
    };

    let (path_policy_summary, is_broad_grant) =
        if let Some(restrict_val) = custom_obj.get("restrictTo") {
            match parse_restrict_to(restrict_val) {
                Ok(parsed) => (
                    format!(
                        "allow {}",
                        format_path_rule(&parsed.methods, &parsed.path, parsed.exact)
                    ),
                    false,
                ),
                Err(err) => {
                    return invalid_inspection(
                        canonical_env,
                        format!("brokerRequests.{canonical_env}.{key}.custom: {err}"),
                        None,
                        None,
                    );
                }
            }
        } else {
            ("preset default (no extra denied paths)".to_owned(), true)
        };

    let placements_summary = vec![placement_summary];
    let status = match active_binding {
        Some(active)
            if active_binding_matches_proposal(
                active,
                "http",
                None,
                &hosts,
                &placements_summary,
                Some(&path_policy_summary),
            ) =>
        {
            BrokerRequestStatus::Active
        }
        Some(_) => BrokerRequestStatus::PendingScopeChange,
        None => BrokerRequestStatus::Prepared,
    };

    BrokerRequestInspection {
        canonical_environment: canonical_env.to_owned(),
        status,
        kind: Some("http".to_owned()),
        preset_id: None,
        action: Some("custom-http".to_owned()),
        hosts,
        placements_summary,
        path_policy_summary: Some(path_policy_summary),
        is_broad_grant,
        missing_inputs: Vec::new(),
        reason,
        diagnostic: None,
    }
}
