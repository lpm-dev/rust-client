use super::transport::ExchangeDeadline;
use super::*;

/// How long a warm-up may hold back the verdict requests waiting for the
/// connection it opens. A cold server isolate loads its index in well under
/// a second.
const FIREWALL_WARM_UP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// The most of a warm-up's answer read; it is an empty batch's summary.
const FIREWALL_WARM_UP_MAX_ANSWER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallBatchPackage {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub integrity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NpmFirewallCacheDirective {
    #[default]
    Unspecified,
    Store {
        max_age_secs: u64,
    },
    NoStore,
}

#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallBatchResponse {
    pub request_id: String,
    pub policy_mode: String,
    pub summary: NpmFirewallSummary,
    #[serde(default)]
    pub diagnostics: Option<NpmFirewallDiagnostics>,
    pub decisions: Vec<NpmFirewallDecision>,
    #[serde(skip)]
    pub client_timing: Option<NpmFirewallClientTiming>,
    #[serde(skip)]
    pub cache_directive: NpmFirewallCacheDirective,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallClientTiming {
    pub request_ms: u64,
    pub body_read_ms: u64,
    pub json_parse_ms: u64,
    pub total_ms: u64,
    pub request_body_bytes: u64,
    pub response_body_bytes: u64,
    /// Time spent waiting for a warm-up to open the connection; part of
    /// `request_ms`.
    pub connection_wait_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NpmFirewallDiagnostics {
    pub package_count: u64,
    pub lookup_concurrency: u64,
    pub kv_read_count: u64,
    pub kv_lookup_ms: f64,
    pub entitlement_ms: f64,
    pub parse_ms: f64,
    pub total_ms: f64,
    pub matched_count: u64,
    pub decision_detail: Option<String>,
    pub returned_decision_count: u64,
    pub kv_namespace_label: Option<String>,
    pub flagged_package_index: Option<NpmFirewallFlaggedPackageIndexDiagnostics>,
    pub match_sources: NpmFirewallMatchSources,
    pub lookup_duration: NpmFirewallLookupDuration,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NpmFirewallFlaggedPackageIndexDiagnostics {
    pub enabled: bool,
    pub used: bool,
    pub status: Option<String>,
    pub cache_status: Option<String>,
    pub key: Option<String>,
    pub read_ms: f64,
    pub package_key_count: u64,
    pub candidate_count: u64,
    pub detail_read_count: u64,
    pub skipped_package_lookup_count: u64,
    pub generated_at: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(default)]
pub struct NpmFirewallMatchSources {
    pub integrity: u64,
    pub package: u64,
    pub none: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NpmFirewallLookupDuration {
    pub count: u64,
    pub sum_ms: f64,
    pub max_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
pub struct NpmFirewallSummary {
    pub total: u64,
    pub allow: u64,
    pub warn: u64,
    pub block: u64,
    pub unknown: u64,
    pub matched: u64,
}

#[derive(Debug, Clone, PartialEq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallDecision {
    pub decision_id: String,
    pub name: String,
    pub version: String,
    pub action: NpmFirewallAction,
    pub verdict: String,
    pub reason: String,
    pub match_source: String,
    pub matched_key: Option<String>,
    pub policy_mode: String,
    #[serde(default)]
    pub enqueue_scan: bool,
    pub scanned_at: Option<serde_json::Value>,
    pub scan_run_id: Option<String>,
    pub report_path: Option<String>,
    pub confidence: Option<f64>,
    #[serde(default)]
    pub policy: Option<NpmFirewallDecisionPolicy>,
    #[serde(default)]
    pub authority: Option<NpmFirewallDecisionAuthority>,
    #[serde(default)]
    pub display: Option<NpmFirewallDecisionDisplay>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NpmFirewallAction {
    Allow,
    Warn,
    Block,
}

impl NpmFirewallAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallDecisionPolicy {
    pub group: String,
    pub key: Option<String>,
    pub intent: Option<String>,
    pub default_action: Option<NpmFirewallPolicyAction>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallDecisionAuthority {
    pub source: String,
    pub source_type: Option<String>,
    pub external_intel: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallDecisionDisplay {
    pub summary: Option<String>,
    pub report_url: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NpmFirewallPolicyAction {
    Allow,
    Warn,
    Block,
}

impl NpmFirewallPolicyAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "warn" => Some(Self::Warn),
            "block" => Some(Self::Block),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NpmFirewallPolicyProfile {
    pub trusted_public_malicious_advisories: NpmFirewallPolicyAction,
    pub lpm_ai_confirmed_malware: NpmFirewallPolicyAction,
    pub lpm_ai_dependency_script_policy: NpmFirewallPolicyAction,
    pub lpm_ai_agent_control_surface: NpmFirewallPolicyAction,
    pub lpm_ai_telemetry: NpmFirewallPolicyAction,
    pub lpm_ai_suspicious: NpmFirewallPolicyAction,
    pub critical_vulnerability: NpmFirewallPolicyAction,
}

impl Default for NpmFirewallPolicyProfile {
    fn default() -> Self {
        Self {
            trusted_public_malicious_advisories: NpmFirewallPolicyAction::Block,
            lpm_ai_confirmed_malware: NpmFirewallPolicyAction::Block,
            lpm_ai_dependency_script_policy: NpmFirewallPolicyAction::Block,
            lpm_ai_agent_control_surface: NpmFirewallPolicyAction::Warn,
            lpm_ai_telemetry: NpmFirewallPolicyAction::Warn,
            lpm_ai_suspicious: NpmFirewallPolicyAction::Warn,
            critical_vulnerability: NpmFirewallPolicyAction::Warn,
        }
    }
}

impl RegistryClient {
    /// Non-reversible fingerprint of the established auth principal (live
    /// bearer + mTLS client cert) and effective TLS trust posture for
    /// `self.base_url`.
    ///
    /// Returns `Ok(None)` when no live bearer is currently established (for
    /// example, a refresh-only session that has not yet exchanged its refresh
    /// token), so callers never bucket distinct accounts under an anonymous key.
    pub fn firewall_cache_identity_fingerprint(
        &self,
        posture: AuthPosture,
    ) -> Result<Option<String>, LpmError> {
        use sha2::{Digest as _, Sha256};

        let Some(bearer) = self.current_bearer(posture)? else {
            return Ok(None);
        };
        let identity_fp = self.http.identity_fp_for_url(&self.base_url);
        let principal = bearer_principal_fingerprint(Some(&bearer), identity_fp);

        let tls = &self.http.tls_overrides;
        let origin = crate::npmrc::OriginKey::from_request_url(&self.base_url);
        let origin_tls = origin.as_ref().and_then(|key| {
            tls.per_origin.get(key).or_else(|| {
                tls.per_origin.get(&crate::npmrc::OriginKey {
                    host_lower: key.host_lower.clone(),
                    port: None,
                })
            })
        });
        let strict_ssl = tls.strict_ssl.as_ref().is_none_or(|setting| setting.value);

        let mut hasher = Sha256::new();
        hasher.update(b"lpm-firewall-cache-principal-v2\0");
        hasher.update(principal.as_bytes());
        hasher.update(b"\0strict=");
        hasher.update(if strict_ssl { b"1" } else { b"0" });
        for root in &tls.extra_roots {
            hasher.update(b"\0groot=");
            hasher.update(root.pem_bytes.as_slice());
        }
        if let Some(entry) = origin_tls {
            for cafile in &entry.cafiles {
                hasher.update(b"\0ocafile=");
                hasher.update(cafile.path.as_os_str().as_encoded_bytes());
            }
        }
        Ok(Some(hex::encode(&hasher.finalize()[..16])))
    }

    /// Open the connection later verdict requests share, and have the server
    /// load its flagged-package index, with an empty batch that decides
    /// nothing. Sends nothing without a bearer for `posture`, while the
    /// session needs refreshing first, after a verdict request or after an
    /// earlier warm-up. Verdict requests sent meanwhile wait for its answer,
    /// at most two seconds.
    pub async fn warm_npm_firewall_connection(&self, posture: AuthPosture) -> Result<(), LpmError> {
        self.warm_npm_firewall_connection_within(posture, FIREWALL_WARM_UP_TIMEOUT)
            .await
    }

    pub(super) async fn warm_npm_firewall_connection_within(
        &self,
        posture: AuthPosture,
        timeout: std::time::Duration,
    ) -> Result<(), LpmError> {
        if self.http.firewall_connection.is_used() || self.session_refreshes_before_use(posture)? {
            return Ok(());
        }
        let Some(bearer) = self.current_bearer(posture)? else {
            return Ok(());
        };
        self.validate_base_url()?;
        let url = format!("{}/api/registry/-/npm-firewall/verdicts", self.base_url);
        let (client, generation) = self.http.for_firewall_url(&url).await?;
        // Held only while the request is on the wire, which the timeout bounds.
        let Some(_warming) = self.http.firewall_connection.try_warm() else {
            return Ok(());
        };
        let answered = async {
            let mut response = client
                .post(&url)
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .bearer_auth(bearer)
                .body(r#"{"packages":[],"decisionDetail":"actionable"}"#)
                .timeout(timeout)
                .send()
                .await
                .map_err(|error| LpmError::Network(lpm_http::error_chain(&error)))?;
            let status = response.status();
            // Reading the answer to its end leaves the connection reusable; an
            // oversized one is dropped instead of buffered.
            let mut read = 0usize;
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|error| LpmError::Network(lpm_http::error_chain(&error)))?
            {
                read = read.saturating_add(chunk.len());
                if read > FIREWALL_WARM_UP_MAX_ANSWER_BYTES {
                    break;
                }
            }
            Ok::<_, LpmError>(status)
        }
        .await;
        let failed_connection = match &answered {
            Ok(status) => super::transport::answer_fails_its_connection(status.as_u16()),
            Err(_) => true,
        };
        if failed_connection {
            self.http.firewall_connection.retire(generation);
        }
        let status = answered?;
        if status.is_success() {
            Ok(())
        } else {
            Err(LpmError::Network(format!(
                "LPM Firewall warm-up answered {status}"
            )))
        }
    }

    pub async fn npm_firewall_batch_verdicts(
        &self,
        packages: &[NpmFirewallBatchPackage],
    ) -> Result<NpmFirewallBatchResponse, LpmError> {
        self.npm_firewall_batch_verdicts_with_posture(packages, AuthPosture::AuthRequired)
            .await
    }

    pub async fn npm_firewall_batch_verdicts_with_posture(
        &self,
        packages: &[NpmFirewallBatchPackage],
        posture: AuthPosture,
    ) -> Result<NpmFirewallBatchResponse, LpmError> {
        self.npm_firewall_batch_verdicts_with_posture_and_policy(packages, posture, None)
            .await
    }

    /// [`Self::npm_firewall_batch_verdicts_with_posture_and_policy`] that
    /// gives up on a verdict exchange, a request with its retries and then
    /// the answer's body, `timeout` after it starts, with
    /// [`LpmError::Network`]. The session recovery around an exchange, a
    /// silent refresh, is never cut short: the Registry spends the stored
    /// refresh token once it answers one, so a refresh dropped then would
    /// lose the rotated session and sign the user out.
    pub async fn npm_firewall_batch_verdicts_within(
        &self,
        packages: &[NpmFirewallBatchPackage],
        posture: AuthPosture,
        policy_profile: Option<NpmFirewallPolicyProfile>,
        timeout: Option<std::time::Duration>,
    ) -> Result<NpmFirewallBatchResponse, LpmError> {
        self.npm_firewall_batch_verdicts_bounded(packages, posture, policy_profile, timeout)
            .await
    }

    pub async fn npm_firewall_batch_verdicts_with_posture_and_policy(
        &self,
        packages: &[NpmFirewallBatchPackage],
        posture: AuthPosture,
        policy_profile: Option<NpmFirewallPolicyProfile>,
    ) -> Result<NpmFirewallBatchResponse, LpmError> {
        self.npm_firewall_batch_verdicts_bounded(packages, posture, policy_profile, None)
            .await
    }

    async fn npm_firewall_batch_verdicts_bounded(
        &self,
        packages: &[NpmFirewallBatchPackage],
        posture: AuthPosture,
        policy_profile: Option<NpmFirewallPolicyProfile>,
        timeout: Option<std::time::Duration>,
    ) -> Result<NpmFirewallBatchResponse, LpmError> {
        let url = format!("{}/api/registry/-/npm-firewall/verdicts", self.base_url);
        let mut request = serde_json::json!({
            "packages": packages,
            "decisionDetail": "actionable",
        });
        if let Some(policy_profile) = policy_profile {
            request["policyProfile"] = serde_json::json!({
                "policies": policy_profile,
            });
        }
        let body = serde_json::to_vec(&request).map_err(|error| {
            LpmError::Internal(format!(
                "failed to encode npm firewall verdict request: {error}"
            ))
        })?;
        let request_body_bytes = body.len() as u64;
        let total_started = std::time::Instant::now();
        let request_started = std::time::Instant::now();
        let exchange_deadline = std::sync::Mutex::new(None);
        let connection_wait = std::sync::atomic::AtomicU64::new(0);
        let response = self
            .execute_with_recovery(posture, || {
                let body = body.clone();
                let url = url.clone();
                let connection_wait = &connection_wait;
                let deadline =
                    timeout.map(|timeout| ExchangeDeadline::starting_now(timeout, "LPM Firewall"));
                *exchange_deadline
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = deadline;
                ExchangeDeadline::bound(deadline, async move {
                    let mut req = self
                        .http
                        .for_firewall_url(&url)
                        .await?
                        .0
                        .post(&url)
                        .header("Accept", "application/json")
                        .header("Content-Type", "application/json")
                        .body(body);
                    if let Some(bearer) = self.current_bearer(posture)? {
                        req = req.bearer_auth(bearer);
                    }
                    let request = req.build().map_err(|error| {
                        LpmError::Network(format!("failed to build request: {error}"))
                    })?;
                    let provider = super::http::FirewallClientProvider::new(self.http.as_ref());
                    let (answered, waited) = self
                        .http
                        .firewall_connection
                        .send(self.send_request_with_retry_and_client_provider(
                            request,
                            None,
                            None,
                            &provider,
                            super::transport::FailedAnswer::Error,
                        ))
                        .await;
                    connection_wait.fetch_add(
                        u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    answered.and_then(super::transport::Answered::into_response)
                })
            })
            .await?;
        let exchange_deadline = exchange_deadline
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let request_ms = elapsed_millis(request_started);
        let age_secs = response
            .headers()
            .get(reqwest::header::AGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let cache_directive = match Self::metadata_cache_directive(response.headers()) {
            MetadataCacheDirective::Unspecified | MetadataCacheDirective::UnspecifiedUntilStale => {
                if age_secs > 0 {
                    NpmFirewallCacheDirective::Store { max_age_secs: 0 }
                } else {
                    NpmFirewallCacheDirective::Unspecified
                }
            }
            MetadataCacheDirective::Store { fresh_for }
            | MetadataCacheDirective::StoreUntilStale { fresh_for } => {
                let remaining = fresh_for.as_secs().saturating_sub(age_secs);
                if remaining == 0 {
                    NpmFirewallCacheDirective::NoStore
                } else {
                    NpmFirewallCacheDirective::Store {
                        max_age_secs: remaining,
                    }
                }
            }
            MetadataCacheDirective::NoStore => NpmFirewallCacheDirective::NoStore,
        };
        let (mut parsed, body_timings) = ExchangeDeadline::bound(
            exchange_deadline,
            parse_capped_api_json_with_timing::<NpmFirewallBatchResponse>(
                response,
                "npm firewall batch verdict response",
            ),
        )
        .await?;
        parsed.cache_directive = cache_directive;
        parsed.client_timing = Some(NpmFirewallClientTiming {
            request_ms,
            body_read_ms: body_timings.body_read_ms,
            json_parse_ms: body_timings.json_parse_ms,
            total_ms: elapsed_millis(total_started),
            request_body_bytes,
            response_body_bytes: body_timings.body_bytes,
            connection_wait_ms: connection_wait.into_inner(),
        });
        Ok(parsed)
    }
}
