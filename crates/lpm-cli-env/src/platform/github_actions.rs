use std::collections::{HashMap, HashSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use crypto_box::PublicKey;
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use lpm_common::LpmError;
use lpm_env::EnvSchema;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderValue, RETRY_AFTER, USER_AGENT};
use serde::{Deserialize, Serialize};

use super::super::github::{
    github_api_url, split_repository, validate_repository, validate_repository_id,
};

use super::{
    LocalPlatformValues, MutationKind, MutationOutcome, PLATFORM_TIMEOUT, PlatformApplyError,
    PlatformDiff, PlatformPushResult, PlatformState, PlatformVariable, VariableScope,
    append_platform_error_context, read_platform_response,
};

const GITHUB_API_VERSION: &str = "2022-11-28";
const GITHUB_USER_AGENT: &str = "lpm-env-github-actions";
const GITHUB_VALUE_NAME_MAX_CHARS: usize = 100;
const GITHUB_VALUE_MAX_BYTES: usize = 48 * 1024;
const GITHUB_PAGE_SIZE: usize = 100;
const GITHUB_MAX_PAGES: usize = 20;
const GITHUB_ENVIRONMENT_MAX_CHARS: usize = 255;
// Keep write concurrency modest to respect GitHub REST secondary rate-limit guidance.
const GITHUB_ACTIONS_MUTATION_CONCURRENCY: usize = 2;
const GITHUB_MAX_RETRY_AFTER_SECS: u64 = 5;

fn parse_retry_after_secs(header_value: &str, now: std::time::SystemTime) -> Option<u64> {
    let trimmed = header_value.trim();
    if let Ok(seconds) = trimmed.parse::<u64>() {
        return Some(seconds);
    }
    let retry_at = httpdate::parse_http_date(trimmed).ok()?;
    let Ok(delta) = retry_at.duration_since(now) else {
        return Some(0);
    };
    Some(
        delta
            .as_secs()
            .saturating_add(u64::from(delta.subsec_nanos() > 0)),
    )
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct GitHubActionsConnectionConfig {
    pub(super) repository: String,
    pub(super) repository_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) linked_env: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RepositoryResponse {
    id: u64,
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct ActionsPublicKey {
    key_id: String,
    key: String,
}

#[derive(Debug, Deserialize)]
struct NamedSecret {
    name: String,
}

#[derive(Debug, Deserialize)]
struct ActionsSecretList {
    total_count: usize,
    #[serde(default)]
    secrets: Vec<NamedSecret>,
}

#[derive(Debug, Deserialize)]
struct ActionsVariable {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct ActionsVariableList {
    total_count: usize,
    #[serde(default)]
    variables: Vec<ActionsVariable>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MutationUncertainty {
    /// Server returned a definitive rejection (4xx, or local validation failure).
    Definitive,
    /// Origin returned a complete 5xx response, so post-phase listing can settle
    /// whether the mutation applied or failed.
    ServerError,
    /// Transport timeout, disconnect, truncated response, or gateway timeout
    /// (502/504): the request may still commit on GitHub after our listing runs,
    /// so absence from the listing stays `MutationOutcome::Unknown`.
    InFlightPossible,
}

impl MutationUncertainty {
    #[inline]
    fn needs_reconciliation(self) -> bool {
        !matches!(self, Self::Definitive)
    }
}

#[derive(Debug)]
struct GitHubMutationFailure {
    error: LpmError,
    uncertainty: MutationUncertainty,
}

impl From<LpmError> for GitHubMutationFailure {
    fn from(error: LpmError) -> Self {
        Self {
            error,
            uncertainty: MutationUncertainty::Definitive,
        }
    }
}

pub(super) struct GitHubActionsClient {
    pub(super) source_check: Option<super::PlatformSourceCheck>,
    http: reqwest::Client,
    api_url: String,
    authorization: HeaderValue,
    config: GitHubActionsConnectionConfig,
    #[cfg(test)]
    now_override: Option<std::time::SystemTime>,
}

impl GitHubActionsClient {
    pub(super) fn new(
        token: String,
        config: GitHubActionsConnectionConfig,
    ) -> Result<Self, LpmError> {
        validate_repository(&config.repository, "--repository")?;
        validate_repository_id(&config.repository_id)?;
        if let Some(environment) = &config.environment {
            validate_environment(environment)?;
        }
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| LpmError::Env("GitHub token contains invalid characters".into()))?;
        authorization.set_sensitive(true);
        let http = lpm_http::client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(PLATFORM_TIMEOUT)
            .build()
            .map_err(|error| {
                LpmError::Network(format!("failed to build GitHub Actions client: {error}"))
            })?;
        Ok(Self {
            source_check: None,
            http,
            api_url: github_api_url()?,
            authorization,
            config,
            #[cfg(test)]
            now_override: None,
        })
    }

    fn current_time(&self) -> std::time::SystemTime {
        #[cfg(test)]
        if let Some(now) = self.now_override {
            return now;
        }
        std::time::SystemTime::now()
    }

    pub(super) fn config(&self) -> &GitHubActionsConnectionConfig {
        &self.config
    }

    pub(super) async fn discover_config(
        token: String,
        repository: &str,
        environment: Option<String>,
        linked_env: Option<String>,
    ) -> Result<Self, LpmError> {
        validate_repository(repository, "--repository")?;
        if let Some(environment) = &environment {
            validate_environment(environment)?;
        }
        let provisional = GitHubActionsConnectionConfig {
            repository: repository.to_string(),
            repository_id: "1".into(),
            environment,
            linked_env,
        };
        let mut client = Self::new(token, provisional)?;
        let repository = client.fetch_repository().await?;
        if !repository
            .full_name
            .eq_ignore_ascii_case(&client.config.repository)
        {
            return Err(LpmError::Env(format!(
                "GitHub returned repository {} while {} was requested",
                repository.full_name, client.config.repository
            )));
        }
        client.config.repository = repository.full_name;
        client.config.repository_id = repository.id.to_string();
        Ok(client)
    }

    pub(super) async fn list(&self) -> Result<PlatformState, LpmError> {
        self.verify_repository_binding().await?;
        let (variables, write_only) =
            tokio::try_join!(self.list_variables(), self.list_secret_names())?;
        Ok(PlatformState {
            readable: variables,
            write_only,
        })
    }

    pub(super) async fn apply(
        &self,
        diff: &PlatformDiff,
        local: &LocalPlatformValues,
        _remote: &PlatformState,
        clean: bool,
    ) -> Result<PlatformPushResult, PlatformApplyError> {
        self.verify_repository_binding()
            .await
            .map_err(|error| PlatformApplyError::tracked(error, PlatformPushResult::default()))?;
        let encrypted_secrets = self
            .encrypt_secrets_for_push(diff, local)
            .await
            .map_err(|error| PlatformApplyError::tracked(error, PlatformPushResult::default()))?;
        let mut applied = PlatformPushResult::default();

        if !diff.added.is_empty() {
            let mut added = Vec::with_capacity(diff.added.len());
            for key in &diff.added {
                let value = local.readable.get(key).ok_or_else(|| {
                    PlatformApplyError::tracked(
                        LpmError::Env(format!("missing local value for {key}")),
                        applied,
                    )
                })?;
                added.push((key.as_str(), Some(value.as_str())));
            }
            let outcomes = self
                .apply_variable_phase(&added, MutationKind::Added, |key, value| async move {
                    self.create_variable(key, value.expect("added variable value"))
                        .await
                })
                .await;
            applied.apply_outcomes(outcomes)?;
        }
        if !diff.changed.is_empty() {
            let mut changed = Vec::with_capacity(diff.changed.len());
            for key in &diff.changed {
                let value = local.readable.get(key).ok_or_else(|| {
                    PlatformApplyError::tracked(
                        LpmError::Env(format!("missing local value for {key}")),
                        applied,
                    )
                })?;
                changed.push((key.as_str(), Some(value.as_str())));
            }
            let outcomes = self
                .apply_variable_phase(&changed, MutationKind::Updated, |key, value| async move {
                    self.update_variable(key, value.expect("updated variable value"))
                        .await
                })
                .await;
            applied.apply_outcomes(outcomes)?;
        }
        if !encrypted_secrets.is_empty() {
            let outcomes = self.apply_secret_upsert_phase(&encrypted_secrets).await;
            applied.apply_outcomes(outcomes)?;
        }
        if !diff.removed.is_empty() {
            let removed: Vec<(&str, Option<&str>)> = diff
                .removed
                .iter()
                .map(|key| (key.as_str(), None))
                .collect();
            let outcomes = self
                .apply_variable_phase(&removed, MutationKind::Removed, |key, _| async move {
                    self.delete_variable(key).await
                })
                .await;
            applied.apply_outcomes(outcomes)?;
        }
        if !diff.write_only_removed.is_empty() {
            let outcomes = self
                .apply_secret_delete_phase(&diff.write_only_removed)
                .await;
            applied.apply_outcomes(outcomes)?;
        }

        let observed = self
            .list()
            .await
            .map_err(|error| PlatformApplyError::tracked(error, applied))?;
        if !state_matches_local(&observed, local, clean) {
            return Err(PlatformApplyError::tracked(
                LpmError::Env(
                    "GitHub Actions synchronization verification failed; readable variables or secret-name coverage do not match the requested state"
                        .into(),
                ),
                applied,
            ));
        }
        Ok(applied)
    }

    async fn run_bounded_mutation_phase<'a, Item, Fut>(
        items: &'a [Item],
        mut start: impl FnMut(&'a Item) -> Fut,
    ) -> Vec<(usize, Result<(), GitHubMutationFailure>)>
    where
        Fut: std::future::Future<Output = Result<(), GitHubMutationFailure>>,
    {
        let mut iter = items.iter().enumerate();
        let mut in_flight = FuturesUnordered::new();
        let mut results = Vec::with_capacity(items.len());
        let mut definitive_failure = false;

        loop {
            while !definitive_failure && in_flight.len() < GITHUB_ACTIONS_MUTATION_CONCURRENCY {
                let Some((idx, item)) = iter.next() else {
                    break;
                };
                let fut = start(item);
                in_flight.push(async move { (idx, fut.await) });
            }
            let Some((idx, outcome)) = in_flight.next().await else {
                break;
            };
            if matches!(
                &outcome,
                Err(failure) if !failure.uncertainty.needs_reconciliation()
            ) {
                // Stop scheduling new writes on the first definitive failure while
                // draining any already-in-flight sibling so reconciliation runs
                // against a quiescent remote collection.
                definitive_failure = true;
            }
            results.push((idx, outcome));
        }
        results.sort_unstable_by_key(|(idx, _)| *idx);
        results
    }

    async fn apply_variable_phase<'a, Fut>(
        &self,
        items: &[(&'a str, Option<&'a str>)],
        kind: MutationKind,
        mut mutate: impl FnMut(&'a str, Option<&'a str>) -> Fut,
    ) -> Vec<MutationOutcome>
    where
        Fut: std::future::Future<Output = Result<(), GitHubMutationFailure>>,
    {
        let raw =
            Self::run_bounded_mutation_phase(items, |&(key, expected)| mutate(key, expected)).await;
        let has_ambiguous = raw.iter().any(|(_, outcome)| {
            matches!(outcome, Err(failure) if failure.uncertainty.needs_reconciliation())
        });
        // Reconcile all ambiguous outcomes against one post-phase listing once
        // every in-flight sibling write has settled so pagination totals stay stable.
        let listed = if has_ambiguous {
            Some(self.list_variables().await)
        } else {
            None
        };

        raw.into_iter()
            .map(|(idx, outcome)| {
                let (name, expected_value) = items[idx];
                match outcome {
                    Ok(()) => MutationOutcome::Applied(kind),
                    Err(failure) if !failure.uncertainty.needs_reconciliation() => {
                        MutationOutcome::Failed {
                            error: failure.error,
                            committed: None,
                        }
                    }
                    Err(failure) => match listed.as_ref().expect("ambiguous phase queried list") {
                        Ok(variables) => {
                            let applied = match expected_value {
                                Some(value) => variables
                                    .get(name)
                                    .is_some_and(|variable| variable.value == value),
                                None => !variables.contains_key(name),
                            };
                            if applied {
                                MutationOutcome::Applied(kind)
                            } else if failure.uncertainty == MutationUncertainty::InFlightPossible {
                                MutationOutcome::Unknown(append_platform_error_context(
                                    failure.error,
                                    format!(
                                        "GitHub Actions variable {name} was not visible yet after an interrupted request and may still commit"
                                    ),
                                ))
                            } else {
                                MutationOutcome::Failed {
                                    error: failure.error,
                                    committed: None,
                                }
                            }
                        }
                        Err(reconciliation_error) => {
                            MutationOutcome::Unknown(append_platform_error_context(
                                failure.error,
                                format!(
                                    "GitHub Actions final-state reconciliation for {name} failed: {reconciliation_error}"
                                ),
                            ))
                        }
                    },
                }
            })
            .collect()
    }

    async fn apply_secret_upsert_phase(
        &self,
        encrypted_secrets: &[(String, String, String, bool)],
    ) -> Vec<MutationOutcome> {
        let raw = Self::run_bounded_mutation_phase(
            encrypted_secrets,
            |(key, encrypted_value, key_id, _is_new)| async move {
                self.upsert_secret(key, encrypted_value, key_id).await
            },
        )
        .await;
        let needs_secret_list = raw.iter().any(|(idx, outcome)| {
            encrypted_secrets[*idx].3
                && matches!(outcome, Err(failure) if failure.uncertainty.needs_reconciliation())
        });
        let listed = if needs_secret_list {
            Some(self.list_secret_names().await)
        } else {
            None
        };

        raw.into_iter()
            .map(|(idx, outcome)| {
                let (name, _, _, is_new) = &encrypted_secrets[idx];
                let is_new = *is_new;
                let kind = if is_new {
                    MutationKind::Added
                } else {
                    MutationKind::Updated
                };
                match outcome {
                    Ok(()) => MutationOutcome::Applied(kind),
                    Err(failure) if !failure.uncertainty.needs_reconciliation() => {
                        MutationOutcome::Failed {
                            error: failure.error,
                            committed: None,
                        }
                    }
                    Err(failure) if !is_new => MutationOutcome::Unknown(
                        append_platform_error_context(
                            failure.error,
                            format!(
                                "GitHub Actions secret {name} is write-only, so its final value cannot be reconciled"
                            ),
                        ),
                    ),
                    Err(failure) => {
                        match listed.as_ref().expect("ambiguous new secret queried list") {
                            Ok(secrets) if secrets.contains(name.as_str()) => {
                                MutationOutcome::Applied(kind)
                            }
                            Ok(_) if failure.uncertainty == MutationUncertainty::InFlightPossible => {
                                MutationOutcome::Unknown(append_platform_error_context(
                                    failure.error,
                                    format!(
                                        "GitHub Actions secret {name} was not visible yet after an interrupted request and may still commit"
                                    ),
                                ))
                            }
                            Ok(_) => MutationOutcome::Failed {
                                error: failure.error,
                                committed: None,
                            },
                            Err(reconciliation_error) => {
                                MutationOutcome::Unknown(append_platform_error_context(
                                    failure.error,
                                    format!(
                                        "GitHub Actions final-state reconciliation for secret {name} failed: {reconciliation_error}"
                                    ),
                                ))
                            }
                        }
                    }
                }
            })
            .collect()
    }

    async fn apply_secret_delete_phase(&self, keys: &[String]) -> Vec<MutationOutcome> {
        let raw =
            Self::run_bounded_mutation_phase(
                keys,
                |key| async move { self.delete_secret(key).await },
            )
            .await;
        let has_ambiguous = raw.iter().any(|(_, outcome)| {
            matches!(outcome, Err(failure) if failure.uncertainty.needs_reconciliation())
        });
        let listed = if has_ambiguous {
            Some(self.list_secret_names().await)
        } else {
            None
        };

        raw.into_iter()
            .map(|(idx, outcome)| {
                let name = keys[idx].as_str();
                match outcome {
                    Ok(()) => MutationOutcome::Applied(MutationKind::Removed),
                    Err(failure) if !failure.uncertainty.needs_reconciliation() => {
                        MutationOutcome::Failed {
                            error: failure.error,
                            committed: None,
                        }
                    }
                    Err(failure) => match listed.as_ref().expect("ambiguous delete queried list") {
                        Ok(secrets) if !secrets.contains(name) => {
                            MutationOutcome::Applied(MutationKind::Removed)
                        }
                        Ok(_) if failure.uncertainty == MutationUncertainty::InFlightPossible => {
                            MutationOutcome::Unknown(append_platform_error_context(
                                failure.error,
                                format!(
                                    "GitHub Actions secret {name} was still visible after an interrupted delete and may still complete"
                                ),
                            ))
                        }
                        Ok(_) => MutationOutcome::Failed {
                            error: failure.error,
                            committed: None,
                        },
                        Err(reconciliation_error) => {
                            MutationOutcome::Unknown(append_platform_error_context(
                                failure.error,
                                format!(
                                    "GitHub Actions final-state reconciliation for secret {name} failed: {reconciliation_error}"
                                ),
                            ))
                        }
                    },
                }
            })
            .collect()
    }

    async fn fetch_repository(&self) -> Result<RepositoryResponse, LpmError> {
        self.get_json("repository verification", &self.repository_url()?)
            .await
    }

    async fn verify_repository_binding(&self) -> Result<(), LpmError> {
        let observed = self.fetch_repository().await?;
        if observed.id.to_string() != self.config.repository_id
            || observed.full_name != self.config.repository
        {
            return Err(LpmError::Env(format!(
                "GitHub repository binding changed: expected {} (ID {}), received {} (ID {}); reconnect before syncing",
                self.config.repository, self.config.repository_id, observed.full_name, observed.id
            )));
        }
        Ok(())
    }

    async fn list_variables(&self) -> Result<HashMap<String, PlatformVariable>, LpmError> {
        let mut result = HashMap::new();
        let mut expected_total = None;
        let mut response_budget = super::super::response::PlatformResponseBudget::new();
        let variables_url = self.variables_url()?;
        for page in 1..=GITHUB_MAX_PAGES {
            let url = format!("{}?per_page={GITHUB_PAGE_SIZE}&page={page}", variables_url);
            let data: ActionsVariableList = self
                .get_json_with_budget("variable list", &url, &mut response_budget)
                .await?;
            validate_page_total(data.total_count, expected_total, "variables")?;
            expected_total = Some(data.total_count);
            for variable in data.variables {
                validate_value_name(&variable.name)?;
                validate_value_size(&variable.name, &variable.value)?;
                if result.contains_key(&variable.name) {
                    return Err(LpmError::Env(format!(
                        "GitHub returned duplicate Actions variable {}",
                        variable.name
                    )));
                }
                let name = variable.name;
                result.insert(
                    name.clone(),
                    PlatformVariable {
                        id: name,
                        value: variable.value,
                        scope: VariableScope::GitHubActions,
                    },
                );
            }
            let expected = expected_total.unwrap_or_default();
            if result.len() == expected {
                return Ok(result);
            }
            if page == GITHUB_MAX_PAGES {
                return Err(pagination_limit_error("variables"));
            }
        }
        Ok(result)
    }

    async fn list_secret_names(&self) -> Result<HashSet<String>, LpmError> {
        let mut result = HashSet::new();
        let mut expected_total = None;
        let mut response_budget = super::super::response::PlatformResponseBudget::new();
        let secrets_url = self.secrets_url()?;
        for page in 1..=GITHUB_MAX_PAGES {
            let url = format!("{}?per_page={GITHUB_PAGE_SIZE}&page={page}", secrets_url);
            let data: ActionsSecretList = self
                .get_json_with_budget("secret list", &url, &mut response_budget)
                .await?;
            validate_page_total(data.total_count, expected_total, "secrets")?;
            expected_total = Some(data.total_count);
            for secret in data.secrets {
                validate_value_name(&secret.name)?;
                if !result.insert(secret.name.clone()) {
                    return Err(LpmError::Env(format!(
                        "GitHub returned duplicate Actions secret {}",
                        secret.name
                    )));
                }
            }
            let expected = expected_total.unwrap_or_default();
            if result.len() == expected {
                return Ok(result);
            }
            if page == GITHUB_MAX_PAGES {
                return Err(pagination_limit_error("secrets"));
            }
        }
        Ok(result)
    }

    async fn encrypt_secrets_for_push(
        &self,
        diff: &PlatformDiff,
        local: &LocalPlatformValues,
    ) -> Result<Vec<(String, String, String, bool)>, LpmError> {
        let secret_count = diff.write_only_added.len() + diff.write_only_present.len();
        if secret_count == 0 {
            return Ok(Vec::new());
        }
        let public_key: ActionsPublicKey = self
            .get_json(
                "secret public-key lookup",
                &format!("{}/public-key", self.secrets_url()?),
            )
            .await?;
        if public_key.key_id.is_empty() {
            return Err(LpmError::Env(
                "GitHub returned an empty Actions public-key ID".into(),
            ));
        }
        let key_bytes = BASE64
            .decode(public_key.key.as_bytes())
            .map_err(|_| LpmError::Env("GitHub returned an invalid Actions public key".into()))?;
        let public_key_bytes: [u8; 32] = key_bytes.try_into().map_err(|_| {
            LpmError::Env("GitHub returned an invalid Actions public-key length".into())
        })?;
        let mut encrypted = Vec::with_capacity(secret_count);
        for (keys, is_new) in [
            (&diff.write_only_added, true),
            (&diff.write_only_present, false),
        ] {
            for key in keys {
                let value = local.write_only.get(key).ok_or_else(|| {
                    LpmError::Env(format!("missing local secret value for {key}"))
                })?;
                let ciphertext = seal_secret(&public_key_bytes, value.as_bytes())?;
                encrypted.push((
                    key.clone(),
                    BASE64.encode(ciphertext),
                    public_key.key_id.clone(),
                    is_new,
                ));
            }
        }
        Ok(encrypted)
    }

    async fn create_variable(&self, name: &str, value: &str) -> Result<(), GitHubMutationFailure> {
        let url = self.variables_url()?;
        self.send_mutation("variable create", || {
            self.request(reqwest::Method::POST, &url)
                .json(&serde_json::json!({ "name": name, "value": value }))
        })
        .await
    }

    async fn update_variable(&self, name: &str, value: &str) -> Result<(), GitHubMutationFailure> {
        let url = format!("{}/{}", self.variables_url()?, urlencoding::encode(name));
        self.send_mutation("variable update", || {
            self.request(reqwest::Method::PATCH, &url)
                .json(&serde_json::json!({ "name": name, "value": value }))
        })
        .await
    }

    async fn delete_variable(&self, name: &str) -> Result<(), GitHubMutationFailure> {
        let url = format!("{}/{}", self.variables_url()?, urlencoding::encode(name));
        self.send_mutation("variable delete", || {
            self.request(reqwest::Method::DELETE, &url)
        })
        .await
    }

    async fn upsert_secret(
        &self,
        name: &str,
        encrypted_value: &str,
        key_id: &str,
    ) -> Result<(), GitHubMutationFailure> {
        let url = format!("{}/{}", self.secrets_url()?, urlencoding::encode(name));
        self.send_mutation("secret upsert", || {
            self.request(reqwest::Method::PUT, &url)
                .json(&serde_json::json!({
                    "encrypted_value": encrypted_value,
                    "key_id": key_id,
                }))
        })
        .await
    }

    async fn delete_secret(&self, name: &str) -> Result<(), GitHubMutationFailure> {
        let url = format!("{}/{}", self.secrets_url()?, urlencoding::encode(name));
        self.send_mutation("secret delete", || {
            self.request(reqwest::Method::DELETE, &url)
        })
        .await
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        operation: &str,
        url: &str,
    ) -> Result<T, LpmError> {
        self.get_json_with_budget(
            operation,
            url,
            &mut super::super::response::PlatformResponseBudget::new(),
        )
        .await
    }

    async fn get_json_with_budget<T: serde::de::DeserializeOwned>(
        &self,
        operation: &str,
        url: &str,
        response_budget: &mut super::super::response::PlatformResponseBudget,
    ) -> Result<T, LpmError> {
        let response = self
            .request(reqwest::Method::GET, url)
            .send()
            .await
            .map_err(|error| {
                LpmError::Network(format!(
                    "GitHub Actions {operation} failed: {}",
                    lpm_http::display_error(&error)
                ))
            })?;
        let (status, body) =
            super::read_platform_response_with_budget(response, response_budget).await?;
        if !status.is_success() {
            return Err(github_api_error(operation, status, &body));
        }
        serde_json::from_slice(&body).map_err(|error| {
            LpmError::Env(format!(
                "invalid GitHub Actions {operation} response: {error}"
            ))
        })
    }

    async fn send_mutation(
        &self,
        operation: &str,
        mut build_request: impl FnMut() -> reqwest::RequestBuilder,
    ) -> Result<(), GitHubMutationFailure> {
        for attempt in 0..=1 {
            super::check_platform_sources(&self.source_check).map_err(|error| {
                GitHubMutationFailure {
                    error,
                    uncertainty: MutationUncertainty::Definitive,
                }
            })?;
            let response = build_request()
                .send()
                .await
                .map_err(|error| GitHubMutationFailure {
                    error: LpmError::Network(format!(
                        "GitHub Actions {operation} failed: {}",
                        lpm_http::display_error(&error)
                    )),
                    uncertainty: MutationUncertainty::InFlightPossible,
                })?;
            let response_status = response.status();
            if (response_status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || response_status == reqwest::StatusCode::FORBIDDEN)
                && let Some(delay_secs) = response
                    .headers()
                    .get(RETRY_AFTER)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|text| parse_retry_after_secs(text, self.current_time()))
            {
                drop(response);
                if attempt == 0 && delay_secs <= GITHUB_MAX_RETRY_AFTER_SECS {
                    tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                    continue;
                }
                return Err(GitHubMutationFailure {
                    error: append_platform_error_context(
                        github_api_error(operation, response_status, &[]),
                        format!("GitHub requested Retry-After: {delay_secs}s"),
                    ),
                    uncertainty: MutationUncertainty::Definitive,
                });
            }
            let (status, body) =
                read_platform_response(response)
                    .await
                    .map_err(|error| GitHubMutationFailure {
                        error,
                        uncertainty: if response_status.is_success()
                            || response_status.is_server_error()
                        {
                            MutationUncertainty::InFlightPossible
                        } else {
                            MutationUncertainty::Definitive
                        },
                    })?;
            if status.is_success() {
                return Ok(());
            }
            let uncertainty = if matches!(
                status,
                reqwest::StatusCode::BAD_GATEWAY | reqwest::StatusCode::GATEWAY_TIMEOUT
            ) {
                MutationUncertainty::InFlightPossible
            } else if status.is_server_error() {
                MutationUncertainty::ServerError
            } else {
                MutationUncertainty::Definitive
            };
            return Err(GitHubMutationFailure {
                error: github_api_error(operation, status, &body),
                uncertainty,
            });
        }
        unreachable!("mutation retry loop returns on the final attempt")
    }

    fn request(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, url)
            .header(AUTHORIZATION, self.authorization.clone())
            .header(ACCEPT, "application/vnd.github+json")
            .header("x-github-api-version", GITHUB_API_VERSION)
            .header(USER_AGENT, GITHUB_USER_AGENT)
    }

    fn repository_url(&self) -> Result<String, LpmError> {
        let (owner, repository) = split_repository(&self.config.repository)
            .ok_or_else(|| LpmError::Env("stored GitHub repository binding is invalid".into()))?;
        Ok(format!(
            "{}/repos/{}/{}",
            self.api_url,
            urlencoding::encode(owner),
            urlencoding::encode(repository)
        ))
    }

    fn variables_url(&self) -> Result<String, LpmError> {
        match &self.config.environment {
            Some(environment) => Ok(format!(
                "{}/repositories/{}/environments/{}/variables",
                self.api_url,
                self.config.repository_id,
                urlencoding::encode(environment)
            )),
            None => Ok(format!("{}/actions/variables", self.repository_url()?)),
        }
    }

    fn secrets_url(&self) -> Result<String, LpmError> {
        match &self.config.environment {
            Some(environment) => Ok(format!(
                "{}/repositories/{}/environments/{}/secrets",
                self.api_url,
                self.config.repository_id,
                urlencoding::encode(environment)
            )),
            None => Ok(format!("{}/actions/secrets", self.repository_url()?)),
        }
    }
}

pub(super) fn partition_local_values(
    local: &HashMap<String, String>,
    schema: Option<&EnvSchema>,
) -> Result<LocalPlatformValues, LpmError> {
    let mut folded_names = HashSet::with_capacity(local.len());
    for key in local.keys() {
        let folded = key.to_ascii_uppercase();
        if !folded_names.insert(folded) {
            return Err(LpmError::Env(
                "GitHub Actions value names contain a case-insensitive collision".into(),
            ));
        }
    }

    let mut partitioned = LocalPlatformValues {
        readable: HashMap::with_capacity(local.len()),
        write_only: HashMap::with_capacity(local.len()),
    };
    for (key, value) in local {
        validate_value_name(key)?;
        if value.len() > GITHUB_VALUE_MAX_BYTES {
            return Err(LpmError::Env(format!(
                "GitHub Actions value {key} exceeds the {GITHUB_VALUE_MAX_BYTES}-byte limit"
            )));
        }
        let is_readable = schema
            .and_then(|schema| schema.vars.get(key))
            .is_some_and(|rule| rule.ci == Some(lpm_env::CiStorage::Variable) && !rule.secret);
        if is_readable {
            partitioned.readable.insert(key.clone(), value.clone());
        } else {
            partitioned.write_only.insert(key.clone(), value.clone());
        }
    }
    Ok(partitioned)
}

fn state_matches_local(remote: &PlatformState, local: &LocalPlatformValues, clean: bool) -> bool {
    let readable_matches = local.readable.iter().all(|(key, value)| {
        remote
            .readable
            .get(key)
            .is_some_and(|remote| remote.value == *value)
    });
    let secret_names_match = local
        .write_only
        .keys()
        .all(|key| remote.write_only.contains(key));
    let namespaces_disjoint = local
        .readable
        .keys()
        .all(|key| !remote.write_only.contains(key))
        && local
            .write_only
            .keys()
            .all(|key| !remote.readable.contains_key(key));
    let exact_namespaces = !clean
        || (remote.readable.len() == local.readable.len()
            && remote.write_only.len() == local.write_only.len());
    readable_matches && secret_names_match && namespaces_disjoint && exact_namespaces
}

fn seal_secret(public_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, LpmError> {
    PublicKey::from(*public_key)
        .seal(&mut crypto_box::aead::OsRng, plaintext)
        .map_err(|_| LpmError::Env("failed to encrypt GitHub Actions secret".into()))
}

fn validate_value_name(name: &str) -> Result<(), LpmError> {
    let valid_length = !name.is_empty() && name.chars().count() <= GITHUB_VALUE_NAME_MAX_CHARS;
    let mut chars = name.chars();
    let valid_first = chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_uppercase());
    let valid_rest = chars.all(|character| {
        character == '_' || character.is_ascii_uppercase() || character.is_ascii_digit()
    });
    if !valid_length || !valid_first || !valid_rest || name.starts_with("GITHUB_") {
        return Err(LpmError::Env(format!(
            "invalid GitHub Actions value name '{name}'; use canonical uppercase letters, digits, and underscores, do not start with a digit, and do not use the GITHUB_ prefix"
        )));
    }
    Ok(())
}

fn validate_value_size(name: &str, value: &str) -> Result<(), LpmError> {
    if value.len() > GITHUB_VALUE_MAX_BYTES {
        return Err(LpmError::Env(format!(
            "GitHub Actions value {name} exceeds the {GITHUB_VALUE_MAX_BYTES}-byte limit"
        )));
    }
    Ok(())
}

fn validate_environment(environment: &str) -> Result<(), LpmError> {
    if environment.is_empty()
        || environment.chars().count() > GITHUB_ENVIRONMENT_MAX_CHARS
        || environment.chars().any(char::is_control)
    {
        return Err(LpmError::Env(format!(
            "--environment must contain 1 to {GITHUB_ENVIRONMENT_MAX_CHARS} non-control characters"
        )));
    }
    Ok(())
}

fn validate_page_total(
    total: usize,
    expected: Option<usize>,
    namespace: &str,
) -> Result<(), LpmError> {
    let maximum = GITHUB_PAGE_SIZE * GITHUB_MAX_PAGES;
    if total > maximum {
        return Err(pagination_limit_error(namespace));
    }
    if expected.is_some_and(|expected| expected != total) {
        return Err(LpmError::Env(format!(
            "GitHub Actions {namespace} changed during pagination; retry the operation"
        )));
    }
    Ok(())
}

fn pagination_limit_error(namespace: &str) -> LpmError {
    LpmError::Env(format!(
        "GitHub Actions returned more than {GITHUB_MAX_PAGES} pages of {namespace}; refusing an unbounded sync"
    ))
}

fn github_api_error(operation: &str, status: reqwest::StatusCode, body: &[u8]) -> LpmError {
    let detail = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("message")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_string());
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(": {}", detail.chars().take(300).collect::<String>())
    };
    LpmError::Env(format!(
        "GitHub Actions {operation} failed with HTTP {status}{suffix}"
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use crypto_box::SecretKey;
    use lpm_env::{EnvSchema, EnvVarRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use wiremock::matchers::{body_partial_json, header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn values(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    fn config(environment: Option<&str>) -> GitHubActionsConnectionConfig {
        GitHubActionsConnectionConfig {
            repository: "lpm-dev/example".into(),
            repository_id: "123".into(),
            environment: environment.map(str::to_owned),
            linked_env: Some("production".into()),
        }
    }

    fn acceptance_env(
        server: &MockServer,
        marker: &str,
    ) -> lpm_cli_test_support::test_env::ScopedEnv {
        lpm_cli_test_support::test_env::ScopedEnv::set([
            ("ACCEPTANCE_RUN_ID", marker.into()),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", server.uri().into()),
        ])
    }

    fn repository_response(id: u64, full_name: &str) -> serde_json::Value {
        serde_json::json!({ "id": id, "full_name": full_name })
    }

    async fn read_raw_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut request = Vec::new();
        let mut expected_len = None;
        loop {
            let mut chunk = [0_u8; 2048];
            let read = stream.read(&mut chunk).await.expect("read raw request");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            if expected_len.is_none()
                && let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n")
            {
                let headers = String::from_utf8_lossy(&request[..header_end]);
                let content_length = headers.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                });
                expected_len = Some(header_end + 4 + content_length.unwrap_or_default());
            }
            if expected_len.is_some_and(|expected| request.len() >= expected) {
                break;
            }
        }
        request
    }

    enum RawResponse {
        Disconnect,
        Json(serde_json::Value),
        Status(u16, serde_json::Value),
        TruncatedSuccess,
        TruncatedStatus(u16),
    }

    async fn write_raw_response(stream: &mut tokio::net::TcpStream, response: RawResponse) {
        let (status, body) = match response {
            RawResponse::Disconnect => return,
            RawResponse::Json(body) => (200, serde_json::to_vec(&body).expect("serialize JSON")),
            RawResponse::Status(status, body) => {
                (status, serde_json::to_vec(&body).expect("serialize JSON"))
            }
            RawResponse::TruncatedSuccess => {
                stream
                    .write_all(
                        b"HTTP/1.1 201 Created\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{}",
                    )
                    .await
                    .expect("write truncated GitHub response");
                return;
            }
            RawResponse::TruncatedStatus(status) => {
                let headers = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{{}}"
                );
                stream
                    .write_all(headers.as_bytes())
                    .await
                    .expect("write truncated GitHub error response");
                return;
            }
        };
        let headers = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(headers.as_bytes())
            .await
            .expect("write raw GitHub headers");
        stream
            .write_all(&body)
            .await
            .expect("write raw GitHub body");
    }

    async fn spawn_raw_github_server<F>(
        request_count: usize,
        mut response_for: F,
    ) -> (String, tokio::task::JoinHandle<()>)
    where
        F: FnMut(&str) -> RawResponse + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind raw GitHub server");
        let address = listener.local_addr().expect("raw GitHub address");
        let task = tokio::spawn(async move {
            for _ in 0..request_count {
                let (mut stream, _) = listener.accept().await.expect("accept GitHub request");
                let request = read_raw_request(&mut stream).await;
                let request_line = String::from_utf8_lossy(&request)
                    .lines()
                    .next()
                    .expect("raw GitHub request line")
                    .to_owned();
                write_raw_response(&mut stream, response_for(&request_line)).await;
            }
        });
        (format!("http://{address}"), task)
    }

    async fn spawn_committed_variable_server(
        mutation_response: RawResponse,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let mut mutation_response = Some(mutation_response);
        spawn_raw_github_server(6, move |request_line| {
            if request_line.starts_with("POST ") && request_line.contains("/actions/variables ") {
                return mutation_response
                    .take()
                    .expect("single GitHub variable create");
            }
            if request_line.contains("/actions/variables?") {
                return RawResponse::Json(serde_json::json!({
                    "total_count": 1,
                    "variables": [{
                        "name": "PUBLIC_ORIGIN",
                        "value": "https://example.test"
                    }]
                }));
            }
            if request_line.contains("/actions/secrets?") {
                return RawResponse::Json(serde_json::json!({
                    "total_count": 0,
                    "secrets": []
                }));
            }
            if request_line.contains("/repos/lpm-dev/example ") {
                return RawResponse::Json(repository_response(123, "lpm-dev/example"));
            }
            panic!("unexpected raw GitHub request: {request_line}");
        })
        .await
    }

    #[test]
    fn schema_partition_exposes_only_explicit_non_secret_ci_variables() {
        let mut schema = EnvSchema::default();
        schema.vars.insert(
            "PUBLIC_ORIGIN".into(),
            EnvVarRule {
                client: true,
                ci: Some(lpm_env::CiStorage::Variable),
                ..EnvVarRule::default()
            },
        );
        schema.vars.insert(
            "AMBIGUOUS_TOKEN".into(),
            EnvVarRule {
                client: true,
                secret: true,
                ..EnvVarRule::default()
            },
        );
        let local = values(&[
            ("PUBLIC_ORIGIN", "https://example.test"),
            ("AMBIGUOUS_TOKEN", "ambiguous"),
            ("UNDECLARED_TOKEN", "secure-default"),
        ]);

        let partitioned = partition_local_values(&local, Some(&schema))
            .expect("valid GitHub Actions value partition");

        assert_eq!(
            partitioned.readable,
            values(&[("PUBLIC_ORIGIN", "https://example.test")])
        );
        assert_eq!(
            partitioned.write_only,
            values(&[
                ("AMBIGUOUS_TOKEN", "ambiguous"),
                ("UNDECLARED_TOKEN", "secure-default"),
            ])
        );
    }

    #[test]
    fn browser_visibility_does_not_select_readable_ci_storage() {
        let schema: EnvSchema = serde_json::from_value(serde_json::json!({"vars":{
            "PUBLIC_DEFAULT":{"client":true},
            "PUBLIC_SECRET":{"client":true,"ci":"secret"},
            "BUILD_MODE":{"ci":"variable"},
            "TOKEN":{"secret":true,"ci":"variable"}
        }}))
        .unwrap();
        let local = values(&[
            ("PUBLIC_DEFAULT", "public"),
            ("PUBLIC_SECRET", "public"),
            ("BUILD_MODE", "production"),
            ("TOKEN", "private"),
            ("UNKNOWN", "safe-default"),
        ]);
        let result = partition_local_values(&local, Some(&schema)).unwrap();
        assert_eq!(result.readable, values(&[("BUILD_MODE", "production")]));
        assert_eq!(result.write_only.len(), 4);
    }

    #[test]
    fn absent_schema_defaults_every_value_to_a_secret() {
        let local = values(&[("API_TOKEN", "secret"), ("PUBLIC_ORIGIN", "origin")]);

        let partitioned =
            partition_local_values(&local, None).expect("valid GitHub Actions value partition");

        assert!(partitioned.readable.is_empty());
        assert_eq!(partitioned.write_only, local);
    }

    #[test]
    fn github_names_must_be_canonical_uppercase_and_not_reserved() {
        for invalid in [
            "lowercase",
            "1STARTS_WITH_NUMBER",
            "GITHUB_TOKEN",
            "WITH-HYPHEN",
            "WITH SPACE",
            "",
        ] {
            let error = validate_value_name(invalid).expect_err("invalid name must fail");
            assert!(
                error.to_string().contains(invalid) || invalid.is_empty(),
                "error should identify the invalid name: {error}"
            );
        }
    }

    #[test]
    fn github_name_partition_rejects_case_insensitive_collisions() {
        let local = values(&[("API_TOKEN", "first"), ("api_token", "second")]);

        let error = partition_local_values(&local, None)
            .expect_err("case-insensitive collision must fail before mutation");

        assert!(error.to_string().contains("case-insensitive"));
    }

    #[test]
    fn connection_identity_fields_are_bounded_and_control_free() {
        assert!(validate_repository_id("12345678901234567890").is_ok());
        assert!(validate_repository_id("123456789012345678901").is_err());
        assert!(validate_environment("production").is_ok());
        assert!(validate_environment("production\u{85}preview").is_err());
    }

    #[test]
    fn sealed_secret_round_trips_with_libsodium_compatible_box() {
        let recipient = SecretKey::generate(&mut crypto_box::aead::OsRng);
        let plaintext = b"acceptance-secret-value";

        let encrypted = seal_secret(recipient.public_key().as_bytes(), plaintext)
            .expect("seal GitHub Actions secret");
        let decrypted = recipient.unseal(&encrypted).expect("unseal secret");

        assert_eq!(decrypted, plaintext);
        assert!(
            !encrypted
                .windows(plaintext.len())
                .any(|window| window == plaintext)
        );
    }

    #[test]
    fn release_endpoint_is_fixed() {
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
            ("ACCEPTANCE_RUN_ID", None),
            (
                "LPM_ACCEPTANCE_GITHUB_API_BASE_URL",
                Some("http://127.0.0.1:4173".into()),
            ),
        ]);

        assert_eq!(
            github_api_url().expect("resolve GitHub URL"),
            "https://api.github.com"
        );
    }

    #[test]
    fn acceptance_override_rejects_non_loopback_destinations() {
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("ACCEPTANCE_RUN_ID", "github-test".into()),
            (
                "LPM_ACCEPTANCE_GITHUB_API_BASE_URL",
                "https://example.com".into(),
            ),
        ]);

        let error = github_api_url().expect_err("non-loopback override must fail closed");

        assert!(error.to_string().contains("loopback"));
    }

    #[tokio::test]
    async fn repository_scope_lists_readable_variables_and_secret_names() {
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-repository-list");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .and(header("authorization", "Bearer github-token"))
            .and(header("accept", "application/vnd.github+json"))
            .and(header("x-github-api-version", GITHUB_API_VERSION))
            .and(header("user-agent", GITHUB_USER_AGENT))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .and(query_param("per_page", "100"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "variables": [{ "name": "PUBLIC_ORIGIN", "value": "https://example.test" }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/secrets"))
            .and(query_param("per_page", "100"))
            .and(query_param("page", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "secrets": [{ "name": "API_TOKEN" }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");

        let state = client.list().await.expect("list GitHub Actions values");

        assert_eq!(
            state
                .readable
                .get("PUBLIC_ORIGIN")
                .map(|variable| variable.value.as_str()),
            Some("https://example.test")
        );
        assert_eq!(state.write_only, HashSet::from(["API_TOKEN".into()]));
    }

    #[tokio::test]
    async fn environment_scope_uses_repository_id_and_encoded_environment() {
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-environment-list");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repositories/123/environments/production%20preview/variables",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 0,
                "variables": []
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/repositories/123/environments/production%20preview/secrets",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 0,
                "secrets": []
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client =
            GitHubActionsClient::new("github-token".into(), config(Some("production preview")))
                .expect("client");

        client.list().await.expect("list environment values");
    }

    #[tokio::test]
    async fn repository_identity_change_fails_before_value_requests() {
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-binding-change");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(999, "attacker/example")),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");

        let error = client
            .list()
            .await
            .expect_err("changed repository binding must fail closed");

        assert!(error.to_string().contains("binding changed"));
        assert_eq!(server.received_requests().await.expect("requests").len(), 1);
    }

    #[tokio::test]
    async fn redirects_are_rejected_without_forwarding_the_token() {
        let redirect_target = MockServer::start().await;
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-redirect");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/capture", redirect_target.uri())),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");

        let error = client
            .list()
            .await
            .expect_err("redirect must not be followed");

        assert!(error.to_string().contains("HTTP 302"));
        assert!(
            redirect_target
                .received_requests()
                .await
                .expect("redirect target requests")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn pagination_above_the_bound_fails_closed() {
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-pagination");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 2001,
                "variables": []
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 0,
                "secrets": []
            })))
            .mount(&server)
            .await;
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");

        let error = client
            .list()
            .await
            .expect_err("unbounded pagination must fail closed");

        assert!(error.to_string().contains("more than 20 pages"));
    }

    #[tokio::test]
    async fn oversized_remote_variable_value_fails_closed() {
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-oversized-remote-value");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "variables": [{
                    "name": "OVERSIZED_VALUE",
                    "value": "x".repeat(GITHUB_VALUE_MAX_BYTES + 1)
                }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 0,
                "secrets": []
            })))
            .mount(&server)
            .await;
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");

        let error = client
            .list()
            .await
            .expect_err("an oversized remote value must fail closed");

        assert!(
            error.to_string().contains("exceeds the 49152-byte limit"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn secret_upsert_sends_only_a_sealed_box_ciphertext() {
        let recipient = SecretKey::generate(&mut crypto_box::aead::OsRng);
        let public_key = BASE64.encode(recipient.public_key().as_bytes());
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-secret-upsert");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/secrets/public-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "key_id": "key-123",
                "key": public_key
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/repos/lpm-dev/example/actions/secrets/API_TOKEN"))
            .and(body_partial_json(
                serde_json::json!({ "key_id": "key-123" }),
            ))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 0,
                "variables": []
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": 1,
                "secrets": [{ "name": "API_TOKEN" }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: HashMap::new(),
            write_only: values(&[("API_TOKEN", "plaintext-must-not-leak")]),
        };
        let diff = PlatformDiff {
            write_only_added: vec!["API_TOKEN".into()],
            ..PlatformDiff::default()
        };

        let result = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect("upsert secret");
        let requests = server.received_requests().await.expect("requests");
        let request = requests
            .iter()
            .find(|request| request.method == reqwest::Method::PUT)
            .expect("secret PUT request");
        let body: serde_json::Value =
            serde_json::from_slice(&request.body).expect("secret request JSON");
        let ciphertext = BASE64
            .decode(body["encrypted_value"].as_str().expect("encrypted_value"))
            .expect("base64 ciphertext");
        let decrypted = recipient.unseal(&ciphertext).expect("sealed-box plaintext");

        assert_eq!(result.added, 1);
        assert_eq!(decrypted, b"plaintext-must-not-leak");
        assert!(!String::from_utf8_lossy(&request.body).contains("plaintext-must-not-leak"));
    }

    #[tokio::test]
    async fn committed_variable_create_is_counted_after_the_response_disconnects() {
        let (api_url, server) = spawn_committed_variable_server(RawResponse::Disconnect).await;
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("ACCEPTANCE_RUN_ID", "github-create-disconnect".into()),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: values(&[("PUBLIC_ORIGIN", "https://example.test")]),
            write_only: HashMap::new(),
        };
        let diff = PlatformDiff {
            added: vec!["PUBLIC_ORIGIN".into()],
            ..PlatformDiff::default()
        };

        let result = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect("authoritative final state must recover the committed create");

        assert_eq!(result.added, 1);
        server.await.expect("raw GitHub server");
    }

    #[tokio::test]
    async fn committed_variable_create_is_counted_after_success_body_read_fails() {
        let (api_url, server) =
            spawn_committed_variable_server(RawResponse::TruncatedSuccess).await;
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("ACCEPTANCE_RUN_ID", "github-create-truncated".into()),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: values(&[("PUBLIC_ORIGIN", "https://example.test")]),
            write_only: HashMap::new(),
        };
        let diff = PlatformDiff {
            added: vec!["PUBLIC_ORIGIN".into()],
            ..PlatformDiff::default()
        };

        let result = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect("authoritative final state must recover the committed create");

        assert_eq!(result.added, 1);
        server.await.expect("raw GitHub server");
    }

    #[tokio::test]
    async fn committed_variable_create_is_counted_after_a_server_error_response() {
        let (api_url, server) = spawn_committed_variable_server(RawResponse::Status(
            503,
            serde_json::json!({ "message": "temporarily unavailable" }),
        ))
        .await;
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("ACCEPTANCE_RUN_ID", "github-create-server-error".into()),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: values(&[("PUBLIC_ORIGIN", "https://example.test")]),
            write_only: HashMap::new(),
        };
        let diff = PlatformDiff {
            added: vec!["PUBLIC_ORIGIN".into()],
            ..PlatformDiff::default()
        };

        let result = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect("server-error response must be reconciled authoritatively");

        assert_eq!(result.added, 1);
        server.await.expect("raw GitHub server");
    }

    #[tokio::test]
    async fn committed_variable_create_is_counted_after_a_truncated_server_error_response() {
        let (api_url, server) =
            spawn_committed_variable_server(RawResponse::TruncatedStatus(503)).await;
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            (
                "ACCEPTANCE_RUN_ID",
                "github-create-truncated-server-error".into(),
            ),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: values(&[("PUBLIC_ORIGIN", "https://example.test")]),
            write_only: HashMap::new(),
        };
        let diff = PlatformDiff {
            added: vec!["PUBLIC_ORIGIN".into()],
            ..PlatformDiff::default()
        };

        let result = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect("truncated server-error response must be reconciled authoritatively");

        assert_eq!(result.added, 1);
        server.await.expect("raw GitHub server");
    }

    #[tokio::test]
    async fn ambiguous_existing_secret_update_suppresses_exact_counts() {
        let recipient = SecretKey::generate(&mut crypto_box::aead::OsRng);
        let public_key = BASE64.encode(recipient.public_key().as_bytes());
        let mut secret_update_pending = true;
        let (api_url, server) = spawn_raw_github_server(3, move |request_line| {
            if request_line.contains("/repos/lpm-dev/example ") {
                return RawResponse::Json(repository_response(123, "lpm-dev/example"));
            }
            if request_line.contains("/actions/secrets/public-key ") {
                return RawResponse::Json(serde_json::json!({
                    "key_id": "key-123",
                    "key": public_key
                }));
            }
            if request_line.starts_with("PUT ")
                && request_line.contains("/actions/secrets/API_TOKEN ")
                && secret_update_pending
            {
                secret_update_pending = false;
                return RawResponse::Disconnect;
            }
            panic!("unexpected raw GitHub request: {request_line}");
        })
        .await;
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            (
                "ACCEPTANCE_RUN_ID",
                "github-secret-update-disconnect".into(),
            ),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: HashMap::new(),
            write_only: values(&[("API_TOKEN", "rotated-secret")]),
        };
        let diff = PlatformDiff {
            write_only_present: vec!["API_TOKEN".into()],
            ..PlatformDiff::default()
        };

        let error = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect_err("a write-only update cannot be reconciled by name");

        assert!(matches!(error, PlatformApplyError::Untracked(_)));
        server.await.expect("raw GitHub server");
    }

    #[tokio::test]
    async fn ambiguous_variable_delete_is_counted_when_final_state_confirms_absence() {
        let mut delete_pending = true;
        let (api_url, server) = spawn_raw_github_server(6, move |request_line| {
            if request_line.starts_with("DELETE ")
                && request_line.contains("/actions/variables/REMOVED ")
                && delete_pending
            {
                delete_pending = false;
                return RawResponse::Disconnect;
            }
            if request_line.contains("/actions/variables?") {
                return RawResponse::Json(serde_json::json!({
                    "total_count": 0,
                    "variables": []
                }));
            }
            if request_line.contains("/actions/secrets?") {
                return RawResponse::Json(serde_json::json!({
                    "total_count": 0,
                    "secrets": []
                }));
            }
            if request_line.contains("/repos/lpm-dev/example ") {
                return RawResponse::Json(repository_response(123, "lpm-dev/example"));
            }
            panic!("unexpected raw GitHub request: {request_line}");
        })
        .await;
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("ACCEPTANCE_RUN_ID", "github-delete-disconnect".into()),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let diff = PlatformDiff {
            removed: vec!["REMOVED".into()],
            ..PlatformDiff::default()
        };
        let remote = PlatformState::from_readable(HashMap::from([(
            "REMOVED".into(),
            PlatformVariable {
                id: "REMOVED".into(),
                value: "old-value".into(),
                scope: VariableScope::GitHubActions,
            },
        )]));

        let result = client
            .apply(&diff, &LocalPlatformValues::default(), &remote, false)
            .await
            .expect("authoritative final state must recover the committed delete");

        assert_eq!(result.removed, 1);
        server.await.expect("raw GitHub server");
    }

    #[tokio::test]
    async fn ambiguous_variable_create_suppresses_counts_when_reconciliation_fails() {
        let mut create_pending = true;
        let (api_url, server) = spawn_raw_github_server(3, move |request_line| {
            if request_line.starts_with("POST ")
                && request_line.contains("/actions/variables ")
                && create_pending
            {
                create_pending = false;
                return RawResponse::Disconnect;
            }
            if request_line.contains("/actions/variables?") {
                return RawResponse::Status(
                    503,
                    serde_json::json!({ "message": "temporarily unavailable" }),
                );
            }
            if request_line.contains("/repos/lpm-dev/example ") {
                return RawResponse::Json(repository_response(123, "lpm-dev/example"));
            }
            panic!("unexpected raw GitHub request: {request_line}");
        })
        .await;
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("ACCEPTANCE_RUN_ID", "github-reconciliation-failure".into()),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: values(&[("PUBLIC_ORIGIN", "https://example.test")]),
            write_only: HashMap::new(),
        };
        let diff = PlatformDiff {
            added: vec!["PUBLIC_ORIGIN".into()],
            ..PlatformDiff::default()
        };

        let error = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect_err("unreadable final state must suppress exact mutation counts");

        assert!(matches!(error, PlatformApplyError::Untracked(_)));
        server.await.expect("raw GitHub server");
    }

    #[tokio::test]
    async fn partial_mutation_reports_exact_applied_counts() {
        let recipient = SecretKey::generate(&mut crypto_box::aead::OsRng);
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-partial-mutation");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/secrets/public-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "key_id": "key-123",
                "key": BASE64.encode(recipient.public_key().as_bytes())
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(path("/repos/lpm-dev/example/actions/secrets/API_TOKEN"))
            .respond_with(
                ResponseTemplate::new(403)
                    .set_body_json(serde_json::json!({ "message": "forbidden" })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: values(&[("PUBLIC_ORIGIN", "https://example.test")]),
            write_only: values(&[("API_TOKEN", "secret")]),
        };
        let diff = PlatformDiff {
            added: vec!["PUBLIC_ORIGIN".into()],
            write_only_added: vec!["API_TOKEN".into()],
            ..PlatformDiff::default()
        };

        let error = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect_err("partial mutation must fail");

        match error {
            PlatformApplyError::Tracked { error, applied } => {
                assert!(error.to_string().contains("HTTP 403"));
                assert_eq!(applied.added, 1);
                assert_eq!(applied.updated, 0);
                assert_eq!(applied.removed, 0);
            }
            PlatformApplyError::Untracked(error) => {
                panic!("expected tracked GitHub mutation failure, got {error}")
            }
        }
    }

    #[tokio::test]
    async fn concurrent_phase_apply_creates_many_variables_and_secrets_cleanly() {
        let recipient = SecretKey::generate(&mut crypto_box::aead::OsRng);
        let public_key = BASE64.encode(recipient.public_key().as_bytes());
        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-concurrent-apply");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/secrets/public-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "key_id": "key-123",
                "key": public_key
            })))
            .expect(1)
            .mount(&server)
            .await;

        let var_count = 10usize;
        let secret_count = 8usize;
        let mut readable = HashMap::new();
        let mut write_only = HashMap::new();
        let mut added = Vec::new();
        let mut write_only_added = Vec::new();
        let mut listed_vars = Vec::new();
        let mut listed_secrets = Vec::new();

        for idx in 0..var_count {
            let name = format!("VAR_{idx}");
            let val = format!("val-{idx}");
            readable.insert(name.clone(), val.clone());
            added.push(name.clone());
            listed_vars.push(serde_json::json!({ "name": name, "value": val }));
        }
        for idx in 0..secret_count {
            let name = format!("SECRET_{idx}");
            write_only.insert(name.clone(), format!("sec-{idx}"));
            write_only_added.push(name.clone());
            listed_secrets.push(serde_json::json!({ "name": name }));
            Mock::given(method("PUT"))
                .and(path(format!(
                    "/repos/lpm-dev/example/actions/secrets/{name}"
                )))
                .respond_with(ResponseTemplate::new(201))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(ResponseTemplate::new(201))
            .expect(var_count as u64)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": var_count,
                "variables": listed_vars
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/secrets"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "total_count": secret_count,
                "secrets": listed_secrets
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable,
            write_only,
        };
        let diff = PlatformDiff {
            added,
            write_only_added,
            ..PlatformDiff::default()
        };
        let result = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect("concurrent GitHub Actions apply should succeed");
        assert_eq!(result.added, var_count + secret_count);
        assert_eq!(result.updated, 0);
        assert_eq!(result.removed, 0);
    }

    #[tokio::test]
    async fn github_actions_apply_stops_scheduling_deletions_after_definitive_failure() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::{Request, Respond};

        struct CountingDeleteResponder {
            calls: Arc<AtomicUsize>,
        }

        impl Respond for CountingDeleteResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if request.url.path().ends_with("/DEL_0") {
                    ResponseTemplate::new(403)
                        .set_body_json(serde_json::json!({ "message": "forbidden" }))
                } else {
                    ResponseTemplate::new(204).set_delay(std::time::Duration::from_millis(60))
                }
            }
        }

        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-stop-on-definitive-failure");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .mount(&server)
            .await;

        let calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("DELETE"))
            .and(wiremock::matchers::path_regex(
                "^/repos/lpm-dev/example/actions/variables/DEL_[0-9]+$",
            ))
            .respond_with(CountingDeleteResponder {
                calls: Arc::clone(&calls),
            })
            .mount(&server)
            .await;

        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let diff = PlatformDiff {
            removed: (0..10).map(|idx| format!("DEL_{idx}")).collect(),
            ..PlatformDiff::default()
        };
        let err = client
            .apply(
                &diff,
                &LocalPlatformValues::default(),
                &PlatformState::default(),
                false,
            )
            .await
            .expect_err("definitive 403 must fail apply");
        match err {
            PlatformApplyError::Tracked { error, .. } => {
                assert!(error.to_string().contains("403"));
            }
            PlatformApplyError::Untracked(error) => {
                panic!("expected tracked error, got untracked: {error}");
            }
        }
        assert!(
            calls.load(Ordering::SeqCst) <= GITHUB_ACTIONS_MUTATION_CONCURRENCY,
            "must not schedule further deletes after first definitive failure (saw {} calls)",
            calls.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn github_actions_reconciliation_waits_for_in_flight_sibling_writes_before_paginating() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};
        use wiremock::{Request, Respond};

        // VAR_0 and VAR_2 return ambiguous 500 immediately while VAR_1 completes
        // after an async 80ms delay. Reconciliation must wait for VAR_1 to settle
        // and execute ONE shared list_variables() call instead of racing mid-phase.
        let started_at = Instant::now();
        let first_list_elapsed_ms = Arc::new(AtomicUsize::new(usize::MAX));
        let list_calls = Arc::new(AtomicUsize::new(0));

        struct PostResponder;

        impl Respond for PostResponder {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let name = body["name"].as_str().unwrap();
                if name == "VAR_1" {
                    ResponseTemplate::new(201).set_delay(Duration::from_millis(80))
                } else {
                    ResponseTemplate::new(500)
                        .set_body_json(serde_json::json!({ "message": "transient" }))
                }
            }
        }

        struct ListResponder {
            started_at: Instant,
            first_list_elapsed_ms: Arc<AtomicUsize>,
            list_calls: Arc<AtomicUsize>,
        }

        impl Respond for ListResponder {
            fn respond(&self, _request: &Request) -> ResponseTemplate {
                self.list_calls.fetch_add(1, Ordering::SeqCst);
                let elapsed = self.started_at.elapsed().as_millis() as usize;
                self.first_list_elapsed_ms
                    .fetch_min(elapsed, Ordering::SeqCst);
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "total_count": 1,
                    "variables": [{ "name": "VAR_1", "value": "val-1" }]
                }))
            }
        }

        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-stable-reconcile");
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(repository_response(123, "lpm-dev/example")),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(PostResponder)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(ListResponder {
                started_at,
                first_list_elapsed_ms: Arc::clone(&first_list_elapsed_ms),
                list_calls: Arc::clone(&list_calls),
            })
            .mount(&server)
            .await;

        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: HashMap::from([
                ("VAR_0".into(), "val-0".into()),
                ("VAR_1".into(), "val-1".into()),
                ("VAR_2".into(), "val-2".into()),
            ]),
            write_only: HashMap::new(),
        };
        let diff = PlatformDiff {
            added: vec!["VAR_0".into(), "VAR_1".into(), "VAR_2".into()],
            ..PlatformDiff::default()
        };
        let err = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect_err("uncommitted VAR_0/VAR_2 must fail apply");
        assert!(
            first_list_elapsed_ms.load(Ordering::SeqCst) >= 70,
            "reconciliation list ran at {}ms before delayed sibling write settled",
            first_list_elapsed_ms.load(Ordering::SeqCst)
        );
        assert_eq!(
            list_calls.load(Ordering::SeqCst),
            1,
            "multiple ambiguous failures in one phase must share a single post-phase reconciliation list"
        );
        match err {
            PlatformApplyError::Tracked { applied, .. } => assert_eq!(applied.added, 1),
            PlatformApplyError::Untracked(error) => {
                panic!("expected tracked failure accounting after stable reconciliation: {error}");
            }
        }
    }

    #[tokio::test]
    async fn github_actions_mutation_retries_once_on_429_with_retry_after() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::{Request, Respond};

        struct RateLimitOnceResponder {
            calls: Arc<AtomicUsize>,
        }

        impl Respond for RateLimitOnceResponder {
            fn respond(&self, _request: &Request) -> ResponseTemplate {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(429)
                        .insert_header("retry-after", "0")
                        .set_body_json(serde_json::json!({ "message": "secondary rate limit" }))
                } else {
                    ResponseTemplate::new(201)
                }
            }
        }

        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-retry-after-429");
        let calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(RateLimitOnceResponder {
                calls: Arc::clone(&calls),
            })
            .mount(&server)
            .await;

        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        client
            .create_variable("FOO", "bar")
            .await
            .expect("429 with retry-after should retry once and succeed");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn github_actions_mutation_does_not_retry_early_when_retry_after_exceeds_budget() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::{Request, Respond};

        struct LongRetryAfterResponder {
            calls: Arc<AtomicUsize>,
        }

        impl Respond for LongRetryAfterResponder {
            fn respond(&self, _request: &Request) -> ResponseTemplate {
                self.calls.fetch_add(1, Ordering::SeqCst);
                ResponseTemplate::new(429)
                    .insert_header("retry-after", "60")
                    .set_body_json(serde_json::json!({ "message": "secondary rate limit" }))
            }
        }

        let server = MockServer::start().await;
        let _env = acceptance_env(&server, "github-retry-after-exceeds-budget");
        let calls = Arc::new(AtomicUsize::new(0));
        Mock::given(method("POST"))
            .and(path("/repos/lpm-dev/example/actions/variables"))
            .respond_with(LongRetryAfterResponder {
                calls: Arc::clone(&calls),
            })
            .mount(&server)
            .await;

        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let started = std::time::Instant::now();
        let failure = client
            .create_variable("FOO", "bar")
            .await
            .expect_err("429 with Retry-After > 5s must fail without retrying early");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "must fail immediately rather than sleeping and retrying early"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "must not resend mutation before Retry-After expires"
        );
        assert!(
            failure.error.to_string().contains("60"),
            "error should report requested Retry-After delay: {}",
            failure.error
        );
    }

    #[tokio::test]
    async fn timed_out_variable_create_stays_unknown_when_listing_runs_before_commit() {
        let mut create_pending = true;
        let (api_url, server) = spawn_raw_github_server(3, move |request_line| {
            if request_line.starts_with("POST ")
                && request_line.contains("/actions/variables ")
                && create_pending
            {
                create_pending = false;
                // Simulate transport timeout / drop before server finishes committing.
                return RawResponse::Disconnect;
            }
            if request_line.contains("/actions/variables?") {
                // Reconciliation GET runs before the delayed write commits on GitHub.
                return RawResponse::Json(serde_json::json!({
                    "total_count": 0,
                    "variables": []
                }));
            }
            if request_line.contains("/repos/lpm-dev/example ") {
                return RawResponse::Json(repository_response(123, "lpm-dev/example"));
            }
            panic!("unexpected raw GitHub request: {request_line}");
        })
        .await;
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            ("ACCEPTANCE_RUN_ID", "github-timeout-late-commit".into()),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let local = LocalPlatformValues {
            readable: values(&[("LATE_VAR", "val")]),
            write_only: HashMap::new(),
        };
        let diff = PlatformDiff {
            added: vec!["LATE_VAR".into()],
            ..PlatformDiff::default()
        };

        let error = client
            .apply(&diff, &local, &PlatformState::default(), false)
            .await
            .expect_err("timed-out create must fail");

        assert!(
            matches!(error, PlatformApplyError::Untracked(_)),
            "timed-out write absent from immediate listing must stay Untracked/Unknown, got {error:?}"
        );
        server.await.expect("raw GitHub server");
    }

    #[tokio::test]
    async fn github_actions_over_budget_retry_after_rejects_promptly_without_reading_stalled_body()
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_calls = Arc::new(AtomicUsize::new(0));
        let srv_calls = Arc::clone(&post_calls);
        let server_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let calls = Arc::clone(&srv_calls);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("POST ") {
                        calls.fetch_add(1, Ordering::SeqCst);
                        // Send complete 429 headers with Retry-After: 60, then stall the body.
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 60\r\nContent-Length: 4096\r\n\r\n{\"partial\":",
                            )
                            .await;
                        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    }
                });
            }
        });

        let api_url = format!("http://{addr}");
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            (
                "ACCEPTANCE_RUN_ID",
                "github-retry-after-stalled-body".into(),
            ),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let failure = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.create_variable("RATE_LIMITED", "v"),
        )
        .await
        .expect("over-budget Retry-After must reject promptly from headers without awaiting stalled body")
        .expect_err("over-budget Retry-After must fail");
        server_task.abort();

        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
        assert!(
            failure.error.to_string().contains("60"),
            "error should include requested Retry-After delay: {}",
            failure.error
        );
    }

    #[tokio::test]
    async fn complete_503_absent_from_listing_settles_tracked_while_gateway_504_stays_untracked() {
        for (status_code, expect_tracked) in [(503u16, true), (504u16, false)] {
            let mut create_pending = true;
            let (api_url, server) = spawn_raw_github_server(3, move |request_line| {
                if request_line.starts_with("POST ")
                    && request_line.contains("/actions/variables ")
                    && create_pending
                {
                    create_pending = false;
                    return RawResponse::Status(
                        status_code,
                        serde_json::json!({ "message": "upstream failure" }),
                    );
                }
                if request_line.contains("/actions/variables?") {
                    return RawResponse::Json(serde_json::json!({
                        "total_count": 0,
                        "variables": []
                    }));
                }
                if request_line.contains("/repos/lpm-dev/example ") {
                    return RawResponse::Json(repository_response(123, "lpm-dev/example"));
                }
                panic!("unexpected raw GitHub request: {request_line}");
            })
            .await;
            let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
                (
                    "ACCEPTANCE_RUN_ID",
                    format!("github-status-{status_code}").into(),
                ),
                ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
            ]);
            let client =
                GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
            let local = LocalPlatformValues {
                readable: values(&[("PROBE_VAR", "val")]),
                write_only: HashMap::new(),
            };
            let diff = PlatformDiff {
                added: vec!["PROBE_VAR".into()],
                ..PlatformDiff::default()
            };

            let error = client
                .apply(&diff, &local, &PlatformState::default(), false)
                .await
                .expect_err("absent failed create must fail");

            assert_eq!(
                matches!(error, PlatformApplyError::Tracked { .. }),
                expect_tracked,
                "unexpected tracking classification for HTTP {status_code}: {error:?}"
            );
            server.await.expect("raw GitHub server");
        }
    }

    #[tokio::test]
    async fn github_actions_http_date_retry_after_enforces_budget_without_reading_stalled_body() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let retry_at = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let http_date = httpdate::fmt_http_date(retry_at);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_calls = Arc::new(AtomicUsize::new(0));
        let srv_calls = Arc::clone(&post_calls);
        let srv_date = http_date.clone();
        let server_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let calls = Arc::clone(&srv_calls);
                let date = srv_date.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("POST ") {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let response = format!(
                            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {date}\r\nContent-Length: 4096\r\n\r\n{{\"partial\":"
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    }
                });
            }
        });

        let api_url = format!("http://{addr}");
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            (
                "ACCEPTANCE_RUN_ID",
                "github-http-date-retry-after-stalled-body".into(),
            ),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let client = GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        let failure = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.create_variable("RATE_LIMITED_DATE", "v"),
        )
        .await
        .expect("over-budget HTTP-date Retry-After must reject promptly from headers without awaiting stalled body")
        .expect_err("over-budget HTTP-date Retry-After must fail");
        server_task.abort();

        assert_eq!(post_calls.load(Ordering::SeqCst), 1);
        assert!(
            failure.error.to_string().contains("Retry-After:"),
            "error should include requested Retry-After delay: {}",
            failure.error
        );
    }

    #[tokio::test]
    async fn github_actions_in_budget_http_date_retry_after_retries_once_and_succeeds() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        // Controlled clock pinned to an exact second so HTTP-date formatting has zero drift.
        let fixed_now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_800_000_000);
        let retry_at = fixed_now + std::time::Duration::from_secs(1);
        let http_date = httpdate::fmt_http_date(retry_at);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_calls = Arc::new(AtomicUsize::new(0));
        let srv_calls = Arc::clone(&post_calls);
        let srv_date = http_date.clone();
        let server_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let calls = Arc::clone(&srv_calls);
                let date = srv_date.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    if first_line.starts_with("POST ") {
                        let attempt = calls.fetch_add(1, Ordering::SeqCst);
                        if attempt == 0 {
                            let response = format!(
                                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: {date}\r\nContent-Length: 4096\r\n\r\n{{\"partial\":"
                            );
                            let _ = stream.write_all(response.as_bytes()).await;
                            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                        } else {
                            let _ = stream
                                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        let api_url = format!("http://{addr}");
        let _env = lpm_cli_test_support::test_env::ScopedEnv::set([
            (
                "ACCEPTANCE_RUN_ID",
                "github-in-budget-http-date-retry-after".into(),
            ),
            ("LPM_ACCEPTANCE_GITHUB_API_BASE_URL", api_url.into()),
        ]);
        let mut client =
            GitHubActionsClient::new("github-token".into(), config(None)).expect("client");
        client.now_override = Some(fixed_now);
        tokio::time::timeout(
            std::time::Duration::from_secs(4),
            client.create_variable("RETRY_DATE_OK", "v"),
        )
        .await
        .expect("in-budget HTTP-date Retry-After must not stall on body")
        .expect("retry after in-budget HTTP-date Retry-After must succeed");
        server_task.abort();

        assert_eq!(post_calls.load(Ordering::SeqCst), 2);
        // Sub-second overshoot past an exact second boundary must round up,
        // preventing a 5.5s HTTP-date from truncating to 5s and retrying early.
        let subsec_now = fixed_now + std::time::Duration::from_millis(500);
        let date_6s = httpdate::fmt_http_date(fixed_now + std::time::Duration::from_secs(6));
        assert_eq!(parse_retry_after_secs(&date_6s, subsec_now), Some(6));
        let past_date = httpdate::fmt_http_date(fixed_now - std::time::Duration::from_secs(5));
        assert_eq!(parse_retry_after_secs(&past_date, fixed_now), Some(0));
    }
}
