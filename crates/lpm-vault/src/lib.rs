//! LPM Vault — Keychain-backed secret storage for project environment variables.
//!
//! Provides a secure, per-project secret store that integrates with `lpm run`
//! for automatic env var injection. Secrets are stored in the macOS Keychain
//! on macOS. Linux and Windows keep encrypted local vault blobs on disk while
//! protecting the local data key with the OS secure store when available.
//!
//! ## Keychain Contract (shared with SwiftUI Vault app)
//!
//! Both the CLI and the native macOS Vault app read/write the same Keychain items:
//! - Service: `dev.lpm.vault`
//! - Index marker (account: `__vault_project_index_marker__`): storage generation and active shards
//! - Metadata items: one record for each vault ID
//! - Discovery items: bounded shards that contain vault IDs
//! - Data items (account: `{vault-id}`): environments and secrets
//!
//! ## Usage
//!
//! ```ignore
//! // Store a secret
//! lpm_vault::set(&project_dir, &[("DB_HOST", "localhost")])?;
//!
//! // Get all secrets (for lpm run injection)
//! let secrets = lpm_vault::try_get_all(&project_dir)?;
//! ```

pub mod broker;
mod companion;
pub mod crypto;
mod fallback;
#[cfg(all(test, not(miri)))]
mod freed_memory_probe;
pub mod history;
mod links;
pub mod override_marker;
pub mod overrides;
pub mod protection_records;
mod selected_environment;
pub mod signature;
pub mod sync;
pub mod vault_id;
mod wiping;

mod storage_transaction;

#[cfg(target_os = "macos")]
pub mod keychain;

#[cfg(target_os = "macos")]
mod macos_keychain;

#[cfg(test)]
pub(crate) mod test_env_lock;

#[cfg(all(test, target_os = "macos"))]
pub(crate) mod test_tracing;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub type SecretMap = HashMap<String, String>;
pub type EnvironmentMap = HashMap<String, SecretMap>;

pub use wiping::json_line;

/// `bytes` as text that's wiped when dropped. Bytes that aren't UTF-8 are
/// wiped before the error returns.
pub(crate) fn zeroizing_text(
    bytes: Vec<u8>,
) -> Result<zeroize::Zeroizing<String>, std::str::Utf8Error> {
    String::from_utf8(bytes)
        .map(zeroize::Zeroizing::new)
        .map_err(|error| {
            let reason = error.utf8_error();
            drop(zeroize::Zeroizing::new(error.into_bytes()));
            reason
        })
}

#[cfg(debug_assertions)]
pub use companion::debug_states::DebugCompanionState;
pub use companion::overrides::PersonalOverrides;
pub use companion::repair::{CompanionProblem, CompanionRepair, CompanionReview};

/// Hooks for acceptance tests that seed data a separate `lpm` process reads.
#[cfg(feature = "acceptance-test-hooks")]
pub mod acceptance {
    use std::path::Path;

    use crate::companion::account::CompanionAccount;
    use crate::companion::lifecycle::Mutation;

    /// Store `marker` and `overrides`, as JSON, as `vault_id`'s feature marker
    /// and personal overrides in the file store of the LPM home at
    /// `lpm_home`, sealed with that home's file-fallback key. Either may be
    /// `None` to leave the record out, as damaged data would.
    pub fn store_file_companion_records(
        lpm_home: &Path,
        vault_id: &str,
        marker: Option<&str>,
        overrides: Option<&str>,
    ) -> Result<(), String> {
        crate::storage_transaction::with_vault_transaction_at(lpm_home, |directory| {
            crate::fallback::use_file_data_key_in_scope(directory)?;
            let mut mutations = Vec::with_capacity(2);
            if let Some(marker) = marker {
                mutations.push(Mutation::Write {
                    account: CompanionAccount::Marker {
                        vault_id: vault_id.to_owned(),
                    },
                    value: marker.as_bytes().to_vec().into(),
                });
            }
            if let Some(overrides) = overrides {
                mutations.push(Mutation::Write {
                    account: CompanionAccount::Record {
                        kind: crate::companion::overrides::OVERRIDES_KIND.to_owned(),
                        vault_id: vault_id.to_owned(),
                        part: None,
                    },
                    value: overrides.as_bytes().to_vec().into(),
                });
            }
            crate::fallback::companion::commit_unchecked(directory, vault_id, mutations)
        })
    }

    /// `vault_id`'s feature marker and personal overrides, as text, from the
    /// file store of the LPM home at `lpm_home`.
    pub fn file_companion_records(
        lpm_home: &Path,
        vault_id: &str,
    ) -> Result<(Option<String>, Option<String>), String> {
        crate::storage_transaction::with_vault_transaction_at(lpm_home, |directory| {
            crate::fallback::use_file_data_key_in_scope(directory)?;
            let text = |account: CompanionAccount| {
                crate::fallback::companion::read_unchecked(directory, &account)?
                    .map(|bytes| {
                        String::from_utf8(bytes).map_err(|_| "a record isn't UTF-8".to_owned())
                    })
                    .transpose()
            };
            Ok((
                text(CompanionAccount::Marker {
                    vault_id: vault_id.to_owned(),
                })?,
                text(CompanionAccount::Record {
                    kind: crate::companion::overrides::OVERRIDES_KIND.to_owned(),
                    vault_id: vault_id.to_owned(),
                    part: None,
                })?,
            ))
        })
    }
}

/// Whether `message` is an env project's refusal of an operation, by a
/// feature this client doesn't support, by damage, or because the folder
/// isn't linked to it, rather than a storage failure. Refusals say what the
/// person can do.
pub fn is_env_project_refusal(message: &str) -> bool {
    companion::gate::GateError::describes(message) || links::is_refusal(message)
}

/// What's damaged in the newer data of the env project at `project_dir`,
/// after any interrupted step was finished, or `None` when the directory has
/// no env project.
pub fn review_companion_data(project_dir: &Path) -> Result<Option<CompanionReview>, String> {
    let Some(vault_id) = checked_linked_vault_id(project_dir)? else {
        override_marker::report_no_project(project_dir)?;
        return Ok(None);
    };
    // What a review says depends on the project's overrides, and the repair
    // it leads to can remove them.
    override_marker::report_access(override_marker::Access::Change {
        vault_id: &vault_id,
    })?;
    #[cfg(target_os = "macos")]
    if !force_file_vault_backend() {
        return keychain::review_companion_data(&vault_id).map(Some);
    }
    storage_transaction::with_vault_transaction(|directory| {
        fallback::companion::review_companion_data_unlocked(directory, &vault_id)
    })
    .map(Some)
}

/// Run every repair `reviewed` lists for the env project at `project_dir`,
/// after checking it still shows exactly that damage. Returns the repairs
/// it ran.
pub fn repair_companion_data(
    project_dir: &Path,
    reviewed: &CompanionReview,
) -> Result<Vec<CompanionRepair>, String> {
    let Some(vault_id) = checked_linked_vault_id(project_dir)? else {
        return Err("this directory has no env project".to_owned());
    };
    if vault_id != reviewed.vault_id() {
        return Err(companion::repair::CHANGED_SINCE_REVIEW.to_owned());
    }
    // A repair can remove the project's overrides.
    override_marker::report_access(override_marker::Access::Change {
        vault_id: &vault_id,
    })?;
    #[cfg(target_os = "macos")]
    if !force_file_vault_backend() {
        return keychain::repair_companion_data(&vault_id, reviewed);
    }
    storage_transaction::with_vault_transaction(|directory| {
        fallback::companion::repair_companion_data_unlocked(directory, &vault_id, reviewed)
    })
}

/// Plant `state` for the env project at `project_dir`, straight into the
/// store that holds it, past the gate, for trying LPM and LPM Vault against
/// the same data by hand. Returns what was planted and what each client
/// should show. Debug builds only; on macOS the binary must be signed for
/// the shared Keychain group.
#[cfg(debug_assertions)]
pub fn plant_debug_companion_state(
    project_dir: &Path,
    state: &DebugCompanionState,
) -> Result<String, String> {
    let Some(vault_id) = linked_vault_id(project_dir)? else {
        return Err("this directory has no env project".to_owned());
    };
    #[cfg(target_os = "macos")]
    if !force_file_vault_backend() {
        return keychain::plant_debug_companion_state(&vault_id, state);
    }
    if state.needs_keychain() {
        return Err(
            "this state needs the macOS Keychain, which only LPM Vault reads it from".to_owned(),
        );
    }
    storage_transaction::with_vault_transaction(|directory| {
        fallback::companion::plant_debug_companion_state(directory, &vault_id, state)
    })
}

pub use broker::{EnvBrokerRefusal, home_scope_for_current_process, parse_env_broker_error};
pub use lpm_env_companion::brokered::{
    BindingKind, BindingPolicy, BindingRecord, BindingState, BrokerAccount, BrokeredKeyNameError,
    BrokeredKind, HttpBinding, HttpPathPolicy, HttpPathRule, HttpPlaceholderKind, HttpPlacement,
    HttpUpstreamTrust, KNOWN_HTTP_PRESETS, PgConnectionMode, PgCredentialMode, PgDiscreteKeys,
    PgPinMethod, PgProvider, PgReadabilityProbe, PgTrustPreset, PgUpstreamAuth, PgUpstreamTrust,
    PgUrlSyntax, PlaceholderCharset, PostgresqlBinding, ProjectBindingsRecord,
    ProjectCredentialsRecord, ValuesItemInvariantError, check_sync_compatible_with_brokered,
    check_values_item_invariants, validate_brokered_key_name,
};
pub use lpm_env_companion::protection::{
    ApprovedDestination, BrokeredKeyEntry, BrokeredMirror, DestinationKind, EffectiveBrokered,
    EffectiveProtection, ProtectionRecord,
};

/// Parsed details of a secret-hiding weakening refusal returned by `lpm-vault`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvHiddenRefusal {
    pub message: String,
    pub key: Option<String>,
    pub target: Option<String>,
}

const CONVERTED_KEY_PREFIX: &str = "cannot write to converted key '";
const UNREADABLE_BROKERED_PREFIX: &str = "cannot write to '";
const UNREADABLE_BROKERED_SUFFIX: &str =
    "': this project's brokered key mirror is unreadable; open LPM Vault to restore it";
const COPY_OVER_PUBLIC_PREFIX: &str = "cannot copy hidden key '";

pub(crate) fn format_converted_key_refusal(environment: &str, key: &str) -> String {
    format!("{CONVERTED_KEY_PREFIX}{key}' in '{environment}'; manage it in LPM Vault")
}

pub(crate) fn format_unreadable_brokered_refusal(environment: &str) -> String {
    format!("{UNREADABLE_BROKERED_PREFIX}{environment}{UNREADABLE_BROKERED_SUFFIX}")
}

pub(crate) fn format_copy_over_public_refusal(key: &str, source: &str, target: &str) -> String {
    format!("{COPY_OVER_PUBLIC_PREFIX}{key}' from '{source}' over public key in '{target}'")
}

/// Parses a `lpm-vault` error string produced by a secret-hiding refusal so the
/// CLI maps it to `LpmError::EnvHidden` (`env_hidden.weaken_refused`) with
/// structured non-secret `key` and `target` fields.
pub fn parse_env_hidden_weaken_refused(message: &str) -> Option<EnvHiddenRefusal> {
    if let Some(rest) = message.strip_prefix(CONVERTED_KEY_PREFIX)
        && let Some((key, rest)) = rest.split_once("' in '")
        && let Some((env, _)) = rest.split_once("';")
    {
        return Some(EnvHiddenRefusal {
            message: message.to_owned(),
            key: Some(key.to_owned()),
            target: Some(env.to_owned()),
        });
    }
    if let Some(rest) = message.strip_prefix(UNREADABLE_BROKERED_PREFIX)
        && let Some(env) = rest.strip_suffix(UNREADABLE_BROKERED_SUFFIX)
    {
        return Some(EnvHiddenRefusal {
            message: message.to_owned(),
            key: None,
            target: Some(env.to_owned()),
        });
    }
    if let Some(rest) = message.strip_prefix(COPY_OVER_PUBLIC_PREFIX)
        && let Some((key, rest)) = rest.split_once("' from '")
        && let Some((_, rest)) = rest.split_once("' over public key in '")
        && let Some(target) = rest.strip_suffix('\'')
    {
        return Some(EnvHiddenRefusal {
            message: message.to_owned(),
            key: Some(key.to_owned()),
            target: Some(target.to_owned()),
        });
    }
    None
}

#[inline]
fn brokered_contains_key(
    entries: &std::collections::BTreeMap<String, BrokeredKeyEntry>,
    key: &str,
) -> bool {
    entries.contains_key(key)
        || (cfg!(windows) && entries.keys().any(|k| k.eq_ignore_ascii_case(key)))
}

/// Whether `env` has its own Level-3 brokered bindings (or an unreadable
/// brokered mirror, failing closed), which suppresses raw `default` fallback.
#[inline]
pub(crate) fn env_has_own_brokered(brokered: &EffectiveBrokered, env: &str) -> bool {
    match brokered {
        EffectiveBrokered::None => false,
        EffectiveBrokered::Mirror(mirror) => mirror
            .environment(env)
            .is_some_and(|entries| !entries.is_empty()),
        EffectiveBrokered::FailClosed { .. } => true,
    }
}

/// Checks whether cloud sync operations are permitted for a project whose
/// effective brokered state is `brokered`. Level-3 brokered credentials and
/// cloud sync are mutually exclusive.
pub fn check_sync_allowed_for_brokered(brokered: &EffectiveBrokered) -> Result<(), String> {
    match brokered {
        EffectiveBrokered::None => Ok(()),
        EffectiveBrokered::Mirror(mirror) => {
            let has_any = mirror.0.values().any(|keys| !keys.is_empty());
            check_sync_compatible_with_brokered(true, has_any).map_err(|err| err.to_string())
        }
        EffectiveBrokered::FailClosed { .. } => Err(format_unreadable_brokered_refusal("all")),
    }
}

pub(crate) fn check_keys_against_brokered(
    brokered: &EffectiveBrokered,
    environment: &str,
    keys: &[&str],
) -> Result<(), String> {
    if !brokered.is_present() || keys.is_empty() {
        return Ok(());
    }
    match brokered.environment_entries(environment) {
        Ok(None) => Ok(()),
        Ok(Some(entries)) => {
            for key in keys {
                if brokered_contains_key(entries, key) {
                    return Err(format_converted_key_refusal(environment, key));
                }
            }
            Ok(())
        }
        Err(_) => Err(format_unreadable_brokered_refusal(environment)),
    }
}

pub(crate) fn check_environments_against_brokered(
    brokered: &EffectiveBrokered,
    environments: &EnvironmentMap,
) -> Result<(), String> {
    if !brokered.is_present() {
        return Ok(());
    }
    let mut env_names: Vec<&str> = environments.keys().map(String::as_str).collect();
    env_names.sort_unstable();
    for env in env_names {
        let Some(vars) = environments.get(env) else {
            continue;
        };
        if vars.is_empty() {
            continue;
        }
        let mut keys: Vec<&str> = vars.keys().map(String::as_str).collect();
        keys.sort_unstable();
        match brokered.environment_entries(env) {
            Ok(None) => {}
            Ok(Some(entries)) => {
                for key in keys {
                    if brokered_contains_key(entries, key) {
                        return Err(format_converted_key_refusal(env, key));
                    }
                }
            }
            Err(_) => return Err(format_unreadable_brokered_refusal(env)),
        }
    }
    Ok(())
}

pub(crate) fn check_override_edits_against_effective_brokered(
    brokered: &EffectiveBrokered,
    edits: &[companion::overrides::change::Edit],
    environments: Option<&EnvironmentMap>,
) -> Result<(), String> {
    if !brokered.is_present() {
        return Ok(());
    }
    for edit in edits {
        if let companion::overrides::change::Edit::Set {
            environment, key, ..
        } = edit
        {
            let env_entries = match brokered.environment_entries(environment) {
                Ok(entries) => entries,
                Err(_) => return Err(format_unreadable_brokered_refusal(environment)),
            };
            if let Some(entries) = env_entries
                && brokered_contains_key(entries, key)
            {
                return Err(format_converted_key_refusal(environment, key));
            }
            let has_own_values = environments
                .and_then(|envs| envs.get(environment))
                .is_some_and(|m| !m.is_empty());
            let has_own_brokered = env_entries.is_some_and(|entries| !entries.is_empty());
            if lpm_env::reads_default_environment(environment, has_own_values || has_own_brokered) {
                match brokered.environment_entries(lpm_env::DEFAULT_ENVIRONMENT) {
                    Ok(Some(default_entries)) if brokered_contains_key(default_entries, key) => {
                        return Err(format_converted_key_refusal(environment, key));
                    }
                    Ok(_) => {}
                    Err(_) => {
                        return Err(format_unreadable_brokered_refusal(
                            lpm_env::DEFAULT_ENVIRONMENT,
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn check_override_edits_against_brokered(
    brokered: &EffectiveBrokered,
    edits: &[companion::overrides::change::Edit],
) -> Result<(), String> {
    if !brokered.is_present() {
        return Ok(());
    }
    for edit in edits {
        if let companion::overrides::change::Edit::Set {
            environment, key, ..
        } = edit
        {
            match brokered.environment_entries(environment) {
                Ok(None) => {}
                Ok(Some(entries)) => {
                    if brokered_contains_key(entries, key) {
                        return Err(format_converted_key_refusal(environment, key));
                    }
                }
                Err(_) => return Err(format_unreadable_brokered_refusal(environment)),
            }
        }
    }
    Ok(())
}

/// Workflow-test helpers for seeding protected companion state in file-vault
/// homes without exposing any production CLI mutation surface.
#[cfg(any(test, feature = "acceptance-test-hooks"))]
pub mod test_protection {
    use std::path::Path;

    use lpm_env_companion::account::CompanionAccount;
    use lpm_env_companion::lifecycle::Mutation;
    use lpm_env_companion::marker::{Marker, ProjectState};
    use lpm_env_companion::protection::{
        BrokeredMirror, ProtectionRecord, brokered_account, plan_enable_protection,
        protected_feature_entry, protection_account,
    };
    use zeroize::Zeroizing;

    /// Plants a valid `protected` v1 marker and `ProtectionRecord` (plus an
    /// optional `BrokeredMirror`) for the project at `project_dir` in the
    /// current file-vault test home.
    pub fn plant_protected_project(
        project_dir: &Path,
        record: &ProtectionRecord,
        brokered: Option<&BrokeredMirror>,
    ) -> Result<(), String> {
        let vault_id = crate::vault_id::read_vault_id(project_dir)
            .ok_or_else(|| "project has no vault id in lpm.json".to_owned())?;
        crate::storage_transaction::with_vault_transaction(|directory| {
            let marker_acct = CompanionAccount::Marker {
                vault_id: vault_id.clone(),
            };
            let current_marker =
                crate::fallback::companion::read_unchecked(directory, &marker_acct)?
                    .map(|bytes| Marker::parse(&vault_id, &bytes).map_err(|e| e.to_string()))
                    .transpose()?;
            let txs = plan_enable_protection(&vault_id, current_marker.as_ref(), None, record)
                .map_err(|e| e.to_string())?;
            for mutations in txs {
                crate::fallback::companion::commit_unchecked(directory, &vault_id, mutations)?;
            }
            if let Some(mirror) = brokered {
                let bytes = mirror.encode().map_err(|e| e.to_string())?;
                crate::fallback::companion::commit_unchecked(
                    directory,
                    &vault_id,
                    vec![Mutation::Write {
                        account: brokered_account(&vault_id),
                        value: Zeroizing::new(bytes),
                    }],
                )?;
            }
            Ok(())
        })
    }

    /// Plants a `protected` v1 marker with damaged (malformed JSON) protection
    /// record bytes so tests can verify fail-closed behavior and `env repair`.
    pub fn plant_damaged_protection_record(
        project_dir: &Path,
        raw_protection_bytes: &[u8],
    ) -> Result<(), String> {
        let vault_id = crate::vault_id::read_vault_id(project_dir)
            .ok_or_else(|| "project has no vault id in lpm.json".to_owned())?;
        crate::storage_transaction::with_vault_transaction(|directory| {
            let marker_acct = CompanionAccount::Marker {
                vault_id: vault_id.clone(),
            };
            let mut marker = crate::fallback::companion::read_unchecked(directory, &marker_acct)?
                .and_then(|bytes| Marker::parse(&vault_id, &bytes).ok())
                .unwrap_or_else(|| Marker::empty(&vault_id, ProjectState::Active));
            marker.features.insert(
                lpm_env_companion::protection::PROTECTION_FEATURE.to_owned(),
                protected_feature_entry(),
            );
            let marker_bytes = marker.encode().map_err(|e| e.to_string())?;
            crate::fallback::companion::commit_unchecked(
                directory,
                &vault_id,
                vec![
                    Mutation::Write {
                        account: marker_acct,
                        value: Zeroizing::new(marker_bytes),
                    },
                    Mutation::Write {
                        account: protection_account(&vault_id),
                        value: Zeroizing::new(raw_protection_bytes.to_vec()),
                    },
                ],
            )
        })
    }

    /// Reads raw companion bytes for `account` in file storage (test verification).
    pub fn read_companion_record_raw(
        account: &CompanionAccount,
    ) -> Result<Option<Vec<u8>>, String> {
        crate::storage_transaction::with_vault_transaction(|directory| {
            crate::fallback::companion::read_unchecked(directory, account)
        })
    }

    /// Deletes only the companion marker for `project_dir` while leaving the
    /// `protection` / `brokered` records intact (simulates the marker-loss
    /// recovery window).
    pub fn delete_marker_only(project_dir: &Path) -> Result<(), String> {
        let vault_id = crate::vault_id::read_vault_id(project_dir)
            .ok_or_else(|| "project has no vault id in lpm.json".to_owned())?;
        crate::storage_transaction::with_vault_transaction(|directory| {
            crate::fallback::companion::commit_unchecked(
                directory,
                &vault_id,
                vec![Mutation::Delete {
                    account: CompanionAccount::Marker {
                        vault_id: vault_id.clone(),
                    },
                }],
            )
        })
    }

    /// Returns `(marker_present, protection_record_present)` for `project_dir`
    /// in the current file-vault test home.
    pub fn marker_and_protection_present(project_dir: &Path) -> Result<(bool, bool), String> {
        let vault_id = crate::vault_id::read_vault_id(project_dir)
            .ok_or_else(|| "project has no vault id in lpm.json".to_owned())?;
        let marker = read_companion_record_raw(&CompanionAccount::Marker {
            vault_id: vault_id.clone(),
        })?;
        let protection = read_companion_record_raw(&protection_account(&vault_id))?;
        Ok((marker.is_some(), protection.is_some()))
    }
}

/// What running a project reads: the selected environment's values and its
/// personal overrides on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEnvironment {
    pub values: HashMap<String, String>,
    /// The environment name that `values` actually came from (`default` when
    /// the requested environment had no values and fell back to `default`).
    pub values_environment: String,
    pub overrides: PersonalOverrides,
    /// The project's personal overrides in every environment, when it has
    /// any: a command a run starts can read any of them.
    pub overrides_identity: Option<OverridesIdentity>,
    /// Effective secret-protection policy for this project (`Unprotected` when
    /// hiding is not enabled).
    pub protection: EffectiveProtection,
    /// Effective level-3 brokered key mirror for this project (`None` when no
    /// keys are converted).
    pub brokered: EffectiveBrokered,
    /// Whether the project has level-3 brokered credentials enabled (brokered
    /// launches never use the task cache).
    pub has_brokered_credentials: bool,
    /// Vault values from other environments of the same project, populated
    /// only when `protection.is_protected()` so cross-environment taint checks
    /// run with zero extra storage reads.
    pub other_env_values: EnvironmentMap,
    /// Personal overrides from other environments of the same project,
    /// populated only when `protection.is_protected()`.
    pub other_env_overrides: std::collections::BTreeMap<String, PersonalOverrides>,
    /// True when the values blob was projected by LPM Vault Agent to a subset
    /// of environment classes (e.g. production omitted under a development
    /// approval window).
    pub values_projected: bool,
    /// `(environment, key)` pairs in the returned projected environments whose
    /// values contain a hidden secret from an excluded environment class.
    pub cross_class_tainted_keys: std::collections::BTreeSet<(String, String)>,
}

impl Default for RunEnvironment {
    fn default() -> Self {
        Self {
            values: HashMap::new(),
            values_environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
            overrides: PersonalOverrides::default(),
            overrides_identity: None,
            protection: EffectiveProtection::Unprotected,
            brokered: EffectiveBrokered::None,
            has_brokered_credentials: false,
            other_env_values: EnvironmentMap::new(),
            other_env_overrides: std::collections::BTreeMap::new(),
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        }
    }
}

/// What a project's personal overrides on this computer are, in every
/// environment: a digest of their record, which any change to them changes.
/// It never leaves this computer.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OverridesIdentity([u8; 32]);

impl OverridesIdentity {
    pub fn of(record: &[u8]) -> Self {
        use sha2::Digest as _;
        Self(sha2::Sha256::digest(record).into())
    }

    /// Keyed HMAC-SHA256 derivation of an overrides identity using
    /// `__lpm_cache_hmac__` so protected-project override digests never reach
    /// cache keys through plain SHA-256.
    pub fn keyed(self, key: &[u8; protection_records::CACHE_HMAC_LEN]) -> Self {
        Self(protection_records::hmac_sha256(
            key,
            &[b"lpm-personal-overrides-hmac-v1\0", &self.0],
        ))
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

/// A digest of secrets: shown, it would let a guess of them be checked.
impl std::fmt::Debug for OverridesIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("OverridesIdentity(..)")
    }
}

/// What an environment's values are as stored: a digest of every name and
/// value, which any change to them changes. Like the values a run passes,
/// it leaves this computer only inside a task's cache key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ValuesIdentity([u8; 32]);

impl ValuesIdentity {
    pub fn of(values: &HashMap<String, String>) -> Self {
        use sha2::Digest as _;
        let mut entries: Vec<(&String, &String)> = values.iter().collect();
        entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
        let mut hasher = sha2::Sha256::new();
        for (name, value) in entries {
            for part in [name.as_bytes(), value.as_bytes()] {
                hasher.update((part.len() as u64).to_le_bytes());
                hasher.update(part);
            }
        }
        Self(hasher.finalize().into())
    }

    /// Keyed HMAC-SHA256 digest of hidden Vault values using
    /// `__lpm_cache_hmac__`, preventing offline brute-force against local task
    /// cache keys.
    pub fn of_keyed(
        key: &[u8; protection_records::CACHE_HMAC_LEN],
        values: &HashMap<String, String>,
    ) -> Self {
        use hmac::{Hmac, KeyInit, Mac};
        let mut entries: Vec<(&String, &String)> = values.iter().collect();
        entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
        let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key)
            .expect("HMAC-SHA256 accepts keys of any length");
        mac.update(b"lpm-vault-values-hmac-v1\0");
        for (name, value) in entries {
            for part in [name.as_bytes(), value.as_bytes()] {
                mac.update(&(part.len() as u64).to_le_bytes());
                mac.update(part);
            }
        }
        Self(mac.finalize().into_bytes().into())
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

/// A digest of secrets: shown, it would let a guess of them be checked.
impl std::fmt::Debug for ValuesIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ValuesIdentity(..)")
    }
}

/// The selected environment's values, its personal overrides, what identifies
/// the project's overrides in every environment, and its effective protection.
pub(crate) struct StoredRunEnvironment {
    pub(crate) values: Option<SecretMap>,
    pub(crate) values_environment: String,
    pub(crate) overrides: PersonalOverrides,
    pub(crate) overrides_identity: Option<OverridesIdentity>,
    pub(crate) protection: EffectiveProtection,
    pub(crate) brokered: EffectiveBrokered,
    pub(crate) has_brokered_credentials: bool,
    pub(crate) other_env_values: EnvironmentMap,
    pub(crate) other_env_overrides: std::collections::BTreeMap<String, PersonalOverrides>,
    pub(crate) values_projected: bool,
    pub(crate) cross_class_tainted_keys: std::collections::BTreeSet<(String, String)>,
}

/// Authorize `operation` on `vault_id` against the feature marker of the
/// store that holds its companion records, finishing any interrupted
/// lifecycle step first. On macOS that's the Keychain, even when the values
/// themselves come from a file left by an earlier version.
pub(crate) fn authorize_companion(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    operation: companion::gate::Operation,
) -> Result<(), String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                return fallback::companion::authorize_unlocked(directory, vault_id, operation)
                    .map(|_| ());
            }
            #[cfg(target_os = "macos")]
            {
                let _ = directory;
                keychain::authorize_unlocked(vault_id, operation)
            }
            #[cfg(not(target_os = "macos"))]
            {
                fallback::companion::authorize_unlocked(directory, vault_id, operation).map(|_| ())
            }
        },
    )
}

/// The env project a values write was checked for: the one `project_dir`
/// named, or none yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedValues {
    vault_id: Option<String>,
}

impl CheckedValues {
    /// The vault the values go to: the checked project's, or a new one for a
    /// folder that named none, refused when `project_dir` names another
    /// project since, while `gathered`. The folder is linked to it when it's
    /// the first to store values there.
    fn vault_id(&self, project_dir: &Path, gathered: &str) -> Result<String, String> {
        let changed =
            || format!("this directory's env project changed while {gathered}; nothing was stored");
        let vault_id = match &self.vault_id {
            Some(checked) => {
                if vault_id::read_vault_id(project_dir).as_ref() != Some(checked) {
                    return Err(changed());
                }
                checked.clone()
            }
            None => {
                #[cfg(test)]
                tests::before_vault_id_is_created();
                vault_id::create_vault_id(project_dir)?.ok_or_else(changed)?
            }
        };
        link_for_write(project_dir, &vault_id)?;
        Ok(vault_id)
    }
}

/// Result of a schema-validated write that succeeded.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WriteValidationOutcome {
    /// Keys from `default` that were inherited before this write and stop
    /// being inherited now that the target environment has its own entries.
    pub fallback_dropped_keys: Vec<String>,
}

/// Failure returned by schema-validated vault and override writes.
#[derive(Debug)]
pub enum ValidatedWriteError {
    /// Proposed edits failed `envSchema` validation; every problem is value-free.
    Validation(Box<lpm_env::WritePreview>),
    /// `lpm.json` or an imported schema fragment changed before commit.
    SourceChanged(String),
    /// Stored vault values changed between baseline capture and commit.
    PayloadChanged(String),
    /// Any underlying storage, companion, broker, or Keychain refusal/error.
    Storage(String),
}

impl From<String> for ValidatedWriteError {
    fn from(message: String) -> Self {
        Self::Storage(message)
    }
}

/// Schema and snapshot verification inputs evaluated inside the vault write lock.
#[derive(Default)]
pub struct SchemaWriteCheck<'a> {
    pub schema: Option<&'a lpm_env::EnvSchema>,
    pub verify_snapshot: Option<&'a dyn Fn() -> Result<(), String>>,
    pub expected_payload_digest: Option<Option<[u8; 32]>>,
}

/// Refuse what a write of `project_dir`'s values is refused for, before
/// they're read or asked for: a `vault` field in its lpm.json that no write
/// could use, newer data that refuses writes, or an interrupted step that
/// can't be finished. Nothing for a folder without an
/// env project yet, which the write creates. [`set_checked`] writes to the
/// project it checked.
pub fn check_values_writable(project_dir: &Path) -> Result<CheckedValues, String> {
    check_values_writable_for_keys(project_dir, lpm_env::DEFAULT_ENVIRONMENT, &[])
}

/// Like [`check_values_writable`], also checking that none of `keys` in `env`
/// are active brokered credentials before waiting on interactive/stdin input.
pub fn check_values_writable_for_keys(
    project_dir: &Path,
    env: &str,
    keys: &[&str],
) -> Result<CheckedValues, String> {
    let vault_id = checked_linked_vault_id(project_dir)?;
    if let Some(vault_id) = &vault_id {
        with_project_vault_transaction(|directory| {
            check_keys_writable_unlocked(directory, vault_id, env, keys)
        })?;
    }
    Ok(CheckedValues { vault_id })
}

fn check_keys_writable_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    env: &str,
    keys: &[&str],
) -> Result<(), String> {
    broker::with_operation_scope(vault_id, broker::EnvironmentScope::single(env), || {
        if force_file_vault_backend() {
            return fallback::check_keys_writable_unlocked(directory, vault_id, env, keys);
        }
        #[cfg(target_os = "macos")]
        {
            keychain::check_keys_writable_unlocked(vault_id, env, keys)
        }
        #[cfg(not(target_os = "macos"))]
        {
            fallback::check_keys_writable_unlocked(directory, vault_id, env, keys)
        }
    })
}

fn with_project_vault_transaction<T>(
    operation: impl FnOnce(&storage_transaction::VaultStorageDirectory) -> Result<T, String>,
) -> Result<T, String> {
    #[cfg(debug_assertions)]
    record_vault_transaction_for_test();
    storage_transaction::with_vault_transaction(|directory| {
        #[cfg(target_os = "macos")]
        if !force_file_vault_backend() {
            keychain::recover_project_transaction_unlocked()?;
        }
        operation(directory)
    })
}

fn with_linked_project_vault_transaction<T>(
    project_dir: &Path,
    vault_id: &str,
    operation: impl FnOnce(&storage_transaction::VaultStorageDirectory) -> Result<T, String>,
) -> Result<T, String> {
    let needs_link_check = !is_listed(vault_id, &links::link_folder_path(project_dir));
    #[cfg(debug_assertions)]
    if needs_link_check {
        record_transaction_for_test("link check");
    }
    let mut newly_listed = None;
    let result = storage_transaction::with_vault_transaction(|directory| {
        if needs_link_check {
            newly_listed = links::require(directory, project_dir, vault_id)?;
        }
        #[cfg(debug_assertions)]
        record_vault_transaction_for_test();
        #[cfg(target_os = "macos")]
        if !force_file_vault_backend() {
            keychain::recover_project_transaction_unlocked()?;
        }
        operation(directory)
    });
    if let Some(folder) = newly_listed {
        remember_listed(vault_id, folder);
    }
    result
}

pub use links::{FolderLink, UnlinkedFolder};

/// Folders this process found named in a vault's link list. A command's
/// access is decided when it starts, so its later checks of the same folder
/// don't take the vault's lock again; one that unlinks forgets the vault.
static LISTED_FOLDERS: std::sync::Mutex<Vec<(String, PathBuf)>> = std::sync::Mutex::new(Vec::new());

fn listed_folders() -> std::sync::MutexGuard<'static, Vec<(String, PathBuf)>> {
    LISTED_FOLDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn is_listed(vault_id: &str, folder: &Path) -> bool {
    listed_folders()
        .iter()
        .any(|(listed_vault, listed_folder)| listed_vault == vault_id && listed_folder == folder)
}

fn remember_listed(vault_id: &str, folder: PathBuf) {
    let mut listed = listed_folders();
    if !listed
        .iter()
        .any(|(listed_vault, listed_folder)| listed_vault == vault_id && *listed_folder == folder)
    {
        listed.push((vault_id.to_owned(), folder));
    }
}

pub(crate) fn forget_listed(vault_id: &str) {
    listed_folders().retain(|(listed_vault, _)| listed_vault != vault_id);
}

/// A vault transaction for a folder's links, logged apart from the
/// transactions that read and write values.
fn with_link_transaction<T>(
    operation: impl FnOnce(&storage_transaction::VaultStorageDirectory) -> Result<T, String>,
) -> Result<T, String> {
    #[cfg(debug_assertions)]
    record_transaction_for_test("link check");
    storage_transaction::with_vault_transaction(operation)
}

/// The vault ID `project_dir`'s lpm.json names, when this machine lets the
/// folder use that vault. See [`links`].
pub fn linked_vault_id(project_dir: &Path) -> Result<Option<String>, String> {
    vault_id::read_vault_id(project_dir)
        .map(|vault_id| link_checked(project_dir, vault_id))
        .transpose()
}

/// [`linked_vault_id`], refusing a `vault` field no write could use (see
/// [`vault_id::checked_vault_id`]), for a command that changes or lists what
/// the project holds.
pub(crate) fn checked_linked_vault_id(project_dir: &Path) -> Result<Option<String>, String> {
    vault_id::checked_vault_id(project_dir)?
        .map(|vault_id| link_checked(project_dir, vault_id))
        .transpose()
}

/// `vault_id`, once this machine lets `project_dir` use it.
fn link_checked(project_dir: &Path, vault_id: String) -> Result<String, String> {
    if !is_listed(&vault_id, &links::link_folder_path(project_dir)) {
        let listed =
            with_link_transaction(|directory| links::require(directory, project_dir, &vault_id))?;
        if let Some(folder) = listed {
            remember_listed(&vault_id, folder);
        }
    }
    Ok(vault_id)
}

/// The vault ID `project_dir` stores values under, created when lpm.json
/// names none, when this machine lets the folder store values in it.
fn linked_vault_id_for_write(project_dir: &Path) -> Result<String, String> {
    let vault_id = vault_id::get_or_create_vault_id(project_dir)?;
    link_for_write(project_dir, &vault_id)?;
    Ok(vault_id)
}

/// Fails unless `project_dir` may store values in the vault `vault_id`,
/// linking it as the first folder to when the vault has neither values nor
/// links on this machine.
fn link_for_write(project_dir: &Path, vault_id: &str) -> Result<(), String> {
    if !is_listed(vault_id, &links::link_folder_path(project_dir)) {
        let folder = with_link_transaction(|directory| {
            links::require_for_write(directory, project_dir, vault_id)
        })?;
        remember_listed(vault_id, folder);
    }
    Ok(())
}

/// Whether `folder` certainly has no env project: it has no lpm.json, as a
/// folder that's gone has none, or its lpm.json is a JSON object whose
/// `vault` is missing or null, read as a command that changes or lists what
/// a project holds reads it. One that can't be read, or that such a command
/// refuses or finds a vault in, may have one, so what a cached task built
/// while an `lpm` it started found none there is reused only on this answer.
pub fn has_no_env_project(folder: &Path) -> bool {
    match lpm_common::read_text_regular_file_capped_with_metadata(
        &folder.join("lpm.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    ) {
        Ok((content, _)) => matches!(vault_id::checked_vault_id_in(&content), Ok(None)),
        Err(lpm_common::BoundedReadError::NotFound { .. }) => true,
        Err(_) => false,
    }
}

/// Whether `project_dir` may use the vault its lpm.json names; `None` when
/// it names none.
pub fn folder_link(project_dir: &Path) -> Result<Option<FolderLink>, String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        return Ok(None);
    };
    checked_folder_link(project_dir, &vault_id).map(Some)
}

/// [`folder_link`] for the vault `vault_id`, which the caller read from the
/// folder's lpm.json.
pub fn folder_link_for_vault_id(project_dir: &Path, vault_id: &str) -> Result<FolderLink, String> {
    validate_explicit_vault_id(vault_id)?;
    checked_folder_link(project_dir, vault_id)
}

fn checked_folder_link(project_dir: &Path, vault_id: &str) -> Result<FolderLink, String> {
    if is_listed(vault_id, &links::link_folder_path(project_dir)) {
        return Ok(FolderLink::Linked);
    }
    let (link, listed) =
        with_link_transaction(|directory| links::check(directory, project_dir, vault_id))?;
    if let Some(folder) = listed {
        remember_listed(vault_id, folder);
    }
    Ok(link)
}

/// Links `project_dir` to the vault `vault_id`; whether it wasn't linked
/// before.
pub fn link_folder_to_vault_id(project_dir: &Path, vault_id: &str) -> Result<bool, String> {
    validate_explicit_vault_id(vault_id)?;
    let (added, folder) =
        with_link_transaction(|directory| links::add(directory, project_dir, vault_id))?;
    remember_listed(vault_id, folder);
    Ok(added)
}

/// Whether `message` refuses an env project whose folder links on this
/// machine can't be read, which [`replace_damaged_folder_links`] replaces.
pub fn folder_links_are_damaged(message: &str) -> bool {
    links::is_damaged(message)
}

/// Links `project_dir` to the vault `vault_id` in place of folder links
/// that can't be read.
pub fn replace_damaged_folder_links(project_dir: &Path, vault_id: &str) -> Result<(), String> {
    validate_explicit_vault_id(vault_id)?;
    forget_listed(vault_id);
    let folder = with_link_transaction(|directory| {
        links::replace_damaged(directory, project_dir, vault_id)
    })?;
    remember_listed(vault_id, folder);
    Ok(())
}

/// The result of [`unlink_folder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlinkedFolderResult {
    pub vault_id: String,
    /// The folder as a link names it, which may be spelled otherwise than
    /// the folder given.
    pub folder: PathBuf,
    /// Whether the folder was linked.
    pub removed: bool,
}

/// Unlinks `folder` from the vault `project_dir`'s lpm.json names; `None`
/// when it names none.
pub fn unlink_folder(
    project_dir: &Path,
    folder: &Path,
) -> Result<Option<UnlinkedFolderResult>, String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        return Ok(None);
    };
    forget_listed(&vault_id);
    let removed = with_link_transaction(|directory| links::remove(directory, folder, &vault_id))?;
    Ok(Some(UnlinkedFolderResult {
        vault_id,
        folder: links::link_folder_path(folder),
        removed,
    }))
}

/// The vault a folder's lpm.json names, the folders linked to it on this
/// machine, and whether the folder may use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedFolders {
    pub vault_id: String,
    pub folders: Vec<PathBuf>,
    pub this_folder_linked: bool,
}

/// The [`LinkedFolders`] of `project_dir`; `None` when its lpm.json names
/// no vault.
pub fn linked_folders(project_dir: &Path) -> Result<Option<LinkedFolders>, String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        return Ok(None);
    };
    let (folders, this_folder_linked) =
        with_link_transaction(|directory| links::listing(directory, project_dir, &vault_id))?;
    Ok(Some(LinkedFolders {
        vault_id,
        folders,
        this_folder_linked,
    }))
}

/// Appends a line to `LPM_TEST_VAULT_TRANSACTION_LOG` for each vault
/// transaction, so workflow tests can count how often a command reads it.
#[cfg(debug_assertions)]
fn record_vault_transaction_for_test() {
    record_transaction_for_test("transaction");
}

#[cfg(debug_assertions)]
fn record_transaction_for_test(kind: &str) {
    use std::io::Write as _;
    let Some(log_path) = std::env::var_os("LPM_TEST_VAULT_TRANSACTION_LOG") else {
        return;
    };
    if let Ok(mut log) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
    {
        let _ = writeln!(log, "{kind}");
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultStorageBackend {
    MacosKeychain,
    NativeProtected,
    NativeProtectedWithFallback,
    NativePreferred,
    FileFallback,
    Unavailable { message: String },
}

pub(crate) fn force_file_vault_env_flag() -> bool {
    if !cfg!(debug_assertions) && !acceptance_file_storage_enabled() {
        return false;
    }
    lpm_common::acceptance::env_flag_enabled("LPM_FORCE_FILE_VAULT")
}

pub(crate) fn force_file_vault_backend() -> bool {
    force_file_vault_env_flag()
        || lpm_common::key_storage::use_file_key_storage_checked().unwrap_or(false)
}

pub(crate) fn use_file_vault_backend_checked() -> Result<bool, String> {
    if force_file_vault_env_flag() {
        return Ok(true);
    }
    lpm_common::key_storage::use_file_key_storage_checked()
}

#[cfg(feature = "acceptance-test-hooks")]
pub(crate) fn acceptance_file_storage_enabled() -> bool {
    lpm_common::acceptance::acceptance_storage_isolated()
}

#[cfg(not(feature = "acceptance-test-hooks"))]
pub(crate) const fn acceptance_file_storage_enabled() -> bool {
    false
}

/// The LPM root, `$LPM_HOME` or `~/.lpm`, which holds the vault's files.
pub(crate) fn lpm_root_dir() -> Option<PathBuf> {
    lpm_common::LpmRoot::from_env()
        .ok()
        .map(|root| root.root().to_path_buf())
}

pub fn storage_backend() -> VaultStorageBackend {
    match use_file_vault_backend_checked() {
        Ok(true) => return VaultStorageBackend::FileFallback,
        Ok(false) => {}
        Err(message) => return VaultStorageBackend::Unavailable { message },
    }

    #[cfg(target_os = "macos")]
    {
        VaultStorageBackend::MacosKeychain
    }
    #[cfg(not(target_os = "macos"))]
    {
        fallback::storage_backend_status()
    }
}

pub fn has_existing_keyring_vault_state() -> Result<bool, String> {
    if force_file_vault_env_flag() {
        return Ok(false);
    }
    if fallback::has_existing_keyring_vault_files_or_key()? {
        return Ok(true);
    }
    #[cfg(target_os = "macos")]
    if keychain::has_existing_macos_keychain_vault_state()? {
        return Ok(true);
    }
    crypto::has_existing_keyring_wrapping_key()
}

/// Validate a vault key against the POSIX env var name shape
/// (`^[A-Za-z_][A-Za-z0-9_]*$`).
///
/// Vault values are later interpolated into shell, dotenv, Docker
/// `--env-file`, and GitHub Actions outputs. A key like
/// `A; touch /tmp/pwn #` turns the documented
/// `eval $(lpm env print --format=shell)` flow into command execution.
/// Rejecting at write time prevents the malformed key from ever
/// landing in the keychain or the encrypted file fallback.
fn is_valid_vault_key(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn reject_invalid_keys<'a>(pairs: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let bad: Vec<String> = pairs
        .into_iter()
        .filter(|k| !is_valid_vault_key(k))
        .map(lpm_env::describe_invalid_env_var_name)
        .collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "env keys must match [A-Za-z_][A-Za-z0-9_]* (rejected: {})",
            bad.join(", ")
        ))
    }
}

/// Get a single secret value by key from the `default` environment.
pub fn try_get(project_dir: &Path, key: &str) -> Result<Option<String>, String> {
    let secrets = try_get_all(project_dir)?;
    Ok(secrets.get(key).cloned())
}

/// Get all vault secrets for the project from the `default` environment.
/// Returns an empty map when the project has no vault.
pub fn try_get_all(project_dir: &Path) -> Result<HashMap<String, String>, String> {
    try_get_all_env(project_dir, "default")
}

/// Get all environments with their secrets together with the project's
/// protection policy from the same companion-gate read (zero extra reads on
/// unprotected projects).
pub fn try_get_all_environments_excluding_overrides(
    project_dir: &Path,
) -> Result<(EnvironmentMap, EffectiveProtection), String> {
    let (envs, protection, _) = try_get_all_environments_excluding_overrides_full(project_dir)?;
    Ok((envs, protection))
}

fn try_get_all_environments_excluding_overrides_full(
    project_dir: &Path,
) -> Result<(EnvironmentMap, EffectiveProtection, EffectiveBrokered), String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        return Ok((
            HashMap::new(),
            EffectiveProtection::Unprotected,
            EffectiveBrokered::None,
        ));
    };
    validate_explicit_vault_id(&vault_id)?;
    with_linked_project_vault_transaction(project_dir, &vault_id, |directory| {
        let read = read_all_environments_excluding_overrides_unlocked(directory, &vault_id)?;
        if read.values_projected {
            return Err(broker::format_env_broker_error(&broker::BrokerError::new(
                broker::BrokerErrorCode::ScopeDenied,
                "refusing to return an incomplete environment map from a partial approval window; approve all environment classes in LPM Vault",
            )));
        }
        Ok((
            read.values.unwrap_or_default(),
            read.protection,
            read.brokered,
        ))
    })
}

/// Team values across all environments together with effective protection,
/// brokered mirror metadata, and (when `protection` is `Protected(_)`)
/// personal overrides for cross-layer taint classification, all from a single
/// vault lock. On unprotected projects `overrides` is empty with zero extra reads.
#[derive(Debug)]
pub struct StoredEnvironmentsWithProtection {
    pub values: EnvironmentMap,
    pub overrides: std::collections::BTreeMap<String, PersonalOverrides>,
    pub protection: EffectiveProtection,
    pub brokered: EffectiveBrokered,
    pub values_projected: bool,
    pub cross_class_tainted_keys: std::collections::BTreeSet<(String, String)>,
}

impl StoredEnvironmentsWithProtection {
    /// Sorted environment names that have stored team values.
    pub fn environment_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.values.keys().map(String::as_str).collect();
        if let EffectiveBrokered::Mirror(mirror) = &self.brokered {
            names.extend(
                mirror
                    .0
                    .iter()
                    .filter(|(_, entries)| !entries.is_empty())
                    .map(|(env, _)| env.as_str()),
            );
        }
        names.sort_unstable();
        names.dedup();
        names
    }

    /// Builds a [`RunEnvironment`] for `environment` without applying personal
    /// overrides to `overrides`, while preserving `values_environment`,
    /// `other_env_values`, `other_env_overrides` (for cross-layer taint when
    /// `protection` is `Protected(_)`), `protection`, and `brokered`.
    ///
    /// When `self.values_projected` is `true` or `name` has its own brokered
    /// bindings, fallback to `default` is suppressed.
    pub fn run_environment_excluding_overrides(&self, environment: Option<&str>) -> RunEnvironment {
        let name = environment.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT);
        let own = self.values.get(name);
        let has_own =
            own.is_some_and(|own| !own.is_empty()) || env_has_own_brokered(&self.brokered, name);
        let fell_back = !self.values_projected
            && environment.is_some()
            && lpm_env::reads_default_environment(name, has_own);
        let (values_environment, selected) = if fell_back {
            (
                lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                self.values.get(lpm_env::DEFAULT_ENVIRONMENT),
            )
        } else {
            (name.to_owned(), own)
        };
        let other_env_values = if self.protection.is_protected() {
            self.values
                .iter()
                .filter(|(k, _)| k.as_str() != values_environment.as_str())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        } else {
            EnvironmentMap::new()
        };
        let other_env_overrides = if matches!(self.protection, EffectiveProtection::Protected(_)) {
            self.overrides.clone()
        } else {
            std::collections::BTreeMap::new()
        };
        let has_brokered_credentials = self.brokered.is_present();
        RunEnvironment {
            values: selected.cloned().unwrap_or_default(),
            values_environment,
            overrides: PersonalOverrides::default(),
            overrides_identity: None,
            protection: self.protection.clone(),
            brokered: self.brokered.clone(),
            has_brokered_credentials,
            other_env_values,
            other_env_overrides,
            values_projected: self.values_projected,
            cross_class_tainted_keys: self.cross_class_tainted_keys.clone(),
        }
    }
}

/// Formats a structured `env_broker.scope_denied` error string so `lpm-runner`
/// and `lpm-cli` surface it through `LpmError::EnvBroker`.
pub fn format_scope_denied_error(message: impl Into<String>) -> String {
    broker::format_env_broker_error(&broker::BrokerError::new(
        broker::BrokerErrorCode::ScopeDenied,
        message.into(),
    ))
}

/// Reads all team environments together with `EffectiveProtection`,
/// `EffectiveBrokered`, and (when `protection` is `Protected(_)`) personal
/// overrides for taint classification, in a single vault lock.
pub fn try_get_all_environments_with_protection(
    project_dir: &Path,
) -> Result<StoredEnvironmentsWithProtection, String> {
    try_get_all_environments_with_protection_scoped(
        project_dir,
        broker::EnvironmentScope::AllProjectEnvironments,
    )
    .map(|(stored, _)| stored)
}

/// Like [`try_get_all_environments_with_protection`], but declares
/// `EnvironmentScope::single(env)` to the broker Agent so out-of-window
/// environments are refused by the Agent while in-window absent environments
/// report empty cleanly.
pub fn try_get_all_environments_with_protection_for_env(
    project_dir: &Path,
    env: &str,
) -> Result<StoredEnvironmentsWithProtection, String> {
    try_get_all_environments_with_protection_scoped(
        project_dir,
        broker::EnvironmentScope::single(env),
    )
    .map(|(stored, _)| stored)
}

fn try_get_all_environments_with_protection_scoped(
    project_dir: &Path,
    scope: broker::EnvironmentScope,
) -> Result<(StoredEnvironmentsWithProtection, bool), String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        return Ok((
            StoredEnvironmentsWithProtection {
                values: EnvironmentMap::new(),
                overrides: std::collections::BTreeMap::new(),
                protection: EffectiveProtection::Unprotected,
                brokered: EffectiveBrokered::None,
                values_projected: false,
                cross_class_tainted_keys: std::collections::BTreeSet::new(),
            },
            false,
        ));
    };
    validate_explicit_vault_id(&vault_id)?;
    with_linked_project_vault_transaction(project_dir, &vault_id, |directory| {
        broker::with_operation_scope(&vault_id, scope.clone(), || {
            let read = read_all_environments_excluding_overrides_scoped_unlocked(
                directory,
                &vault_id,
                scope.clone(),
            )?;
            let values_blob_projected = read.values_projected;
            let mut values_projected = values_blob_projected;
            let mut cross_class_tainted_keys = read.cross_class_tainted_keys;
            let overrides = if matches!(read.protection, EffectiveProtection::Protected(_)) {
                let (all_overrides, identity, _) =
                    read_all_overrides_for_effective_store_scoped_unlocked(
                        directory,
                        &vault_id,
                        read.used_file_fallback,
                        scope,
                    )?;
                let overrides_projected = broker::take_current_scope_overrides_projection();
                let (_, extra_tainted) = broker::take_current_scope_values_projection();
                values_projected |= overrides_projected;
                cross_class_tainted_keys.extend(extra_tainted);
                overrides::report_protected_overrides_access_unlocked(
                    directory, &vault_id, identity,
                )?;
                all_overrides
            } else {
                std::collections::BTreeMap::new()
            };
            Ok((
                StoredEnvironmentsWithProtection {
                    values: read.values.unwrap_or_default(),
                    overrides,
                    protection: read.protection,
                    brokered: read.brokered,
                    values_projected,
                    cross_class_tainted_keys,
                },
                values_blob_projected,
            ))
        })
    })
}

/// List stored environment names (non-empty values, personal overrides, or
/// brokered mirrors) visible under `EnvironmentScope::single(requested_env)`
/// without escalating to `AllProjectEnvironments` or recording
/// `override_marker::Access::Environments` on the task cache.
pub fn list_stored_environment_names_for_env(
    project_dir: &Path,
    requested_env: &str,
) -> Result<Vec<String>, String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        return Ok(Vec::new());
    };
    validate_explicit_vault_id(&vault_id)?;
    let scope = broker::EnvironmentScope::single(requested_env);
    with_linked_project_vault_transaction(project_dir, &vault_id, |directory| {
        broker::with_operation_scope(&vault_id, scope.clone(), || {
            let read = read_all_environments_excluding_overrides_scoped_unlocked(
                directory,
                &vault_id,
                scope.clone(),
            )?;
            let mut names = std::collections::BTreeSet::new();
            if let Some(values) = &read.values {
                for (env_name, env_vars) in values {
                    if !env_vars.is_empty() {
                        names.insert(env_name.clone());
                    }
                }
            }
            let (all_overrides, _, _) = read_all_overrides_for_effective_store_scoped_unlocked(
                directory,
                &vault_id,
                read.used_file_fallback,
                scope,
            )?;
            for (env_name, ov) in &all_overrides {
                if !ov.is_empty() {
                    names.insert(env_name.clone());
                }
            }
            if let EffectiveBrokered::Mirror(mirror) = &read.brokered {
                for (env_name, entries) in &mirror.0 {
                    if !entries.is_empty() {
                        names.insert(env_name.clone());
                    }
                }
            }
            Ok(names.into_iter().collect())
        })
    })
}

/// Get a single environment's secrets (with `default` fallback when `env` is
/// `Some` and missing or empty, matching `lpm_env::reads_default_environment`)
/// together with the project's protection policy from the same companion-gate
/// read.
pub fn try_get_all_env_excluding_overrides(
    project_dir: &Path,
    env: Option<&str>,
) -> Result<(HashMap<String, String>, EffectiveProtection), String> {
    let run = try_get_run_environment_excluding_overrides(project_dir, env)?;
    Ok((run.values, run.protection))
}

/// Like [`try_get_run_environment`], but excludes personal overrides from
/// `overrides` while preserving `values_environment`, `other_env_values`,
/// `other_env_overrides` (for cross-layer taint when `protection` is
/// `Protected(_)`), `protection`, and `brokered`.
pub fn try_get_run_environment_excluding_overrides(
    project_dir: &Path,
    env: Option<&str>,
) -> Result<RunEnvironment, String> {
    let target_env = env.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT);
    let (stored, values_blob_projected) = try_get_all_environments_with_protection_scoped(
        project_dir,
        broker::EnvironmentScope::single(target_env),
    )?;
    select_run_environment_excluding_overrides(stored, values_blob_projected, env)
}

pub(crate) fn select_run_environment_excluding_overrides(
    stored: StoredEnvironmentsWithProtection,
    values_blob_projected: bool,
    env: Option<&str>,
) -> Result<RunEnvironment, String> {
    let mut envs = stored.values;
    let protection = stored.protection;
    let brokered = stored.brokered;
    let (values_environment, values) = match env {
        Some(name) => {
            let own = envs.remove(name).unwrap_or_default();
            let has_own = !own.is_empty() || env_has_own_brokered(&brokered, name);
            if lpm_env::reads_default_environment(name, has_own) {
                if values_blob_projected && !envs.contains_key(lpm_env::DEFAULT_ENVIRONMENT) {
                    return Err(broker::format_env_broker_error(&broker::BrokerError::new(
                        broker::BrokerErrorCode::ScopeDenied,
                        format!(
                            "environment `{name}` has no values of its own and `default` is absent from this partial approval view; approve all environment classes in LPM Vault or add values for `{name}`"
                        ),
                    )));
                }
                (
                    lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                    envs.remove(lpm_env::DEFAULT_ENVIRONMENT)
                        .unwrap_or_default(),
                )
            } else {
                (name.to_owned(), own)
            }
        }
        None => (
            lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
            envs.remove(lpm_env::DEFAULT_ENVIRONMENT)
                .unwrap_or_default(),
        ),
    };
    let other_env_values = if protection.is_protected() {
        envs
    } else {
        EnvironmentMap::new()
    };
    let other_env_overrides = if matches!(protection, EffectiveProtection::Protected(_)) {
        stored.overrides
    } else {
        std::collections::BTreeMap::new()
    };
    let has_brokered_credentials = brokered.is_present();
    Ok(RunEnvironment {
        values,
        values_environment,
        overrides: PersonalOverrides::default(),
        overrides_identity: None,
        protection,
        brokered,
        has_brokered_credentials,
        other_env_values,
        other_env_overrides,
        values_projected: stored.values_projected,
        cross_class_tainted_keys: stored.cross_class_tainted_keys,
    })
}

/// Reads and evaluates `EffectiveProtection` fresh for `project_dir` (without
/// reading values). Used right before outbound sends to enforce destination
/// gates without TOCTOU drift.
pub fn read_effective_protection(project_dir: &Path) -> Result<EffectiveProtection, String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        return Ok(EffectiveProtection::Unprotected);
    };
    validate_explicit_vault_id(&vault_id)?;
    with_linked_project_vault_transaction(project_dir, &vault_id, |directory| {
        read_effective_protection_unlocked(directory, &vault_id)
    })
}

/// Reads and evaluates `EffectiveProtection` fresh for an explicit `vault_id`.
pub fn read_effective_protection_for_vault_id(
    vault_id: &str,
) -> Result<EffectiveProtection, String> {
    validate_explicit_vault_id(vault_id)?;
    with_project_vault_transaction(|directory| {
        read_effective_protection_unlocked(directory, vault_id)
    })
}

fn read_effective_protection_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<EffectiveProtection, String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                return fallback::companion::read_effective_protection_unlocked(
                    directory, vault_id,
                );
            }
            #[cfg(target_os = "macos")]
            {
                let keychain_prot = keychain::read_effective_protection_unlocked(vault_id)?;
                if keychain_prot.is_protected() {
                    return Ok(keychain_prot);
                }
                fallback::companion::read_effective_protection_unlocked(directory, vault_id)
            }
            #[cfg(not(target_os = "macos"))]
            {
                fallback::companion::read_effective_protection_unlocked(directory, vault_id)
            }
        },
    )
}

/// Returns `true` if ANY project in the current LPM home has secret hiding
/// enabled (or damaged protection / pending companion transaction — fail
/// closed). Used by account-wide `lpm env pair`.
pub fn any_project_has_hiding_enabled() -> Result<bool, String> {
    if force_file_vault_backend() {
        return fallback::companion::any_project_protected_readonly();
    }
    #[cfg(target_os = "macos")]
    {
        if keychain::any_project_protected()? {
            return Ok(true);
        }
        fallback::companion::any_project_protected_readonly()
    }
    #[cfg(not(target_os = "macos"))]
    {
        fallback::companion::any_project_protected_readonly()
    }
}

/// Get all environments with their secrets.
/// Returns an empty map when the project has no vault.
pub fn try_get_all_environments(
    project_dir: &Path,
) -> Result<HashMap<String, HashMap<String, String>>, String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        return Ok(HashMap::new());
    };
    validate_explicit_vault_id(&vault_id)?;
    with_linked_project_vault_transaction(project_dir, &vault_id, |directory| {
        Ok(read_all_environments_readonly_unlocked(directory, &vault_id)?.unwrap_or_default())
    })
}

pub fn try_get_all_environments_for_vault_id(
    vault_id: &str,
) -> Result<HashMap<String, HashMap<String, String>>, String> {
    validate_explicit_vault_id(vault_id)?;
    with_project_vault_transaction(|directory| {
        Ok(read_all_environments_readonly_unlocked(directory, vault_id)?.unwrap_or_default())
    })
}

/// The values and personal overrides to run a project with, read together
/// in one lock, so a single approval covers both. `env` names the selected
/// environment; without one, `default` is read. An environment without values
/// of its own reads `default`'s values, but only its own overrides.
pub fn try_get_run_environment(
    project_dir: &Path,
    env: Option<&str>,
) -> Result<RunEnvironment, String> {
    let vault_id = vault_id::read_vault_id(project_dir);
    try_get_run_environment_for_project_vault(project_dir, vault_id.as_deref(), env)
}

/// [`try_get_run_environment`] when the caller already read `vault_id` from
/// `project_dir`'s `lpm.json`, avoiding a duplicate manifest read while still
/// enforcing the folder link check in the same vault transaction.
pub fn try_get_run_environment_for_project_vault(
    project_dir: &Path,
    vault_id: Option<&str>,
    env: Option<&str>,
) -> Result<RunEnvironment, String> {
    let Some(vault_id) = vault_id else {
        override_marker::report_no_project(project_dir)?;
        return Ok(RunEnvironment::default());
    };
    if !vault_id::is_safe_vault_id(vault_id) {
        tracing::warn!(
            vault_id = %vault_id,
            "lpm.json vault id contains path-traversal or non-portable characters; ignoring",
        );
        override_marker::report_no_project(project_dir)?;
        return Ok(RunEnvironment::default());
    }
    let (environment, default_fallback) = match env {
        Some(env) => (env, true),
        None => (lpm_env::DEFAULT_ENVIRONMENT, false),
    };
    let read = with_linked_project_vault_transaction(project_dir, vault_id, |directory| {
        broker::with_operation_scope(
            vault_id,
            broker::EnvironmentScope::single(environment),
            || {
                let stored = read_run_environment_unlocked(
                    directory,
                    vault_id,
                    environment,
                    default_fallback,
                )?;
                Ok(RunEnvironment {
                    values: stored.values.unwrap_or_default(),
                    values_environment: stored.values_environment,
                    overrides: stored.overrides,
                    overrides_identity: stored.overrides_identity,
                    protection: stored.protection,
                    brokered: stored.brokered,
                    has_brokered_credentials: stored.has_brokered_credentials,
                    other_env_values: stored.other_env_values,
                    other_env_overrides: stored.other_env_overrides,
                    values_projected: stored.values_projected,
                    cross_class_tainted_keys: stored.cross_class_tainted_keys,
                })
            },
        )
    })?;
    broker::notify_project_in_use(
        vault_id,
        broker::EnvironmentScope::single(environment),
        read.protection.is_protected(),
    );
    report_run_environment_access(vault_id, environment, &read)?;
    Ok(read)
}

/// [`try_get_run_environment`] for an explicit vault ID.
pub fn try_get_run_environment_for_vault_id(
    vault_id: &str,
    env: Option<&str>,
) -> Result<RunEnvironment, String> {
    validate_explicit_vault_id(vault_id)?;
    let (environment, default_fallback) = match env {
        Some(env) => (env, true),
        None => (lpm_env::DEFAULT_ENVIRONMENT, false),
    };
    let read = with_project_vault_transaction(|directory| {
        broker::with_operation_scope(
            vault_id,
            broker::EnvironmentScope::single(environment),
            || {
                let stored = read_run_environment_unlocked(
                    directory,
                    vault_id,
                    environment,
                    default_fallback,
                )?;
                Ok(RunEnvironment {
                    values: stored.values.unwrap_or_default(),
                    values_environment: stored.values_environment,
                    overrides: stored.overrides,
                    overrides_identity: stored.overrides_identity,
                    protection: stored.protection,
                    brokered: stored.brokered,
                    has_brokered_credentials: stored.has_brokered_credentials,
                    other_env_values: stored.other_env_values,
                    other_env_overrides: stored.other_env_overrides,
                    values_projected: stored.values_projected,
                    cross_class_tainted_keys: stored.cross_class_tainted_keys,
                })
            },
        )
    })?;
    broker::notify_project_in_use(
        vault_id,
        broker::EnvironmentScope::single(environment),
        read.protection.is_protected(),
    );
    report_run_environment_access(vault_id, environment, &read)?;
    Ok(read)
}

fn report_run_environment_access(
    vault_id: &str,
    environment: &str,
    read: &RunEnvironment,
) -> Result<(), String> {
    override_marker::report_access_with(|| {
        if read.protection.is_protected() {
            match protection_records::get_or_create_cache_hmac_key() {
                Ok(hmac_key) => override_marker::Access::Environment {
                    vault_id,
                    environment,
                    values: (!read.values.is_empty())
                        .then(|| ValuesIdentity::of_keyed(&hmac_key, &read.values)),
                    overrides: read.overrides_identity.map(|id| id.keyed(&hmac_key)),
                },
                Err(_) => override_marker::Access::Uncertain,
            }
        } else {
            override_marker::Access::Environment {
                vault_id,
                environment,
                values: (!read.values.is_empty()).then(|| ValuesIdentity::of(&read.values)),
                overrides: read.overrides_identity,
            }
        }
    })
}

/// Result of a marker-only secret-protection probe that reads no project
/// values and triggers no macOS Touch ID / approval prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectMarkerProtection {
    /// The project has no vault, no companion marker, or a valid marker without
    /// the `protected` feature.
    Unprotected,
    /// The project's companion marker declares the `protected` feature.
    Protected,
    /// The project manifest or companion marker could not be verified (callers
    /// that need masking must fail closed).
    Damaged(String),
}

/// Inspects only the open companion marker for `project_dir` (never reading
/// Vault values and never triggering macOS approval prompts) so standalone
/// consumers (`lpm mcp serve`, `lpm tunnel`, `lpm inspect`, `lpm dev --tunnel`)
/// add zero Vault reads on unprotected projects while failing closed when a
/// protected or damaged marker is present.
pub fn project_protection_marker_state(project_dir: &Path) -> ProjectMarkerProtection {
    let snapshot = match vault_id::VaultManifestSnapshot::read(project_dir) {
        Ok(snapshot) => snapshot,
        Err(error) => return ProjectMarkerProtection::Damaged(error),
    };
    let vault_id = match snapshot.vault_id() {
        Ok(Some(vault_id)) => vault_id,
        Ok(None) => return ProjectMarkerProtection::Unprotected,
        Err(error) => return ProjectMarkerProtection::Damaged(error),
    };
    project_protection_marker_state_for_vault_id(vault_id)
}

/// Marker-only protection probe for an explicit `vault_id`.
///
/// Never creates directories, acquires vault locks, triggers Keychain
/// transaction recovery, reads project values, or prompts for macOS approval.
pub fn project_protection_marker_state_for_vault_id(vault_id: &str) -> ProjectMarkerProtection {
    if !vault_id::is_safe_vault_id(vault_id) {
        return ProjectMarkerProtection::Damaged(
            "vault id contains path-traversal or non-portable characters".to_owned(),
        );
    }
    if force_file_vault_backend() {
        return fallback::companion::read_marker_protection_readonly(vault_id);
    }
    #[cfg(target_os = "macos")]
    {
        let service = lpm_common::credential_service("dev.lpm.vault");
        let account = lpm_env_companion::account::marker_account(vault_id);
        let prot_account = lpm_env_companion::account::record_account(
            companion::protection::PROTECTION_KIND,
            vault_id,
            None,
        );
        let brokered_account = lpm_env_companion::account::record_account(
            companion::protection::BROKERED_KIND,
            vault_id,
            None,
        );
        let check_unlisted_records = || -> ProjectMarkerProtection {
            match macos_keychain::item_exists_non_interactive(&service, &prot_account) {
                Ok(true) => {
                    return ProjectMarkerProtection::Damaged(
                        "unlisted protection record present".to_owned(),
                    );
                }
                Err(error) => return ProjectMarkerProtection::Damaged(error),
                Ok(false) => {}
            }
            match macos_keychain::item_exists_non_interactive(&service, &brokered_account) {
                Ok(true) => ProjectMarkerProtection::Damaged(
                    "unlisted protection record present".to_owned(),
                ),
                Err(error) => ProjectMarkerProtection::Damaged(error),
                Ok(false) => fallback::companion::read_marker_protection_readonly(vault_id),
            }
        };
        match macos_keychain::read_open_bytes_non_interactive(&service, &account) {
            Ok(Some(bytes)) => match companion::marker::Marker::parse(vault_id, &bytes) {
                Ok(marker) => {
                    if companion::protection::is_protected_marker(Some(&marker)) {
                        ProjectMarkerProtection::Protected
                    } else {
                        match keychain::has_pending_transaction_affecting_marker(vault_id) {
                            Ok(true) => ProjectMarkerProtection::Damaged(
                                "keychain storage has an unfinished transaction".to_owned(),
                            ),
                            Err(error) => ProjectMarkerProtection::Damaged(error),
                            Ok(false) => check_unlisted_records(),
                        }
                    }
                }
                Err(error) => ProjectMarkerProtection::Damaged(error.to_string()),
            },
            Ok(None) => match keychain::has_pending_transaction_affecting_marker(vault_id) {
                Ok(true) => ProjectMarkerProtection::Damaged(
                    "keychain storage has an unfinished transaction".to_owned(),
                ),
                Err(error) => ProjectMarkerProtection::Damaged(error),
                Ok(false) => check_unlisted_records(),
            },
            Err(error) => ProjectMarkerProtection::Damaged(error),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        fallback::companion::read_marker_protection_readonly(vault_id)
    }
}

/// Every environment's values and personal overrides from one read of the
/// vault, for commands that look at several environments.
#[derive(Debug)]
pub struct AllRunEnvironments {
    pub values: EnvironmentMap,
    pub overrides: HashMap<String, PersonalOverrides>,
    /// See [`RunEnvironment::overrides_identity`].
    pub overrides_identity: Option<OverridesIdentity>,
    /// Effective secret-protection policy for this project.
    pub protection: EffectiveProtection,
    /// Effective level-3 brokered key mirror for this project.
    pub brokered: EffectiveBrokered,
    /// Whether the project has level-3 brokered credentials enabled.
    pub has_brokered_credentials: bool,
    /// See [`RunEnvironment::values_projected`].
    pub values_projected: bool,
    /// See [`RunEnvironment::cross_class_tainted_keys`].
    pub cross_class_tainted_keys: std::collections::BTreeSet<(String, String)>,
}

impl Default for AllRunEnvironments {
    fn default() -> Self {
        Self {
            values: EnvironmentMap::new(),
            overrides: HashMap::new(),
            overrides_identity: None,
            protection: EffectiveProtection::Unprotected,
            brokered: EffectiveBrokered::None,
            has_brokered_credentials: false,
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        }
    }
}

impl AllRunEnvironments {
    /// What [`try_get_run_environment`] reads for `environment`: an
    /// environment without values of its own reads `default`'s values, but
    /// only its own overrides. `None` reads `default` without a fallback.
    ///
    /// When `self.values_projected` is `true`, fallback to `default` is
    /// suppressed because an absent target environment may have been omitted by
    /// a partial approval window rather than being empty.
    pub fn run_environment(&self, environment: Option<&str>) -> RunEnvironment {
        let name = environment.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT);
        let own = self.values.get(name);
        let has_own =
            own.is_some_and(|own| !own.is_empty()) || env_has_own_brokered(&self.brokered, name);
        let fell_back = !self.values_projected
            && environment.is_some()
            && lpm_env::reads_default_environment(name, has_own);
        let (values_environment, selected) = if fell_back {
            (
                lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                self.values.get(lpm_env::DEFAULT_ENVIRONMENT),
            )
        } else {
            (name.to_owned(), own)
        };
        let (other_env_values, other_env_overrides) = if self.protection.is_protected() {
            let other_vals = self
                .values
                .iter()
                .filter(|(k, _)| k.as_str() != values_environment.as_str())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let other_ov = self
                .overrides
                .iter()
                .filter(|(k, _)| k.as_str() != name)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            (other_vals, other_ov)
        } else {
            (EnvironmentMap::new(), std::collections::BTreeMap::new())
        };
        RunEnvironment {
            values: selected.cloned().unwrap_or_default(),
            values_environment,
            overrides: self.overrides.get(name).cloned().unwrap_or_default(),
            overrides_identity: self.overrides_identity,
            protection: self.protection.clone(),
            brokered: self.brokered.clone(),
            has_brokered_credentials: self.has_brokered_credentials,
            other_env_values,
            other_env_overrides,
            values_projected: self.values_projected,
            cross_class_tainted_keys: self.cross_class_tainted_keys.clone(),
        }
    }

    /// See [`run_environment_names`]. Also includes environments that only have
    /// Level-3 brokered bindings.
    pub fn environment_names(&self) -> Vec<&str> {
        let mut names = run_environment_names(&self.values, &self.overrides);
        if let EffectiveBrokered::Mirror(mirror) = &self.brokered {
            names.extend(
                mirror
                    .0
                    .iter()
                    .filter(|(_, entries)| !entries.is_empty())
                    .map(|(env, _)| env.as_str()),
            );
            names.sort_unstable();
            names.dedup();
        }
        names
    }
}

/// The environments that have values or personal overrides, each once, in
/// order: one with overrides and no values is still one a run on this
/// computer uses, with `default`'s values.
pub fn run_environment_names<'a>(
    values: &'a EnvironmentMap,
    overrides: &'a HashMap<String, PersonalOverrides>,
) -> Vec<&'a str> {
    let mut names: Vec<&str> = values
        .keys()
        .chain(overrides.keys())
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// [`AllRunEnvironments`] for the project's vault; empty when it has none.
pub fn try_get_all_run_environments(project_dir: &Path) -> Result<AllRunEnvironments, String> {
    let Some(vault_id) = vault_id::read_vault_id(project_dir) else {
        override_marker::report_no_project(project_dir)?;
        return Ok(AllRunEnvironments::default());
    };
    validate_explicit_vault_id(&vault_id)?;
    let stored = with_linked_project_vault_transaction(project_dir, &vault_id, |directory| {
        broker::with_operation_scope(
            &vault_id,
            broker::EnvironmentScope::AllProjectEnvironments,
            || read_all_run_environments_unlocked(directory, &vault_id),
        )
    })?;
    broker::notify_project_in_use(
        &vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        stored.protection.is_protected(),
    );
    override_marker::report_access(override_marker::Access::Environments {
        vault_id: &vault_id,
        overrides: stored.overrides_identity.is_some(),
    })?;
    Ok(stored.into_all_run_environments())
}

/// Every environment's values and personal overrides, read together in one
/// lock, for a view of what each environment would run with.
pub fn try_get_all_run_environments_for_vault_id(
    vault_id: &str,
) -> Result<AllRunEnvironments, String> {
    validate_explicit_vault_id(vault_id)?;
    let stored = with_project_vault_transaction(|directory| {
        broker::with_operation_scope(
            vault_id,
            broker::EnvironmentScope::AllProjectEnvironments,
            || read_all_run_environments_unlocked(directory, vault_id),
        )
    })?;
    broker::notify_project_in_use(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        stored.protection.is_protected(),
    );
    override_marker::report_access(override_marker::Access::Environments {
        vault_id,
        overrides: stored.overrides_identity.is_some(),
    })?;
    Ok(stored.into_all_run_environments())
}

pub(crate) struct StoredRunEnvironments {
    pub(crate) values: Option<EnvironmentMap>,
    pub(crate) payload_digest: Option<[u8; 32]>,
    pub(crate) overrides: std::collections::BTreeMap<String, PersonalOverrides>,
    pub(crate) overrides_identity: Option<OverridesIdentity>,
    pub(crate) protection: EffectiveProtection,
    pub(crate) brokered: EffectiveBrokered,
    pub(crate) has_brokered_credentials: bool,
    pub(crate) values_projected: bool,
    pub(crate) cross_class_tainted_keys: std::collections::BTreeSet<(String, String)>,
}

impl StoredRunEnvironments {
    fn into_all_run_environments(mut self) -> AllRunEnvironments {
        AllRunEnvironments {
            values: self.values.take().unwrap_or_default(),
            overrides: std::mem::take(&mut self.overrides).into_iter().collect(),
            overrides_identity: self.overrides_identity.take(),
            protection: std::mem::replace(&mut self.protection, EffectiveProtection::Unprotected),
            brokered: std::mem::replace(&mut self.brokered, EffectiveBrokered::None),
            has_brokered_credentials: self.has_brokered_credentials,
            values_projected: self.values_projected,
            cross_class_tainted_keys: std::mem::take(&mut self.cross_class_tainted_keys),
        }
    }
}

impl Drop for StoredRunEnvironments {
    fn drop(&mut self) {
        if let Some(mut values) = self.values.take() {
            history::wipe_values(&mut values);
        }
        for ov in self.overrides.values_mut() {
            history::wipe_environment(&mut ov.set);
        }
    }
}

pub(crate) struct ZeroizingEnvironments(pub(crate) EnvironmentMap);

impl Drop for ZeroizingEnvironments {
    fn drop(&mut self) {
        history::wipe_values(&mut self.0);
    }
}

pub(crate) struct ZeroizingSecretMap(pub(crate) SecretMap);

impl Drop for ZeroizingSecretMap {
    fn drop(&mut self) {
        history::wipe_environment(&mut self.0);
    }
}

fn read_all_run_environments_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<StoredRunEnvironments, String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                return fallback::read_all_run_environments_unlocked(directory, vault_id);
            }
            #[cfg(target_os = "macos")]
            {
                let mut stored = keychain::read_all_for_run_unlocked(vault_id)?;
                if stored.values.is_none()
                    && !stored.protection.is_protected()
                    && !stored.brokered.is_present()
                {
                    let mut file_stored =
                        fallback::read_all_run_environments_unlocked(directory, vault_id)?;
                    if file_stored.values.is_some() || file_stored.protection.is_protected() {
                        stored.values = file_stored.values.take();
                        stored.payload_digest = file_stored.payload_digest.take();
                        if stored.overrides.is_empty() && !file_stored.overrides.is_empty() {
                            stored.overrides = std::mem::take(&mut file_stored.overrides);
                            stored.overrides_identity = file_stored.overrides_identity.take();
                        }
                        if !stored.protection.is_protected() {
                            stored.protection = std::mem::replace(
                                &mut file_stored.protection,
                                EffectiveProtection::Unprotected,
                            );
                        }
                        if !stored.brokered.is_present() {
                            stored.brokered = std::mem::replace(
                                &mut file_stored.brokered,
                                EffectiveBrokered::None,
                            );
                        }
                        stored.has_brokered_credentials |= file_stored.has_brokered_credentials;
                    }
                }
                Ok(stored)
            }
            #[cfg(not(target_os = "macos"))]
            {
                fallback::read_all_run_environments_unlocked(directory, vault_id)
            }
        },
    )
}

fn read_run_environment_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    environment: &str,
    default_fallback: bool,
) -> Result<StoredRunEnvironment, String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::single(environment),
        || {
            if force_file_vault_backend() {
                return fallback::read_run_environment_unlocked(
                    directory,
                    vault_id,
                    environment,
                    default_fallback,
                );
            }
            #[cfg(target_os = "macos")]
            {
                let mut stored =
                    keychain::read_for_run_unlocked(vault_id, environment, default_fallback)?;
                if stored.values.is_none()
                    && !stored.protection.is_protected()
                    && !stored.brokered.is_present()
                {
                    let file_stored = fallback::read_run_environment_unlocked(
                        directory,
                        vault_id,
                        environment,
                        default_fallback,
                    )?;
                    if file_stored.values.is_some() || file_stored.protection.is_protected() {
                        stored.values = file_stored.values;
                        stored.values_environment = file_stored.values_environment;
                        if stored.overrides.is_empty() && !file_stored.overrides.is_empty() {
                            stored.overrides = file_stored.overrides;
                            stored.overrides_identity = file_stored.overrides_identity;
                        }
                        if !stored.protection.is_protected() {
                            stored.protection = file_stored.protection;
                        }
                        if !stored.brokered.is_present() {
                            stored.brokered = file_stored.brokered;
                        }
                        stored.has_brokered_credentials |= file_stored.has_brokered_credentials;
                        stored.other_env_values = file_stored.other_env_values;
                        stored.other_env_overrides = file_stored.other_env_overrides;
                    }
                }
                Ok(stored)
            }
            #[cfg(not(target_os = "macos"))]
            {
                fallback::read_run_environment_unlocked(
                    directory,
                    vault_id,
                    environment,
                    default_fallback,
                )
            }
        },
    )
}

/// Get all vault secrets for a specific environment.
pub fn try_get_all_env(project_dir: &Path, env: &str) -> Result<HashMap<String, String>, String> {
    let vault_id = match linked_vault_id(project_dir)? {
        Some(id) => id,
        None => return Ok(HashMap::new()),
    };

    try_get_all_env_for_vault_id(&vault_id, env)
}

/// Get one environment, falling back to `default` when the requested map is absent or empty.
pub fn try_get_all_env_with_default_fallback(
    project_dir: &Path,
    env: &str,
) -> Result<HashMap<String, String>, String> {
    let vault_id = match linked_vault_id(project_dir)? {
        Some(id) => id,
        None => return Ok(HashMap::new()),
    };
    validate_explicit_vault_id(&vault_id)?;
    Ok(read_secrets_env_with_default_fallback(&vault_id, env)?.unwrap_or_default())
}

pub fn try_get_all_env_for_vault_id(
    vault_id: &str,
    env: &str,
) -> Result<HashMap<String, String>, String> {
    validate_explicit_vault_id(vault_id)?;
    Ok(read_secrets_env(vault_id, env)?.unwrap_or_default())
}

fn validate_explicit_vault_id(vault_id: &str) -> Result<(), String> {
    if vault_id::is_safe_vault_id(vault_id) {
        Ok(())
    } else {
        Err("vault id contains path-traversal or non-portable characters".to_owned())
    }
}

/// Set one or more secrets in the vault.
///
/// Creates the vault (and vault ID in lpm.json) if it doesn't exist.
pub fn set(
    project_dir: &Path,
    pairs: &[(&str, &str)],
    source: &history::Source,
) -> Result<(), String> {
    set_env(project_dir, "default", pairs, source)
}

/// [`set_env`] into the project `checked` was for, refused when
/// `project_dir` names another one since, such as while its values were
/// asked for.
pub fn set_checked(
    project_dir: &Path,
    checked: &CheckedValues,
    env: &str,
    pairs: &[(&str, &str)],
    source: &history::Source,
) -> Result<(), String> {
    reject_invalid_keys(pairs.iter().map(|(k, _)| *k))?;
    let vault_id = checked.vault_id(project_dir, "its values were read or asked for")?;
    write_env(project_dir, &vault_id, env, pairs, source)
}

/// Set secrets for a specific environment after validating against `check`
/// inside the write transaction lock.
pub fn set_env_with_schema(
    project_dir: &Path,
    env: &str,
    pairs: &[(&str, &str)],
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<WriteValidationOutcome, ValidatedWriteError> {
    reject_invalid_keys(pairs.iter().map(|(k, _)| *k)).map_err(ValidatedWriteError::Storage)?;
    write_env_validated(project_dir, None, env, pairs, check, source)
}

/// [`set_env_with_schema`] bound to a prior [`CheckedValues`] preflight.
pub fn set_checked_with_schema(
    project_dir: &Path,
    checked: &CheckedValues,
    env: &str,
    pairs: &[(&str, &str)],
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<WriteValidationOutcome, ValidatedWriteError> {
    reject_invalid_keys(pairs.iter().map(|(k, _)| *k)).map_err(ValidatedWriteError::Storage)?;
    write_env_validated(project_dir, Some(checked), env, pairs, check, source)
}

pub(crate) fn brokered_keys_for_env(
    brokered: &EffectiveBrokered,
    env: &str,
) -> Result<std::collections::BTreeSet<String>, String> {
    match brokered.environment_entries(env) {
        Ok(Some(entries)) => Ok(entries.keys().cloned().collect()),
        Ok(None) => Ok(std::collections::BTreeSet::new()),
        Err(_) => Err(format_unreadable_brokered_refusal(env)),
    }
}

fn validate_edits_against_state(
    check: &SchemaWriteCheck<'_>,
    env: &str,
    before_environments: &EnvironmentMap,
    payload_digest: Option<[u8; 32]>,
    brokered: &EffectiveBrokered,
    edits: &[(&str, lpm_env::WriteEdit<'_>)],
) -> Result<WriteValidationOutcome, ValidatedWriteError> {
    if let Some(expected) = check.expected_payload_digest
        && expected != payload_digest
    {
        return Err(ValidatedWriteError::PayloadChanged(
            "stored vault values changed before saving; retry the command".to_owned(),
        ));
    }
    if let Some(verify) = check.verify_snapshot {
        verify().map_err(ValidatedWriteError::SourceChanged)?;
    }
    let env_brokered =
        brokered_keys_for_env(brokered, env).map_err(ValidatedWriteError::Storage)?;
    let default_brokered = brokered_keys_for_env(brokered, lpm_env::DEFAULT_ENVIRONMENT)
        .map_err(ValidatedWriteError::Storage)?;

    let own_env = before_environments.get(env);
    let default_env = before_environments.get(lpm_env::DEFAULT_ENVIRONMENT);

    if let Some(schema) = check.schema {
        let validator = lpm_env::EnvValidator::new(schema);
        let options = lpm_env::WritePreviewOptions {
            overrides: None,
            brokered_keys: Some(&env_brokered),
            default_brokered_keys: Some(&default_brokered),
            stage: lpm_env::EnvStage::Runtime,
            service: None,
        };
        let preview = lpm_env::preview_stored_write_env(
            &validator,
            env,
            own_env,
            default_env,
            edits,
            &options,
        )
        .map_err(|conflict| ValidatedWriteError::Storage(conflict.to_string()))?;
        if let Some(shadowed) = preview.shadowed_brokered.first() {
            return Err(ValidatedWriteError::Storage(format_converted_key_refusal(
                env, shadowed,
            )));
        }
        if !preview.blocking.is_empty() {
            return Err(ValidatedWriteError::Validation(Box::new(preview)));
        }
        Ok(WriteValidationOutcome {
            fallback_dropped_keys: preview.fallback_dropped_keys,
        })
    } else {
        let written_keys: Vec<&str> = edits
            .iter()
            .filter_map(|&(k, edit)| matches!(edit, lpm_env::WriteEdit::Set(_)).then_some(k))
            .collect();
        check_keys_against_brokered(brokered, env, &written_keys)
            .map_err(ValidatedWriteError::Storage)?;
        let fallback_dropped_keys = lpm_env::compute_fallback_dropped_keys_env(
            env,
            own_env,
            default_env,
            edits,
            &env_brokered,
            &default_brokered,
        );
        Ok(WriteValidationOutcome {
            fallback_dropped_keys,
        })
    }
}

enum NewVaultAttempt<T> {
    Committed(T),
    ValidationFailed,
    RaceCreated,
}

fn write_env_validated(
    project_dir: &Path,
    checked: Option<&CheckedValues>,
    env: &str,
    pairs: &[(&str, &str)],
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<WriteValidationOutcome, ValidatedWriteError> {
    let mut existing_vault_id = match checked {
        Some(checked) => match &checked.vault_id {
            Some(expected) => {
                if vault_id::read_vault_id(project_dir).as_deref() != Some(expected.as_str()) {
                    return Err(ValidatedWriteError::Storage(
                        "this directory's env project changed while its values were read or asked for; nothing was stored".to_owned(),
                    ));
                }
                Some(expected.clone())
            }
            None => None,
        },
        None => vault_id::checked_vault_id(project_dir).map_err(ValidatedWriteError::Storage)?,
    };

    let edits: Vec<(&str, lpm_env::WriteEdit<'_>)> = pairs
        .iter()
        .map(|&(k, v)| (k, lpm_env::WriteEdit::Set(v)))
        .collect();

    let project_name = vault_id::read_project_name(project_dir);
    let project_path = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
        .display()
        .to_string();

    if existing_vault_id.is_none() {
        // No vault ID exists yet: validate against empty state and verify the
        // schema snapshot BEFORE creating `vault` in `lpm.json` so a rejected write
        // never mutates `lpm.json` or creates a vault/history entry.
        let mut inner_err: Option<ValidatedWriteError> = None;
        let outer = with_project_vault_transaction(|directory| {
            if let Some(checked) = checked
                && checked.vault_id.is_none()
                && vault_id::read_vault_id(project_dir).is_some()
            {
                return Err(
                    "this directory's env project changed while its values were read or asked for; nothing was stored"
                        .to_owned(),
                );
            }
            let empty = EnvironmentMap::new();
            let outcome = match validate_edits_against_state(
                check,
                env,
                &empty,
                None,
                &EffectiveBrokered::None,
                &edits,
            ) {
                Ok(outcome) => outcome,
                Err(error) => {
                    inner_err = Some(error);
                    return Ok(NewVaultAttempt::ValidationFailed);
                }
            };
            #[cfg(test)]
            tests::before_vault_id_is_created();
            let vault_id = match vault_id::create_vault_id_if(project_dir, check.verify_snapshot) {
                Ok(Some(vault_id)) => vault_id,
                Ok(None) => {
                    if checked.is_some() {
                        return Err(
                            "this directory's env project changed while its values were read or asked for; nothing was stored"
                                .to_owned(),
                        );
                    }
                    return Ok(NewVaultAttempt::RaceCreated);
                }
                Err(error) => {
                    inner_err = Some(error);
                    return Ok(NewVaultAttempt::ValidationFailed);
                }
            };
            let folder = links::require_for_write(directory, project_dir, &vault_id)?;
            let mut environments = ZeroizingEnvironments(EnvironmentMap::new());
            let target = environments.0.entry(env.to_owned()).or_default();
            for (key, value) in pairs {
                if let Some(mut old) = target.insert((*key).to_owned(), (*value).to_owned()) {
                    use zeroize::Zeroize as _;
                    old.zeroize();
                }
            }
            let recording = history::scope::begin(&vault_id, source);
            write_all_environments_unlocked(
                directory,
                &vault_id,
                &project_name,
                &project_path,
                &environments.0,
                &recording,
            )?;
            remember_listed(&vault_id, folder);
            Ok(NewVaultAttempt::Committed(outcome))
        });
        match outer {
            Ok(NewVaultAttempt::Committed(outcome)) => return Ok(outcome),
            Ok(NewVaultAttempt::ValidationFailed) => {
                return Err(inner_err.expect("inner validation error"));
            }
            Ok(NewVaultAttempt::RaceCreated) => {
                // Another writer created `vault` concurrently; merge safely against it.
                existing_vault_id = Some(
                    vault_id::checked_vault_id(project_dir)
                        .map_err(ValidatedWriteError::Storage)?
                        .ok_or_else(|| {
                            ValidatedWriteError::Storage(
                                "this directory's env project changed while saving; retry the command"
                                    .to_owned(),
                            )
                        })?,
                );
            }
            Err(error) => return Err(ValidatedWriteError::Storage(error)),
        }
    }

    let vault_id = existing_vault_id.expect("existing vault id resolved");
    try_mutate_secrets_env_with_brokered(
        project_dir,
        &vault_id,
        &project_name,
        &project_path,
        env,
        |before_envs, payload_digest, brokered, next_env| {
            let outcome = validate_edits_against_state(
                check,
                env,
                before_envs,
                payload_digest,
                brokered,
                &edits,
            )?;
            for (key, value) in pairs {
                if let Some(mut old) = next_env.insert((*key).to_owned(), (*value).to_owned()) {
                    use zeroize::Zeroize as _;
                    old.zeroize();
                }
            }
            Ok((outcome, true))
        },
        source,
        ValidatedWriteError::Storage,
    )
}

/// Set secrets for a specific environment.
pub fn set_env(
    project_dir: &Path,
    env: &str,
    pairs: &[(&str, &str)],
    source: &history::Source,
) -> Result<(), String> {
    reject_invalid_keys(pairs.iter().map(|(k, _)| *k))?;
    let vault_id = linked_vault_id_for_write(project_dir)?;
    write_env(project_dir, &vault_id, env, pairs, source)
}

/// [`set_env`] bound to `expected_vault_id`, refused if `project_dir` has
/// switched to a different vault since its values or credentials were fetched.
pub fn set_env_for_vault(
    project_dir: &Path,
    expected_vault_id: &str,
    env: &str,
    pairs: &[(&str, &str)],
    source: &history::Source,
) -> Result<(), String> {
    validate_explicit_vault_id(expected_vault_id)?;
    reject_invalid_keys(pairs.iter().map(|(k, _)| *k))?;
    let checked = CheckedValues {
        vault_id: Some(expected_vault_id.to_owned()),
    };
    let vault_id = checked.vault_id(project_dir, "its values were fetched")?;
    write_env(project_dir, &vault_id, env, pairs, source)
}

fn write_env(
    project_dir: &Path,
    vault_id: &str,
    env: &str,
    pairs: &[(&str, &str)],
    source: &history::Source,
) -> Result<(), String> {
    let project_name = vault_id::read_project_name(project_dir);
    let project_path = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
        .display()
        .to_string();

    mutate_secrets_env(
        vault_id,
        &project_name,
        &project_path,
        env,
        |secrets| {
            for (key, value) in pairs {
                secrets.insert((*key).to_owned(), (*value).to_owned());
            }
        },
        source,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// The number of values copied and skipped by [`copy_environment`].
pub struct EnvironmentCopyResult {
    pub copied: usize,
    pub skipped: usize,
    /// Keys from `default` that stopped being inherited on this first write to
    /// an empty named environment.
    pub fallback_dropped_keys: Vec<String>,
}

/// One dotenv source considered during batched vault initialization.
pub struct EnvironmentFileInitialization {
    pub environment: String,
    pub source_path: std::path::PathBuf,
    pub import_if_present: bool,
    pub create_if_missing: bool,
}

/// A decoded vault snapshot that can be reused by batched environment initialization.
pub struct EnvironmentInitializationSnapshot {
    vault_id: Option<String>,
    environments: EnvironmentMap,
    payload_digest: Option<[u8; 32]>,
}

impl EnvironmentInitializationSnapshot {
    /// Iterate over environment names without exposing or copying their secret values.
    pub fn environment_names(&self) -> impl Iterator<Item = &str> {
        self.environments.keys().map(String::as_str)
    }

    /// Return the number of variables stored for one environment.
    pub fn environment_variable_count(&self, environment: &str) -> Option<usize> {
        self.environments.get(environment).map(HashMap::len)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentFileInitializationResult {
    pub file_present: bool,
    pub file_variable_count: usize,
    pub imported_count: Option<usize>,
    pub created_empty: bool,
    /// Each imported value that holds characters that are hard to see, by key.
    pub characters: Vec<(String, lpm_env::ValueCharacters)>,
    /// Keys from `default` that stopped being inherited on this first write to
    /// an empty named environment.
    pub fallback_dropped_keys: Vec<String>,
}

/// A non-empty, non-comment `.env` line that could not be parsed into `KEY=value`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SkippedEnvLine {
    /// 1-based line number in the input.
    pub line: usize,
    /// Value-free reason why the line was skipped.
    pub reason: &'static str,
}

/// What importing a .env file wrote.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvFileImport {
    /// How many values were written.
    pub count: usize,
    /// Each written value that holds characters that are hard to see, by key.
    pub characters: Vec<(String, lpm_env::ValueCharacters)>,
    /// Keys from `default` that stopped being inherited on this first write to
    /// an empty named environment.
    pub fallback_dropped_keys: Vec<String>,
    /// Non-empty, non-comment lines skipped during parsing (line numbers only, no values).
    pub skipped_lines: Vec<SkippedEnvLine>,
}

#[cfg(test)]
static ENVIRONMENT_SOURCE_READ_LOCK_PROBE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);

#[cfg(test)]
static ENVIRONMENT_FULL_DECODE_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static ENVIRONMENT_TARGETED_DECODE_COUNT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn record_environment_source_read_lock_state() {
    use std::sync::atomic::Ordering;

    if ENVIRONMENT_SOURCE_READ_LOCK_PROBE
        .compare_exchange(1, 0, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let lock_is_available = storage_transaction::try_acquire_named_lock(
        ".vault-keychain.lock",
        "vault transaction lock probe",
    )
    .expect("probe vault transaction lock")
    .is_some();
    ENVIRONMENT_SOURCE_READ_LOCK_PROBE
        .store(if lock_is_available { 2 } else { 3 }, Ordering::SeqCst);
}

struct EnvironmentInitializationVault {
    vault_id: Option<String>,
    project_name: String,
    project_path: String,
    environments: EnvironmentMap,
    payload_digest: Option<[u8; 32]>,
    changed: bool,
    _lock_pin: Option<storage_transaction::VaultLockPinGuard>,
}

struct PreparedEnvironmentFileInitialization<'a> {
    initialization: &'a EnvironmentFileInitialization,
    file_present: bool,
    file_variable_count: usize,
    secrets: Option<wiping::ParsedValues>,
}

/// Decode a vault once for inventory planning and later initialization.
pub fn capture_environment_initialization_snapshot(
    vault_id: Option<&str>,
) -> Result<EnvironmentInitializationSnapshot, String> {
    let Some(vault_id) = vault_id else {
        return Ok(EnvironmentInitializationSnapshot {
            vault_id: None,
            environments: HashMap::new(),
            payload_digest: None,
        });
    };
    validate_explicit_vault_id(vault_id)?;
    with_project_vault_transaction(|directory| {
        let ((environments, payload_digest), _pin) =
            read_all_environments_for_write_unlocked(directory, vault_id)?;
        Ok(EnvironmentInitializationSnapshot {
            vault_id: Some(vault_id.to_owned()),
            environments: environments.unwrap_or_default(),
            payload_digest,
        })
    })
}

fn prepare_environment_file_initializations<'a>(
    initializations: &'a [EnvironmentFileInitialization],
    source_budget_bytes: u64,
) -> Result<Vec<PreparedEnvironmentFileInitialization<'a>>, String> {
    let mut prepared = Vec::with_capacity(initializations.len());
    let mut source_bytes = 0u64;
    for initialization in initializations {
        #[cfg(test)]
        record_environment_source_read_lock_state();
        let content = match lpm_common::read_text_file_capped(
            &initialization.source_path,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        ) {
            Ok(content) => content,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => {
                prepared.push(PreparedEnvironmentFileInitialization {
                    initialization,
                    file_present: false,
                    file_variable_count: 0,
                    secrets: None,
                });
                continue;
            }
            Err(error) => {
                return Err(format!(
                    "failed to read {}: {error}",
                    initialization.source_path.display()
                ));
            }
        };
        source_bytes = source_bytes
            .checked_add(u64::try_from(content.len()).unwrap_or(u64::MAX))
            .ok_or_else(|| "dotenv source size overflowed".to_owned())?;
        if source_bytes > source_budget_bytes {
            return Err(format!(
                "dotenv sources exceed the {source_budget_bytes}-byte aggregate limit"
            ));
        }
        let secrets = wiping::ParsedValues::from(parse_env_content(&content));
        let file_variable_count = secrets.len();
        if initialization.import_if_present && !secrets.is_empty() {
            reject_invalid_keys(secrets.keys().map(String::as_str))?;
        }
        prepared.push(PreparedEnvironmentFileInitialization {
            initialization,
            file_present: true,
            file_variable_count,
            secrets: (initialization.import_if_present && !secrets.is_empty()).then_some(secrets),
        });
    }
    Ok(prepared)
}

fn load_environment_initialization_vault<'a>(
    state: &'a mut Option<EnvironmentInitializationVault>,
    project_dir: &Path,
    directory: &storage_transaction::VaultStorageDirectory,
) -> Result<&'a mut EnvironmentInitializationVault, String> {
    if state.is_none() {
        let vault_id = vault_id::read_vault_id(project_dir);
        if let Some(vault_id) = vault_id.as_deref() {
            links::require(directory, project_dir, vault_id)?;
        }
        let project_name = vault_id::read_project_name(project_dir);
        let project_path = project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.to_path_buf())
            .display()
            .to_string();
        let (environments, payload_digest, lock_pin) = match vault_id.as_deref() {
            Some(vault_id) => {
                let ((envs, digest), pin) =
                    read_all_environments_for_write_unlocked(directory, vault_id)?;
                (envs.unwrap_or_default(), digest, Some(pin))
            }
            None => (HashMap::new(), None, None),
        };
        *state = Some(EnvironmentInitializationVault {
            vault_id,
            project_name,
            project_path,
            environments,
            payload_digest,
            changed: false,
            _lock_pin: lock_pin,
        });
    }
    state
        .as_mut()
        .ok_or_else(|| "vault initialization state is unavailable".to_owned())
}

/// Inspect and initialize multiple dotenv sources in one vault transaction.
///
/// Sources are read and parsed one at a time. Results retain input order.
#[cfg(test)]
pub(crate) fn initialize_environments_from_files(
    project_dir: &Path,
    initializations: &[EnvironmentFileInitialization],
    overwrite: bool,
) -> Result<Vec<EnvironmentFileInitializationResult>, String> {
    initialize_environments_from_files_inner(
        project_dir,
        initializations,
        overwrite,
        None,
        None,
        &history::Source::new(history::Action::InitFromFiles),
    )
    .map_err(|err| match err.error {
        ValidatedWriteError::Storage(message)
        | ValidatedWriteError::SourceChanged(message)
        | ValidatedWriteError::PayloadChanged(message) => message,
        ValidatedWriteError::Validation(preview) => {
            format!(
                "write validation failed for {}: {:?}",
                err.environment, preview.blocking
            )
        }
    })
}

/// Schema validation or storage failure during multi-environment initialization.
#[derive(Debug)]
pub struct EnvironmentInitWriteError {
    pub environment: String,
    pub error: ValidatedWriteError,
}

/// Initialize dotenv sources while reusing an earlier decoded inventory snapshot when unchanged.
pub fn initialize_environments_from_files_with_snapshot(
    project_dir: &Path,
    initializations: &[EnvironmentFileInitialization],
    overwrite: bool,
    snapshot: EnvironmentInitializationSnapshot,
    source: &history::Source,
) -> Result<Vec<EnvironmentFileInitializationResult>, String> {
    initialize_environments_from_files_inner(
        project_dir,
        initializations,
        overwrite,
        Some(snapshot),
        None,
        source,
    )
    .map_err(|err| match err.error {
        ValidatedWriteError::Storage(message)
        | ValidatedWriteError::SourceChanged(message)
        | ValidatedWriteError::PayloadChanged(message) => message,
        ValidatedWriteError::Validation(preview) => {
            format!(
                "write validation failed for {}: {:?}",
                err.environment, preview.blocking
            )
        }
    })
}

/// Initialize dotenv sources atomically, validating every changed environment's
/// final values against `check` inside the vault write lock so either all
/// environments are written or none.
pub fn initialize_environments_from_files_with_snapshot_and_schema(
    project_dir: &Path,
    initializations: &[EnvironmentFileInitialization],
    overwrite: bool,
    snapshot: EnvironmentInitializationSnapshot,
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<Vec<EnvironmentFileInitializationResult>, EnvironmentInitWriteError> {
    initialize_environments_from_files_inner(
        project_dir,
        initializations,
        overwrite,
        Some(snapshot),
        Some(check),
        source,
    )
}

fn initialize_environments_from_files_inner(
    project_dir: &Path,
    initializations: &[EnvironmentFileInitialization],
    overwrite: bool,
    snapshot: Option<EnvironmentInitializationSnapshot>,
    check: Option<&SchemaWriteCheck<'_>>,
    source: &history::Source,
) -> Result<Vec<EnvironmentFileInitializationResult>, EnvironmentInitWriteError> {
    let storage_err = |message: String| EnvironmentInitWriteError {
        environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
        error: ValidatedWriteError::Storage(message),
    };
    if initializations.is_empty() {
        return Ok(Vec::new());
    }

    if let Some(initialization) = initializations
        .iter()
        .find(|value| !selected_environment::is_valid_environment_name(&value.environment))
    {
        return Err(storage_err(format!(
            "environment name {:?} is invalid",
            initialization.environment
        )));
    }

    let mut pending_snapshot = snapshot;
    for attempt in 0..2 {
        let prepared = prepare_environment_file_initializations(
            initializations,
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
        )
        .map_err(storage_err)?;
        let needs_vault_access = prepared.iter().any(|source| {
            source.secrets.is_some()
                || (!source.file_present && source.initialization.create_if_missing)
        });
        if !needs_vault_access {
            if let Some(check) = check
                && let Some(expected) = check.expected_payload_digest
            {
                let current_digest = with_project_vault_transaction(|directory| {
                    match vault_id::read_vault_id(project_dir).as_deref() {
                        Some(vault_id) => vault_payload_digest_unlocked(directory, vault_id),
                        None => Ok(None),
                    }
                })
                .map_err(storage_err)?;
                if expected != current_digest {
                    return Err(EnvironmentInitWriteError {
                        environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                        error: ValidatedWriteError::PayloadChanged(
                            "stored vault values changed before saving; retry the command"
                                .to_owned(),
                        ),
                    });
                }
            }
            return Ok(prepared
                .into_iter()
                .map(|source| EnvironmentFileInitializationResult {
                    file_present: source.file_present,
                    file_variable_count: source.file_variable_count,
                    imported_count: (source.file_present
                        && source.initialization.import_if_present)
                        .then_some(0),
                    created_empty: false,
                    characters: Vec::new(),
                    fallback_dropped_keys: Vec::new(),
                })
                .collect());
        }

        let project_name = vault_id::read_project_name(project_dir);
        let project_path = project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.to_path_buf())
            .display()
            .to_string();

        let snapshot_for_attempt = pending_snapshot.take();
        let mut validation_error: Option<EnvironmentInitWriteError> = None;
        let outcome = with_project_vault_transaction(|directory| {
            let current_vault_id = vault_id::read_vault_id(project_dir);
            if let Some(vault_id) = current_vault_id.as_deref() {
                links::require(directory, project_dir, vault_id)?;
            }
            let mut state = match snapshot_for_attempt {
                Some(snapshot) if snapshot.vault_id == current_vault_id => {
                    let gen_before = storage_transaction::vault_lock_release_generation();
                    let mut current_digest = match current_vault_id.as_deref() {
                        Some(vault_id) => vault_payload_digest_unlocked(directory, vault_id)?,
                        None => None,
                    };
                    let pin = storage_transaction::enter_vault_lock_pin();
                    if let Some(vault_id) = current_vault_id.as_deref()
                        && storage_transaction::vault_lock_release_generation() != gen_before
                    {
                        #[cfg(target_os = "macos")]
                        if !force_file_vault_backend() {
                            keychain::recover_project_transaction_unlocked()?;
                        }
                        current_digest = vault_payload_digest_unlocked(directory, vault_id)?;
                    }
                    (current_digest == snapshot.payload_digest).then_some(
                        EnvironmentInitializationVault {
                            vault_id: current_vault_id,
                            project_name: project_name.clone(),
                            project_path: project_path.clone(),
                            environments: snapshot.environments,
                            payload_digest: current_digest,
                            changed: false,
                            _lock_pin: Some(pin),
                        },
                    )
                }
                _ => None,
            };
            let mut before_environments: Option<EnvironmentMap> =
                check.and_then(|_| state.as_ref().map(|vault| vault.environments.clone()));
            let mut written_edits: std::collections::BTreeMap<
                String,
                std::collections::BTreeMap<String, String>,
            > = std::collections::BTreeMap::new();
            let mut results = Vec::with_capacity(initializations.len());
            let mut result_environments: Vec<String> = Vec::with_capacity(initializations.len());
            for source in prepared {
                let initialization = source.initialization;
                result_environments.push(initialization.environment.clone());
                if !source.file_present {
                    if initialization.create_if_missing {
                        let vault = load_environment_initialization_vault(
                            &mut state,
                            project_dir,
                            directory,
                        )?;
                        if check.is_some() && before_environments.is_none() {
                            before_environments = Some(vault.environments.clone());
                        }
                        if !vault.environments.contains_key(&initialization.environment) {
                            vault
                                .environments
                                .insert(initialization.environment.clone(), HashMap::new());
                            vault.changed = true;
                        }
                    }
                    results.push(EnvironmentFileInitializationResult {
                        file_present: false,
                        file_variable_count: 0,
                        imported_count: None,
                        created_empty: initialization.create_if_missing,
                        characters: Vec::new(),
                        fallback_dropped_keys: Vec::new(),
                    });
                    continue;
                }

                let (imported_count, characters) = match source.secrets {
                    Some(secrets) => {
                        let vault = load_environment_initialization_vault(
                            &mut state,
                            project_dir,
                            directory,
                        )?;
                        if check.is_some() && before_environments.is_none() {
                            before_environments = Some(vault.environments.clone());
                        }
                        let target = vault
                            .environments
                            .entry(initialization.environment.clone())
                            .or_default();
                        if check.is_some() {
                            let env_edits = written_edits
                                .entry(initialization.environment.clone())
                                .or_default();
                            for (key, value) in secrets.iter() {
                                if overwrite || !target.contains_key(key) {
                                    env_edits.insert(key.clone(), value.clone());
                                }
                            }
                        }
                        let imported = merge_imported_secrets(target, secrets, overwrite);
                        if imported.count > 0 {
                            vault.changed = true;
                        }
                        (Some(imported.count), imported.characters)
                    }
                    None if initialization.import_if_present => (Some(0), Vec::new()),
                    None => (None, Vec::new()),
                };
                results.push(EnvironmentFileInitializationResult {
                    file_present: true,
                    file_variable_count: source.file_variable_count,
                    imported_count,
                    created_empty: false,
                    characters,
                    fallback_dropped_keys: Vec::new(),
                });
            }

            if let Some(check) = check
                && let Some(expected) = check.expected_payload_digest
            {
                let current_digest = match state.as_ref() {
                    Some(vault) => vault.payload_digest,
                    None => match vault_id::read_vault_id(project_dir).as_deref() {
                        Some(vault_id) => vault_payload_digest_unlocked(directory, vault_id)?,
                        None => None,
                    },
                };
                if expected != current_digest {
                    validation_error = Some(EnvironmentInitWriteError {
                        environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                        error: ValidatedWriteError::PayloadChanged(
                            "stored vault values changed before saving; retry the command"
                                .to_owned(),
                        ),
                    });
                    return Ok(NewVaultAttempt::ValidationFailed);
                }
            }

            if let Some(vault) = state.filter(|vault| vault.changed) {
                let mut dropped_by_env: std::collections::BTreeMap<String, Vec<String>> =
                    std::collections::BTreeMap::new();
                if let Some(check) = check {
                    if let Some(verify) = check.verify_snapshot
                        && let Err(detail) = verify()
                    {
                        validation_error = Some(EnvironmentInitWriteError {
                            environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                            error: ValidatedWriteError::SourceChanged(detail),
                        });
                        return Ok(NewVaultAttempt::ValidationFailed);
                    }
                    if !written_edits.is_empty() {
                        let brokered = match vault.vault_id.as_deref() {
                            Some(id) => {
                                #[cfg(target_os = "macos")]
                                {
                                    if force_file_vault_backend() {
                                        fallback::companion::read_brokered_for_write_unlocked(
                                            directory, id,
                                        )?
                                    } else {
                                        broker::with_operation_scope(
                                            id,
                                            broker::EnvironmentScope::AllProjectEnvironments,
                                            || keychain::read_brokered_for_write_unlocked(id),
                                        )?
                                    }
                                }
                                #[cfg(not(target_os = "macos"))]
                                {
                                    fallback::companion::read_brokered_for_write_unlocked(
                                        directory, id,
                                    )?
                                }
                            }
                            None => EffectiveBrokered::None,
                        };
                        let empty_envs = EnvironmentMap::new();
                        let before = before_environments.as_ref().unwrap_or(&empty_envs);
                        let per_env_check = SchemaWriteCheck {
                            schema: check.schema,
                            verify_snapshot: None,
                            expected_payload_digest: check.expected_payload_digest,
                        };
                        if let Some(default_pairs) = written_edits.get(lpm_env::DEFAULT_ENVIRONMENT)
                            && !default_pairs.is_empty()
                        {
                            let edits: Vec<(&str, lpm_env::WriteEdit<'_>)> = default_pairs
                                .iter()
                                .map(|(k, v)| (k.as_str(), lpm_env::WriteEdit::Set(v.as_str())))
                                .collect();
                            match validate_edits_against_state(
                                &per_env_check,
                                lpm_env::DEFAULT_ENVIRONMENT,
                                before,
                                vault.payload_digest,
                                &brokered,
                                &edits,
                            ) {
                                Ok(outcome) => {
                                    if !outcome.fallback_dropped_keys.is_empty() {
                                        dropped_by_env.insert(
                                            lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                                            outcome.fallback_dropped_keys,
                                        );
                                    }
                                }
                                Err(error) => {
                                    validation_error = Some(EnvironmentInitWriteError {
                                        environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                                        error,
                                    });
                                    return Ok(NewVaultAttempt::ValidationFailed);
                                }
                            }
                        }
                        let mut before_with_final_default = before.clone();
                        if let Some(final_default) =
                            vault.environments.get(lpm_env::DEFAULT_ENVIRONMENT)
                        {
                            before_with_final_default.insert(
                                lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                                final_default.clone(),
                            );
                        }
                        let pre_existing_default = before.get(lpm_env::DEFAULT_ENVIRONMENT);
                        let pre_existing_default_brokered =
                            brokered_keys_for_env(&brokered, lpm_env::DEFAULT_ENVIRONMENT)
                                .unwrap_or_default();
                        for (env_name, pairs) in &written_edits {
                            if env_name == lpm_env::DEFAULT_ENVIRONMENT || pairs.is_empty() {
                                continue;
                            }
                            let edits: Vec<(&str, lpm_env::WriteEdit<'_>)> = pairs
                                .iter()
                                .map(|(k, v)| (k.as_str(), lpm_env::WriteEdit::Set(v.as_str())))
                                .collect();
                            match validate_edits_against_state(
                                &per_env_check,
                                env_name,
                                &before_with_final_default,
                                vault.payload_digest,
                                &brokered,
                                &edits,
                            ) {
                                Ok(outcome) => {
                                    let real_dropped: Vec<String> = outcome
                                        .fallback_dropped_keys
                                        .into_iter()
                                        .filter(|key| {
                                            pre_existing_default
                                                .is_some_and(|map| map.contains_key(key))
                                                || pre_existing_default_brokered.contains(key)
                                        })
                                        .collect();
                                    if !real_dropped.is_empty() {
                                        dropped_by_env.insert(env_name.clone(), real_dropped);
                                    }
                                }
                                Err(error) => {
                                    validation_error = Some(EnvironmentInitWriteError {
                                        environment: env_name.clone(),
                                        error,
                                    });
                                    return Ok(NewVaultAttempt::ValidationFailed);
                                }
                            }
                        }
                    }
                }
                let vault_id = match vault.vault_id {
                    Some(vault_id) => vault_id,
                    None => match vault_id::create_vault_id_if(
                        project_dir,
                        check.and_then(|c| c.verify_snapshot),
                    ) {
                        Ok(Some(vault_id)) => vault_id,
                        Ok(None) => return Ok(NewVaultAttempt::RaceCreated),
                        Err(error) => {
                            validation_error = Some(EnvironmentInitWriteError {
                                environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                                error,
                            });
                            return Ok(NewVaultAttempt::ValidationFailed);
                        }
                    },
                };
                links::require_for_write(directory, project_dir, &vault_id)?;
                let recording = history::scope::begin(&vault_id, source);
                write_all_environments_unlocked(
                    directory,
                    &vault_id,
                    &vault.project_name,
                    &vault.project_path,
                    &vault.environments,
                    &recording,
                )?;
                for (result, env_name) in results.iter_mut().zip(result_environments.iter()) {
                    if result.imported_count.is_some_and(|count| count > 0)
                        && let Some(dropped) = dropped_by_env.remove(env_name)
                    {
                        result.fallback_dropped_keys = dropped;
                    }
                }
            }

            Ok(NewVaultAttempt::Committed(results))
        })
        .map_err(storage_err)?;

        match outcome {
            NewVaultAttempt::Committed(results) => return Ok(results),
            NewVaultAttempt::ValidationFailed => {
                return Err(validation_error.expect("init aborted with validation error"));
            }
            NewVaultAttempt::RaceCreated if attempt == 0 => continue,
            NewVaultAttempt::RaceCreated => {
                return Err(storage_err(
                    "vault configuration changed concurrently during initialization; retry the command"
                        .to_owned(),
                ));
            }
        }
    }

    unreachable!("init retry loop returns within two attempts")
}

/// Copy values between two environments in one vault transaction.
///
/// The result is `None` when the source environment is absent or empty.
pub fn copy_environment(
    project_dir: &Path,
    source: &str,
    target: &str,
    overwrite: bool,
    history_source: &history::Source,
) -> Result<Option<EnvironmentCopyResult>, String> {
    let empty = std::collections::HashSet::new();
    copy_environment_with_schema_secrets(
        project_dir,
        source,
        target,
        overwrite,
        &empty,
        history_source,
    )
}

/// Copy values between two environments in one vault transaction while
/// enforcing secret-protection rules: refuses copying any hidden key in
/// `source` (including `schema_secret_keys` and cross-environment tainted
/// keys) over a key that is public in `target`, and refuses writing over a
/// converted (brokered) key in `target`.
pub fn copy_environment_with_schema_secrets(
    project_dir: &Path,
    source: &str,
    target: &str,
    overwrite: bool,
    schema_secret_keys: &std::collections::HashSet<String>,
    history_source: &history::Source,
) -> Result<Option<EnvironmentCopyResult>, String> {
    copy_environment_inner(
        project_dir,
        source,
        target,
        overwrite,
        schema_secret_keys,
        None,
        history_source,
    )
    .map_err(|err| match err {
        ValidatedWriteError::Storage(message)
        | ValidatedWriteError::SourceChanged(message)
        | ValidatedWriteError::PayloadChanged(message) => message,
        ValidatedWriteError::Validation(preview) => {
            format!(
                "write validation failed for {target}: {:?}",
                preview.blocking
            )
        }
    })
}

/// Like [`copy_environment_with_schema_secrets`], also validating the final
/// destination environment values against `check` inside the vault write lock
/// so an invalid merge writes nothing.
pub fn copy_environment_with_schema(
    project_dir: &Path,
    source: &str,
    target: &str,
    overwrite: bool,
    schema_secret_keys: &std::collections::HashSet<String>,
    check: &SchemaWriteCheck<'_>,
    history_source: &history::Source,
) -> Result<Option<EnvironmentCopyResult>, ValidatedWriteError> {
    copy_environment_inner(
        project_dir,
        source,
        target,
        overwrite,
        schema_secret_keys,
        Some(check),
        history_source,
    )
}

fn copy_environment_inner(
    project_dir: &Path,
    source: &str,
    target: &str,
    overwrite: bool,
    schema_secret_keys: &std::collections::HashSet<String>,
    check: Option<&SchemaWriteCheck<'_>>,
    history_source: &history::Source,
) -> Result<Option<EnvironmentCopyResult>, ValidatedWriteError> {
    if source == target {
        return Err(ValidatedWriteError::Storage(
            "source and target environments are the same".to_owned(),
        ));
    }
    let Some(vault_id) = linked_vault_id(project_dir).map_err(ValidatedWriteError::Storage)? else {
        return Ok(None);
    };
    validate_explicit_vault_id(&vault_id).map_err(ValidatedWriteError::Storage)?;
    let project_name = vault_id::read_project_name(project_dir);
    let project_path = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
        .display()
        .to_string();

    let mut validation_error: Option<ValidatedWriteError> = None;
    let outcome = with_project_vault_transaction(|directory| {
        broker::with_operation_scope(
            &vault_id,
            broker::EnvironmentScope::AllProjectEnvironments,
            || {
                let recording = history::scope::begin(&vault_id, history_source);
                let gen_before = storage_transaction::vault_lock_release_generation();
                let mut read =
                    read_all_environments_excluding_overrides_unlocked(directory, &vault_id)?;
                let _pin = storage_transaction::enter_vault_lock_pin();
                if storage_transaction::vault_lock_release_generation() != gen_before {
                    #[cfg(target_os = "macos")]
                    if !force_file_vault_backend() {
                        keychain::recover_project_transaction_unlocked()?;
                    }
                    history::scope::reset_before(&vault_id);
                    read =
                        read_all_environments_excluding_overrides_unlocked(directory, &vault_id)?;
                }
                if read.values_projected {
                    return Err(broker::format_env_broker_error(&broker::BrokerError::new(
                        broker::BrokerErrorCode::ScopeDenied,
                        "refusing to copy environments from a projected partial environment view; approve all environment classes in LPM Vault",
                    )));
                }
                let payload_digest = if check.is_some_and(|c| c.expected_payload_digest.is_some()) {
                    vault_payload_digest_unlocked(directory, &vault_id)?
                } else {
                    None
                };
                let protection = read.protection;
                let brokered = read.brokered;
                let used_file_fallback = read.used_file_fallback;
                let cross_class_tainted_keys = read.cross_class_tainted_keys;
                let mut environments = read.values.unwrap_or_default();
                if environments.get(source).is_none_or(HashMap::is_empty) {
                    return Ok(Some(None));
                }

                if protection.is_protected() {
                    // Collect keys that will actually be copied over a target key that
                    // is public in `target`. Under `FailClosed`, `is_key_public` is
                    // always false so this loop never builds a PatternSet or reads
                    // overrides.
                    let existing_target = environments.get(target);
                    let source_map = &environments[source];
                    let mut sorted_keys: Vec<&str> =
                        source_map.keys().map(String::as_str).collect();
                    sorted_keys.sort_unstable();
                    let cross_class_tainted_index: std::collections::HashSet<(&str, &str)> =
                        if cross_class_tainted_keys.is_empty() {
                            std::collections::HashSet::new()
                        } else {
                            cross_class_tainted_keys
                                .iter()
                                .map(|(env, k)| (env.as_str(), k.as_str()))
                                .collect()
                        };
                    let mut public_candidates: Vec<&str> = Vec::new();
                    for key in sorted_keys {
                        let will_copy =
                            overwrite || existing_target.is_none_or(|map| !map.contains_key(key));
                        if !will_copy || !protection.is_key_public(target, key) {
                            continue;
                        }
                        let statically_hidden = schema_secret_keys.contains(key)
                            || !protection.is_key_public(source, key)
                            || cross_class_tainted_index.contains(&(source, key));
                        if statically_hidden {
                            return Err(format_copy_over_public_refusal(key, source, target));
                        }
                        public_candidates.push(key);
                    }

                    if !public_candidates.is_empty() {
                        // At least one copied key is statically public in both `source`
                        // and `target`; load overrides only (reusing `environments` and
                        // `protection` already read above) and run multi-pass
                        // fixed-point taint across all environments and overrides.
                        let (overrides, overrides_identity, _) =
                            read_all_overrides_for_effective_store_unlocked(
                                directory,
                                &vault_id,
                                used_file_fallback,
                            )?;
                        if broker::take_current_scope_overrides_projection() {
                            return Err(broker::format_env_broker_error(
                                &broker::BrokerError::new(
                                    broker::BrokerErrorCode::ScopeDenied,
                                    "refusing to copy over public keys with a projected partial personal-overrides view; approve all environment classes in LPM Vault",
                                ),
                            ));
                        }
                        overrides::report_protected_overrides_access_unlocked(
                            directory,
                            &vault_id,
                            overrides_identity,
                        )?;
                        let mut hidden_inputs: Vec<lpm_common::secret_mask::SecretInput> =
                            Vec::new();
                        let mut public_entries: Vec<(&str, &str)> = Vec::new();
                        for (env_name, vals) in &environments {
                            for (key, value) in vals {
                                let forced = schema_secret_keys.contains(key);
                                if forced || !protection.is_key_public(env_name, key) {
                                    hidden_inputs.push(if forced {
                                        lpm_common::secret_mask::SecretInput::forced_value(
                                            key,
                                            value.as_str(),
                                        )
                                    } else {
                                        lpm_common::secret_mask::SecretInput::value(
                                            key,
                                            value.as_str(),
                                        )
                                    });
                                } else {
                                    public_entries.push((key.as_str(), value.as_str()));
                                }
                            }
                        }
                        for (env_name, ovs) in &overrides {
                            for (key, value) in &ovs.set {
                                let forced = schema_secret_keys.contains(key);
                                if forced || !protection.is_key_public(env_name, key) {
                                    hidden_inputs.push(if forced {
                                        lpm_common::secret_mask::SecretInput::forced_value(
                                            key,
                                            value.as_str(),
                                        )
                                    } else {
                                        lpm_common::secret_mask::SecretInput::value(
                                            key,
                                            value.as_str(),
                                        )
                                    });
                                } else {
                                    public_entries.push((key.as_str(), value.as_str()));
                                }
                            }
                        }
                        if !hidden_inputs.is_empty() {
                            let mut tainted = vec![false; public_entries.len()];
                            let mut taint_ps =
                                lpm_common::secret_mask::PatternSet::build(&hidden_inputs);
                            loop {
                                let mut added = false;
                                for (index, (key, value)) in public_entries.iter().enumerate() {
                                    if !tainted[index] && taint_ps.contains_secret(value.as_bytes())
                                    {
                                        tainted[index] = true;
                                        hidden_inputs.push(
                                            lpm_common::secret_mask::SecretInput::value(
                                                *key, *value,
                                            ),
                                        );
                                        added = true;
                                    }
                                }
                                if !added {
                                    break;
                                }
                                taint_ps =
                                    lpm_common::secret_mask::PatternSet::build(&hidden_inputs);
                            }
                            for key in public_candidates {
                                let value = &source_map[key];
                                if taint_ps.contains_secret(value.as_bytes()) {
                                    return Err(format_copy_over_public_refusal(
                                        key, source, target,
                                    ));
                                }
                            }
                        }
                    }
                }

                let source_pairs: Vec<(String, String)> = environments[source]
                    .iter()
                    .filter(|(key, _)| {
                        overwrite
                            || environments
                                .get(target)
                                .is_none_or(|map| !map.contains_key(*key))
                    })
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let skipped = environments[source].len() - source_pairs.len();
                let copied = source_pairs.len();
                let mut fallback_dropped_keys = Vec::new();
                if copied > 0 {
                    if let Some(check) = check {
                        let mut edits: Vec<(&str, lpm_env::WriteEdit<'_>)> = source_pairs
                            .iter()
                            .map(|(k, v)| (k.as_str(), lpm_env::WriteEdit::Set(v.as_str())))
                            .collect();
                        edits.sort_unstable_by(|a, b| a.0.cmp(b.0));
                        match validate_edits_against_state(
                            check,
                            target,
                            &environments,
                            payload_digest,
                            &brokered,
                            &edits,
                        ) {
                            Ok(outcome) => {
                                fallback_dropped_keys = outcome.fallback_dropped_keys;
                            }
                            Err(error) => {
                                validation_error = Some(error);
                                return Ok(None);
                            }
                        }
                    }
                    let target_secrets = environments.entry(target.to_owned()).or_default();
                    for (key, value) in source_pairs {
                        target_secrets.insert(key, value);
                    }
                    write_all_environments_unlocked(
                        directory,
                        &vault_id,
                        &project_name,
                        &project_path,
                        &environments,
                        &recording,
                    )?;
                } else if let Some(check) = check {
                    if let Some(expected) = check.expected_payload_digest
                        && expected != payload_digest
                    {
                        validation_error = Some(ValidatedWriteError::PayloadChanged(
                            "stored vault values changed before saving; retry the command"
                                .to_owned(),
                        ));
                        return Ok(None);
                    }
                    if let Some(verify) = check.verify_snapshot
                        && let Err(detail) = verify()
                    {
                        validation_error = Some(ValidatedWriteError::SourceChanged(detail));
                        return Ok(None);
                    }
                }
                Ok(Some(Some(EnvironmentCopyResult {
                    copied,
                    skipped,
                    fallback_dropped_keys,
                })))
            },
        )
    })
    .map_err(ValidatedWriteError::Storage)?;

    match outcome {
        Some(result) => Ok(result),
        None => Err(validation_error.expect("copy aborted with validation error")),
    }
}

pub fn replace_all_environments(
    project_dir: &Path,
    environments: &HashMap<String, HashMap<String, String>>,
    source: &history::Source,
) -> Result<(), String> {
    reject_invalid_keys(
        environments
            .values()
            .flat_map(|m| m.keys().map(String::as_str)),
    )?;

    let vault_id = linked_vault_id_for_write(project_dir)?;
    let project_name = vault_id::read_project_name(project_dir);
    let project_path = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
        .display()
        .to_string();

    write_all_environments(
        &vault_id,
        &project_name,
        &project_path,
        environments,
        source,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteSyncTarget {
    Personal,
    Organization { slug: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteEnvironmentCommit {
    Committed(EnvironmentMap),
    Conflict(EnvironmentMap),
}

struct OrganizationEnvironmentUndo {
    environment: String,
    existed: bool,
    secrets: Vec<(String, Option<String>)>,
}

struct OrganizationMergeUndo {
    environments: Vec<OrganizationEnvironmentUndo>,
}

impl OrganizationMergeUndo {
    fn restore(self, merged: &mut EnvironmentMap) {
        for environment in self.environments {
            if !environment.existed {
                merged.remove(&environment.environment);
                continue;
            }
            let secrets = merged
                .get_mut(&environment.environment)
                .expect("an existing environment remains present until rollback");
            for (key, previous) in environment.secrets {
                if let Some(value) = previous {
                    secrets.insert(key, value);
                } else {
                    secrets.remove(&key);
                }
            }
        }
    }
}

fn merge_organization_environments(
    latest: EnvironmentMap,
    baseline: &EnvironmentMap,
    remote: EnvironmentMap,
) -> Result<(EnvironmentMap, OrganizationMergeUndo), EnvironmentMap> {
    for (environment, remote_secrets) in &remote {
        for (key, remote_value) in remote_secrets {
            let baseline_value = baseline.get(environment).and_then(|map| map.get(key));
            let latest_value = latest.get(environment).and_then(|map| map.get(key));
            if latest_value != baseline_value && latest_value != Some(remote_value) {
                return Err(latest);
            }
        }
    }

    let mut merged = latest;
    let mut undo = Vec::with_capacity(remote.len());
    for (environment, remote_secrets) in remote {
        let existed = merged.contains_key(&environment);
        let target = merged.entry(environment.clone()).or_default();
        let mut secrets = Vec::with_capacity(remote_secrets.len());
        for (key, value) in remote_secrets {
            let previous = target.insert(key.clone(), value);
            secrets.push((key, previous));
        }
        undo.push(OrganizationEnvironmentUndo {
            environment,
            existed,
            secrets,
        });
    }
    Ok((merged, OrganizationMergeUndo { environments: undo }))
}

/// Commit a cloud pull against the snapshot captured before the request.
///
/// `expected_vault_id` must be the ID used to fetch `remote`; the commit is
/// rejected if `lpm.json` names a different vault by the time the locks are
/// acquired.
///
/// Personal pulls preserve their explicit replacement semantics and reject
/// any intervening local mutation. Organization pulls merge remote keys into
/// the latest local snapshot, but reject a key changed locally to a different
/// value while the request was in flight. Vault contents and sync-version
/// metadata are written under the shared Vault/CLI transaction lock; a
/// metadata failure restores the prior vault snapshot.
pub fn commit_remote_environments(
    project_dir: &Path,
    expected_vault_id: &str,
    baseline: &EnvironmentMap,
    remote: EnvironmentMap,
    target: &RemoteSyncTarget,
    version: i32,
) -> Result<RemoteEnvironmentCommit, String> {
    commit_remote_environments_inner(
        project_dir,
        expected_vault_id,
        baseline,
        remote,
        target,
        version,
        None,
    )
}

pub fn commit_remote_environments_for_principal(
    project_dir: &Path,
    expected_vault_id: &str,
    baseline: &EnvironmentMap,
    remote: EnvironmentMap,
    target: &RemoteSyncTarget,
    version: i32,
    principal: vault_id::SyncPrincipal<'_>,
) -> Result<RemoteEnvironmentCommit, String> {
    commit_remote_environments_inner(
        project_dir,
        expected_vault_id,
        baseline,
        remote,
        target,
        version,
        Some(principal),
    )
}

fn commit_remote_environments_inner(
    project_dir: &Path,
    expected_vault_id: &str,
    baseline: &EnvironmentMap,
    remote: EnvironmentMap,
    target: &RemoteSyncTarget,
    version: i32,
    principal: Option<vault_id::SyncPrincipal<'_>>,
) -> Result<RemoteEnvironmentCommit, String> {
    reject_invalid_keys(
        remote
            .values()
            .flat_map(|map| map.keys().map(String::as_str)),
    )?;
    let project_name = vault_id::read_project_name(project_dir);
    let project_path = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
        .display()
        .to_string();

    let source = history::Source::with_detail(
        history::Action::Pull,
        history::SourceDetail {
            remote: Some(match target {
                RemoteSyncTarget::Personal => history::RemoteSource::Personal,
                RemoteSyncTarget::Organization { slug } => history::RemoteSource::Org(slug.clone()),
            }),
            remote_version: u64::try_from(version).ok(),
            ..history::SourceDetail::default()
        },
    );
    with_project_vault_transaction(|directory| {
        links::require_for_write(directory, project_dir, expected_vault_id)?;
        let recording = history::scope::begin(expected_vault_id, &source);
        let ((latest_envs, _), _pin) =
            read_all_environments_for_write_unlocked(directory, expected_vault_id)?;
        let mut latest = Some(latest_envs.unwrap_or_default());
        let (mut resolved, mut organization_undo) = match target {
            RemoteSyncTarget::Personal => {
                if latest.as_ref() != Some(baseline) {
                    return Ok(RemoteEnvironmentCommit::Conflict(
                        latest.take().expect("latest vault snapshot"),
                    ));
                }
                (remote, None)
            }
            RemoteSyncTarget::Organization { .. } => {
                match merge_organization_environments(
                    latest.take().expect("latest vault snapshot"),
                    baseline,
                    remote,
                ) {
                    Ok((merged, undo)) => (merged, Some(undo)),
                    Err(latest) => return Ok(RemoteEnvironmentCommit::Conflict(latest)),
                }
            }
        };

        let mut vault_written = false;
        let sync_target = match target {
            RemoteSyncTarget::Personal => vault_id::SyncVersionTarget::Personal,
            RemoteSyncTarget::Organization { slug } => {
                vault_id::SyncVersionTarget::Organization(slug)
            }
        };
        let commit = || {
            write_all_environments_unlocked(
                directory,
                expected_vault_id,
                &project_name,
                &project_path,
                &resolved,
                &recording,
            )?;
            vault_written = true;
            Ok(())
        };
        let metadata_result = match principal {
            Some(principal) => vault_id::commit_sync_version_for_principal_if_vault_matches(
                project_dir,
                expected_vault_id,
                sync_target,
                version,
                principal,
                commit,
            ),
            None => vault_id::commit_sync_version_if_vault_matches(
                project_dir,
                expected_vault_id,
                sync_target,
                version,
                commit,
            ),
        };
        if let Err(metadata_error) = metadata_result {
            if !vault_written {
                return Err(metadata_error);
            }
            let rollback_environments = if let Some(undo) = organization_undo.take() {
                undo.restore(&mut resolved);
                &resolved
            } else {
                latest.as_ref().expect("personal rollback snapshot")
            };
            return match write_all_environments_unlocked(
                directory,
                expected_vault_id,
                &project_name,
                &project_path,
                rollback_environments,
                &recording,
            ) {
                Ok(()) => Err(metadata_error),
                Err(rollback_error) => Err(format!(
                    "{metadata_error}; vault rollback also failed: {rollback_error}"
                )),
            };
        }
        Ok(RemoteEnvironmentCommit::Committed(resolved))
    })
}

struct StoredEnvironmentsRead {
    values: Option<EnvironmentMap>,
    protection: EffectiveProtection,
    brokered: EffectiveBrokered,
    used_file_fallback: bool,
    values_projected: bool,
    cross_class_tainted_keys: std::collections::BTreeSet<(String, String)>,
}

fn read_all_overrides_for_effective_store_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    used_file_fallback: bool,
) -> Result<overrides::AllOverrides, String> {
    read_all_overrides_for_effective_store_scoped_unlocked(
        directory,
        vault_id,
        used_file_fallback,
        broker::EnvironmentScope::AllProjectEnvironments,
    )
}

fn read_all_overrides_for_effective_store_scoped_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    used_file_fallback: bool,
    scope: broker::EnvironmentScope,
) -> Result<overrides::AllOverrides, String> {
    if used_file_fallback || force_file_vault_backend() {
        return fallback::companion::read_all_overrides_unlocked(directory, vault_id);
    }
    overrides::read_all_scoped_unlocked(directory, vault_id, scope)
}

fn read_all_environments_excluding_overrides_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<StoredEnvironmentsRead, String> {
    read_all_environments_excluding_overrides_scoped_unlocked(
        directory,
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
    )
}

fn read_all_environments_excluding_overrides_scoped_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    scope: broker::EnvironmentScope,
) -> Result<StoredEnvironmentsRead, String> {
    broker::with_operation_scope(vault_id, scope.clone(), || {
        if force_file_vault_backend() {
            let (values, protection, brokered) =
                fallback::read_all_environments_excluding_overrides_unlocked(directory, vault_id)?;
            broker::notify_project_in_use(vault_id, scope, protection.is_protected());
            return Ok(StoredEnvironmentsRead {
                values,
                protection,
                brokered,
                used_file_fallback: true,
                values_projected: false,
                cross_class_tainted_keys: std::collections::BTreeSet::new(),
            });
        }
        #[cfg(target_os = "macos")]
        {
            let (envs, keychain_protection, keychain_brokered) =
                keychain::try_read_all_environments_excluding_overrides_unlocked(vault_id)?;
            let (values_projected, cross_class_tainted_keys) =
                broker::take_current_scope_values_projection();
            if envs.is_some()
                || keychain_protection.is_protected()
                || keychain_brokered.is_present()
            {
                broker::notify_project_in_use(vault_id, scope, keychain_protection.is_protected());
                return Ok(StoredEnvironmentsRead {
                    values: envs,
                    protection: keychain_protection,
                    brokered: keychain_brokered,
                    used_file_fallback: false,
                    values_projected,
                    cross_class_tainted_keys,
                });
            }
            let (file_envs, file_protection, file_brokered) =
                fallback::read_all_environments_excluding_overrides_unlocked(directory, vault_id)?;
            let protection = if keychain_protection.is_protected() {
                keychain_protection
            } else {
                file_protection
            };
            let brokered = if keychain_brokered.is_present() {
                keychain_brokered
            } else {
                file_brokered
            };
            broker::notify_project_in_use(vault_id, scope, protection.is_protected());
            Ok(StoredEnvironmentsRead {
                values: file_envs,
                protection,
                brokered,
                used_file_fallback: true,
                values_projected: false,
                cross_class_tainted_keys: std::collections::BTreeSet::new(),
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let (values, protection, brokered) =
                fallback::read_all_environments_excluding_overrides_unlocked(directory, vault_id)?;
            broker::notify_project_in_use(vault_id, scope, protection.is_protected());
            Ok(StoredEnvironmentsRead {
                values,
                protection,
                brokered,
                used_file_fallback: true,
                values_projected: false,
                cross_class_tainted_keys: std::collections::BTreeSet::new(),
            })
        }
    })
}

fn read_all_environments_readonly_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<Option<EnvironmentMap>, String> {
    #[cfg(test)]
    ENVIRONMENT_FULL_DECODE_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                return fallback::read_all_environments_with_digest_unlocked(directory, vault_id)
                    .map(|(envs, _)| envs);
            }
            #[cfg(target_os = "macos")]
            {
                let (envs, _) = keychain::try_read_all_environments_with_digest_unlocked(vault_id)?;
                let (projected, _) = broker::take_current_scope_values_projection();
                if projected {
                    return Err(broker::format_env_broker_error(&broker::BrokerError::new(
                        broker::BrokerErrorCode::ScopeDenied,
                        "refusing to return an incomplete environment map from a partial approval window; approve all environment classes in LPM Vault",
                    )));
                }
                Ok(envs)
            }
            #[cfg(not(target_os = "macos"))]
            {
                fallback::read_all_environments_with_digest_unlocked(directory, vault_id)
                    .map(|(envs, _)| envs)
            }
        },
    )
}

type EnvironmentsWithDigest = (Option<EnvironmentMap>, Option<[u8; 32]>);

fn read_all_environments_for_write_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<
    (
        EnvironmentsWithDigest,
        storage_transaction::VaultLockPinGuard,
    ),
    String,
> {
    #[cfg(test)]
    ENVIRONMENT_FULL_DECODE_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                let read =
                    fallback::read_all_environments_with_digest_unlocked(directory, vault_id)?;
                let pin = storage_transaction::enter_vault_lock_pin();
                return Ok((read, pin));
            }
            #[cfg(target_os = "macos")]
            {
                let gen_before = storage_transaction::vault_lock_release_generation();
                let mut read = keychain::try_read_all_environments_with_digest_unlocked(vault_id)?;
                // Pin `.vault-keychain.lock` through commit; if it was
                // temporarily released while waiting for approval during this
                // read, re-read once so callers merge from fresh base state.
                let pin = storage_transaction::enter_vault_lock_pin();
                if storage_transaction::vault_lock_release_generation() != gen_before {
                    keychain::recover_project_transaction_unlocked()?;
                    history::scope::reset_before(vault_id);
                    read = keychain::try_read_all_environments_with_digest_unlocked(vault_id)?;
                }
                let (projected, _) = broker::take_current_scope_values_projection();
                if projected {
                    return Err(broker::format_env_broker_error(&broker::BrokerError::new(
                        broker::BrokerErrorCode::ScopeDenied,
                        "refusing to read-modify-write from a projected partial environment view; approve all environment classes in LPM Vault",
                    )));
                }
                Ok((read, pin))
            }
            #[cfg(not(target_os = "macos"))]
            {
                let read =
                    fallback::read_all_environments_with_digest_unlocked(directory, vault_id)?;
                let pin = storage_transaction::enter_vault_lock_pin();
                Ok((read, pin))
            }
        },
    )
}

fn vault_payload_digest_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<Option<[u8; 32]>, String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                return fallback::vault_payload_digest_unlocked(directory, vault_id);
            }
            #[cfg(target_os = "macos")]
            {
                let digest = keychain::vault_payload_digest_unlocked(vault_id)?;
                let (projected, _) = broker::take_current_scope_values_projection();
                if projected {
                    return Err(broker::format_env_broker_error(&broker::BrokerError::new(
                        broker::BrokerErrorCode::ScopeDenied,
                        "refusing to compare write snapshot against a projected partial environment view; approve all environment classes in LPM Vault",
                    )));
                }
                if digest.is_none()
                    && matches!(
                        project_protection_marker_state_for_vault_id(vault_id),
                        ProjectMarkerProtection::Unprotected
                    )
                {
                    return fallback::vault_payload_digest_unlocked(directory, vault_id);
                }
                Ok(digest)
            }
            #[cfg(not(target_os = "macos"))]
            {
                fallback::vault_payload_digest_unlocked(directory, vault_id)
            }
        },
    )
}

fn write_all_environments_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: &EnvironmentMap,
    recording: &history::scope::Recording,
) -> Result<(), String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                fallback::write_all_environments_unlocked(
                    directory,
                    vault_id,
                    environments,
                    recording,
                )
            } else {
                #[cfg(target_os = "macos")]
                {
                    keychain::write_all_environments_unlocked(
                        vault_id,
                        project_name,
                        project_path,
                        environments,
                        recording,
                    )
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (project_name, project_path);
                    fallback::write_all_environments_unlocked(
                        directory,
                        vault_id,
                        environments,
                        recording,
                    )
                }
            }
        },
    )
}

/// Write `environments`, carrying the environments the write renames,
/// `(from, to)`, and removes, all at once as it makes them, over to the
/// project's personal overrides: planned before anything is written, so a
/// refusal leaves both as they were, and committed in the values write's own
/// journal transaction in either store.
#[expect(
    clippy::too_many_arguments,
    reason = "a values write's arguments and the environment changes it carries"
)]
fn write_all_environments_following_unlocked(
    directory: &storage_transaction::VaultStorageDirectory,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: &EnvironmentMap,
    recording: &history::scope::Recording,
    renamed: Vec<(String, String)>,
    removed: Vec<String>,
) -> Result<(), String> {
    if renamed.is_empty() && removed.is_empty() {
        return write_all_environments_unlocked(
            directory,
            vault_id,
            project_name,
            project_path,
            environments,
            recording,
        );
    }
    // The overrides of an environment it renames or removes move or go.
    override_marker::report_access(override_marker::Access::Change { vault_id })?;
    let edits = [companion::overrides::change::Edit::EnvironmentsChanged { renamed, removed }];
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                fallback::companion::write_values_following_unlocked(
                    directory,
                    vault_id,
                    environments,
                    recording,
                    &edits,
                )
            } else {
                #[cfg(target_os = "macos")]
                {
                    keychain::write_all_environments_following_unlocked(
                        vault_id,
                        project_name,
                        project_path,
                        environments,
                        recording,
                        &edits,
                    )
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (project_name, project_path);
                    fallback::companion::write_values_following_unlocked(
                        directory,
                        vault_id,
                        environments,
                        recording,
                        &edits,
                    )
                }
            }
        },
    )
}

/// Delete one or more secrets from the vault.
pub fn delete(
    project_dir: &Path,
    keys: &[&str],
    source: &history::Source,
) -> Result<Vec<String>, String> {
    delete_env(project_dir, "default", keys, source)
}

/// Get a single secret from a specific environment.
pub fn try_get_env(project_dir: &Path, env: &str, key: &str) -> Result<Option<String>, String> {
    let secrets = try_get_all_env(project_dir, env)?;
    Ok(secrets.get(key).cloned())
}

/// Delete secrets from a specific environment, returning the keys it held.
///
/// Keys the environment doesn't hold, and an environment that doesn't exist,
/// change nothing: the vault is not rewritten and no environment is created.
pub fn delete_env(
    project_dir: &Path,
    env: &str,
    keys: &[&str],
    source: &history::Source,
) -> Result<Vec<String>, String> {
    let vault_id = match linked_vault_id(project_dir)? {
        Some(id) => id,
        None => return Err("no vault configured for this project".to_string()),
    };

    let project_name = vault_id::read_project_name(project_dir);
    let project_path = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
        .display()
        .to_string();

    delete_secrets_env_keys(&vault_id, &project_name, &project_path, env, keys, source)
}

/// A .env file or pipe to import, opened once, so whether reading it can
/// wait is known before it's read and stays true through the read.
pub struct EnvFileSource {
    source: lpm_common::secret_read::SecretSource,
    path: PathBuf,
}

impl EnvFileSource {
    /// Whether reading it can wait on whatever writes to it: a pipe.
    pub fn can_wait(&self) -> bool {
        self.source.can_wait()
    }

    fn read(self) -> Result<zeroize::Zeroizing<String>, String> {
        let Self { source, path } = self;
        source
            .read()
            .map_err(|error| import_read_error(&path, error))
    }
}

/// The .env file or pipe at `env_path`, without waiting for a pipe's
/// writer; a device or a directory is refused.
pub fn open_env_file_to_import(env_path: &Path) -> Result<EnvFileSource, String> {
    let limit = usize::try_from(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES).unwrap_or(usize::MAX);
    lpm_common::secret_read::open_secret_source(env_path, limit)
        .map(|source| EnvFileSource {
            source,
            path: env_path.to_path_buf(),
        })
        .map_err(|error| import_read_error(env_path, error))
}

fn import_read_error(env_path: &Path, error: lpm_common::secret_read::SecretReadError) -> String {
    let path = env_path.display();
    match error {
        lpm_common::secret_read::SecretReadError::TooLarge => format!(
            "{path} is larger than {} MiB, the most a .env file to import can be",
            lpm_common::CONFIG_FILE_SIZE_CAP_BYTES / (1024 * 1024)
        ),
        other => format!("failed to read {path}: {other}"),
    }
}

/// Import secrets from a .env file into the vault, as they're written there.
pub fn import_env_file(
    project_dir: &Path,
    env: Option<&str>,
    file: EnvFileSource,
    overwrite: bool,
    source: &history::Source,
) -> Result<EnvFileImport, String> {
    let content = file.read()?;
    import_env_content(project_dir, env, &content, overwrite, source)
}

/// [`import_env_file`] into `env`, or `default` when it's `None`, of the
/// project `checked` was for: refused when `project_dir` names another one
/// once the file is read, which can wait on a pipe's writer.
pub fn import_env_file_checked(
    project_dir: &Path,
    checked: &CheckedValues,
    env: Option<&str>,
    file: EnvFileSource,
    overwrite: bool,
    source: &history::Source,
) -> Result<EnvFileImport, String> {
    let content = file.read()?;
    import_env_content_checked(project_dir, checked, env, &content, overwrite, source)
}

/// Import secrets from .env `content` read elsewhere, such as from standard
/// input, into `env`, or `default` when it's `None`, parsed exactly as a .env
/// file is.
pub fn import_env_content(
    project_dir: &Path,
    env: Option<&str>,
    content: &str,
    overwrite: bool,
    source: &history::Source,
) -> Result<EnvFileImport, String> {
    let (parsed, skipped_lines) = parse_env_content_with_diagnostics(content);
    let parsed = wiping::ParsedValues::from(parsed);
    if parsed.is_empty() {
        return Ok(EnvFileImport {
            skipped_lines,
            ..EnvFileImport::default()
        });
    }
    let vault_id = linked_vault_id_for_write(project_dir)?;
    let mut imported = import_parsed(project_dir, &vault_id, env, parsed, overwrite, source)?;
    imported.skipped_lines = skipped_lines;
    Ok(imported)
}

/// [`import_env_content`] into the project `checked` was for, refused when
/// `project_dir` names another one since.
pub fn import_env_content_checked(
    project_dir: &Path,
    checked: &CheckedValues,
    env: Option<&str>,
    content: &str,
    overwrite: bool,
    source: &history::Source,
) -> Result<EnvFileImport, String> {
    let (parsed, skipped_lines) = parse_env_content_with_diagnostics(content);
    let parsed = wiping::ParsedValues::from(parsed);
    if parsed.is_empty() {
        return Ok(EnvFileImport {
            skipped_lines,
            ..EnvFileImport::default()
        });
    }
    let vault_id = checked.vault_id(project_dir, "the values to import were read")?;
    let mut imported = import_parsed(project_dir, &vault_id, env, parsed, overwrite, source)?;
    imported.skipped_lines = skipped_lines;
    Ok(imported)
}

/// [`import_env_file`] validated against `check` inside the write lock.
pub fn import_env_file_with_schema(
    project_dir: &Path,
    env: Option<&str>,
    file: EnvFileSource,
    overwrite: bool,
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<EnvFileImport, ValidatedWriteError> {
    let content = file.read().map_err(ValidatedWriteError::Storage)?;
    import_env_content_with_schema(project_dir, env, &content, overwrite, check, source)
}

/// [`import_env_file_checked`] validated against `check` inside the write lock.
pub fn import_env_file_checked_with_schema(
    project_dir: &Path,
    checked: &CheckedValues,
    env: Option<&str>,
    file: EnvFileSource,
    overwrite: bool,
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<EnvFileImport, ValidatedWriteError> {
    let content = file.read().map_err(ValidatedWriteError::Storage)?;
    import_env_content_checked_with_schema(
        project_dir,
        checked,
        env,
        &content,
        overwrite,
        check,
        source,
    )
}

/// [`import_env_content`] validated against `check` inside the write lock.
pub fn import_env_content_with_schema(
    project_dir: &Path,
    env: Option<&str>,
    content: &str,
    overwrite: bool,
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<EnvFileImport, ValidatedWriteError> {
    let (parsed, skipped_lines) = parse_env_content_with_diagnostics(content);
    let parsed = wiping::ParsedValues::from(parsed);
    if parsed.is_empty() {
        return Ok(EnvFileImport {
            skipped_lines,
            ..EnvFileImport::default()
        });
    }
    let mut imported =
        import_parsed_validated(project_dir, None, env, parsed, overwrite, check, source)?;
    imported.skipped_lines = skipped_lines;
    Ok(imported)
}

/// [`import_env_content_checked`] validated against `check` inside the write lock.
pub fn import_env_content_checked_with_schema(
    project_dir: &Path,
    checked: &CheckedValues,
    env: Option<&str>,
    content: &str,
    overwrite: bool,
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<EnvFileImport, ValidatedWriteError> {
    let (parsed, skipped_lines) = parse_env_content_with_diagnostics(content);
    let parsed = wiping::ParsedValues::from(parsed);
    if parsed.is_empty() {
        return Ok(EnvFileImport {
            skipped_lines,
            ..EnvFileImport::default()
        });
    }
    let mut imported = import_parsed_validated(
        project_dir,
        Some(checked),
        env,
        parsed,
        overwrite,
        check,
        source,
    )?;
    imported.skipped_lines = skipped_lines;
    Ok(imported)
}

fn import_parsed_validated(
    project_dir: &Path,
    checked: Option<&CheckedValues>,
    env: Option<&str>,
    parsed: wiping::ParsedValues,
    overwrite: bool,
    check: &SchemaWriteCheck<'_>,
    source: &history::Source,
) -> Result<EnvFileImport, ValidatedWriteError> {
    if let Some(bad) = parsed.keys().filter(|key| !is_valid_vault_key(key)).min() {
        let shown = lpm_env::describe_invalid_env_var_name(bad);
        return Err(ValidatedWriteError::Storage(format!(
            "env keys must match [A-Za-z_][A-Za-z0-9_]* (rejected: \"{shown}\")"
        )));
    }
    let env_label = env.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT);
    let mut existing_vault_id = match checked {
        Some(checked) => match &checked.vault_id {
            Some(expected) => {
                if vault_id::read_vault_id(project_dir).as_deref() != Some(expected.as_str()) {
                    return Err(ValidatedWriteError::Storage(
                        "this directory's env project changed while the values to import were read; nothing was stored".to_owned(),
                    ));
                }
                Some(expected.clone())
            }
            None => None,
        },
        None => vault_id::checked_vault_id(project_dir).map_err(ValidatedWriteError::Storage)?,
    };

    let project_name = vault_id::read_project_name(project_dir);
    let project_path = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
        .display()
        .to_string();

    let mut parsed = Some(parsed);
    if existing_vault_id.is_none() {
        let mut inner_err: Option<ValidatedWriteError> = None;
        let outer = with_project_vault_transaction(|directory| {
            if let Some(checked) = checked
                && checked.vault_id.is_none()
                && vault_id::read_vault_id(project_dir).is_some()
            {
                return Err(
                    "this directory's env project changed while the values to import were read; nothing was stored"
                        .to_owned(),
                );
            }
            let outcome = {
                let parsed_ref = parsed.as_ref().expect("parsed values present");
                let mut edits: Vec<(&str, lpm_env::WriteEdit<'_>)> = parsed_ref
                    .iter()
                    .map(|(key, value)| (key.as_str(), lpm_env::WriteEdit::Set(value.as_str())))
                    .collect();
                edits.sort_unstable_by(|a, b| a.0.cmp(b.0));
                let empty = EnvironmentMap::new();
                match validate_edits_against_state(
                    check,
                    env_label,
                    &empty,
                    None,
                    &EffectiveBrokered::None,
                    &edits,
                ) {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        inner_err = Some(error);
                        return Ok(NewVaultAttempt::ValidationFailed);
                    }
                }
            };
            #[cfg(test)]
            tests::before_vault_id_is_created();
            let vault_id = match vault_id::create_vault_id_if(project_dir, check.verify_snapshot) {
                Ok(Some(vault_id)) => vault_id,
                Ok(None) => {
                    if checked.is_some() {
                        return Err(
                            "this directory's env project changed while the values to import were read; nothing was stored"
                                .to_owned(),
                        );
                    }
                    return Ok(NewVaultAttempt::RaceCreated);
                }
                Err(error) => {
                    inner_err = Some(error);
                    return Ok(NewVaultAttempt::ValidationFailed);
                }
            };
            let folder = links::require_for_write(directory, project_dir, &vault_id)?;
            let mut environments = ZeroizingEnvironments(EnvironmentMap::new());
            let target = environments.0.entry(env_label.to_owned()).or_default();
            let mut imported =
                merge_imported_secrets(target, parsed.take().expect("parsed values"), overwrite);
            imported.fallback_dropped_keys = outcome.fallback_dropped_keys;
            if imported.count > 0 {
                let recording = history::scope::begin(&vault_id, source);
                write_all_environments_unlocked(
                    directory,
                    &vault_id,
                    &project_name,
                    &project_path,
                    &environments.0,
                    &recording,
                )?;
            }
            remember_listed(&vault_id, folder);
            Ok(NewVaultAttempt::Committed(imported))
        });
        match outer {
            Ok(NewVaultAttempt::Committed(imported)) => return Ok(imported),
            Ok(NewVaultAttempt::ValidationFailed) => {
                return Err(inner_err.expect("inner validation error"));
            }
            Ok(NewVaultAttempt::RaceCreated) => {
                existing_vault_id = Some(
                    vault_id::checked_vault_id(project_dir)
                        .map_err(ValidatedWriteError::Storage)?
                        .ok_or_else(|| {
                            ValidatedWriteError::Storage(
                                "this directory's env project changed while importing; retry the command"
                                    .to_owned(),
                            )
                        })?,
                );
            }
            Err(error) => return Err(ValidatedWriteError::Storage(error)),
        }
    }

    let parsed = parsed.expect("parsed values present");
    let vault_id = existing_vault_id.expect("existing vault id resolved");
    try_mutate_secrets_env_with_brokered(
        project_dir,
        &vault_id,
        &project_name,
        &project_path,
        env_label,
        move |before_envs, payload_digest, brokered, next_env| {
            let outcome = {
                let mut edits: Vec<(&str, lpm_env::WriteEdit<'_>)> = parsed
                    .iter()
                    .filter(|(key, _)| overwrite || !next_env.contains_key(*key))
                    .map(|(key, value)| (key.as_str(), lpm_env::WriteEdit::Set(value.as_str())))
                    .collect();
                edits.sort_unstable_by(|a, b| a.0.cmp(b.0));
                if edits.is_empty() {
                    if let Some(verify) = check.verify_snapshot {
                        verify().map_err(ValidatedWriteError::SourceChanged)?;
                    }
                    return Ok((EnvFileImport::default(), false));
                }
                validate_edits_against_state(
                    check,
                    env_label,
                    before_envs,
                    payload_digest,
                    brokered,
                    &edits,
                )?
            };
            let mut imported = merge_imported_secrets(next_env, parsed, overwrite);
            imported.fallback_dropped_keys = outcome.fallback_dropped_keys;
            let changed = imported.count > 0;
            Ok((imported, changed))
        },
        source,
        ValidatedWriteError::Storage,
    )
}

fn import_parsed(
    project_dir: &Path,
    vault_id: &str,
    env: Option<&str>,
    parsed: wiping::ParsedValues,
    overwrite: bool,
    source: &history::Source,
) -> Result<EnvFileImport, String> {
    let project_name = vault_id::read_project_name(project_dir);
    let project_path = project_dir
        .canonicalize()
        .unwrap_or_else(|_| project_dir.to_path_buf())
        .display()
        .to_string();

    mutate_secrets_env(
        vault_id,
        &project_name,
        &project_path,
        env.unwrap_or(lpm_env::DEFAULT_ENVIRONMENT),
        move |secrets| merge_imported_secrets(secrets, parsed, overwrite),
        source,
    )
}

/// Serialize a secret map into sorted dotenv lines, failing closed with an
/// error naming the offending key if any value cannot be quoted losslessly in
/// dotenv syntax.
pub fn try_format_env_file_content(secrets: &HashMap<String, String>) -> Result<String, String> {
    use lpm_env::DotenvQuotes;

    let mut entries: Vec<(&str, &str, DotenvQuotes)> = Vec::with_capacity(secrets.len());
    for (key, value) in secrets {
        let quotes = DotenvQuotes::try_of(value).ok_or_else(|| {
            format!(
                "cannot losslessly export environment variable `{key}` in dotenv syntax ({})",
                DotenvQuotes::unquotable_dotenv_reason(value),
            )
        })?;
        entries.push((key.as_str(), value.as_str(), quotes));
    }
    entries.sort_unstable_by(|left, right| left.0.cmp(right.0));

    // Reserved at once, so no block the text outgrows keeps a copy of a value.
    let capacity = entries.iter().fold(0usize, |size, (key, value, quotes)| {
        let escapes = match quotes {
            DotenvQuotes::Double => value
                .chars()
                .filter(|character| matches!(character, '"' | '\n' | '\r'))
                .count(),
            DotenvQuotes::None | DotenvQuotes::Single | DotenvQuotes::Backtick => 0,
        };
        size.saturating_add(key.len())
            .saturating_add(value.len())
            .saturating_add(escapes)
            .saturating_add(if *quotes == DotenvQuotes::None { 2 } else { 4 })
    });
    let mut output = String::with_capacity(capacity);
    for (key, value, quotes) in entries {
        output.push_str(key);
        output.push('=');
        match quotes {
            DotenvQuotes::None => output.push_str(value),
            DotenvQuotes::Single => {
                output.push('\'');
                output.push_str(value);
                output.push('\'');
            }
            DotenvQuotes::Backtick => {
                output.push('`');
                output.push_str(value);
                output.push('`');
            }
            DotenvQuotes::Double => {
                output.push('"');
                for character in value.chars() {
                    match character {
                        '"' => output.push_str("\\\""),
                        '\n' => output.push_str("\\n"),
                        '\r' => output.push_str("\\r"),
                        other => output.push(other),
                    }
                }
                output.push('"');
            }
        }
        output.push('\n');
    }
    Ok(output)
}

/// Serialize a secret map into sorted dotenv lines, applying the
/// same quoting rules both export paths share.
pub fn format_env_file_content(secrets: &HashMap<String, String>) -> String {
    try_format_env_file_content(secrets).unwrap_or_else(|error| {
        tracing::warn!("{error}");
        let mut entries: Vec<(&str, &str)> = secrets
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        entries.sort_unstable_by(|left, right| left.0.cmp(right.0));
        let mut output = String::new();
        for (key, value) in entries {
            output.push_str(key);
            output.push_str("=\"");
            for character in value.chars() {
                match character {
                    '"' => output.push_str("\\\""),
                    '\n' => output.push_str("\\n"),
                    '\r' => output.push_str("\\r"),
                    other => output.push(other),
                }
            }
            output.push_str("\"\n");
        }
        output
    })
}

/// The default environment's secrets as dotenv lines and their count, or
/// `None` when it holds none. The caller writes them through
/// `lpm_common::project_secret`, which keeps the file out of git.
pub fn export_env_content(project_dir: &Path) -> Result<Option<(String, usize)>, String> {
    let secrets = try_get_all(project_dir)?;
    if secrets.is_empty() {
        return Ok(None);
    }
    let content = try_format_env_file_content(&secrets)?;
    Ok(Some((content, secrets.len())))
}

/// [`export_env_content`] for the environment `env`.
pub fn export_env_content_from_env(
    project_dir: &Path,
    env: &str,
) -> Result<Option<(String, usize)>, String> {
    let secrets = try_get_all_env(project_dir, env)?;
    if secrets.is_empty() {
        return Ok(None);
    }
    let content = try_format_env_file_content(&secrets)?;
    Ok(Some((content, secrets.len())))
}

// ─── Platform dispatch ─────────────────────────────────────────────

fn read_secrets_env(vault_id: &str, env: &str) -> Result<Option<HashMap<String, String>>, String> {
    broker::with_operation_scope(vault_id, broker::EnvironmentScope::single(env), || {
        if force_file_vault_backend() {
            return fallback::read_vault_file_env(vault_id, env);
        }

        #[cfg(target_os = "macos")]
        {
            let read = keychain::try_read_vault_env_for_dispatch(vault_id, env, false)?;
            if read.present_in_keychain {
                return Ok(read.secrets);
            }
        }

        // Fallback now supports environments
        fallback::read_vault_file_env(vault_id, env)
    })
}

fn read_secrets_env_with_default_fallback(
    vault_id: &str,
    env: &str,
) -> Result<Option<HashMap<String, String>>, String> {
    #[cfg(test)]
    ENVIRONMENT_TARGETED_DECODE_COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

    broker::with_operation_scope(vault_id, broker::EnvironmentScope::single(env), || {
        if force_file_vault_backend() {
            return fallback::read_vault_file_env_with_default_fallback(vault_id, env);
        }

        #[cfg(target_os = "macos")]
        {
            let read = keychain::try_read_vault_env_for_dispatch(vault_id, env, true)?;
            if read.present_in_keychain {
                return Ok(read.secrets);
            }
        }

        fallback::read_vault_file_env_with_default_fallback(vault_id, env)
    })
}

#[allow(clippy::too_many_arguments)]
fn try_mutate_secrets_env_with_brokered<T, E>(
    project_dir: &Path,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    env: &str,
    operation: impl FnOnce(
        &EnvironmentMap,
        Option<[u8; 32]>,
        &EffectiveBrokered,
        &mut HashMap<String, String>,
    ) -> Result<(T, bool), E>,
    source: &history::Source,
    map_storage_err: impl Fn(String) -> E,
) -> Result<T, E> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                fallback::try_mutate_vault_file_env_with_brokered(
                    project_dir,
                    vault_id,
                    env,
                    operation,
                    source,
                    map_storage_err,
                )
            } else {
                #[cfg(target_os = "macos")]
                {
                    keychain::try_mutate_vault_env_with_brokered(
                        project_dir,
                        vault_id,
                        project_name,
                        project_path,
                        env,
                        operation,
                        source,
                        map_storage_err,
                    )
                }

                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (project_name, project_path);
                    fallback::try_mutate_vault_file_env_with_brokered(
                        project_dir,
                        vault_id,
                        env,
                        operation,
                        source,
                        map_storage_err,
                    )
                }
            }
        },
    )
}

fn mutate_secrets_env<T>(
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    env: &str,
    operation: impl FnOnce(&mut HashMap<String, String>) -> T,
    source: &history::Source,
) -> Result<T, String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                fallback::mutate_vault_file_env(vault_id, env, operation, source)
            } else {
                #[cfg(target_os = "macos")]
                {
                    keychain::mutate_vault_env(
                        vault_id,
                        project_name,
                        project_path,
                        env,
                        operation,
                        source,
                    )
                }

                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (project_name, project_path);
                    fallback::mutate_vault_file_env(vault_id, env, operation, source)
                }
            }
        },
    )
}

fn delete_secrets_env_keys(
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    env: &str,
    keys: &[&str],
    source: &history::Source,
) -> Result<Vec<String>, String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                fallback::delete_vault_file_env_keys(vault_id, env, keys, source)
            } else {
                #[cfg(target_os = "macos")]
                {
                    keychain::delete_vault_env_keys(
                        vault_id,
                        project_name,
                        project_path,
                        env,
                        keys,
                        source,
                    )
                }

                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (project_name, project_path);
                    fallback::delete_vault_file_env_keys(vault_id, env, keys, source)
                }
            }
        },
    )
}

fn write_all_environments(
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: &HashMap<String, HashMap<String, String>>,
    source: &history::Source,
) -> Result<(), String> {
    broker::with_operation_scope(
        vault_id,
        broker::EnvironmentScope::AllProjectEnvironments,
        || {
            if force_file_vault_backend() {
                fallback::write_all_environments(vault_id, environments, source)
            } else {
                #[cfg(target_os = "macos")]
                {
                    keychain::write_all_environments(
                        vault_id,
                        project_name,
                        project_path,
                        environments,
                        source,
                    )
                }

                #[cfg(not(target_os = "macos"))]
                {
                    let _ = (project_name, project_path);
                    fallback::write_all_environments(vault_id, environments, source)
                }
            }
        },
    )
}

// ─── Helpers ───────────────────────────────────────────────────────

/// Parse a .env file content into key-value pairs.
///
/// Public so callers like `vars init` can count variables before importing.
pub fn parse_env_content(content: &str) -> HashMap<String, String> {
    parse_env_content_with_diagnostics(content).0
}

pub fn parse_env_content_with_diagnostics(
    content: &str,
) -> (HashMap<String, String>, Vec<SkippedEnvLine>) {
    use zeroize::Zeroize as _;
    let (entries, skipped) = parse_env_entries_with_diagnostics(content);
    let mut parsed = HashMap::with_capacity(entries.len());
    for (key, value) in entries {
        if let Some(mut replaced) = parsed.insert(key, value) {
            replaced.zeroize();
        }
    }
    (parsed, skipped)
}

/// The entries of a .env file in file order, a later one for the same key
/// after an earlier one. `lpm run` reads files with this parser too, so a
/// file runs with the values it imports with.
pub fn parse_env_entries(content: &str) -> Vec<(String, String)> {
    parse_env_entries_with_diagnostics(content).0
}

/// Like [`parse_env_entries`], also returning 1-based line numbers and
/// value-free reasons for non-empty, non-comment lines that could not be parsed.
pub fn parse_env_entries_with_diagnostics(
    content: &str,
) -> (Vec<(String, String)>, Vec<SkippedEnvLine>) {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut lines = content.lines();
    let mut line_no = 0usize;

    while let Some(raw_line) = lines.next() {
        line_no += 1;
        let line = raw_line.trim_start_matches(is_dotenv_blank);

        // Skip empty lines and comments
        if is_dotenv_blank_line(line) || line.starts_with('#') {
            continue;
        }

        // Strip optional `export ` prefix
        let line = line.strip_prefix("export ").unwrap_or(line);

        if let Some((key, value)) = line.split_once('=') {
            let key = trim_dotenv_blanks(key).to_string();
            let start_line = line_no;
            let mut consumed = 0usize;
            let mut value = parse_env_value(value, &mut lines, &mut consumed);
            line_no += consumed;

            if key.is_empty() {
                zeroize::Zeroize::zeroize(&mut value);
                skipped.push(SkippedEnvLine {
                    line: start_line,
                    reason: "empty key before '='",
                });
            } else {
                entries.push((key, value));
            }
        } else {
            let reason = if line.contains(':') {
                "uses ':' instead of '=' (expected KEY=value)"
            } else {
                "missing '=' separator (expected KEY=value)"
            };
            skipped.push(SkippedEnvLine {
                line: line_no,
                reason,
            });
        }
    }

    (entries, skipped)
}

/// Reads the value after a key's `=`, quotes and comment included. A quote
/// that nothing closes is part of the value, which then ends with its line, so
/// it can't take the lines after it with it.
fn parse_env_value<'content>(
    written: &'content str,
    lines: &mut std::str::Lines<'content>,
    consumed_lines: &mut usize,
) -> String {
    let value = written.trim_start_matches(is_dotenv_blank);
    let quoted = if let Some(rest) = value.strip_prefix('"') {
        parse_double_quoted_env_value(rest, lines, consumed_lines)
    } else {
        ['\'', '`'].into_iter().find_map(|quote| {
            parse_literal_quoted_env_value(value.strip_prefix(quote)?, quote, lines, consumed_lines)
        })
    };
    quoted.unwrap_or_else(|| trim_dotenv_blanks(without_dotenv_comment(written)).to_string())
}

/// `written` up to its comment. One starts at a `#` after a blank: a `#`
/// anywhere else belongs to the value, as in a color, a URL or a password.
fn without_dotenv_comment(written: &str) -> &str {
    let mut after_blank = false;
    for (index, character) in written.char_indices() {
        if character == '#' && after_blank {
            return &written[..index];
        }
        after_blank = is_dotenv_blank(character);
    }
    written
}

/// Whether `character` is a blank of dotenv syntax, which separates a key and
/// an unquoted value from what's around them: a space or a tab. Every other
/// character, even one that looks blank such as a no-break space, belongs to
/// the value, where the warnings about characters that are hard to see find
/// it. LPM Vault's parser keeps the same rule.
pub fn is_dotenv_blank(character: char) -> bool {
    matches!(character, ' ' | '\t')
}

/// `text` without the spaces and tabs at either end. Only an unquoted value
/// loses those at its end: in a quoted one they're part of the value, even
/// before a line break inside it.
pub fn trim_dotenv_blanks(text: &str) -> &str {
    text.trim_matches(is_dotenv_blank)
}

/// Whether a line holds only spaces and tabs, or nothing.
pub fn is_dotenv_blank_line(line: &str) -> bool {
    line.chars().all(is_dotenv_blank)
}

/// Writes each parsed value unless its key is there and `overwrite` is off,
/// noting what each written value holds that's hard to see. A value it
/// skips or replaces is wiped.
fn merge_imported_secrets(
    secrets: &mut HashMap<String, String>,
    mut parsed: wiping::ParsedValues,
    overwrite: bool,
) -> EnvFileImport {
    use std::collections::hash_map::Entry;
    use zeroize::Zeroize as _;
    let mut import = EnvFileImport::default();
    for (key, mut value) in parsed.drain() {
        let key = match secrets.entry(key) {
            Entry::Occupied(mut entry) if overwrite => {
                let found = lpm_env::check_value_characters(&value);
                entry.insert(value).zeroize();
                found.map(|found| (entry.key().clone(), found))
            }
            Entry::Vacant(entry) => {
                let found = lpm_env::check_value_characters(&value);
                let key = found.map(|found| (entry.key().clone(), found));
                entry.insert(value);
                key
            }
            Entry::Occupied(_) => {
                value.zeroize();
                continue;
            }
        };
        import.count += 1;
        import.characters.extend(key);
    }
    import
        .characters
        .sort_unstable_by(|left, right| left.0.cmp(&right.0));
    import
}

/// Decode a dotenv value after its opening double quote, consuming continuation lines.
/// Escaped quotes and backslashes remain part of the value; the first unescaped quote closes it.
/// `None`, with `lines` left where it was, when none does.
fn parse_double_quoted_env_value<'content>(
    value: &'content str,
    lines: &mut std::str::Lines<'content>,
    consumed_lines: &mut usize,
) -> Option<String> {
    let fragments = if let Some(close) = single_line_trailing_escaped_close(value, lines) {
        smallvec::smallvec![&value[..close]]
    } else {
        quoted_fragments(value, lines, consumed_lines, |fragment| {
            find_closing_quote(fragment, '"')
        })
        .or_else(|| {
            quoted_fragments(value, lines, consumed_lines, |fragment| {
                find_closing_quote(fragment, '"')
                    .or_else(|| find_trailing_escaped_closing_quote(fragment, '"'))
            })
        })?
    };
    // Decoding never lengthens a line, so the value never outgrows its block.
    let mut decoded = String::with_capacity(spanned_length(&fragments));
    for (index, fragment) in fragments.iter().enumerate() {
        if index > 0 {
            decoded.push('\n');
        }
        let mut pending_escape = false;
        append_unescaped_double_quoted(&mut decoded, fragment, &mut pending_escape);
        if pending_escape {
            decoded.push('\\');
        }
    }
    Some(decoded)
}

/// Recognize a single-line trailing `\"` closing delimiter at end-of-line
/// only in the two structural cases where Pass 1 would otherwise mis-consume a
/// quote from an inline comment (`DIR="C:\tools\" # "comment"`) or from the
/// opening quote of a subsequent multiline assignment (`NEXT="\nline2"`),
/// without truncating genuine multiline values that happen to end line 1 with `\"`.
fn single_line_trailing_escaped_close(value: &str, lines: &std::str::Lines<'_>) -> Option<usize> {
    let escaped_close = find_trailing_escaped_closing_quote(value, '"')?;

    // Case A: Line 1 has an unescaped quote.
    if let Some(close) = find_closing_quote(value, '"') {
        // If that unescaped quote closes line 1 cleanly (e.g. `KEY="foo \" # bar"`),
        // let Pass 1 handle it normally.
        if ends_a_dotenv_line(&value[close + 1..]) {
            return None;
        }
        // Only treat `escaped_close` as closing line 1 ahead of a `# "comment"`
        // quote when it precedes `close` and line 1 up through `escaped_close`
        // has an odd number of escaped quotes (distinguishing `C:\tools\" # "c"`
        // from paired quotes like `echo \"hi\" # "greet"`).
        if escaped_close < close && count_escaped_quotes(&value[..=escaped_close], '"') % 2 == 1 {
            return Some(escaped_close);
        }
        return None;
    }

    // Case B: Line 1 has no unescaped quote. Scan ahead to the first line
    // containing an unescaped quote; close on line 1 only if:
    //  1. Every intervening line before it is blank, a `#` comment, or a valid
    //     dotenv `KEY=...` assignment (so free-form multiline body lines like
    //     `echo next` never trigger single-line truncation).
    //  2. That first quote ends its line AND everything before it is `[export ]KEY=`
    //     (the opening quote of a new multiline assignment like `NEXT="`, not a
    //     closing quote of this multiline value like `MODE=example"` or `export B=\"2\""`).
    //  3. A subsequent line actually closes that supposed `NEXT="` opening quote
    //     (so `K="a\"\nB="\nAFTER=ok` stays one multiline value).
    let mut ahead = lines.clone();
    while let Some(next_line) = ahead.next() {
        if let Some(quote_idx) = find_closing_quote(next_line, '"') {
            if ends_a_dotenv_line(&next_line[quote_idx + 1..])
                && is_assignment_opening_prefix(&next_line[..quote_idx])
                && has_closing_line_after(&ahead)
            {
                return Some(escaped_close);
            }
            return None;
        }
        let trimmed = next_line.trim_start_matches(is_dotenv_blank);
        if !is_dotenv_blank_line(trimmed)
            && !trimmed.starts_with('#')
            && !line_starts_dotenv_assignment(trimmed)
        {
            return None;
        }
    }

    None
}

fn line_starts_dotenv_assignment(trimmed: &str) -> bool {
    let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let Some((key, _)) = trimmed.split_once('=') else {
        return false;
    };
    lpm_env::is_valid_env_var_name(trim_dotenv_blanks(key))
}

fn has_closing_line_after(ahead: &std::str::Lines<'_>) -> bool {
    for line in ahead.clone() {
        if let Some(close) =
            find_closing_quote(line, '"').or_else(|| find_trailing_escaped_closing_quote(line, '"'))
        {
            return ends_a_dotenv_line(&line[close + 1..]);
        }
    }
    false
}

fn count_escaped_quotes(value: &str, quote: char) -> usize {
    let mut count = 0usize;
    let mut preceding_backslashes = 0usize;
    for ch in value.chars() {
        if ch == '\\' {
            preceding_backslashes += 1;
            continue;
        }
        if ch == quote && preceding_backslashes % 2 == 1 {
            count += 1;
        }
        preceding_backslashes = 0;
    }
    count
}

fn is_assignment_opening_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim_start_matches(is_dotenv_blank);
    let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let Some((key, after_eq)) = trimmed.split_once('=') else {
        return false;
    };
    after_eq.trim_matches(is_dotenv_blank).is_empty()
        && lpm_env::is_valid_env_var_name(trim_dotenv_blanks(key))
}

/// The lines a quoted value spans, from the text after its opening quote:
/// each line `closes` finds no closing quote in, then the one it does, up to
/// that quote. A quote after the first line closes the value only when blanks
/// or a comment follow it; any other belongs to a later value, whose lines a
/// quote left open must not take. `lines` moves past the lines the value
/// takes, or stays where it is when nothing closes it. Finding them first lets
/// the value be given its whole block at once, so no block it outgrows keeps a
/// copy of it.
fn quoted_fragments<'content>(
    first: &'content str,
    lines: &mut std::str::Lines<'content>,
    consumed_lines: &mut usize,
    closes: impl Fn(&str) -> Option<usize>,
) -> Option<smallvec::SmallVec<[&'content str; 1]>> {
    let mut ahead = lines.clone();
    let mut fragments = smallvec::SmallVec::new();
    let mut fragment = first;
    loop {
        if let Some(close) = closes(fragment) {
            if !fragments.is_empty() && !ends_a_dotenv_line(&fragment[close + 1..]) {
                return None;
            }
            fragments.push(&fragment[..close]);
            *consumed_lines = fragments.len().saturating_sub(1);
            *lines = ahead;
            return Some(fragments);
        }
        fragments.push(fragment);
        fragment = ahead.next()?;
    }
}

/// Whether only blanks or a comment are in `rest`, what follows a value's
/// closing quote on its line.
fn ends_a_dotenv_line(rest: &str) -> bool {
    let rest = rest.trim_start_matches(is_dotenv_blank);
    rest.is_empty() || rest.starts_with('#')
}

/// The length of `fragments` joined by line breaks.
fn spanned_length(fragments: &[&str]) -> usize {
    fragments
        .iter()
        .map(|fragment| fragment.len())
        .sum::<usize>()
        + fragments.len().saturating_sub(1)
}

fn append_unescaped_double_quoted(output: &mut String, value: &str, pending_escape: &mut bool) {
    for ch in value.chars() {
        if !*pending_escape {
            if ch == '\\' {
                *pending_escape = true;
            } else {
                output.push(ch);
            }
            continue;
        }

        match ch {
            'n' => {
                output.push('\n');
                *pending_escape = false;
            }
            'r' => {
                output.push('\r');
                *pending_escape = false;
            }
            '"' => {
                output.push('"');
                *pending_escape = false;
            }
            '\\' => {
                output.push('\\');
                // Keep pending_escape = true so `\\"` or `\\n` treats the
                // second backslash as introducing the escape sequence while
                // preserving the first backslash literally.
            }
            other => {
                output.push('\\');
                output.push(other);
                *pending_escape = false;
            }
        }
    }
}

/// Reads a value after its opening single quote or backtick, between which
/// every character stands for itself. The value ends at the next such quote
/// when only blanks or a comment follow it. Other text after it on the same
/// line makes that quote part of the value, which then reads as written,
/// without its outer quotes when it ends with one, as dotenv reads
/// `'Tolga's App'`. `None` when no such quote follows at all.
fn parse_literal_quoted_env_value<'content>(
    value: &'content str,
    quote: char,
    lines: &mut std::str::Lines<'content>,
    consumed_lines: &mut usize,
) -> Option<String> {
    if let Some(close_idx) = value.find(quote) {
        if ends_a_dotenv_line(&value[close_idx + 1..]) {
            return Some(value[..close_idx].to_owned());
        }
        let written = without_dotenv_comment(value).trim_end_matches(is_dotenv_blank);
        return Some(match written.strip_suffix(quote) {
            Some(inner) => inner.to_owned(),
            None => format!("{quote}{written}"),
        });
    }

    let fragments = quoted_fragments(value, lines, consumed_lines, |fragment| {
        fragment.find(quote)
    })?;
    let mut collected = String::with_capacity(spanned_length(&fragments));
    for (index, fragment) in fragments.iter().enumerate() {
        if index > 0 {
            collected.push('\n');
        }
        collected.push_str(fragment);
    }
    Some(collected)
}

fn find_closing_quote(value: &str, quote: char) -> Option<usize> {
    if quote == '\'' {
        return value.find(quote);
    }

    let mut preceding_backslashes = 0usize;
    for (idx, ch) in value.char_indices() {
        if ch == '\\' {
            preceding_backslashes += 1;
            continue;
        }
        if ch == quote && preceding_backslashes.is_multiple_of(2) {
            return Some(idx);
        }
        preceding_backslashes = 0;
    }

    None
}

fn find_trailing_escaped_closing_quote(value: &str, quote: char) -> Option<usize> {
    let mut last_at_eol = None;
    let mut preceding_backslashes = 0usize;
    for (idx, ch) in value.char_indices() {
        if ch == '\\' {
            preceding_backslashes += 1;
            continue;
        }
        if ch == quote && preceding_backslashes % 2 == 1 && ends_a_dotenv_line(&value[idx + 1..]) {
            last_at_eol = Some(idx);
        }
        preceding_backslashes = 0;
    }
    last_at_eol
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quote_on_a_later_line_closes_a_value_only_where_the_line_ends_with_it() {
        for quote in ['`', '\'', '"'] {
            let content = format!(
                "A={quote}hello\nKEY=secret\nCMD={quote}date{quote}\nB={quote}one\ntwo{quote} # note\nC=x\n"
            );

            let entries = parse_env_entries(&content);

            assert_eq!(
                entries
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str()))
                    .collect::<Vec<_>>(),
                [
                    ("A", format!("{quote}hello").as_str()),
                    ("KEY", "secret"),
                    ("CMD", "date"),
                    ("B", "one\ntwo"),
                    ("C", "x")
                ],
                "{quote}"
            );
        }
    }

    #[test]
    fn a_comment_ends_a_value_with_text_after_its_quote() {
        for (written, value) in [
            ("`a` b # c", "`a` b"),
            ("'Tolga's App' # c", "Tolga's App"),
            ("'a'b#c'", "a'b#c"),
        ] {
            let entries = parse_env_entries(&format!("A={written}\n"));
            assert_eq!(entries, [("A".to_string(), value.to_string())], "{written}");
        }
    }

    #[test]
    fn a_quote_that_nothing_closes_takes_only_its_own_line() {
        for (quote, name) in [('`', "backtick"), ('\'', "single"), ('"', "double")] {
            let content = format!("A={quote}unclosed # note\nB=secret\n\nC=x\n");

            let entries = parse_env_entries(&content);

            assert_eq!(
                entries
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str()))
                    .collect::<Vec<_>>(),
                [
                    ("A", format!("{quote}unclosed").as_str()),
                    ("B", "secret"),
                    ("C", "x")
                ],
                "{name}"
            );
        }
    }

    #[test]
    fn a_folder_has_no_env_project_only_when_its_lpm_json_is_missing_or_a_command_finds_no_vault_in_it()
     {
        let root = tempfile::tempdir().expect("temporary folder");
        let folder = root.path().join("other");
        std::fs::create_dir(&folder).expect("folder");
        let with = |content: &str| {
            std::fs::write(folder.join("lpm.json"), content).expect("lpm.json");
            has_no_env_project(&folder)
        };

        assert!(has_no_env_project(&folder), "no lpm.json");
        assert!(with(r#"{"tasks":{"build":{}}}"#));
        assert!(with(r#"{"vault":null}"#));
        assert!(
            with("\u{feff}{\"name\":\"other\"}"),
            "with a byte order mark"
        );
        for (content, what) in [
            (
                r#"{"vault":"550e8400-e29b-41d4-a716-446655440000"}"#,
                "a vault",
            ),
            (
                r#"{"va\u0075lt":"550e8400-e29b-41d4-a716-446655440000"}"#,
                "an escaped vault",
            ),
            (r#"{"vault":"../escape"}"#, "a vault no read uses"),
            (r#"{"vault":5}"#, "a vault that isn't a string"),
            (r#"{"vault":null,"vault":"550e8400"}"#, "a repeated vault"),
            ("{bad", "JSON that doesn't parse"),
            (r#"["vault"]"#, "an array"),
            (r#"{} {}"#, "more than one value"),
            (
                r#"{"name":"\ud800","tasks":{}}"#,
                "a lone surrogate in another member, which a command refuses",
            ),
        ] {
            assert!(!with(content), "{what}");
        }
        std::fs::remove_file(folder.join("lpm.json")).expect("remove");
        std::fs::create_dir(folder.join("lpm.json")).expect("a folder named lpm.json");
        assert!(
            !has_no_env_project(&folder),
            "an lpm.json that isn't a file"
        );
        assert!(
            has_no_env_project(&root.path().join("gone")),
            "a folder that's gone has no lpm.json"
        );
        std::fs::write(root.path().join("file"), "").expect("file");
        assert!(!has_no_env_project(&root.path().join("file")), "a file");
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_whose_lpm_json_is_a_fifo_is_answered_without_waiting_on_it() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("lpm.json");
        let fifo = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("path");
        // SAFETY: `fifo` is a NUL-terminated path that lives for the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (sent, answered) = std::sync::mpsc::channel();
        let checked = folder.path().to_owned();
        std::thread::spawn(move || {
            let _ = sent.send(has_no_env_project(&checked));
        });
        let answer = answered.recv_timeout(std::time::Duration::from_secs(30));
        if answer.is_err() {
            // Let the blocked check go.
            drop(std::fs::OpenOptions::new().write(true).open(&path));
        }
        assert_eq!(answer, Ok(false));
    }

    thread_local! {
        static BEFORE_VAULT_ID_IS_CREATED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            std::cell::RefCell::new(None);
    }

    /// What a test does once a checked write is about to give its folder a
    /// vault ID, such as another process naming one first.
    pub(super) fn before_vault_id_is_created() {
        if let Some(hook) = BEFORE_VAULT_ID_IS_CREATED.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
    }

    fn import_checked(project_dir: &Path, checked: &CheckedValues) -> Result<(), String> {
        import_env_content_checked(
            project_dir,
            checked,
            None,
            "TOKEN=value\n",
            false,
            &history::Source::new(history::Action::Import),
        )
        .map(drop)
    }

    fn set_checked(project_dir: &Path, checked: &CheckedValues) -> Result<(), String> {
        super::set_checked(
            project_dir,
            checked,
            "default",
            &[("TOKEN", "value")],
            &history::Source::new(history::Action::Set),
        )
    }

    /// Values for `vault_id` beside an overrides record no marker lists,
    /// damage whose description names no project.
    fn plant_unlisted_overrides(project_dir: &Path, vault_id: &str) {
        std::fs::write(
            project_dir.join("lpm.json"),
            format!(r#"{{"vault":"{vault_id}"}}"#),
        )
        .unwrap();
        set(project_dir, &[("TOKEN", "value")]).unwrap();
        storage_transaction::with_vault_transaction(|directory| {
            fallback::companion::commit_unchecked(
                directory,
                vault_id,
                vec![companion::lifecycle::Mutation::Write {
                    account: companion::account::CompanionAccount::Record {
                        kind: companion::overrides::OVERRIDES_KIND.to_owned(),
                        vault_id: vault_id.to_owned(),
                        part: None,
                    },
                    value: br#"{"schemaVersion":1}"#.to_vec().into(),
                }],
            )
        })
        .unwrap();
        companion::forget(vault_id);
    }

    #[test]
    fn a_values_identity_changes_with_any_name_or_value_and_never_with_their_order() {
        let of = |pairs: &[(&str, &str)]| {
            ValuesIdentity::of(
                &pairs
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                    .collect(),
            )
        };
        let first = of(&[("API_URL", "one"), ("TOKEN", "two")]);

        assert_eq!(first, of(&[("TOKEN", "two"), ("API_URL", "one")]));
        for other in [
            of(&[("API_URL", "one"), ("TOKEN", "three")]),
            of(&[("API_URL", "one"), ("TOKENS", "two")]),
            of(&[("API_URL", "one")]),
            of(&[("API_URLo", "ne"), ("TOKEN", "two")]),
        ] {
            assert_ne!(first, other);
        }
        assert_eq!(format!("{first:?}"), "ValuesIdentity(..)");
    }

    #[test]
    fn a_repair_never_runs_on_a_project_other_than_the_one_reviewed() {
        crate::fallback::tests::with_temp_vault_home(|_| {
            crate::fallback::tests::force_file_vault();
            let reviewed_folder = tempfile::tempdir().unwrap();
            let other_folder = tempfile::tempdir().unwrap();
            plant_unlisted_overrides(reviewed_folder.path(), "reviewed-project");
            plant_unlisted_overrides(other_folder.path(), "other-project");
            let reviewed = review_companion_data(reviewed_folder.path())
                .unwrap()
                .expect("the folder has an env project");
            let other = review_companion_data(other_folder.path())
                .unwrap()
                .expect("the folder has an env project");
            assert_eq!(
                (&other.problems, other.repairs()),
                (&reviewed.problems, reviewed.repairs()),
                "the same damage reads the same way for either project"
            );
            assert!(!reviewed.repairs().is_empty(), "{reviewed:?}");
            std::fs::write(
                reviewed_folder.path().join("lpm.json"),
                r#"{"vault":"other-project"}"#,
            )
            .unwrap();
            link_folder_to_vault_id(reviewed_folder.path(), "other-project").unwrap();

            let refused = repair_companion_data(reviewed_folder.path(), &reviewed)
                .expect_err("the review was of another project");

            assert_eq!(refused, companion::repair::CHANGED_SINCE_REVIEW);
            assert_eq!(
                review_companion_data(other_folder.path()).unwrap(),
                Some(other),
                "the other project's damage is untouched"
            );
        });
    }

    #[test]
    fn a_checked_first_write_links_the_folder_to_the_vault_its_lpm_json_names() {
        crate::fallback::tests::with_temp_vault_home(|_| {
            crate::fallback::tests::force_file_vault();
            for (vault_id, write) in [
                (
                    "named-checkout-set",
                    set_checked as fn(&Path, &CheckedValues) -> _,
                ),
                ("named-checkout-import", import_checked),
            ] {
                let project = tempfile::tempdir().unwrap();
                std::fs::write(
                    project.path().join("lpm.json"),
                    format!(r#"{{"vault":"{vault_id}"}}"#),
                )
                .unwrap();
                let checked = check_values_writable(project.path()).unwrap();
                write(project.path(), &checked).unwrap();

                let read = try_get_run_environment(project.path(), None)
                    .unwrap_or_else(|error| panic!("{vault_id}: {error}"));
                assert_eq!(read.values["TOKEN"], "value", "{vault_id}");
                cleanup_vault(project.path());
            }
        });
    }

    #[test]
    fn a_vault_field_no_write_could_use_is_refused_before_any_value_is_read() {
        crate::fallback::tests::with_temp_vault_home(|_| {
            crate::fallback::tests::force_file_vault();
            for (field, said) in [
                (r#""../outside""#, "path-traversal"),
                ("123", "must be a string"),
            ] {
                let project = tempfile::tempdir().unwrap();
                std::fs::write(
                    project.path().join("lpm.json"),
                    format!(r#"{{"vault":{field}}}"#),
                )
                .unwrap();

                let refused = check_values_writable(project.path())
                    .expect_err("no write could use this vault field");

                assert!(refused.contains(said), "{field}: {refused}");
            }
        });
    }

    #[test]
    fn a_checked_write_refuses_a_vault_named_while_it_gave_the_folder_one() {
        crate::fallback::tests::with_temp_vault_home(|_| {
            crate::fallback::tests::force_file_vault();
            for write in [
                set_checked as fn(&Path, &CheckedValues) -> _,
                import_checked,
            ] {
                let project = tempfile::tempdir().unwrap();
                let checked = check_values_writable(project.path()).unwrap();
                let manifest = project.path().join("lpm.json");
                BEFORE_VAULT_ID_IS_CREATED.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        std::fs::write(manifest, r#"{"vault":"named-meanwhile"}"#).unwrap();
                    }));
                });

                let refused = write(project.path(), &checked).expect_err("another project");

                assert!(refused.contains("nothing was stored"), "{refused}");
                assert!(
                    crate::fallback::read_vault_file_env("named-meanwhile", "default")
                        .unwrap()
                        .is_none(),
                    "the value reached the project named meanwhile"
                );
            }
        });
    }

    #[test]
    fn one_read_of_several_environments_matches_reading_each() {
        crate::fallback::tests::with_temp_vault_home(|_| {
            crate::fallback::tests::force_file_vault();
            let project = tempfile::tempdir().unwrap();
            set_env(project.path(), "default", &[("SHARED", "default")]).unwrap();
            set_env(project.path(), "staging", &[("STAGING_ONLY", "staging")]).unwrap();
            let all = try_get_all_run_environments(project.path()).unwrap();

            for environment in [None, Some("default"), Some("staging"), Some("preview")] {
                let together = all.run_environment(environment);
                let alone = try_get_run_environment(project.path(), environment).unwrap();
                assert_eq!(together.values, alone.values, "{environment:?}");
                assert_eq!(together.overrides, alone.overrides, "{environment:?}");
            }
            assert_eq!(
                all.run_environment(Some("preview")).values["SHARED"],
                "default"
            );
            cleanup_vault(project.path());
        });
    }

    #[test]
    fn every_reader_of_stored_values_alone_leaves_personal_overrides_out() {
        crate::fallback::tests::with_temp_vault_home(|_| {
            crate::fallback::tests::force_file_vault();
            let project = tempfile::tempdir().unwrap();
            set_env(project.path(), "default", &[("API_KEY", "team")]).unwrap();
            set_env(project.path(), "staging", &[("API_KEY", "team")]).unwrap();
            for environment in ["default", "staging"] {
                overrides::change(
                    project.path(),
                    &[
                        overrides::Edit::Set {
                            environment: environment.to_owned(),
                            key: "API_KEY".to_owned(),
                            value: zeroize::Zeroizing::new("fixture-mine".to_owned()),
                        },
                        overrides::Edit::Set {
                            environment: environment.to_owned(),
                            key: "ONLY_MINE".to_owned(),
                            value: zeroize::Zeroizing::new("fixture-mine".to_owned()),
                        },
                    ],
                )
                .unwrap();
            }
            let vault_id = vault_id::read_vault_id(project.path()).unwrap();
            let team = HashMap::from([("API_KEY".to_owned(), "team".to_owned())]);

            assert_eq!(
                try_get(project.path(), "API_KEY").unwrap().as_deref(),
                Some("team")
            );
            assert_eq!(
                try_get_env(project.path(), "staging", "API_KEY")
                    .unwrap()
                    .as_deref(),
                Some("team")
            );
            assert_eq!(try_get_all(project.path()).unwrap(), team);
            assert_eq!(try_get_all_env(project.path(), "staging").unwrap(), team);
            assert_eq!(
                try_get_all_env_for_vault_id(&vault_id, "staging").unwrap(),
                team
            );
            assert_eq!(
                try_get_all_environments_for_vault_id(&vault_id).unwrap(),
                HashMap::from([
                    ("default".to_owned(), team.clone()),
                    ("staging".to_owned(), team)
                ])
            );
            cleanup_vault(project.path());
        });
    }

    // The writers as tests call them, each with the source its action takes.
    fn set(project_dir: &Path, pairs: &[(&str, &str)]) -> Result<(), String> {
        super::set(
            project_dir,
            pairs,
            &history::Source::new(history::Action::Set),
        )
    }

    fn set_env(project_dir: &Path, env: &str, pairs: &[(&str, &str)]) -> Result<(), String> {
        super::set_env(
            project_dir,
            env,
            pairs,
            &history::Source::new(history::Action::Set),
        )
    }

    fn delete(project_dir: &Path, keys: &[&str]) -> Result<Vec<String>, String> {
        super::delete(
            project_dir,
            keys,
            &history::Source::new(history::Action::Delete),
        )
    }

    fn import_env_file(
        project_dir: &Path,
        env_path: &Path,
        overwrite: bool,
    ) -> Result<EnvFileImport, String> {
        super::import_env_file(
            project_dir,
            None,
            open_env_file_to_import(env_path)?,
            overwrite,
            &history::Source::new(history::Action::Import),
        )
    }

    fn initialize_environments_from_files_with_snapshot(
        project_dir: &Path,
        initializations: &[EnvironmentFileInitialization],
        overwrite: bool,
        snapshot: EnvironmentInitializationSnapshot,
    ) -> Result<Vec<EnvironmentFileInitializationResult>, String> {
        super::initialize_environments_from_files_with_snapshot(
            project_dir,
            initializations,
            overwrite,
            snapshot,
            &history::Source::new(history::Action::InitFromFiles),
        )
    }

    fn replace_all_environments(
        project_dir: &Path,
        environments: &HashMap<String, HashMap<String, String>>,
    ) -> Result<(), String> {
        super::replace_all_environments(
            project_dir,
            environments,
            &history::Source::new(history::Action::Set),
        )
    }

    // Tests share `crate::test_env_lock::ENV_LOCK` (with crypto.rs)
    // so env mutations are serialised across the crate, not just
    // within one module.

    /// Clean up Keychain items created by a test (prevents Keychain pollution).
    #[cfg(debug_assertions)]
    fn cleanup_vault(project_dir: &Path) {
        if let Some(vault_id) = vault_id::read_vault_id(project_dir) {
            #[cfg(target_os = "macos")]
            {
                if !force_file_vault_backend() {
                    let _ = keychain::delete_vault(&vault_id);
                }
            }
            let _ = fallback::delete_vault_file(&vault_id);
        }
    }

    fn with_forced_file_vault_backend<T>(test: impl FnOnce() -> T) -> T {
        let _lock = crate::test_env_lock::acquire_env_lock();
        let temp_home = tempfile::tempdir().expect("create temp HOME");
        let original_home = crate::test_env_lock::HomeEnvSnapshot::set(temp_home.path());
        let original_force_file_vault = std::env::var_os("LPM_FORCE_FILE_VAULT");

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            unsafe {
                std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
            }
            test()
        }));

        unsafe {
            match original_force_file_vault {
                Some(value) => std::env::set_var("LPM_FORCE_FILE_VAULT", value),
                None => std::env::remove_var("LPM_FORCE_FILE_VAULT"),
            }
        }
        original_home.restore();

        match result {
            Ok(value) => value,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }

    #[test]
    fn file_storage_follows_lpm_home_instead_of_the_home_directory() {
        with_forced_file_vault_backend(|| {
            let home = PathBuf::from(std::env::var_os("HOME").expect("temporary HOME"));
            let root = home.join("relocated-lpm");
            unsafe {
                std::env::set_var("LPM_HOME", &root);
            }
            let project = tempfile::tempdir().unwrap();

            set(project.path(), &[("TOKEN", "value")]).unwrap();

            let vault_id = vault_id::read_vault_id(project.path()).unwrap();
            assert!(
                root.join("vaults")
                    .join(fallback::vault_file_name(&vault_id))
                    .is_file()
            );
            assert!(!home.join(".lpm").exists(), "nothing lands in $HOME/.lpm");
            let environments = try_get_all_environments(project.path()).unwrap();
            assert!(
                environments
                    .values()
                    .any(|values| values.get("TOKEN").map(String::as_str) == Some("value"))
            );
        });
    }

    #[test]
    fn parse_env_basic() {
        let content = "DB_HOST=localhost\nAPI_KEY=sk-123\nPORT=3000";
        let vars = parse_env_content(content);
        assert_eq!(vars["DB_HOST"], "localhost");
        assert_eq!(vars["API_KEY"], "sk-123");
        assert_eq!(vars["PORT"], "3000");
    }

    #[test]
    fn an_exported_value_imports_unchanged() {
        for value in [
            "`command`",
            "ab #cd",
            "ab#cd",
            "#fff",
            "'quoted'",
            "a\nb # c",
            " padded ",
            "C:\\x",
        ] {
            let secrets = HashMap::from([("KEY".to_string(), value.to_string())]);

            assert_eq!(
                parse_env_content(&format_env_file_content(&secrets)),
                secrets,
                "{value:?}"
            );
        }
    }

    #[test]
    fn parse_env_with_quotes() {
        let content = r#"KEY1="value with spaces"
KEY2='literal value'
KEY3=no-quotes"#;
        let vars = parse_env_content(content);
        assert_eq!(vars["KEY1"], "value with spaces");
        assert_eq!(vars["KEY2"], "literal value");
        assert_eq!(vars["KEY3"], "no-quotes");
    }

    #[test]
    fn parse_env_skips_comments_and_empty() {
        let content = "# comment\n\nKEY=value\n  # another comment\n";
        let vars = parse_env_content(content);
        assert_eq!(vars.len(), 1);
        assert_eq!(vars["KEY"], "value");
    }

    #[test]
    fn parse_env_export_prefix() {
        let content = "export DB_HOST=localhost\nexport API_KEY=sk-123";
        let vars = parse_env_content(content);
        assert_eq!(vars["DB_HOST"], "localhost");
        assert_eq!(vars["API_KEY"], "sk-123");
    }

    #[test]
    fn a_single_quote_inside_a_one_line_value_stays_in_the_value() {
        let vars = parse_env_content(
            "APP_NAME='Tolga's App'\nPAIR='a' 'b'\nTAIL='x' y\nNOTE='abc'  # note\nNEXT=1\n",
        );

        assert_eq!(vars["APP_NAME"], "Tolga's App");
        assert_eq!(vars["PAIR"], "a' 'b");
        assert_eq!(vars["TAIL"], "'x' y");
        assert_eq!(vars["NOTE"], "abc");
        assert_eq!(vars["NEXT"], "1");
    }

    #[test]
    fn parse_env_value_with_equals() {
        let content = "DATABASE_URL=postgres://user:pass@host:5432/db?ssl=true";
        let vars = parse_env_content(content);
        assert_eq!(
            vars["DATABASE_URL"],
            "postgres://user:pass@host:5432/db?ssl=true"
        );
    }

    #[test]
    fn parse_env_multiline_double_quoted_value_round_trips_export_format() {
        let content = "PRIVATE_KEY=\"line one\nline two \\\"quoted\\\" \\ path\"\nNEXT=value\n";
        let vars = parse_env_content(content);

        assert_eq!(vars["PRIVATE_KEY"], "line one\nline two \"quoted\" \\ path");
        assert_eq!(vars["NEXT"], "value");
    }

    #[test]
    fn parse_env_multiline_double_quote_preserves_a_backslash_before_a_physical_newline() {
        let vars = parse_env_content("KEY=\"left\\\nright\"\n");

        assert_eq!(vars["KEY"], "left\\\nright");
    }

    #[test]
    fn parse_env_trims_only_spaces_and_tabs_around_unquoted_values() {
        let vars = parse_env_content(
            "\u{feff}FIRST=one\n\t PADDED = two \t\r\nNBSP=three\u{a0}\nZWSP=\u{200b}four\u{200b}\nWIDE=\u{3000}five\u{3000}\nFEED=six\u{c}\n",
        );
        assert_eq!(
            vars["FIRST"], "one",
            "a byte order mark at the start is no part of the first key"
        );
        assert_eq!(vars["PADDED"], "two");
        assert_eq!(vars["NBSP"], "three\u{a0}");
        assert_eq!(vars["ZWSP"], "\u{200b}four\u{200b}");
        assert_eq!(vars["WIDE"], "\u{3000}five\u{3000}");
        assert_eq!(vars["FEED"], "six\u{c}");
    }

    #[test]
    fn parse_env_keeps_blanks_inside_a_quoted_value_that_spans_lines() {
        let vars = parse_env_content("DOUBLE=\"a  \nb\"\nSINGLE='c\t\nd'\nAFTER=\"e\"  \n");
        assert_eq!(vars["DOUBLE"], "a  \nb");
        assert_eq!(vars["SINGLE"], "c\t\nd");
        assert_eq!(vars["AFTER"], "e");
    }

    #[test]
    fn parse_env_keeps_a_carriage_return_that_ends_no_crlf() {
        assert_eq!(parse_env_content("KEY=value\r")["KEY"], "value\r");
        assert_eq!(
            parse_env_content("KEY=value\r\r\nNEXT=1\r\n")["KEY"],
            "value\r"
        );
        assert_eq!(parse_env_content("KEY=value\r\nNEXT=1\r\n")["KEY"], "value");
    }

    #[test]
    fn parse_env_keeps_a_character_that_looks_blank_in_the_key() {
        let vars = parse_env_content("\u{a0}KEY=value\n");
        assert_eq!(vars.keys().collect::<Vec<_>>(), ["\u{a0}KEY"]);
    }

    #[test]
    fn imported_secrets_transfer_owned_key_and_value_allocations() {
        let key = "TRANSFERRED_KEY".to_owned();
        let value = "transferred-value".to_owned();
        let key_ptr = key.as_ptr();
        let value_ptr = value.as_ptr();
        let parsed = HashMap::from([(key, value)]).into();
        let mut secrets = HashMap::new();

        assert_eq!(merge_imported_secrets(&mut secrets, parsed, false).count, 1);
        let (stored_key, stored_value) = secrets
            .get_key_value("TRANSFERRED_KEY")
            .expect("imported secret");
        assert_eq!(stored_key.as_ptr(), key_ptr);
        assert_eq!(stored_value.as_ptr(), value_ptr);
    }

    #[cfg(not(miri))]
    #[test]
    fn reading_personal_overrides_leaves_no_copy_of_any_value() {
        use crate::companion::overrides::{change, evaluate, evaluate_all};
        use crate::freed_memory_probe::{MARKER, watch};
        let marker = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":1,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"}}}"#;
        let gate = crate::companion::assessment::gate_of("proj", Some(marker));
        // Escaped, as in a PEM private key, in the environment read and in
        // one only checked.
        let record = format!(
            r#"{{"schemaVersion":1,"vaultId":"proj","environments":{{"default":{{"set":{{"TOKEN":"{MARKER}\n-----END-----"}},"unset":[]}},"live":{{"set":{{"OTHER":"{MARKER}\n","QUOTED":"say \"{MARKER}\""}},"unset":["GONE"]}}}}}}"#
        );

        let (read, found) = watch(|| {
            let mut overrides =
                evaluate(&gate, "proj", "default", Some(record.as_bytes())).expect("valid");
            let read = overrides.set["TOKEN"].starts_with(MARKER);
            history::wipe_environment(&mut overrides.set);
            read
        });
        assert!(read);
        assert!(!found, "one environment's overrides leave nothing behind");

        let (read, found) = watch(|| {
            let mut every = evaluate_all(&gate, "proj", Some(record.as_bytes())).expect("valid");
            let read = every["live"].set["OTHER"].starts_with(MARKER);
            for overrides in every.values_mut() {
                history::wipe_environment(&mut overrides.set);
            }
            read
        });
        assert!(read);
        assert!(!found, "every environment's overrides leave nothing behind");

        let ((), found) = watch(|| {
            let planned = change::plan_change(
                "proj",
                &gate,
                Some(record.as_bytes()),
                &[change::Edit::Remove {
                    environment: "live".to_owned(),
                    key: "GONE".to_owned(),
                }],
                None,
            );
            drop(planned);
        });
        assert!(!found, "a plan's read of the record leaves nothing behind");

        let damaged = format!(
            r#"{{"schemaVersion":1,"vaultId":"proj","environments":{{"default":{{"set":{{"TOKEN":"{MARKER}\n"}},"unset":[]}},"live":{{"set":{{"OTHER":1}},"unset":[]}}}}}}"#
        );
        let (refused, found) =
            watch(|| evaluate_all(&gate, "proj", Some(damaged.as_bytes())).is_err());
        assert!(refused);
        assert!(!found, "a record that doesn't read leaves nothing behind");
    }

    #[cfg(not(miri))]
    #[test]
    fn personal_overrides_are_wiped_when_dropped() {
        use crate::companion::overrides::evaluate;
        use crate::freed_memory_probe::{MARKER, watch};
        let marker = br#"{"schemaVersion":1,"vaultId":"proj","state":"active","features":{"overrides":{"version":1,"ifUnsupported":"refuse","kinds":["overrides"],"state":"active"}}}"#;
        let gate = crate::companion::assessment::gate_of("proj", Some(marker));
        let record = format!(
            r#"{{"schemaVersion":1,"vaultId":"proj","environments":{{"default":{{"set":{{"TOKEN":"{MARKER}"}},"unset":[]}}}}}}"#
        );

        let (read, found) = watch(|| {
            let overrides =
                evaluate(&gate, "proj", "default", Some(record.as_bytes())).expect("valid");
            overrides.set["TOKEN"] == MARKER
        });

        assert!(read);
        assert!(!found, "a reader that never shows the value leaves no copy");
    }

    #[cfg(not(miri))]
    #[test]
    fn parsing_leaves_no_copy_of_a_value_a_later_line_replaces_or_a_quoted_value_outgrows() {
        use crate::freed_memory_probe::{MARKER, watch};
        let continued = "x".repeat(4096);
        for (case, content) in [
            ("a later line", format!("TOKEN={MARKER}\nTOKEN=later\n")),
            (
                "a double-quoted value",
                format!("TOKEN=\"{MARKER}\n{continued}\n{continued}\"\n"),
            ),
            (
                "a single-quoted value",
                format!("TOKEN='{MARKER}\n{continued}\n{continued}'\n"),
            ),
            ("a quote inside a value", format!("TOKEN='{MARKER}'s app\n")),
            (
                "a quote inside a value that ends unquoted",
                format!("TOKEN='{MARKER}'tail\n"),
            ),
            ("a line with no key", format!("={MARKER}\nTOKEN=kept\n")),
        ] {
            let (mut parsed, found) = watch(|| parse_env_content(&content));

            assert!(!found, "{case}: a freed block kept the value");
            assert!(!parsed["TOKEN"].is_empty(), "{case}: the value was parsed");
            history::wipe_environment(&mut parsed);
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn an_import_leaves_no_copy_of_a_value_it_skips_or_replaces() {
        use crate::freed_memory_probe::{MARKER, watch};
        for (overwrite, stored, imported) in [(false, "stored", MARKER), (true, MARKER, "imported")]
        {
            let mut secrets = HashMap::from([("TOKEN".to_owned(), stored.to_owned())]);
            let parsed = wiping::ParsedValues::from(HashMap::from([(
                "TOKEN".to_owned(),
                imported.to_owned(),
            )]));

            let (import, found) = watch(|| merge_imported_secrets(&mut secrets, parsed, overwrite));

            assert!(
                !found,
                "overwrite {overwrite}: a dropped value wasn't wiped"
            );
            assert_eq!(import.count, usize::from(overwrite));
            history::wipe_environment(&mut secrets);
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn a_refused_checked_import_leaves_no_copy_of_what_it_parsed() {
        use crate::freed_memory_probe::{MARKER, watch};
        crate::fallback::tests::with_temp_vault_home(|_| {
            crate::fallback::tests::force_file_vault();
            let project = tempfile::tempdir().unwrap();
            let manifest = project.path().join("lpm.json");
            std::fs::write(&manifest, r#"{"vault":"checked-project"}"#).unwrap();
            let checked = check_values_writable(project.path()).unwrap();
            std::fs::write(&manifest, r#"{"vault":"named-meanwhile"}"#).unwrap();
            let content = format!("TOKEN={MARKER}\n");

            let (refused, found) = watch(|| {
                import_env_content_checked(
                    project.path(),
                    &checked,
                    None,
                    &content,
                    false,
                    &history::Source::new(history::Action::Import),
                )
            });

            let refused = refused.expect_err("another project");
            assert!(!refused.contains(MARKER), "{refused}");
            assert!(!found, "the parsed value wasn't wiped");
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn set_and_get_all_round_trip() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();

            set(
                dir.path(),
                &[("DB_HOST", "localhost"), ("API_KEY", "sk-123")],
            )
            .unwrap();

            let secrets = try_get_all(dir.path()).expect("read vault");
            assert_eq!(secrets["DB_HOST"], "localhost");
            assert_eq!(secrets["API_KEY"], "sk-123");

            let vault_id = vault_id::read_vault_id(dir.path());
            assert!(vault_id.is_some());

            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn requested_environment_fallback_decodes_the_vault_once() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("DEFAULT_KEY", "default-value")]).unwrap();
            set_env(dir.path(), "empty", &[]).unwrap();

            for environment in ["missing", "empty"] {
                ENVIRONMENT_TARGETED_DECODE_COUNT.store(0, std::sync::atomic::Ordering::SeqCst);

                let secrets = try_get_all_env_with_default_fallback(dir.path(), environment)
                    .expect("load requested environment with fallback");

                assert_eq!(secrets["DEFAULT_KEY"], "default-value");
                assert_eq!(
                    ENVIRONMENT_TARGETED_DECODE_COUNT.load(std::sync::atomic::Ordering::SeqCst),
                    1
                );
            }

            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn delete_secrets() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();

            set(dir.path(), &[("A", "1"), ("B", "2"), ("C", "3")]).unwrap();
            delete(dir.path(), &["B"]).unwrap();

            let secrets = try_get_all(dir.path()).expect("read vault");
            assert_eq!(secrets.len(), 2);
            assert!(secrets.contains_key("A"));
            assert!(!secrets.contains_key("B"));
            assert!(secrets.contains_key("C"));

            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn delete_reports_only_the_keys_it_removed_and_never_creates_an_environment() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("A", "1")]).unwrap();

            let removed = delete(dir.path(), &["A", "MISSING"]).unwrap();
            let from_missing_env = super::delete_env(
                dir.path(),
                "stagign",
                &["A"],
                &history::Source::new(history::Action::Delete),
            )
            .unwrap();

            assert_eq!(removed, vec!["A".to_string()]);
            assert!(from_missing_env.is_empty());
            let environments = try_get_all_environments(dir.path()).expect("read vault");
            assert!(!environments.contains_key("stagign"), "{environments:?}");

            cleanup_vault(dir.path());
        });
    }

    #[test]
    fn try_get_all_returns_empty_without_vault() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = try_get_all(dir.path()).expect("read absent vault");
        assert!(secrets.is_empty());
    }

    #[test]
    fn dotenv_export_format_preserves_sorted_quoting_and_escaping() {
        let secrets = HashMap::from([
            ("PLAIN".to_owned(), "value".to_owned()),
            ("APOSTROPHE".to_owned(), "it's".to_owned()),
            (
                "MULTILINE".to_owned(),
                "line one\nline \"two\" \\ path".to_owned(),
            ),
        ]);

        let output = format_env_file_content(&secrets);

        assert_eq!(
            output,
            "APOSTROPHE=\"it's\"\nMULTILINE=\"line one\\nline \\\"two\\\" \\ path\"\nPLAIN=value\n"
        );
        assert_eq!(parse_env_content(&output), secrets);
    }

    #[test]
    fn dotenv_export_round_trips_control_whitespace() {
        let secrets = HashMap::from([
            ("EDGE_TABS".to_owned(), "\tTOKEN\t".to_owned()),
            ("TAB_ONLY".to_owned(), "\t".to_owned()),
            ("CARRIAGE_RETURN".to_owned(), "before\rafter\r".to_owned()),
        ]);

        let output = format_env_file_content(&secrets);

        assert_eq!(parse_env_content(&output), secrets);
        assert_eq!(
            output,
            "CARRIAGE_RETURN=\"before\\rafter\\r\"\nEDGE_TABS=\"\tTOKEN\t\"\nTAB_ONLY=\"\t\"\n"
        );
    }

    #[test]
    fn dotenv_export_does_not_reserve_escape_expansion_for_unquoted_values() {
        let secrets = HashMap::from([("BACKSLASHES".to_owned(), "\\".repeat(8 * 1024))]);

        let output = format_env_file_content(&secrets);

        assert_eq!(output.capacity(), output.len());
    }

    #[cfg(debug_assertions)]
    #[test]
    fn import_and_export_round_trip() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            let env_file = dir.path().join(".env.import-test");
            std::fs::write(&env_file, "DB=localhost\nPORT=3000\n").unwrap();

            let imported = import_env_file(dir.path(), &env_file, false).unwrap();
            assert_eq!(imported.count, 2);

            let (content, exported) = export_env_content(dir.path()).unwrap().unwrap();
            assert_eq!(exported, 2);
            assert!(content.contains("DB=localhost"));
            assert!(content.contains("PORT=3000"));

            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn import_and_export_round_trip_multiline_secret() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            let env_file = dir.path().join(".env.multiline");
            std::fs::write(
                &env_file,
                "PRIVATE_KEY=\"line one\nline two \\\"quoted\\\" \\ path\"\nPLAIN=value\n",
            )
            .unwrap();

            let imported = import_env_file(dir.path(), &env_file, false).unwrap();
            assert_eq!(imported.count, 2);

            let secrets = try_get_all(dir.path()).expect("read vault");
            assert_eq!(
                secrets["PRIVATE_KEY"],
                "line one\nline two \"quoted\" \\ path"
            );
            assert_eq!(secrets["PLAIN"], "value");

            let (content, exported) = export_env_content(dir.path()).unwrap().unwrap();
            assert_eq!(exported, 2);

            let reparsed = parse_env_content(&content);
            assert_eq!(
                reparsed["PRIVATE_KEY"],
                "line one\nline two \"quoted\" \\ path"
            );
            assert_eq!(reparsed["PLAIN"], "value");

            cleanup_vault(dir.path());
        });
    }

    /// Vault setters refuse keys that would let a downstream shell-eval,
    /// dotenv, or env-file consumer interpret the key as command syntax.
    /// The check is independent of OS keychain availability because it runs
    /// before the keychain hop.
    #[test]
    fn set_rejects_keys_that_break_shell_or_dotenv_syntax() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [
            "A; touch /tmp/pwn #",
            "FOO=$(id)",
            "1LEADING_DIGIT",
            "with space",
            "with-dash",
            "",
            "\n",
            "BAR\nINJECT=evil",
        ] {
            let err =
                set(dir.path(), &[(bad, "v")]).expect_err(&format!("must reject key {bad:?}"));
            assert!(
                err.contains("env keys must match"),
                "expected validation error for {bad:?}, got: {err}"
            );
        }
    }

    #[test]
    fn parse_env_preserves_backslashes_and_backslash_t_in_double_quotes() {
        let content = "DIR=\"C:\\tools\\app\"\nPW=\"ab\\tcd9\"\nRX=\"^\\\\d+$\"\n";
        let vars = parse_env_content(content);

        assert_eq!(vars["DIR"], r"C:\tools\app");
        assert_eq!(vars["PW"], r"ab\tcd9");
        assert_eq!(vars["RX"], r"^\\d+$");
    }

    #[test]
    fn parse_env_closes_double_quoted_values_with_trailing_backslashes() {
        let content = concat!(
            "DIR=\"C:\\\\tools\\\\\"\n",
            "SLASH=\"\\\\\"\n",
            "SINGLE_BS=\"C:\\tools\\\"\n",
            "NEXT=kept\n",
        );
        let vars = parse_env_content(content);
        assert_eq!(vars["DIR"], r"C:\\tools\\");
        assert_eq!(vars["SLASH"], r"\\");
        assert_eq!(vars["SINGLE_BS"], r"C:\tools\");
        assert_eq!(vars["NEXT"], "kept");

        let multiline = "MULTI=\"C:\\first\nC:\\second\\\"\nAFTER=yes\n";
        let multi_vars = parse_env_content(multiline);
        assert_eq!(multi_vars["MULTI"], "C:\\first\nC:\\second\\");
        assert_eq!(multi_vars["AFTER"], "yes");

        // Trailing backslash before a subsequent multiline assignment closes on line 1.
        let followed_by_multiline = "DIR=\"C:\\tools\\\"\nNEXT=\"multi\nline\"\n";
        let followed_vars = parse_env_content(followed_by_multiline);
        assert_eq!(followed_vars["DIR"], r"C:\tools\");
        assert_eq!(followed_vars["NEXT"], "multi\nline");

        let followed_by_open_multiline = "DIR=\"C:\\tools\\\"\nNEXT=\"\nline2\"\n";
        let open_multi_vars = parse_env_content(followed_by_open_multiline);
        assert_eq!(open_multi_vars["DIR"], r"C:\tools\");
        assert_eq!(open_multi_vars["NEXT"], "\nline2");

        // Trailing backslash followed by an inline comment containing quotes closes on line 1.
        let with_quoted_comment = "DIR=\"C:\\tools\\\" # \"comment\"\nNEXT=1\n";
        let comment_vars = parse_env_content(with_quoted_comment);
        assert_eq!(comment_vars["DIR"], r"C:\tools\");
        assert_eq!(comment_vars["NEXT"], "1");

        // Genuine multiline value with `\"` at EOL of line 1 still spans both lines.
        let genuine_multiline = "QUOTE=\"hello \\\"\nworld\"\nAFTER=ok\n";
        let genuine_vars = parse_env_content(genuine_multiline);
        assert_eq!(genuine_vars["QUOTE"], "hello \"\nworld");
        assert_eq!(genuine_vars["AFTER"], "ok");

        // Legacy raw-newline multiline double-quoted values whose line 1 ends with `\"`
        // (or contains paired `\"` before a `#` comment) must never truncate even when
        // line 2 looks like an assignment.
        for (raw, key, expected) in [
            (
                "SNIPPET=\"export A=\\\"1\\\"\nexport B=\\\"2\\\"\"\nAFTER=ok\n",
                "SNIPPET",
                "export A=\"1\"\nexport B=\"2\"",
            ),
            ("K=\"a\\\"\nEVIL=1\"\nAFTER=ok\n", "K", "a\"\nEVIL=1"),
            (
                "SCRIPT=\"echo \\\"hi\\\" # greet\necho done\"\nAFTER=ok\n",
                "SCRIPT",
                "echo \"hi\" # greet\necho done",
            ),
            (
                "SCRIPT=\"echo \\\"hi\\\" # \\\"greet\\\"\necho done\"\nAFTER=ok\n",
                "SCRIPT",
                "echo \"hi\" # \"greet\"\necho done",
            ),
            (
                "NOTE=\"first \\\"\nMODE=example\"\nAFTER=ok\n",
                "NOTE",
                "first \"\nMODE=example",
            ),
            (
                "CONF=\"say \\\"hi\\\"\nNAME=x\n\"\nAFTER=ok\n",
                "CONF",
                "say \"hi\"\nNAME=x\n",
            ),
            (
                "SCRIPT=\"echo \\\"hi\\\"\necho next\nMODE=prod\nNAME=\"\nAFTER=ok\n",
                "SCRIPT",
                "echo \"hi\"\necho next\nMODE=prod\nNAME=",
            ),
            ("K=\"a\\\"\nB=\"\nAFTER=ok\n", "K", "a\"\nB="),
        ] {
            let parsed = parse_env_content(raw);
            assert_eq!(
                parsed.get(key).map(String::as_str),
                Some(expected),
                "raw legacy input truncated {key}:\n{raw}"
            );
            assert_eq!(
                parsed.get("AFTER").map(String::as_str),
                Some("ok"),
                "subsequent entry lost after {key}:\n{raw}"
            );

            // Round-trip through `try_format_env_file_content` followed by `AFTER=ok\n`.
            let single = HashMap::from([(key.to_owned(), expected.to_owned())]);
            let mut formatted =
                try_format_env_file_content(&single).expect("multiline value must format cleanly");
            formatted.push_str("AFTER=ok\n");
            let reparsed: HashMap<String, String> =
                parse_env_entries(&formatted).into_iter().collect();
            assert_eq!(
                reparsed.get(key).map(String::as_str),
                Some(expected),
                "formatted round-trip lost {key}:\n{formatted}"
            );
            assert_eq!(
                reparsed.get("AFTER").map(String::as_str),
                Some("ok"),
                "formatted round-trip lost AFTER for {key}:\n{formatted}"
            );
        }
    }

    #[test]
    fn export_and_parse_round_trip_backslash_hazards_and_reject_unquotable_values() {
        let secrets = HashMap::from([
            (
                "JSON_DOC".to_owned(),
                "{\n  \"msg\": \"line1\\nline2\"\n}".to_owned(),
            ),
            (
                "WIN_QUOTE".to_owned(),
                r"C:\Users\O'Brien\new\repo".to_owned(),
            ),
            ("TRAILING".to_owned(), r"it's\".to_owned()),
            ("DBL_SLASH".to_owned(), r"C:\\tools\\".to_owned()),
            ("SLASH".to_owned(), r"\\".to_owned()),
            (
                "MULTI_WIN".to_owned(),
                "C:\\alpha\\new\nC:\\beta\\repo\\".to_owned(),
            ),
            ("AFTER".to_owned(), "preserved".to_owned()),
        ]);

        let exported =
            try_format_env_file_content(&secrets).expect("all entries must serialize losslessly");
        let reparsed = parse_env_content(&exported);
        assert_eq!(reparsed, secrets, "exported dotenv:\n{exported}");

        let impossible = HashMap::from([(
            "UNQUOTABLE_KEY".to_owned(),
            "it's `SECRET_99` and \\n literal".to_owned(),
        )]);
        let err = try_format_env_file_content(&impossible)
            .expect_err("unquotable value must fail closed");
        assert!(err.contains("UNQUOTABLE_KEY"), "{err}");
        assert!(
            !err.contains("SECRET_99"),
            "error must not print value: {err}"
        );
    }

    #[test]
    fn invalid_key_rejection_does_not_leak_value_after_colon() {
        let dir = tempfile::tempdir().unwrap();
        let bad = "DATABASE_URL: postgres://admin:SECRET_MARKER_99@db.example/app?sslmode";
        let err = set(dir.path(), &[(bad, "require")]).expect_err("must reject colon-form key");
        assert!(
            !err.contains("SECRET_MARKER_99"),
            "error must not print the password from the line: {err}"
        );
        assert!(
            !err.contains("db.example"),
            "error must not print the URL body from the line: {err}"
        );
    }

    #[test]
    fn parse_env_diagnostics_tracks_multiline_line_numbers_in_linear_time() {
        let content = "MULTI=\"line 1\nline 2\nline 3\"\nDB_HOST: localhost\n# comment\nSMTP_PASS: hunter\n=missing_key\n";
        let (entries, skipped) = parse_env_entries_with_diagnostics(content);

        assert_eq!(
            entries,
            vec![("MULTI".to_owned(), "line 1\nline 2\nline 3".to_owned())]
        );
        assert_eq!(skipped.len(), 3);
        assert_eq!(skipped[0].line, 4);
        assert!(skipped[0].reason.contains("':'"));
        assert_eq!(skipped[1].line, 6);
        assert_eq!(skipped[2].line, 7);
        assert!(skipped[2].reason.contains("empty key"));

        // Linear-time regression guard: 25,000 entries must parse well under a second.
        let mut large = String::with_capacity(25_000 * 16);
        for i in 0..25_000 {
            use std::fmt::Write as _;
            let _ = writeln!(large, "KEY_{i}=val_{i}");
        }
        let start = std::time::Instant::now();
        let (parsed, large_skipped) = parse_env_entries_with_diagnostics(&large);
        assert_eq!(parsed.len(), 25_000);
        assert!(large_skipped.is_empty());
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "parsing 25k entries took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn set_env_rejects_keys_that_break_shell_or_dotenv_syntax() {
        let dir = tempfile::tempdir().unwrap();
        let err = set_env(dir.path(), "live", &[("A; rm -rf /; #", "v")])
            .expect_err("must reject injection-shaped key");
        assert!(err.contains("env keys must match"));
    }

    #[test]
    fn replace_all_environments_rejects_invalid_keys_in_any_env() {
        let dir = tempfile::tempdir().unwrap();
        let mut envs: HashMap<String, HashMap<String, String>> = HashMap::new();
        let mut default_env = HashMap::new();
        default_env.insert("OK_KEY".to_string(), "ok".to_string());
        envs.insert("default".to_string(), default_env);
        let mut live_env = HashMap::new();
        live_env.insert("BAD KEY".to_string(), "v".to_string());
        envs.insert("live".to_string(), live_env);
        let err = replace_all_environments(dir.path(), &envs)
            .expect_err("must reject if any env has an invalid key");
        assert!(err.contains("env keys must match"));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn file_backed_vault_rejects_an_encoded_value_above_the_read_limit_without_replacing_data() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("API_KEY", "preserved")]).unwrap();
            let oversized = "x".repeat(lpm_common::STATE_FILE_SIZE_CAP_BYTES as usize);

            let error = set(dir.path(), &[("API_KEY", &oversized)])
                .expect_err("an unreadable encrypted vault must not be persisted");

            assert!(error.contains("exceeds"), "{error}");
            assert_eq!(
                try_get(dir.path(), "API_KEY").unwrap().as_deref(),
                Some("preserved")
            );
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn personal_remote_commit_rejects_an_intervening_local_change() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("BASE", "one")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            set(dir.path(), &[("LOCAL", "two")]).unwrap();
            let remote = HashMap::from([(
                "default".to_owned(),
                HashMap::from([("REMOTE".to_owned(), "three".to_owned())]),
            )]);

            let result = commit_remote_environments(
                dir.path(),
                &vault_id::read_vault_id(dir.path()).unwrap(),
                &baseline,
                remote,
                &RemoteSyncTarget::Personal,
                7,
            )
            .unwrap();

            assert!(matches!(result, RemoteEnvironmentCommit::Conflict(_)));
            assert_eq!(
                try_get_all(dir.path())
                    .expect("read vault")
                    .get("LOCAL")
                    .map(String::as_str),
                Some("two")
            );
            assert_eq!(vault_id::read_personal_sync_version(dir.path()), None);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn organization_remote_commit_merges_disjoint_local_changes_atomically() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("BASE", "one")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            set(dir.path(), &[("LOCAL", "two")]).unwrap();
            let remote = HashMap::from([(
                "live".to_owned(),
                HashMap::from([("REMOTE".to_owned(), "three".to_owned())]),
            )]);

            let result = commit_remote_environments(
                dir.path(),
                &vault_id::read_vault_id(dir.path()).unwrap(),
                &baseline,
                remote,
                &RemoteSyncTarget::Organization {
                    slug: "acme".to_owned(),
                },
                9,
            )
            .unwrap();

            let RemoteEnvironmentCommit::Committed(environments) = result else {
                panic!("disjoint changes should commit");
            };
            assert_eq!(environments["default"]["LOCAL"], "two");
            assert_eq!(environments["live"]["REMOTE"], "three");
            assert_eq!(vault_id::read_org_sync_version(dir.path(), "acme"), Some(9));
        });
    }

    #[test]
    fn organization_remote_merge_transfers_latest_and_remote_value_allocations() {
        let local_value = "local-value".to_owned();
        let remote_value = "remote-value".to_owned();
        let local_value_ptr = local_value.as_ptr();
        let remote_value_ptr = remote_value.as_ptr();
        let latest = HashMap::from([(
            "default".to_owned(),
            HashMap::from([("LOCAL".to_owned(), local_value)]),
        )]);
        let baseline = latest.clone();
        let remote = HashMap::from([(
            "live".to_owned(),
            HashMap::from([("REMOTE".to_owned(), remote_value)]),
        )]);

        let (mut merged, undo) = merge_organization_environments(latest, &baseline, remote)
            .expect("disjoint organization environments should merge");

        assert_eq!(merged["default"]["LOCAL"].as_ptr(), local_value_ptr);
        assert_eq!(merged["live"]["REMOTE"].as_ptr(), remote_value_ptr);
        undo.restore(&mut merged);
        assert_eq!(merged["default"]["LOCAL"].as_ptr(), local_value_ptr);
        assert!(!merged.contains_key("live"));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn organization_remote_commit_rejects_an_overlapping_local_change() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("API_KEY", "baseline")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            set(dir.path(), &[("API_KEY", "local")]).unwrap();
            let remote = HashMap::from([(
                "default".to_owned(),
                HashMap::from([("API_KEY".to_owned(), "remote".to_owned())]),
            )]);

            let result = commit_remote_environments(
                dir.path(),
                &vault_id::read_vault_id(dir.path()).unwrap(),
                &baseline,
                remote,
                &RemoteSyncTarget::Organization {
                    slug: "acme".to_owned(),
                },
                9,
            )
            .unwrap();

            assert!(matches!(result, RemoteEnvironmentCommit::Conflict(_)));
            assert_eq!(
                try_get_all(dir.path()).expect("read vault")["API_KEY"],
                "local"
            );
            assert_eq!(vault_id::read_org_sync_version(dir.path(), "acme"), None);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn personal_remote_commit_rejects_a_version_below_the_durable_floor() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("API_KEY", "current")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            let vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            vault_id::write_personal_sync_version(dir.path(), 5).unwrap();
            let metadata_before = std::fs::read(dir.path().join("lpm.json")).unwrap();
            let remote = HashMap::from([(
                "default".to_owned(),
                HashMap::from([("API_KEY".to_owned(), "stale".to_owned())]),
            )]);

            let error = commit_remote_environments(
                dir.path(),
                &vault_id,
                &baseline,
                remote,
                &RemoteSyncTarget::Personal,
                4,
            )
            .expect_err("a stale personal revision must not lower the durable floor");

            assert!(error.contains("older"), "{error}");
            assert_eq!(try_get_all_environments(dir.path()).unwrap(), baseline);
            assert_eq!(
                std::fs::read(dir.path().join("lpm.json")).unwrap(),
                metadata_before
            );
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn organization_remote_commit_rejects_a_version_below_the_durable_floor() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("API_KEY", "current")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            let vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            vault_id::write_org_sync_version(dir.path(), "acme", 5).unwrap();
            let metadata_before = std::fs::read(dir.path().join("lpm.json")).unwrap();
            let remote = HashMap::from([(
                "default".to_owned(),
                HashMap::from([("API_KEY".to_owned(), "stale".to_owned())]),
            )]);

            let error = commit_remote_environments(
                dir.path(),
                &vault_id,
                &baseline,
                remote,
                &RemoteSyncTarget::Organization {
                    slug: "acme".to_owned(),
                },
                4,
            )
            .expect_err("a stale organization revision must not lower the durable floor");

            assert!(error.contains("older"), "{error}");
            assert_eq!(try_get_all_environments(dir.path()).unwrap(), baseline);
            assert_eq!(
                std::fs::read(dir.path().join("lpm.json")).unwrap(),
                metadata_before
            );
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn personal_remote_commit_accepts_the_current_durable_version() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("API_KEY", "current")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            let vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            vault_id::write_personal_sync_version(dir.path(), 5).unwrap();

            let result = commit_remote_environments(
                dir.path(),
                &vault_id,
                &baseline,
                baseline.clone(),
                &RemoteSyncTarget::Personal,
                5,
            )
            .expect("the current durable revision remains valid");

            assert_eq!(result, RemoteEnvironmentCommit::Committed(baseline));
            assert_eq!(vault_id::read_personal_sync_version(dir.path()), Some(5));
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn organization_remote_commit_accepts_the_current_durable_version() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("API_KEY", "current")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            let vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            vault_id::write_org_sync_version(dir.path(), "acme", 5).unwrap();

            let result = commit_remote_environments(
                dir.path(),
                &vault_id,
                &baseline,
                baseline.clone(),
                &RemoteSyncTarget::Organization {
                    slug: "acme".to_owned(),
                },
                5,
            )
            .expect("the current durable revision remains valid");

            assert_eq!(result, RemoteEnvironmentCommit::Committed(baseline));
            assert_eq!(vault_id::read_org_sync_version(dir.path(), "acme"), Some(5));
        });
    }

    fn fill_sync_state_to_the_size_cap(project_dir: &Path, vault_id: &str) {
        let padding = "x".repeat(lpm_common::CONFIG_FILE_SIZE_CAP_BYTES as usize - 128);
        std::fs::create_dir_all(project_dir.join(".lpm")).unwrap();
        std::fs::write(
            project_dir.join(".lpm").join(vault_id::SYNC_STATE_FILE),
            format!(r#"{{"vault":"{vault_id}","sync":{{"padding":"{padding}"}}}}"#),
        )
        .unwrap();
    }

    #[cfg(debug_assertions)]
    #[test]
    fn remote_commit_rolls_back_vault_when_sync_metadata_write_fails() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("BASE", "one")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            let vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            fill_sync_state_to_the_size_cap(dir.path(), &vault_id);
            let remote = HashMap::from([(
                "default".to_owned(),
                HashMap::from([("REMOTE".to_owned(), "two".to_owned())]),
            )]);

            let error = commit_remote_environments(
                dir.path(),
                &vault_id,
                &baseline,
                remote,
                &RemoteSyncTarget::Personal,
                7,
            )
            .expect_err("oversized sync metadata must reject the commit");

            assert!(error.contains("exceeds"), "{error}");
            assert_eq!(try_get_all_environments(dir.path()).unwrap(), baseline);
            assert_eq!(vault_id::read_personal_sync_version(dir.path()), None);
            assert_eq!(
                history::take_outcomes()
                    .last()
                    .map(|recorded| recorded.outcome.clone()),
                Some(history::Outcome::Nothing),
                "a compensation that put the old values back records nothing"
            );
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn organization_remote_commit_rolls_back_without_a_full_latest_clone() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("BASE", "one")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            let vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            fill_sync_state_to_the_size_cap(dir.path(), &vault_id);
            let remote = HashMap::from([(
                "live".to_owned(),
                HashMap::from([("REMOTE".to_owned(), "two".to_owned())]),
            )]);

            let error = commit_remote_environments(
                dir.path(),
                &vault_id,
                &baseline,
                remote,
                &RemoteSyncTarget::Organization {
                    slug: "acme".to_owned(),
                },
                7,
            )
            .expect_err("oversized sync metadata must reject the organization commit");

            assert!(error.contains("exceeds"), "{error}");
            assert_eq!(try_get_all_environments(dir.path()).unwrap(), baseline);
            assert_eq!(vault_id::read_org_sync_version(dir.path(), "acme"), None);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn remote_commit_rejects_malformed_sync_metadata_before_writing_vault() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("BASE", "one")]).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            let vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            std::fs::write(
                dir.path().join("lpm.json"),
                format!(r#"{{"vault":"{vault_id}","vaultSync":[]}}"#),
            )
            .unwrap();
            let remote = HashMap::from([(
                "default".to_owned(),
                HashMap::from([("REMOTE".to_owned(), "two".to_owned())]),
            )]);

            let error = commit_remote_environments(
                dir.path(),
                &vault_id,
                &baseline,
                remote,
                &RemoteSyncTarget::Personal,
                7,
            )
            .expect_err("malformed sync metadata must reject the commit");

            assert!(error.contains("vaultSync"), "{error}");
            assert_eq!(try_get_all_environments(dir.path()).unwrap(), baseline);
            assert_eq!(vault_id::read_personal_sync_version(dir.path()), None);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn personal_remote_commit_rejects_a_vault_id_replaced_after_fetch_started() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("BASE", "one")]).unwrap();
            let fetched_vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            lpm_common::update_lpm_json(dir.path(), |root, _| {
                root.insert("vault".to_owned(), serde_json::json!("replacement-vault"));
                Ok(lpm_common::LpmJsonMutation::Changed(()))
            })
            .unwrap();
            replace_all_environments(dir.path(), &baseline).unwrap();
            let remote = HashMap::from([(
                "default".to_owned(),
                HashMap::from([("REMOTE".to_owned(), "two".to_owned())]),
            )]);

            let result = commit_remote_environments(
                dir.path(),
                &fetched_vault_id,
                &baseline,
                remote,
                &RemoteSyncTarget::Personal,
                7,
            );

            assert!(result.is_err(), "fetched vault was {fetched_vault_id}");
            assert_eq!(try_get_all_environments(dir.path()).unwrap(), baseline);
            assert_eq!(vault_id::read_personal_sync_version(dir.path()), None);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn organization_remote_commit_rejects_a_vault_id_replaced_after_fetch_started() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(dir.path(), &[("BASE", "one")]).unwrap();
            let fetched_vault_id = vault_id::read_vault_id(dir.path()).unwrap();
            let baseline = try_get_all_environments(dir.path()).unwrap();
            lpm_common::update_lpm_json(dir.path(), |root, _| {
                root.insert("vault".to_owned(), serde_json::json!("replacement-vault"));
                Ok(lpm_common::LpmJsonMutation::Changed(()))
            })
            .unwrap();
            replace_all_environments(dir.path(), &baseline).unwrap();
            let remote = HashMap::from([(
                "live".to_owned(),
                HashMap::from([("REMOTE".to_owned(), "two".to_owned())]),
            )]);

            let result = commit_remote_environments(
                dir.path(),
                &fetched_vault_id,
                &baseline,
                remote,
                &RemoteSyncTarget::Organization {
                    slug: "acme".to_owned(),
                },
                9,
            );

            assert!(result.is_err(), "fetched vault was {fetched_vault_id}");
            assert_eq!(try_get_all_environments(dir.path()).unwrap(), baseline);
            assert_eq!(vault_id::read_org_sync_version(dir.path(), "acme"), None);
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn set_accepts_canonical_env_var_names() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();
            set(
                dir.path(),
                &[
                    ("DB_URL", "postgres://x"),
                    ("_HIDDEN", "h"),
                    ("a1b2", "v"),
                    ("API_KEY_2024", "k"),
                ],
            )
            .expect("canonical names must be accepted");
            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn import_no_overwrite() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();

            set(dir.path(), &[("KEY", "original")]).unwrap();

            let env_file = dir.path().join(".env.test");
            std::fs::write(&env_file, "KEY=overwritten\nNEW=added").unwrap();

            let imported = import_env_file(dir.path(), &env_file, false).unwrap();
            assert_eq!(imported.count, 1);

            let secrets = try_get_all(dir.path()).expect("read vault");
            assert_eq!(secrets["KEY"], "original");
            assert_eq!(secrets["NEW"], "added");

            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn import_reports_hidden_characters_only_in_the_values_it_writes() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();

            set(dir.path(), &[("KEPT", "original")]).unwrap();

            let env_file = dir.path().join(".env.test");
            std::fs::write(
                &env_file,
                "KEPT=\u{200B}skipped\nNEW=\"added\u{A0}value\"\nCLEAN=value\nZERO=\u{FEFF}token",
            )
            .unwrap();

            let imported = import_env_file(dir.path(), &env_file, false).unwrap();
            assert_eq!(imported.count, 3);
            let keys: Vec<&str> = imported
                .characters
                .iter()
                .map(|(key, _)| key.as_str())
                .collect();
            assert_eq!(keys, ["NEW", "ZERO"]);
            assert_eq!(
                imported.characters[0].1.characters[0].describe(),
                "\\u{a0} NO-BREAK SPACE at character 6"
            );
            let secrets = try_get_all(dir.path()).expect("read vault");
            assert_eq!(
                secrets["NEW"], "added\u{A0}value",
                "values are stored as given"
            );

            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn import_with_overwrite() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().unwrap();

            set(dir.path(), &[("KEY", "original")]).unwrap();

            let env_file = dir.path().join(".env.test");
            std::fs::write(&env_file, "KEY=overwritten").unwrap();

            let imported = import_env_file(dir.path(), &env_file, true).unwrap();
            assert_eq!(imported.count, 1);

            let secrets = try_get_all(dir.path()).expect("read vault");
            assert_eq!(secrets["KEY"], "overwritten");

            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn initialize_environments_from_files_imports_one_hundred_bounded_sources() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("create project directory");
            let mut initializations = Vec::with_capacity(100);
            for index in 0..100 {
                let environment = format!("environment-{index:03}");
                let source_path = dir.path().join(format!(".env.{environment}"));
                std::fs::write(&source_path, format!("KEY_{index:03}=value-{index}\n"))
                    .expect("write dotenv source");
                initializations.push(EnvironmentFileInitialization {
                    environment,
                    source_path,
                    import_if_present: true,
                    create_if_missing: false,
                });
            }

            let results = initialize_environments_from_files(dir.path(), &initializations, false)
                .expect("initialize environments");

            assert_eq!(results.len(), 100);
            assert!(results.iter().all(|result| {
                result.file_present
                    && result.file_variable_count == 1
                    && result.imported_count == Some(1)
                    && !result.created_empty
            }));
            assert_eq!(
                try_get_all_environments(dir.path())
                    .expect("read environments")
                    .len(),
                100
            );
            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn initialize_environments_from_files_reads_sources_before_locking_the_vault() {
        use std::sync::atomic::Ordering;

        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("create project directory");
            let source_path = dir.path().join(".env");
            std::fs::write(&source_path, "KEY=value\n").expect("write dotenv source");
            ENVIRONMENT_SOURCE_READ_LOCK_PROBE.store(1, Ordering::SeqCst);

            initialize_environments_from_files(
                dir.path(),
                &[EnvironmentFileInitialization {
                    environment: "default".to_owned(),
                    source_path,
                    import_if_present: true,
                    create_if_missing: false,
                }],
                false,
            )
            .expect("initialize environment");

            assert_eq!(
                ENVIRONMENT_SOURCE_READ_LOCK_PROBE.swap(0, Ordering::SeqCst),
                2,
                "dotenv source I/O must complete before the global vault transaction lock is acquired",
            );
            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn environment_inventory_and_initialization_decode_unchanged_vault_once() {
        use std::sync::atomic::Ordering;

        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("create project directory");
            set_env(dir.path(), "default", &[("EXISTING", "value")])
                .expect("seed existing environment");
            let vault_id = vault_id::read_vault_id(dir.path()).expect("read vault id");
            let source_path = dir.path().join(".env");
            std::fs::write(&source_path, "IMPORTED=value\n").expect("write dotenv source");
            ENVIRONMENT_FULL_DECODE_COUNT.store(0, Ordering::SeqCst);

            let snapshot = capture_environment_initialization_snapshot(Some(&vault_id))
                .expect("inspect environment inventory");
            assert_eq!(snapshot.environment_variable_count("default"), Some(1));
            initialize_environments_from_files_with_snapshot(
                dir.path(),
                &[EnvironmentFileInitialization {
                    environment: "default".to_owned(),
                    source_path,
                    import_if_present: true,
                    create_if_missing: false,
                }],
                false,
                snapshot,
            )
            .expect("initialize environment");

            assert_eq!(
                ENVIRONMENT_FULL_DECODE_COUNT.load(Ordering::SeqCst),
                1,
                "an unchanged vault must reuse its decoded inventory during initialization",
            );
            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn environment_initialization_refreshes_a_snapshot_after_a_concurrent_vault_write() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("create project directory");
            set_env(dir.path(), "default", &[("EXISTING", "value")])
                .expect("seed existing environment");
            let vault_id = vault_id::read_vault_id(dir.path()).expect("read vault id");
            let snapshot = capture_environment_initialization_snapshot(Some(&vault_id))
                .expect("capture initialization snapshot");
            set_env(dir.path(), "default", &[("CONCURRENT", "preserved")])
                .expect("write concurrent value");
            let source_path = dir.path().join(".env");
            std::fs::write(&source_path, "IMPORTED=value\n").expect("write dotenv source");

            initialize_environments_from_files_with_snapshot(
                dir.path(),
                &[EnvironmentFileInitialization {
                    environment: "default".to_owned(),
                    source_path,
                    import_if_present: true,
                    create_if_missing: false,
                }],
                false,
                snapshot,
            )
            .expect("initialize environment");

            let environment =
                try_get_all_env(dir.path(), "default").expect("read default environment");
            assert_eq!(
                environment.get("EXISTING").map(String::as_str),
                Some("value")
            );
            assert_eq!(
                environment.get("CONCURRENT").map(String::as_str),
                Some("preserved"),
            );
            assert_eq!(
                environment.get("IMPORTED").map(String::as_str),
                Some("value"),
            );
            cleanup_vault(dir.path());
        });
    }

    #[test]
    fn environment_initialization_bounds_aggregate_source_bytes() {
        let dir = tempfile::tempdir().expect("create project directory");
        let first_path = dir.path().join(".env.first");
        let second_path = dir.path().join(".env.second");
        std::fs::write(&first_path, "FIRST=12345678\n").expect("write first dotenv source");
        std::fs::write(&second_path, "SECOND=12345678\n").expect("write second dotenv source");
        let initializations = [
            EnvironmentFileInitialization {
                environment: "first".to_owned(),
                source_path: first_path,
                import_if_present: true,
                create_if_missing: false,
            },
            EnvironmentFileInitialization {
                environment: "second".to_owned(),
                source_path: second_path,
                import_if_present: true,
                create_if_missing: false,
            },
        ];

        let error = prepare_environment_file_initializations(&initializations, 24)
            .err()
            .expect("aggregate source bytes must be bounded");

        assert_eq!(error, "dotenv sources exceed the 24-byte aggregate limit");
    }

    #[cfg(debug_assertions)]
    #[test]
    fn initialize_environments_from_files_scans_skipped_sources_and_creates_missing_environment() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("create project directory");
            set_env(dir.path(), "environment-000", &[("KEY", "original")])
                .expect("seed existing environment");
            let mut initializations = Vec::with_capacity(33);
            for index in 0..32 {
                let environment = format!("environment-{index:03}");
                let source_path = dir.path().join(format!(".env.{environment}"));
                std::fs::write(&source_path, format!("KEY=value-{index}\n"))
                    .expect("write dotenv source");
                initializations.push(EnvironmentFileInitialization {
                    environment,
                    source_path,
                    import_if_present: index != 0,
                    create_if_missing: false,
                });
            }
            initializations.push(EnvironmentFileInitialization {
                environment: "environment-032".to_owned(),
                source_path: dir.path().join(".env.environment-032"),
                import_if_present: true,
                create_if_missing: true,
            });

            let results = initialize_environments_from_files(dir.path(), &initializations, false)
                .expect("initialize environments");

            assert_eq!(results.len(), 33);
            assert!(results[0].file_present);
            assert_eq!(results[0].file_variable_count, 1);
            assert_eq!(results[0].imported_count, None);
            assert!(!results[0].created_empty);
            assert!(results[1..32].iter().all(|result| {
                result.file_present
                    && result.file_variable_count == 1
                    && result.imported_count == Some(1)
            }));
            assert!(!results[32].file_present);
            assert!(results[32].created_empty);
            assert_eq!(
                try_get_all_env(dir.path(), "environment-000")
                    .expect("read environment")
                    .get("KEY"),
                Some(&"original".to_owned())
            );
            assert_eq!(
                try_get_all_environments(dir.path())
                    .expect("read environments")
                    .len(),
                33
            );
            cleanup_vault(dir.path());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn initialize_environments_from_empty_file_does_not_create_vault_or_gitignore() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("create project directory");
            let source_path = dir.path().join(".env");
            std::fs::write(&source_path, "\n# no assignments\n").expect("write empty dotenv");

            let results = initialize_environments_from_files(
                dir.path(),
                &[EnvironmentFileInitialization {
                    environment: "default".to_owned(),
                    source_path,
                    import_if_present: true,
                    create_if_missing: false,
                }],
                false,
            )
            .expect("inspect empty dotenv");

            assert_eq!(results.len(), 1);
            assert!(results[0].file_present);
            assert_eq!(results[0].file_variable_count, 0);
            assert_eq!(results[0].imported_count, Some(0));
            assert!(!results[0].created_empty);
            assert!(vault_id::read_vault_id(dir.path()).is_none());
            assert!(!dir.path().join(".gitignore").exists());
        });
    }

    #[cfg(debug_assertions)]
    #[test]
    fn initialize_environments_from_files_leaves_no_vault_when_later_source_fails() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("create project directory");
            let valid_source = dir.path().join(".env.first");
            let invalid_source = dir.path().join("not-a-file");
            std::fs::write(&valid_source, "KEY=value\n").expect("write valid dotenv");
            std::fs::create_dir(&invalid_source).expect("create invalid source directory");
            let initializations = [
                EnvironmentFileInitialization {
                    environment: "first".to_owned(),
                    source_path: valid_source,
                    import_if_present: true,
                    create_if_missing: false,
                },
                EnvironmentFileInitialization {
                    environment: "second".to_owned(),
                    source_path: invalid_source,
                    import_if_present: true,
                    create_if_missing: false,
                },
            ];

            let error = initialize_environments_from_files(dir.path(), &initializations, false)
                .expect_err("directory source must fail");

            assert!(error.contains("not-a-file"));
            assert!(vault_id::read_vault_id(dir.path()).is_none());
            assert!(!dir.path().join(".gitignore").exists());
        });
    }

    /// Regression: `replace_all_environments` must wipe local-only environments
    /// AND replace (not merge) per-environment secrets, so a `vars pull` after a
    /// stale local edit ends up byte-identical to the cloud snapshot.
    ///
    /// Mirrors `tests/workflows/tests/env_vault.rs::
    /// env_pull_overwrites_local_state_with_remote_environments` at the
    /// storage layer (no subprocess, no mock registry).
    #[cfg(debug_assertions)]
    #[test]
    fn replace_all_environments_drops_local_only_envs_and_overwrites_each_env() {
        let _lock = crate::test_env_lock::acquire_env_lock();

        let temp_home = tempfile::tempdir().expect("create temp HOME");
        let original_home = crate::test_env_lock::HomeEnvSnapshot::set(temp_home.path());
        let original_force_file_vault = std::env::var_os("LPM_FORCE_FILE_VAULT");

        unsafe {
            std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
        }

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let project = tempfile::tempdir().expect("create temp project dir");

            // Seed: stale `default` (with a key the cloud no longer has) plus a
            // local-only `preview` environment that the cloud doesn't know about.
            set_env(
                project.path(),
                "default",
                &[
                    ("STALE_DEFAULT", "old-default"),
                    ("REMOVE_ME", "local-only"),
                ],
            )
            .expect("seed default env");
            set_env(
                project.path(),
                "preview",
                &[
                    ("PREVIEW_ONLY", "stale-preview"),
                    ("SHARED_ENV", "stale-preview"),
                ],
            )
            .expect("seed preview env");

            // Pre-condition sanity: both environments are populated.
            let pre = try_get_all_environments(project.path())
                .expect("read environments before replacement");
            assert_eq!(pre.len(), 2, "both seeded envs should be present");
            assert!(
                pre.get("default")
                    .is_some_and(|env| env.contains_key("STALE_DEFAULT"))
            );
            assert!(
                pre.get("preview")
                    .is_some_and(|env| env.contains_key("PREVIEW_ONLY"))
            );

            // Pull payload: brand-new `default` keys + a brand-new `live` env.
            // `preview` is intentionally absent — the bug fix must drop it.
            let mut remote = HashMap::new();
            remote.insert(
                "default".to_string(),
                HashMap::from([
                    ("API_URL".to_string(), "https://api.example.com".to_string()),
                    ("SHARED_ENV".to_string(), "remote-default".to_string()),
                ]),
            );
            remote.insert(
                "live".to_string(),
                HashMap::from([("LIVE_ONLY".to_string(), "remote-live".to_string())]),
            );

            replace_all_environments(project.path(), &remote)
                .expect("replace_all_environments should succeed on file backend");

            // Post-condition: vault is byte-identical to the remote snapshot.
            let post_default = try_get_all_env(project.path(), "default")
                .expect("read replaced default environment");
            assert_eq!(
                post_default.len(),
                2,
                "default should contain only the remote keys"
            );
            assert_eq!(
                post_default.get("API_URL").map(String::as_str),
                Some("https://api.example.com")
            );
            assert_eq!(
                post_default.get("SHARED_ENV").map(String::as_str),
                Some("remote-default")
            );
            assert!(
                !post_default.contains_key("STALE_DEFAULT"),
                "stale local key must be removed, not merged"
            );
            assert!(
                !post_default.contains_key("REMOVE_ME"),
                "stale local key must be removed, not merged"
            );

            let post_live =
                try_get_all_env(project.path(), "live").expect("read replaced live environment");
            assert_eq!(post_live.len(), 1);
            assert_eq!(
                post_live.get("LIVE_ONLY").map(String::as_str),
                Some("remote-live")
            );

            let post_preview = try_get_all_env(project.path(), "preview")
                .expect("read removed preview environment");
            assert!(
                post_preview.is_empty(),
                "local-only environments must be wiped during pull overwrite, got: {post_preview:?}"
            );

            let post_all = try_get_all_environments(project.path())
                .expect("read environments after replacement");
            assert_eq!(post_all.len(), 2, "exactly the remote envs should remain");
            assert!(post_all.contains_key("default"));
            assert!(post_all.contains_key("live"));
            assert!(!post_all.contains_key("preview"));

            cleanup_vault(project.path());
        }));

        unsafe {
            match original_force_file_vault {
                Some(value) => std::env::set_var("LPM_FORCE_FILE_VAULT", value),
                None => std::env::remove_var("LPM_FORCE_FILE_VAULT"),
            }
        }
        original_home.restore();

        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    #[ignore = "manual isolated-process peak-RSS profile"]
    fn audit_vault_performance_profile() {
        let case = std::env::var("LPM_AUDIT_PERF_CASE").expect("LPM_AUDIT_PERF_CASE");
        let checksum = match case.as_str() {
            "selected" => {
                let mut json = String::with_capacity(15 * 1024 * 1024);
                json.push_str(r#"{"environments":{"default":{"TARGET":"selected"}"#);
                let value = "x".repeat(14_000);
                for environment in 0..16 {
                    json.push_str(&format!(r#","environment-{environment}":{{"#));
                    for key in 0..64 {
                        if key > 0 {
                            json.push(',');
                        }
                        json.push_str(&format!(r#""KEY_{key}":"{value}""#));
                    }
                    json.push('}');
                }
                json.push_str("}}");
                let selected = crate::selected_environment::parse(&json, "default")
                    .expect("select environment")
                    .into_selected()
                    .expect("default environment");
                selected.values().map(String::len).sum()
            }
            "quoted" => {
                let repetitions = 7 * 1024 * 1024;
                let mut dotenv = String::with_capacity(repetitions * 2 + 8);
                dotenv.push_str("VALUE=\"");
                for _ in 0..repetitions {
                    dotenv.push_str("\\n");
                }
                dotenv.push_str("\"\n");
                parse_env_content(&dotenv)["VALUE"].len()
            }
            "merge" => {
                let value = "x".repeat(48_000);
                let latest = HashMap::from([(
                    "default".to_owned(),
                    (0..256)
                        .map(|index| (format!("LOCAL_{index}"), value.clone()))
                        .collect(),
                )]);
                let baseline = latest.clone();
                let remote = HashMap::from([(
                    "live".to_owned(),
                    HashMap::from([("REMOTE".to_owned(), "value".to_owned())]),
                )]);
                let (merged, _) = merge_organization_environments(latest, &baseline, remote)
                    .expect("merge environments");
                merged.values().map(HashMap::len).sum()
            }
            "import" => {
                let value = "x".repeat(48_000);
                let parsed = (0..256)
                    .map(|index| (format!("KEY_{index}"), value.clone()))
                    .collect::<HashMap<_, _>>()
                    .into();
                let mut secrets = HashMap::new();
                let imported = merge_imported_secrets(&mut secrets, parsed, false).count;
                imported + secrets.values().map(String::len).sum::<usize>()
            }
            "digest" => with_forced_file_vault_backend(|| {
                use std::io::Write as _;

                let root = crate::lpm_root_dir().expect("temporary vault home");
                let vaults = root.join("vaults");
                std::fs::create_dir_all(&vaults).expect("create vault directory");
                let path = vaults.join("profile.enc");
                let mut file = std::fs::File::create(&path).expect("create digest fixture");
                let chunk = [b'x'; 64 * 1024];
                for _ in 0..240 {
                    file.write_all(&chunk).expect("write digest fixture");
                }
                file.sync_all().expect("persist digest fixture");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                        .expect("secure digest fixture");
                }
                crate::storage_transaction::with_vault_transaction(|directory| {
                    directory
                        .open_or_create_directory("vaults")?
                        .sha256_owner_only_file("profile.enc", "profile encrypted vault")?
                        .map(|digest| digest.iter().map(|byte| *byte as usize).sum())
                        .ok_or_else(|| "missing digest fixture".to_owned())
                })
                .expect("hash digest fixture")
            }),
            "fallback-key" => with_forced_file_vault_backend(|| {
                crate::fallback::profile_file_data_key_reuse()
                    .expect("create and reuse fallback data key")
            }),
            "generate-maintainer" => {
                let path = std::env::var("LPM_AUDIT_PERF_FIXTURE").expect("LPM_AUDIT_PERF_FIXTURE");
                let plaintext = vec![b'x'; 15 * 1024 * 1024];
                let encrypted = crate::crypto::encrypt_vault_payload(
                    &[27u8; 32],
                    &plaintext,
                    crate::crypto::VaultScope::Organization("acme"),
                    "00000000-0000-4000-8000-000000000001",
                    "profile-maintainer",
                    7,
                )
                .expect("encrypt maintainer fixture");
                std::fs::write(path, &encrypted).expect("write maintainer fixture");
                encrypted.len()
            }
            "maintainer" => {
                let path = std::env::var("LPM_AUDIT_PERF_FIXTURE").expect("LPM_AUDIT_PERF_FIXTURE");
                let encrypted = std::fs::read_to_string(path).expect("read maintainer fixture");
                assert_eq!(encrypted.len(), 20_971_561);
                15 * 1024 * 1024
            }
            _ => panic!("unknown performance profile: {case}"),
        };
        println!("{case}:{checksum}");
        std::hint::black_box(checksum);
    }

    #[test]
    fn try_get_run_environment_for_project_vault_matches_manifest_lookup_and_rejects_unsafe_ids() {
        with_forced_file_vault_backend(|| {
            let project = tempfile::tempdir().expect("create project tempdir");
            set_env(project.path(), "default", &[("API_KEY", "secret-123")])
                .expect("seed project vault");
            let vault_id = vault_id::read_vault_id(project.path()).expect("manifest vault id");

            // Drop the process-local link cache so the fused transaction exercises link verification.
            forget_listed(&vault_id);
            let via_direct =
                try_get_run_environment_for_project_vault(project.path(), Some(&vault_id), None)
                    .expect("direct project vault read should succeed");
            assert_eq!(
                via_direct.values.get("API_KEY").map(String::as_str),
                Some("secret-123")
            );

            let via_manifest =
                try_get_run_environment(project.path(), None).expect("manifest lookup");
            assert_eq!(via_direct, via_manifest);

            let unsafe_result =
                try_get_run_environment_for_project_vault(project.path(), Some("../escape"), None)
                    .expect("unsafe vault ids should be ignored like read_vault_id");
            assert!(unsafe_result.values.is_empty());

            let empty_result =
                try_get_run_environment_for_project_vault(project.path(), None, None)
                    .expect("missing vault id should return default environment");
            assert!(empty_result.values.is_empty());
        });
    }

    #[test]
    fn select_run_environment_excluding_overrides_refuses_omitted_default_fallback_and_allows_in_window_fallback()
     {
        // Case 1: Production-only window kept an empty `production` map while
        // projecting out `default`. Fallback to `default` must fail closed.
        let prod_only_empty = StoredEnvironmentsWithProtection {
            values: HashMap::from([("production".to_owned(), HashMap::new())]),
            overrides: std::collections::BTreeMap::new(),
            protection: EffectiveProtection::Unprotected,
            brokered: EffectiveBrokered::None,
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        let err =
            select_run_environment_excluding_overrides(prod_only_empty, true, Some("production"))
                .expect_err("empty production with omitted default must refuse with ScopeDenied");
        let parsed = broker::parse_env_broker_error(&err).expect("structured broker error");
        assert_eq!(parsed.code, lpm_common::ENV_BROKER_SCOPE_DENIED);

        // Case 2: Production-only window projected the whole blob to `{}`
        // (parsed with `parse_all_exact`, so `default` is absent). Fallback
        // must fail closed.
        let prod_only_absent = StoredEnvironmentsWithProtection {
            values: HashMap::new(),
            overrides: std::collections::BTreeMap::new(),
            protection: EffectiveProtection::Unprotected,
            brokered: EffectiveBrokered::None,
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        let err2 =
            select_run_environment_excluding_overrides(prod_only_absent, true, Some("production"))
                .expect_err("absent production with omitted default must refuse with ScopeDenied");
        assert_eq!(
            broker::parse_env_broker_error(&err2).unwrap().code,
            lpm_common::ENV_BROKER_SCOPE_DENIED
        );

        // Case 3: Development-only window projected out `production`, leaving
        // `default` intact. An absent dev env (`preview`) must fall back cleanly
        // to `default`.
        let dev_only_with_default = StoredEnvironmentsWithProtection {
            values: HashMap::from([(
                "default".to_owned(),
                HashMap::from([("DB_URL".to_owned(), "postgres://dev".to_owned())]),
            )]),
            overrides: std::collections::BTreeMap::new(),
            protection: EffectiveProtection::Unprotected,
            brokered: EffectiveBrokered::None,
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        let preview = select_run_environment_excluding_overrides(
            dev_only_with_default,
            true,
            Some("preview"),
        )
        .expect("in-window absent dev env must fall back to present default");
        assert_eq!(preview.values_environment, "default");
        assert_eq!(
            preview.values.get("DB_URL").map(String::as_str),
            Some("postgres://dev")
        );

        // Case 4: Production-only project with no `default` key at all: reading
        // `None` (`default` without fallback) under a dev-only window succeeds
        // with empty values rather than a false ScopeDenied.
        let no_default_project = StoredEnvironmentsWithProtection {
            values: HashMap::new(),
            overrides: std::collections::BTreeMap::new(),
            protection: EffectiveProtection::Unprotected,
            brokered: EffectiveBrokered::None,
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        let empty_default =
            select_run_environment_excluding_overrides(no_default_project, true, None)
                .expect("explicit default read without fallback must not false-deny");
        assert_eq!(empty_default.values_environment, "default");
        assert!(empty_default.values.is_empty());

        // Case 5: Overrides-only projection (`values_projected: true`,
        // `values_blob_projected: false`) does not falsely deny fallback when
        // the values blob itself was complete.
        let overrides_only_projected = StoredEnvironmentsWithProtection {
            values: HashMap::new(),
            overrides: std::collections::BTreeMap::new(),
            protection: EffectiveProtection::Unprotected,
            brokered: EffectiveBrokered::None,
            values_projected: true,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        let allowed = select_run_environment_excluding_overrides(
            overrides_only_projected,
            false,
            Some("preview"),
        )
        .expect("overrides-only projection must not false-deny when values blob was unprojected");
        assert_eq!(allowed.values_environment, "default");
        assert!(allowed.values.is_empty());
    }

    fn sample_brokered_mirror(env: &str, key: &str) -> BrokeredMirror {
        BrokeredMirror(std::collections::BTreeMap::from([(
            env.to_owned(),
            std::collections::BTreeMap::from([(
                key.to_owned(),
                BrokeredKeyEntry {
                    binding_id: "b-pg-1".to_owned(),
                    generation: 1,
                    kind: "postgresql".to_owned(),
                    label: "Supabase transaction pooler".to_owned(),
                    hidden_form: "postgresql://postgres:[hidden]@db.example.test:5432/postgres"
                        .to_owned(),
                    placeholder_shape: "pg-uri".to_owned(),
                },
            )]),
        )]))
    }

    #[test]
    fn named_environment_with_brokered_binding_does_not_fall_back_to_default_raw_values() {
        let mirror = sample_brokered_mirror("prod", "DATABASE_URL");
        let default_values = HashMap::from([(
            "default".to_owned(),
            HashMap::from([("DATABASE_URL".to_owned(), "postgres://dev-local".to_owned())]),
        )]);

        let stored = StoredEnvironmentsWithProtection {
            values: default_values.clone(),
            overrides: std::collections::BTreeMap::new(),
            protection: EffectiveProtection::Protected(ProtectionRecord::empty("proj-1")),
            brokered: EffectiveBrokered::Mirror(mirror.clone()),
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        assert_eq!(stored.environment_names(), vec!["default", "prod"]);

        let prod_excl = stored.run_environment_excluding_overrides(Some("prod"));
        assert_eq!(prod_excl.values_environment, "prod");
        assert!(prod_excl.values.is_empty());

        let prod_selected = select_run_environment_excluding_overrides(stored, false, Some("prod"))
            .expect("select prod");
        assert_eq!(prod_selected.values_environment, "prod");
        assert!(prod_selected.values.is_empty());

        let all_run = AllRunEnvironments {
            values: default_values,
            overrides: HashMap::new(),
            overrides_identity: None,
            protection: EffectiveProtection::Protected(ProtectionRecord::empty("proj-1")),
            brokered: EffectiveBrokered::Mirror(mirror),
            has_brokered_credentials: true,
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        assert_eq!(all_run.environment_names(), vec!["default", "prod"]);
        let prod_run = all_run.run_environment(Some("prod"));
        assert_eq!(prod_run.values_environment, "prod");
        assert!(prod_run.values.is_empty());

        // Named environment without its own bindings does NOT inherit `default` bindings,
        // and still falls back to `default` raw values when `staging` has none of its own.
        let staging_run = all_run.run_environment(Some("staging"));
        assert_eq!(staging_run.values_environment, "default");
        assert_eq!(
            staging_run.values.get("DATABASE_URL").map(String::as_str),
            Some("postgres://dev-local")
        );
        assert_eq!(
            staging_run.brokered.environment_entries("staging"),
            Ok(None)
        );
    }

    #[test]
    fn unreadable_brokered_mirror_suppresses_default_fallback_and_blocks_cloud_sync() {
        let mirror = sample_brokered_mirror("prod", "DATABASE_URL");
        assert!(check_sync_allowed_for_brokered(&EffectiveBrokered::None).is_ok());
        assert!(check_sync_allowed_for_brokered(&EffectiveBrokered::Mirror(mirror)).is_err());
        assert!(
            check_sync_allowed_for_brokered(&EffectiveBrokered::FailClosed {
                reason: "corrupt".to_owned(),
            })
            .is_err()
        );

        let stored = StoredEnvironmentsWithProtection {
            values: HashMap::from([(
                "default".to_owned(),
                HashMap::from([("SECRET".to_owned(), "dev-secret".to_owned())]),
            )]),
            overrides: std::collections::BTreeMap::new(),
            protection: EffectiveProtection::Protected(ProtectionRecord::empty("proj-1")),
            brokered: EffectiveBrokered::FailClosed {
                reason: "corrupt mirror".to_owned(),
            },
            values_projected: false,
            cross_class_tainted_keys: std::collections::BTreeSet::new(),
        };
        let prod = stored.run_environment_excluding_overrides(Some("prod"));
        assert_eq!(prod.values_environment, "prod");
        assert!(prod.values.is_empty());
    }

    #[test]
    fn delete_env_refuses_converted_brokered_key_and_preserves_values_item_when_emptied() {
        with_forced_file_vault_backend(|| {
            let project = tempfile::tempdir().expect("project");
            std::fs::write(
                project.path().join("lpm.json"),
                r#"{"name":"brokered-delete-test","vault":"proj-broker-del"}"#,
            )
            .expect("write lpm.json");

            set_env(project.path(), "default", &[("APP_NAME", "acme")]).expect("set raw key");

            let prot = ProtectionRecord::empty("proj-broker-del");
            let mirror = sample_brokered_mirror("default", "DATABASE_URL");
            test_protection::plant_protected_project(project.path(), &prot, Some(&mirror))
                .expect("seed protected + brokered mirror");

            // Deleting a brokered key (even though absent from raw values) must fail closed.
            let err = delete_env(
                project.path(),
                "default",
                &["DATABASE_URL"],
                &history::Source::new(history::Action::Delete),
            )
            .expect_err("deleting a brokered key must be refused");
            assert!(
                parse_env_hidden_weaken_refused(&err).is_some(),
                "unexpected error: {err}"
            );

            // Deleting the last raw key succeeds and keeps the values item intact on disk.
            let removed = delete_env(
                project.path(),
                "default",
                &["APP_NAME"],
                &history::Source::new(history::Action::Delete),
            )
            .expect("delete raw key");
            assert_eq!(removed, vec!["APP_NAME".to_owned()]);

            let after = fallback::read_all_environments("proj-broker-del").expect("read vault");
            assert!(
                after.is_some(),
                "values item must remain present as empty environments map"
            );
            assert!(after.unwrap().get("default").is_none_or(HashMap::is_empty));
        });
    }

    #[test]
    fn check_values_writable_for_keys_refuses_converted_brokered_key_upfront() {
        with_forced_file_vault_backend(|| {
            let project = tempfile::tempdir().expect("project");
            std::fs::write(
                project.path().join("lpm.json"),
                r#"{"name":"brokered-preflight","vault":"proj-broker-pre"}"#,
            )
            .expect("write lpm.json");
            set_env(project.path(), "default", &[("APP_NAME", "acme")]).expect("seed");

            let prot = ProtectionRecord::empty("proj-broker-pre");
            let mirror = sample_brokered_mirror("default", "DATABASE_URL");
            test_protection::plant_protected_project(project.path(), &prot, Some(&mirror))
                .expect("seed brokered mirror");

            let err = check_values_writable_for_keys(project.path(), "default", &["DATABASE_URL"])
                .expect_err("brokered key preflight must fail upfront");
            assert!(
                parse_env_hidden_weaken_refused(&err).is_some(),
                "expected weaken_refused, got: {err}"
            );

            // Unrelated raw key preflight succeeds.
            check_values_writable_for_keys(project.path(), "default", &["APP_NAME"])
                .expect("non-brokered key preflight should succeed");
        });
    }

    #[test]
    fn set_env_with_schema_aborts_when_schema_snapshot_or_payload_digest_changes() {
        with_forced_file_vault_backend(|| {
            let project = tempfile::tempdir().expect("project");
            std::fs::write(
                project.path().join("lpm.json"),
                r#"{"name":"stale-write","vault":"proj-stale-write"}"#,
            )
            .expect("write lpm.json");
            set_env(project.path(), "default", &[("POOL", "6")]).expect("seed");

            let source = history::Source::new(history::Action::Set);
            let stale_snapshot = || Err("env.source_changed at lpm.json".to_owned());
            let source_err = set_env_with_schema(
                project.path(),
                "default",
                &[("POOL", "9")],
                &SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: Some(&stale_snapshot),
                    expected_payload_digest: None,
                },
                &source,
            )
            .expect_err("stale schema snapshot must abort write");
            assert!(matches!(source_err, ValidatedWriteError::SourceChanged(_)));

            let wrong_digest = [0xABu8; 32];
            let payload_err = set_env_with_schema(
                project.path(),
                "default",
                &[("POOL", "9")],
                &SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: None,
                    expected_payload_digest: Some(Some(wrong_digest)),
                },
                &source,
            )
            .expect_err("mismatched payload digest must abort write");
            assert!(matches!(
                payload_err,
                ValidatedWriteError::PayloadChanged(_)
            ));

            let stored = try_get_env(project.path(), "default", "POOL").expect("read back");
            assert_eq!(stored.as_deref(), Some("6"));
        });
    }

    #[test]
    fn concurrent_first_write_merges_instead_of_overwriting_existing_vault() {
        with_forced_file_vault_backend(|| {
            let race_dir = tempfile::tempdir().expect("race dir");
            std::fs::write(
                race_dir.path().join("lpm.json"),
                r#"{"name":"race-single","vault":"proj-race-single"}"#,
            )
            .expect("write");
            set_env(race_dir.path(), "other", &[("KEPT", "precious")]).expect("seed KEPT");
            std::fs::write(
                race_dir.path().join("lpm.json"),
                r#"{"name":"race-single"}"#,
            )
            .expect("strip vault id");

            let race_path = race_dir.path().to_path_buf();
            let inject_vault_id = move || {
                std::fs::write(
                    race_path.join("lpm.json"),
                    r#"{"name":"race-single","vault":"proj-race-single"}"#,
                )
                .expect("re-inject vault id");
                Ok(())
            };
            let source = history::Source::new(history::Action::Set);
            set_env_with_schema(
                race_dir.path(),
                "dev",
                &[("ADDED", "yes")],
                &SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: Some(&inject_vault_id),
                    expected_payload_digest: None,
                },
                &source,
            )
            .expect("concurrent write should merge cleanly");

            assert_eq!(
                try_get_env(race_dir.path(), "other", "KEPT")
                    .expect("read KEPT")
                    .as_deref(),
                Some("precious")
            );
            assert_eq!(
                try_get_env(race_dir.path(), "dev", "ADDED")
                    .expect("read ADDED")
                    .as_deref(),
                Some("yes")
            );
        });
    }

    #[test]
    fn rejected_write_and_invalid_key_import_never_create_vault_id_or_folder_link() {
        with_forced_file_vault_backend(|| {
            let project = tempfile::tempdir().expect("project");
            std::fs::write(
                project.path().join("lpm.json"),
                r#"{"name":"clean-reject"}"#,
            )
            .expect("write lpm.json");
            let source = history::Source::new(history::Action::Import);
            let err = import_env_content_with_schema(
                project.path(),
                Some("default"),
                "1BAD=value\n",
                true,
                &SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: None,
                    expected_payload_digest: None,
                },
                &source,
            )
            .expect_err("invalid key name must fail");
            assert!(matches!(err, ValidatedWriteError::Storage(_)));
            assert_eq!(vault_id::read_vault_id(project.path()), None);

            // Preassigned empty vault: rejected schema write must not create a folder link.
            let linked_dir = tempfile::tempdir().expect("linked");
            std::fs::write(
                linked_dir.path().join("lpm.json"),
                r#"{"name":"preassigned","vault":"proj-no-link-on-reject"}"#,
            )
            .expect("write");
            let schema: lpm_env::EnvSchema =
                serde_json::from_str(r#"{"vars":{"PORT":{"format":"integer"}}}"#).unwrap();
            let err = set_env_with_schema(
                linked_dir.path(),
                "default",
                &[("PORT", "abc")],
                &SchemaWriteCheck {
                    schema: Some(&schema),
                    verify_snapshot: None,
                    expected_payload_digest: None,
                },
                &history::Source::new(history::Action::Set),
            )
            .expect_err("invalid integer must fail");
            assert!(matches!(err, ValidatedWriteError::Validation(_)));
            // Because the rejected write did not claim a link, a second checkout
            // pointing at the same vault ID must remain unblocked (not Unlinked).
            let other_checkout = tempfile::tempdir().expect("other checkout");
            std::fs::write(
                other_checkout.path().join("lpm.json"),
                r#"{"name":"preassigned","vault":"proj-no-link-on-reject"}"#,
            )
            .expect("write other lpm.json");
            assert_eq!(
                folder_link(other_checkout.path()).expect("read other folder link"),
                Some(FolderLink::Linked)
            );
        });
    }

    #[test]
    fn override_change_with_schema_enforces_payload_digest_and_inherited_default_brokered() {
        with_forced_file_vault_backend(|| {
            let project = tempfile::tempdir().expect("project");
            std::fs::write(
                project.path().join("lpm.json"),
                r#"{"name":"ov-cas","vault":"proj-ov-cas"}"#,
            )
            .expect("write lpm.json");
            set_env(project.path(), "default", &[("APP_NAME", "demo")]).expect("seed");
            let mirror = sample_brokered_mirror("default", "DATABASE_URL");
            let record = ProtectionRecord::empty("proj-ov-cas");
            test_protection::plant_protected_project(project.path(), &record, Some(&mirror))
                .expect("plant protection");

            // 1. Wrong payload digest aborts even when `schema` is `None`.
            let edit = overrides::Edit::Set {
                environment: "default".to_owned(),
                key: "APP_NAME".to_owned(),
                value: zeroize::Zeroizing::new("local-demo".to_owned()),
            };
            let digest_err = overrides::change_with_schema(
                project.path(),
                &[edit],
                &SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: None,
                    expected_payload_digest: Some(Some([0xABu8; 32])),
                },
            )
            .expect_err("mismatched payload digest must abort override write");
            assert!(matches!(digest_err, ValidatedWriteError::PayloadChanged(_)));

            // 2. Setting an override on empty `stage` for a `default` brokered key is refused.
            let stage_broker_edit = overrides::Edit::Set {
                environment: "stage".to_owned(),
                key: "DATABASE_URL".to_owned(),
                value: zeroize::Zeroizing::new("postgres://raw".to_owned()),
            };
            let broker_err = overrides::change_with_schema(
                project.path(),
                &[stage_broker_edit],
                &SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: None,
                    expected_payload_digest: None,
                },
            )
            .expect_err("inherited default brokered key must block override on empty stage");
            assert!(matches!(broker_err, ValidatedWriteError::Storage(_)));
        });
    }

    #[test]
    fn unlinked_folder_is_refused_before_stored_value_validation_and_noop_import() {
        with_forced_file_vault_backend(|| {
            let owner = tempfile::tempdir().expect("owner");
            std::fs::write(
                owner.path().join("lpm.json"),
                r#"{"name":"owner-proj","vault":"proj-unlinked-oracle"}"#,
            )
            .expect("write owner");
            set_env(
                owner.path(),
                "default",
                &[("STRIPE_SECRET_KEY", "sk_live_1")],
            )
            .expect("seed");

            let intruder = tempfile::tempdir().expect("intruder");
            std::fs::write(
                intruder.path().join("lpm.json"),
                r#"{"name":"intruder","vault":"proj-unlinked-oracle"}"#,
            )
            .expect("write intruder");

            let schema: lpm_env::EnvSchema = serde_json::from_str(
                r#"{
                    "vars": { "PROBE": {}, "STRIPE_SECRET_KEY": {} },
                    "groups": { "g": { "mode": "exactlyOne", "vars": ["PROBE", "STRIPE_SECRET_KEY"] } }
                }"#,
            )
            .unwrap();
            let set_err = set_env_with_schema(
                intruder.path(),
                "default",
                &[("PROBE", "x")],
                &SchemaWriteCheck {
                    schema: Some(&schema),
                    verify_snapshot: None,
                    expected_payload_digest: None,
                },
                &history::Source::new(history::Action::Set),
            )
            .expect_err("unlinked folder must be refused before schema validation");
            assert!(
                matches!(&set_err, ValidatedWriteError::Storage(msg) if links::is_refusal(msg)),
                "expected link refusal, got {set_err:?}"
            );

            let import_err = import_env_content_with_schema(
                intruder.path(),
                Some("default"),
                "STRIPE_SECRET_KEY=guess\n",
                false,
                &SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: None,
                    expected_payload_digest: None,
                },
                &history::Source::new(history::Action::Import),
            )
            .expect_err("unlinked folder no-op import must still be refused");
            assert!(
                matches!(&import_err, ValidatedWriteError::Storage(msg) if links::is_refusal(msg)),
                "expected link refusal, got {import_err:?}"
            );
        });
    }

    #[test]
    fn first_write_manifest_change_before_vault_id_aborts_set_and_import_without_creating_vault() {
        with_forced_file_vault_backend(|| {
            for is_import in [false, true] {
                let project = tempfile::tempdir().expect("project");
                let initial = r#"{"name":"first-write-race","envSchema":{"vars":{"PORT":{}}}}"#;
                std::fs::write(project.path().join("lpm.json"), initial).expect("write initial");

                let mutated_path = project.path().join("lpm.json");
                let initial_owned = initial.to_owned();
                let verify = || {
                    let current = std::fs::read_to_string(&mutated_path).unwrap_or_default();
                    if current != initial_owned {
                        Err("env.source_changed at lpm.json".to_owned())
                    } else {
                        Ok(())
                    }
                };

                let hook_path = project.path().join("lpm.json");
                BEFORE_VAULT_ID_IS_CREATED.with(|slot| {
                    *slot.borrow_mut() = Some(Box::new(move || {
                        std::fs::write(
                            &hook_path,
                            r#"{"name":"first-write-race","envSchema":{"vars":{"PORT":{"format":"port"}}}}"#,
                        )
                        .expect("mutate lpm.json");
                    }));
                });

                let check = SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: Some(&verify),
                    expected_payload_digest: None,
                };
                let result = if is_import {
                    import_env_content_with_schema(
                        project.path(),
                        Some("default"),
                        "PORT=abc\n",
                        true,
                        &check,
                        &history::Source::new(history::Action::Import),
                    )
                    .map(|_| ())
                } else {
                    set_env_with_schema(
                        project.path(),
                        "default",
                        &[("PORT", "abc")],
                        &check,
                        &history::Source::new(history::Action::Set),
                    )
                    .map(|_| ())
                };
                let err = result.expect_err("manifest change before vault creation must abort");
                assert!(
                    matches!(err, ValidatedWriteError::SourceChanged(_)),
                    "expected SourceChanged, got {err:?}"
                );
                assert!(
                    vault_id::read_vault_id(project.path()).is_none(),
                    "aborted first write must not persist a vault id into lpm.json"
                );
            }
        });
    }

    #[test]
    fn change_checked_refuses_non_default_override_of_inherited_default_brokered_key() {
        with_forced_file_vault_backend(|| {
            let project = tempfile::tempdir().expect("project");
            std::fs::write(
                project.path().join("lpm.json"),
                r#"{"name":"ov-checked","vault":"proj-ov-checked"}"#,
            )
            .expect("write lpm.json");
            set_env(project.path(), "default", &[("APP_NAME", "demo")]).expect("seed");
            let mirror = sample_brokered_mirror("default", "DATABASE_URL");
            let record = ProtectionRecord::empty("proj-ov-checked");
            test_protection::plant_protected_project(project.path(), &record, Some(&mirror))
                .expect("plant protection");

            let checked =
                overrides::check_before_values(project.path(), "stage", &["DATABASE_URL"])
                    .expect("preflight without decrypting");

            let err = overrides::change_checked(
                project.path(),
                &checked,
                &[overrides::Edit::Set {
                    environment: "stage".to_owned(),
                    key: "DATABASE_URL".to_owned(),
                    value: zeroize::Zeroizing::new("postgres://raw".to_owned()),
                }],
            )
            .expect_err("change_checked must refuse inherited default brokered key on empty stage");
            assert!(
                err.contains("converted key") && err.contains("DATABASE_URL"),
                "unexpected error: {err}"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn symlink_switch_between_link_precheck_and_commit_refuses_unlinked_target() {
        with_forced_file_vault_backend(|| {
            let root = tempfile::tempdir().expect("root");
            let linked_dir = root.path().join("linked");
            let unlinked_dir = root.path().join("unlinked");
            std::fs::create_dir_all(&linked_dir).expect("create linked");
            std::fs::create_dir_all(&unlinked_dir).expect("create unlinked");
            let manifest = r#"{"name":"symlink-recheck","vault":"proj-symlink-recheck"}"#;
            std::fs::write(linked_dir.join("lpm.json"), manifest).expect("write linked");
            std::fs::write(unlinked_dir.join("lpm.json"), manifest).expect("write unlinked");

            set_env(&linked_dir, "default", &[("SEED", "1")]).expect("seed and link");
            // Clear the in-process listed cache so precheck exercises `links::require`.
            LISTED_FOLDERS.lock().unwrap().clear();

            let link_path = root.path().join("active-project");
            std::os::unix::fs::symlink(&linked_dir, &link_path).expect("symlink linked");

            let switch_link = link_path.clone();
            let switch_target = unlinked_dir;
            let verify = move || {
                std::fs::remove_file(&switch_link).expect("remove old symlink");
                std::os::unix::fs::symlink(&switch_target, &switch_link)
                    .expect("repoint symlink to unlinked");
                Ok(())
            };

            let err = set_env_with_schema(
                &link_path,
                "default",
                &[("NEW_KEY", "val")],
                &SchemaWriteCheck {
                    schema: None,
                    verify_snapshot: Some(&verify),
                    expected_payload_digest: None,
                },
                &history::Source::new(history::Action::Set),
            )
            .expect_err(
                "repointing project symlink to an unlinked folder before commit must be refused",
            );
            assert!(
                matches!(&err, ValidatedWriteError::Storage(msg) if links::is_refusal(msg)),
                "expected link refusal, got {err:?}"
            );
        });
    }

    #[test]
    fn initialize_environments_honors_digest_last_write_wins_and_fallback_dropped() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            let schema: lpm_env::EnvSchema =
                serde_json::from_str(r#"{"vars":{"PORT":{"format":"port"}}}"#).unwrap();

            // Seed `default` with a key that a named env will stop inheriting.
            set_env(dir.path(), "default", &[("SHARED_DEFAULT", "1")]).expect("seed default");

            let env_first = dir.path().join(".env.staging.first");
            let env_second = dir.path().join(".env.staging.second");
            std::fs::write(&env_first, "PORT=not-a-port\n").unwrap();
            std::fs::write(&env_second, "PORT=8080\n").unwrap();

            let initializations = vec![
                EnvironmentFileInitialization {
                    environment: "staging".to_owned(),
                    source_path: env_first,
                    import_if_present: true,
                    create_if_missing: false,
                },
                EnvironmentFileInitialization {
                    environment: "staging".to_owned(),
                    source_path: env_second,
                    import_if_present: true,
                    create_if_missing: false,
                },
            ];

            // Stale expected_payload_digest must fail with PayloadChanged.
            let stale_check = SchemaWriteCheck {
                schema: Some(&schema),
                verify_snapshot: None,
                expected_payload_digest: Some(Some([0xAA; 32])),
            };
            let stale_err = initialize_environments_from_files_inner(
                dir.path(),
                &initializations,
                true,
                None,
                Some(&stale_check),
                &history::Source::new(history::Action::InitFromFiles),
            )
            .expect_err("stale payload digest must be rejected");
            assert!(
                matches!(stale_err.error, ValidatedWriteError::PayloadChanged(_)),
                "expected PayloadChanged, got {stale_err:?}"
            );

            // Overlapping sources targeting `staging` with overwrite=true must
            // validate last-write-wins (`8080`) and report `SHARED_DEFAULT` in
            // `fallback_dropped_keys`.
            let valid_check = SchemaWriteCheck {
                schema: Some(&schema),
                verify_snapshot: None,
                expected_payload_digest: None,
            };
            let results = initialize_environments_from_files_inner(
                dir.path(),
                &initializations,
                true,
                None,
                Some(&valid_check),
                &history::Source::new(history::Action::InitFromFiles),
            )
            .expect("last-write-wins overlapping init should succeed");
            assert_eq!(
                results
                    .iter()
                    .flat_map(|r| r.fallback_dropped_keys.iter().cloned())
                    .collect::<Vec<_>>(),
                vec!["SHARED_DEFAULT".to_owned()]
            );
            let all_envs = try_get_all_environments(dir.path()).expect("read all environments");
            assert_eq!(
                all_envs
                    .get("staging")
                    .and_then(|env| env.get("PORT"))
                    .map(String::as_str),
                Some("8080")
            );
            cleanup_vault(dir.path());
        });
    }

    #[test]
    fn copy_environment_honors_expected_payload_digest_and_reports_fallback_dropped() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            set_env(
                dir.path(),
                "default",
                &[("SHARED_DEFAULT", "1"), ("OTHER_DEFAULT", "2")],
            )
            .expect("seed default");
            set_env(dir.path(), "source", &[("COPIED_KEY", "ok")]).expect("seed source");

            let stale_check = SchemaWriteCheck {
                schema: None,
                verify_snapshot: None,
                expected_payload_digest: Some(Some([0x55; 32])),
            };
            let err = copy_environment_with_schema(
                dir.path(),
                "source",
                "target",
                false,
                &std::collections::HashSet::new(),
                &stale_check,
                &history::Source::new(history::Action::CopyEnvironment),
            )
            .expect_err("stale payload digest must reject copy");
            assert!(
                matches!(err, ValidatedWriteError::PayloadChanged(_)),
                "expected PayloadChanged, got {err:?}"
            );

            let ok_check = SchemaWriteCheck {
                schema: None,
                verify_snapshot: None,
                expected_payload_digest: None,
            };
            let copy = copy_environment_with_schema(
                dir.path(),
                "source",
                "target",
                false,
                &std::collections::HashSet::new(),
                &ok_check,
                &history::Source::new(history::Action::CopyEnvironment),
            )
            .expect("copy should succeed")
            .expect("source env is non-empty");
            assert_eq!(copy.copied, 1);
            assert_eq!(
                copy.fallback_dropped_keys,
                vec!["OTHER_DEFAULT".to_owned(), "SHARED_DEFAULT".to_owned()]
            );
        });
    }

    #[test]
    fn first_time_init_does_not_report_new_default_keys_as_fallback_dropped() {
        with_forced_file_vault_backend(|| {
            let dir = tempfile::tempdir().expect("tempdir");
            let env_default = dir.path().join(".env");
            let env_staging = dir.path().join(".env.staging");
            std::fs::write(&env_default, "APP_KEY=from-default\n").unwrap();
            std::fs::write(&env_staging, "STAGING_KEY=from-staging\n").unwrap();

            let initializations = vec![
                EnvironmentFileInitialization {
                    environment: lpm_env::DEFAULT_ENVIRONMENT.to_owned(),
                    source_path: env_default,
                    import_if_present: true,
                    create_if_missing: false,
                },
                EnvironmentFileInitialization {
                    environment: "staging".to_owned(),
                    source_path: env_staging,
                    import_if_present: true,
                    create_if_missing: false,
                },
            ];
            let check = SchemaWriteCheck {
                schema: None,
                verify_snapshot: None,
                expected_payload_digest: None,
            };
            let results = initialize_environments_from_files_inner(
                dir.path(),
                &initializations,
                false,
                None,
                Some(&check),
                &history::Source::new(history::Action::InitFromFiles),
            )
            .expect("first-time init should succeed");
            let dropped: Vec<String> = results
                .iter()
                .flat_map(|r| r.fallback_dropped_keys.iter().cloned())
                .collect();
            assert!(
                dropped.is_empty(),
                "first-time init must not report newly imported default keys as fallback-dropped: {dropped:?}"
            );
            cleanup_vault(dir.path());
        });
    }
}
