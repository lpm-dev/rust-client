//! macOS Keychain integration shared with the native LPM Vault app.
//!
//! The signed CLI and app use the same Team-ID-scoped access group in the
//! Data Protection Keychain. Project discovery and sync metadata use the
//! current shared record contract, while vault payloads remain keyed by vault ID.

use std::collections::{HashMap, HashSet};

use lpm_common::stored_env::{
    is_canonical_registry_url, is_safe_vault_id, is_valid_environment_name, is_valid_org_slug,
};

use crate::companion::CompanionBackend as _;
use crate::companion::account::CompanionAccount;
use crate::companion::gate::{Operation, ProjectGate};
use crate::companion::graph::{AccessClass, record_access_class};
use crate::companion::marker::Marker;
use crate::macos_keychain::{
    ClaimedAccess, CliAccess, ProbeOutcome, delete as delete_keychain_password,
    read_string as try_read_keychain_password,
    with_keychain_transaction as with_raw_keychain_transaction,
    write_string as write_keychain_password,
};

mod companion_gate;
mod history;
pub(crate) mod overrides;

pub(crate) use history::history_store;

type SecretMap = HashMap<String, String>;
type EnvironmentMap = HashMap<String, SecretMap>;

#[cfg(test)]
thread_local! {
    static VAULT_PAYLOAD_PARSE_ATTEMPTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static VAULT_PAYLOAD_PARSE_SUCCESSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const SERVICE: &str = "dev.lpm.vault";
const PROJECT_INDEX_MARKER_ACCOUNT: &str = "__vault_project_index_marker__";
const PROJECT_METADATA_PREFIX: &str = "__vault_project_metadata__:";
const PROJECT_DISCOVERY_PREFIX: &str = "__vault_project_discovery__:";
const PROJECT_INDEX_SCHEMA_VERSION: u8 = 3;
const PROJECT_DISCOVERY_SHARD_COUNT: usize = 1_024;
const MAX_PROJECT_DISCOVERY_SHARD_SIZE: usize = 128;
const MAX_VAULT_SIZE_WARNING: usize = 90 * 1024;
const TRANSACTION_MARKER_ACCOUNT: &str = "__vault_transaction_v3__";
const TRANSACTION_STAGE_PREFIX: &str = "__vault_transaction_stage_v3__:";
const TRANSACTION_SCHEMA_VERSION: u8 = 3;
const MAX_TRANSACTION_OPERATIONS: usize = 32;
const MAX_TRANSACTION_MARKER_BYTES: usize = 64 * 1024;
const MAX_TRANSACTION_VALUE_BYTES: usize = 100 * 1024;
const ORG_ASSOCIATIONS_ACCOUNT: &str = "__org_associations__";
const SYNC_METADATA_RECORD_PREFIX: &str = "__sync_metadata__:";
const SYNC_METADATA_SCHEMA_VERSION: u8 = 3;

fn service() -> String {
    lpm_common::credential_service(SERVICE)
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub id: String,
    pub name: String,
    pub path: String,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProjectIndexMarker {
    schema_version: u8,
    storage_id: String,
    active_shards: Vec<usize>,
    writable_shard: Option<usize>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProjectMetadataRecord {
    schema_version: u8,
    storage_id: String,
    id: String,
    name: String,
    path: String,
    discovery_shard: usize,
    environment_summaries: Vec<ProjectEnvironmentSummary>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProjectEnvironmentSummary {
    name: String,
    key_count: usize,
}

mod validated_vault_payload {
    use super::ProjectEnvironmentSummary;

    /// A values payload ready to write. The serialized values are wiped
    /// when it's dropped.
    #[derive(Clone)]
    pub(super) struct ValidatedVaultPayload {
        vault_id: String,
        encoded: zeroize::Zeroizing<String>,
        environment_summaries: Vec<ProjectEnvironmentSummary>,
    }

    impl ValidatedVaultPayload {
        #[cfg(test)]
        pub(super) fn parse(vault_id: &str, encoded: &str) -> Result<Self, String> {
            super::validate_vault_id(vault_id)?;
            if encoded.len() > super::MAX_TRANSACTION_VALUE_BYTES {
                return Err("vault transaction value exceeds its size limit".to_owned());
            }
            let environment_summaries = super::project_environment_summaries(encoded)?;
            Ok(Self {
                vault_id: vault_id.to_owned(),
                encoded: zeroize::Zeroizing::new(encoded.to_owned()),
                environment_summaries,
            })
        }

        pub(super) fn from_serialized_environments(
            vault_id: &str,
            encoded: zeroize::Zeroizing<String>,
            environments: &super::EnvironmentMap,
        ) -> Result<Self, String> {
            super::validate_vault_id(vault_id)?;
            if encoded.len() > super::MAX_TRANSACTION_VALUE_BYTES {
                return Err("vault transaction value exceeds its size limit".to_owned());
            }
            Ok(Self {
                vault_id: vault_id.to_owned(),
                encoded,
                environment_summaries: super::environment_summaries(environments),
            })
        }

        #[cfg(test)]
        pub(super) fn encoded_buffer(&self) -> &zeroize::Zeroizing<String> {
            &self.encoded
        }

        pub(super) fn vault_id(&self) -> &str {
            &self.vault_id
        }

        pub(super) fn encoded(&self) -> &str {
            &self.encoded
        }

        pub(super) fn environment_summaries(&self) -> &[ProjectEnvironmentSummary] {
            &self.environment_summaries
        }
    }
}

use validated_vault_payload::ValidatedVaultPayload;

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProjectDiscoveryShard {
    schema_version: u8,
    storage_id: String,
    shard: usize,
    ids: Vec<String>,
}

struct ProjectIndexState {
    marker: ProjectIndexMarker,
}

struct ProjectMetadataSnapshot {
    record: ProjectMetadataRecord,
}

struct ProjectDiscoverySnapshot {
    envelope: ProjectDiscoveryShard,
}

#[derive(Clone)]
/// A change a journal transaction makes. Written bytes are wiped when
/// dropped: they're values or companion records.
enum ProjectStorageMutation {
    Write {
        account: String,
        value: zeroize::Zeroizing<Vec<u8>>,
    },
    ValidatedVaultWrite(ValidatedVaultPayload),
    Delete {
        account: String,
    },
}

impl ProjectStorageMutation {
    fn write(account: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self::Write {
            account: account.into(),
            value: zeroize::Zeroizing::new(value.into()),
        }
    }

    fn validated_vault_write(payload: ValidatedVaultPayload) -> Self {
        Self::ValidatedVaultWrite(payload)
    }

    fn delete(account: impl Into<String>) -> Self {
        Self::Delete {
            account: account.into(),
        }
    }

    fn account(&self) -> &str {
        match self {
            Self::Write { account, .. } | Self::Delete { account } => account,
            Self::ValidatedVaultWrite(payload) => payload.vault_id(),
        }
    }

    fn value(&self) -> Option<&[u8]> {
        match self {
            Self::Write { value, .. } => Some(value),
            Self::ValidatedVaultWrite(payload) => Some(payload.encoded().as_bytes()),
            Self::Delete { .. } => None,
        }
    }
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum TransactionState {
    Preparing,
    Committed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransactionRecovery {
    None,
    DiscardedPreparing,
    RolledForwardCommitted,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TransactionJournal {
    schema_version: u8,
    transaction_id: String,
    state: TransactionState,
    operations: Vec<TransactionJournalOperation>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TransactionJournalOperation {
    action: String,
    target_account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    staged_account: Option<String>,
    operation_sha256: String,
}

pub(crate) trait ProjectStorage {
    fn read(&mut self, account: &str) -> Result<Option<Vec<u8>>, String>;
    fn write(&mut self, account: &str, value: &[u8]) -> Result<(), String>;
    fn delete(&mut self, account: &str) -> Result<bool, String>;
    /// Every account in the service with the approval its attributes claim,
    /// from one attributes-only listing.
    fn accounts_with_access(&mut self) -> Result<Vec<(String, ClaimedAccess)>, String>;
    /// Every account name in the service, from attributes alone.
    fn account_names(&mut self) -> Result<Vec<String>, String> {
        self.accounts_with_access()
            .map(|accounts| accounts.into_iter().map(|(name, _)| name).collect())
    }
    /// Visit every account in the service with the approval its attributes
    /// claim, from one attributes-only listing.
    fn for_each_account(
        &mut self,
        visit: &mut dyn FnMut(&str, ClaimedAccess),
    ) -> Result<(), String> {
        for (name, claim) in self.accounts_with_access()? {
            visit(&name, claim);
        }
        Ok(())
    }
    /// The account names that contain `needle`, from attributes alone.
    fn account_names_containing(&mut self, needle: &str) -> Result<Vec<String>, String> {
        let mut names = self.account_names()?;
        names.retain(|name| name.contains(needle));
        Ok(names)
    }
    /// An item's data with the CLI approval its attributes claim.
    fn read_with_access(
        &mut self,
        account: &str,
    ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String>;
    /// Reads multiple accounts with their claimed access in one batch when the
    /// backend supports batched broker forwarding. Direct backends skip
    /// trailing personal-overrides reads when `accounts[0]` is absent so runs
    /// never apply overrides left without values.
    fn read_batch_with_access(
        &mut self,
        accounts: &[&str],
    ) -> Result<Vec<crate::macos_keychain::KeychainItemWithAccess>, String> {
        let mut out = Vec::with_capacity(accounts.len());
        let Some((&first_account, rest)) = accounts.split_first() else {
            return Ok(out);
        };
        let first = self
            .read_with_access(first_account)?
            .map(|(bytes, access)| (zeroize::Zeroizing::new(bytes), access));
        let first_absent = first.is_none();
        out.push(first);
        for account in rest {
            if first_absent && crate::companion::is_overrides_record_account(account) {
                out.push(None);
                continue;
            }
            out.push(
                self.read_with_access(account)?
                    .map(|(bytes, access)| (zeroize::Zeroizing::new(bytes), access)),
            );
        }
        Ok(out)
    }
    /// The CLI approval an item's attributes claim, without its data.
    fn claimed_access(&mut self, account: &str) -> Result<Option<ClaimedAccess>, String>;
    /// Strictly non-interactive existence probe (never shows approval UI).
    fn entry_exists_non_interactive(&mut self, account: &str) -> Result<bool, String> {
        self.claimed_access(account).map(|claim| claim.is_some())
    }
    /// Whether an item demands user presence, learned without showing UI.
    fn probe(&mut self, account: &str, open_accounts: &[&str]) -> ProbeOutcome;
    /// Give an existing item CLI approval and confirm it by probing.
    fn require_approval(&mut self, account: &str, open_accounts: &[&str]) -> Result<(), String>;

    /// Atomically creates `account` only if it does not already exist, and
    /// verifies the stored bytes. Returns `Ok(false)` without modifying
    /// storage when `account` already exists.
    fn add_new_verified(&mut self, account: &str, value: &[u8]) -> Result<bool, String> {
        if self.read(account)?.is_some() {
            return Ok(false);
        }
        self.write_verified(account, value)?;
        Ok(true)
    }

    fn write_verified(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
        self.write(account, value)?;
        if self.read(account)?.as_deref() != Some(value) {
            return Err(format!("vault transaction could not verify {account}"));
        }
        Ok(())
    }

    /// Write an item expected to already exist, trying update-first on
    /// backends where add-then-update costs an extra IPC round-trip.
    fn write_existing_verified(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
        self.write_verified(account, value)
    }

    /// Write with the approval `source` claims, returning the applied CLI
    /// approval when the backend resolved it.
    fn write_verified_with_access_from(
        &mut self,
        account: &str,
        value: &[u8],
        _source: &str,
    ) -> Result<Option<CliAccess>, String> {
        self.write_verified(account, value).map(|()| None)
    }

    /// Write an item expected to already exist with the approval `source`
    /// claims (or `known_access` already resolved while staging `source`).
    fn write_existing_verified_with_access_from(
        &mut self,
        account: &str,
        value: &[u8],
        source: &str,
        _known_access: Option<CliAccess>,
    ) -> Result<(), String> {
        self.write_verified_with_access_from(account, value, source)
            .map(|_| ())
    }

    /// Write with `access` when the item is created.
    fn write_verified_with_access(
        &mut self,
        account: &str,
        value: &[u8],
        _access: CliAccess,
    ) -> Result<(), String> {
        self.write_verified(account, value)
    }
}

/// A project storage that lists the service once, and learns each item's
/// claimed approval and probed access once, keeping them current through the
/// writes, deletions and approvals it makes, for the several transactions of
/// one operation inside one lock. Nothing else writes the service while the
/// lock is held.
struct ListedStorage<'storage, S: ProjectStorage> {
    storage: &'storage mut S,
    /// Every account and its claim from one listing; `None` for an account
    /// this storage wrote since, whose claim isn't known.
    listing: Option<HashMap<String, Option<ClaimedAccess>>>,
    /// Claims learned without a listing; `None` for an absent item.
    claims: HashMap<String, Option<ClaimedAccess>>,
    /// Probes that concluded; a probe of a locked Keychain is asked again.
    probes: HashMap<String, ProbeOutcome>,
}

impl<'storage, S: ProjectStorage> ListedStorage<'storage, S> {
    fn new(storage: &'storage mut S) -> Self {
        Self {
            storage,
            listing: None,
            claims: HashMap::new(),
            probes: HashMap::new(),
        }
    }

    /// Notes a write to `account` that ended with `written`: what it claims
    /// and how it probes may have changed either way, and a write that failed
    /// may or may not have left the item, so the listing is read again.
    fn wrote(&mut self, account: &str, written: &Result<(), String>) {
        self.claims.remove(account);
        self.probes.remove(account);
        if written.is_err() {
            self.listing = None;
        } else if let Some(listing) = self.listing.as_mut() {
            listing.insert(account.to_owned(), None);
        }
    }

    fn listing(&mut self) -> Result<&HashMap<String, Option<ClaimedAccess>>, String> {
        if self.listing.is_none() {
            let accounts = self.storage.accounts_with_access()?;
            self.listing = Some(
                accounts
                    .into_iter()
                    .map(|(name, claim)| (name, Some(claim)))
                    .collect(),
            );
        }
        Ok(self.listing.as_ref().expect("listed above"))
    }
}

impl<S: ProjectStorage> ProjectStorage for ListedStorage<'_, S> {
    fn read(&mut self, account: &str) -> Result<Option<Vec<u8>>, String> {
        self.storage.read(account)
    }

    fn write(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
        let written = self.storage.write(account, value);
        self.wrote(account, &written);
        written
    }

    fn delete(&mut self, account: &str) -> Result<bool, String> {
        let deleted = self.storage.delete(account);
        self.probes.remove(account);
        if deleted.is_ok() {
            self.claims.insert(account.to_owned(), None);
            if let Some(listing) = self.listing.as_mut() {
                listing.remove(account);
            }
        }
        deleted
    }

    fn accounts_with_access(&mut self) -> Result<Vec<(String, ClaimedAccess)>, String> {
        let unknown: Vec<String> = self
            .listing()?
            .iter()
            .filter(|(_, claim)| claim.is_none())
            .map(|(name, _)| name.clone())
            .collect();
        for name in unknown {
            let claim = self.storage.claimed_access(&name)?;
            if let Some(listing) = self.listing.as_mut() {
                match claim {
                    Some(claim) => listing.insert(name, Some(claim)),
                    None => listing.remove(&name),
                };
            }
        }
        Ok(self
            .listing()?
            .iter()
            .filter_map(|(name, claim)| claim.map(|claim| (name.clone(), claim)))
            .collect())
    }

    fn account_names(&mut self) -> Result<Vec<String>, String> {
        Ok(self.listing()?.keys().cloned().collect())
    }

    fn for_each_account(
        &mut self,
        visit: &mut dyn FnMut(&str, ClaimedAccess),
    ) -> Result<(), String> {
        let unknown = self.listing()?.values().any(Option::is_none);
        if unknown {
            self.accounts_with_access()?;
        }
        for (name, claim) in self.listing()? {
            if let Some(claim) = claim {
                visit(name, *claim);
            }
        }
        Ok(())
    }

    fn account_names_containing(&mut self, needle: &str) -> Result<Vec<String>, String> {
        Ok(self
            .listing()?
            .keys()
            .filter(|name| name.contains(needle))
            .cloned()
            .collect())
    }

    fn read_with_access(
        &mut self,
        account: &str,
    ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String> {
        let read = self.storage.read_with_access(account)?;
        self.claims
            .insert(account.to_owned(), read.as_ref().map(|(_, claim)| *claim));
        Ok(read)
    }

    fn read_batch_with_access(
        &mut self,
        accounts: &[&str],
    ) -> Result<Vec<crate::macos_keychain::KeychainItemWithAccess>, String> {
        let reads = self.storage.read_batch_with_access(accounts)?;
        let first_absent = reads.first().is_some_and(Option::is_none);
        for (idx, (account, read)) in accounts.iter().zip(&reads).enumerate() {
            if idx > 0
                && first_absent
                && read.is_none()
                && crate::companion::is_overrides_record_account(account)
            {
                continue;
            }
            self.claims.insert(
                (*account).to_owned(),
                read.as_ref().map(|(_, claim)| *claim),
            );
        }
        Ok(reads)
    }

    fn claimed_access(&mut self, account: &str) -> Result<Option<ClaimedAccess>, String> {
        if let Some(claim) = self.claims.get(account) {
            return Ok(*claim);
        }
        if let Some(listing) = &self.listing {
            match listing.get(account) {
                Some(Some(claim)) => return Ok(Some(*claim)),
                None => return Ok(None),
                Some(None) => {}
            }
        }
        let claim = self.storage.claimed_access(account)?;
        self.claims.insert(account.to_owned(), claim);
        Ok(claim)
    }

    fn entry_exists_non_interactive(&mut self, account: &str) -> Result<bool, String> {
        if let Some(claim) = self.claims.get(account) {
            return Ok(claim.is_some());
        }
        if let Some(listing) = &self.listing {
            return Ok(listing.contains_key(account));
        }
        self.storage.entry_exists_non_interactive(account)
    }

    fn probe(&mut self, account: &str, open_accounts: &[&str]) -> ProbeOutcome {
        if let Some(outcome) = self.probes.get(account) {
            return *outcome;
        }
        let outcome = self.storage.probe(account, open_accounts);
        if outcome != ProbeOutcome::Inconclusive {
            self.probes.insert(account.to_owned(), outcome);
        }
        outcome
    }

    fn require_approval(&mut self, account: &str, open_accounts: &[&str]) -> Result<(), String> {
        let approved = self.storage.require_approval(account, open_accounts);
        self.wrote(account, &approved);
        approved
    }

    fn add_new_verified(&mut self, account: &str, value: &[u8]) -> Result<bool, String> {
        let added = self.storage.add_new_verified(account, value);
        if !matches!(added, Ok(false)) {
            let write_outcome = match &added {
                Ok(_) => Ok(()),
                Err(error) => Err(error.clone()),
            };
            self.wrote(account, &write_outcome);
        }
        added
    }

    fn write_verified(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
        let written = self.storage.write_verified(account, value);
        self.wrote(account, &written);
        written
    }

    fn write_existing_verified(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
        let written = self.storage.write_existing_verified(account, value);
        self.wrote(account, &written);
        written
    }

    fn write_verified_with_access_from(
        &mut self,
        account: &str,
        value: &[u8],
        source: &str,
    ) -> Result<Option<CliAccess>, String> {
        let written = self
            .storage
            .write_verified_with_access_from(account, value, source);
        let status = written.as_ref().map(|_| ()).map_err(Clone::clone);
        self.wrote(account, &status);
        written
    }

    fn write_existing_verified_with_access_from(
        &mut self,
        account: &str,
        value: &[u8],
        source: &str,
        known_access: Option<CliAccess>,
    ) -> Result<(), String> {
        let written = self.storage.write_existing_verified_with_access_from(
            account,
            value,
            source,
            known_access,
        );
        self.wrote(account, &written);
        written
    }

    fn write_verified_with_access(
        &mut self,
        account: &str,
        value: &[u8],
        access: CliAccess,
    ) -> Result<(), String> {
        let written = self
            .storage
            .write_verified_with_access(account, value, access);
        self.wrote(account, &written);
        written
    }
}

fn read_text(storage: &mut impl ProjectStorage, account: &str) -> Result<Option<String>, String> {
    storage
        .read(account)?
        .map(|bytes| String::from_utf8(bytes).map_err(|_| format!("{account} is not valid UTF-8")))
        .transpose()
}

fn with_keychain_transaction<T>(
    operation: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    with_raw_keychain_transaction(|| {
        recover_project_transaction_unlocked()?;
        operation()
    })
}

pub(crate) fn recover_project_transaction_unlocked() -> Result<(), String> {
    recover_project_transaction(&mut KeychainProjectStorage).map(|_| ())
}

fn record_keyring_sticky_mode() {
    if !crate::force_file_vault_env_flag()
        && let Ok(root) = lpm_common::LpmRoot::from_env()
    {
        let _ = lpm_common::key_storage::record_sticky_mode(
            &root,
            lpm_common::key_storage::KeyStorageMode::Keyring,
        );
    }
}

pub(crate) fn has_existing_macos_keychain_vault_state() -> Result<bool, String> {
    if crate::force_file_vault_env_flag() {
        return Ok(false);
    }
    has_existing_macos_keychain_vault_state_with(|| {
        crate::macos_keychain::accounts_presence_non_interactive(&service())
    })
}

fn has_existing_macos_keychain_vault_state_with(
    probe: impl FnOnce() -> crate::macos_keychain::NonInteractiveKeychainPresence,
) -> Result<bool, String> {
    if let Ok(root) = lpm_common::LpmRoot::from_env()
        && matches!(
            lpm_common::key_storage::read_sticky_mode(&root),
            Ok(Some(lpm_common::key_storage::KeyStorageMode::Keyring))
        )
    {
        return Ok(true);
    }
    crate::macos_keychain::interpret_non_interactive_presence(probe())
}

pub(crate) struct KeychainProjectStorage;

impl ProjectStorage for KeychainProjectStorage {
    fn read(&mut self, account: &str) -> Result<Option<Vec<u8>>, String> {
        let value = crate::macos_keychain::read_bytes(&service(), account)?;
        if value.is_some() {
            record_keyring_sticky_mode();
        }
        Ok(value)
    }

    fn write(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
        crate::macos_keychain::write_bytes(&service(), account, value)?;
        record_keyring_sticky_mode();
        Ok(())
    }

    fn add_new_verified(&mut self, account: &str, value: &[u8]) -> Result<bool, String> {
        let added = crate::macos_keychain::add_new_bytes(&service(), account, value)
            .map(|outcome| outcome == crate::macos_keychain::AddNewOutcome::Added)?;
        if added {
            record_keyring_sticky_mode();
        }
        Ok(added)
    }

    fn write_verified(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
        crate::macos_keychain::write_bytes(&service(), account, value)?;
        record_keyring_sticky_mode();
        Ok(())
    }

    fn write_existing_verified(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
        crate::macos_keychain::write_bytes_update_first(&service(), account, value)?;
        record_keyring_sticky_mode();
        Ok(())
    }

    fn write_verified_with_access_from(
        &mut self,
        account: &str,
        value: &[u8],
        source: &str,
    ) -> Result<Option<CliAccess>, String> {
        if !carries_values_access(account) && !carries_values_access(source) {
            crate::macos_keychain::write_bytes(&service(), account, value)?;
            record_keyring_sticky_mode();
            return Ok(Some(CliAccess::Automatic));
        }
        let access =
            crate::macos_keychain::write_bytes_with_access_from(&service(), account, value, source)
                .map(Some)?;
        record_keyring_sticky_mode();
        Ok(access)
    }

    fn write_existing_verified_with_access_from(
        &mut self,
        account: &str,
        value: &[u8],
        source: &str,
        known_access: Option<CliAccess>,
    ) -> Result<(), String> {
        if !carries_values_access(account) && !carries_values_access(source) {
            crate::macos_keychain::write_bytes_update_first(&service(), account, value)?;
            record_keyring_sticky_mode();
            return Ok(());
        }
        if let Some(access) = known_access {
            crate::macos_keychain::write_bytes_with_access_update_first(
                &service(),
                account,
                value,
                access,
            )?;
            record_keyring_sticky_mode();
            return Ok(());
        }
        crate::macos_keychain::write_bytes_with_access_from(&service(), account, value, source)?;
        record_keyring_sticky_mode();
        Ok(())
    }

    fn write_verified_with_access(
        &mut self,
        account: &str,
        value: &[u8],
        access: CliAccess,
    ) -> Result<(), String> {
        crate::macos_keychain::write_bytes_with_access(&service(), account, value, access)?;
        record_keyring_sticky_mode();
        Ok(())
    }

    fn delete(&mut self, account: &str) -> Result<bool, String> {
        delete_keychain_password(&service(), account)
            .map(|outcome| outcome == crate::macos_keychain::KeychainDeleteOutcome::Deleted)
    }

    fn accounts_with_access(&mut self) -> Result<Vec<(String, ClaimedAccess)>, String> {
        crate::macos_keychain::accounts_with_access(&service())
    }

    fn entry_exists_non_interactive(&mut self, account: &str) -> Result<bool, String> {
        crate::macos_keychain::item_exists_non_interactive(&service(), account)
    }

    fn read_with_access(
        &mut self,
        account: &str,
    ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String> {
        let value = crate::macos_keychain::read_bytes_with_access(&service(), account)?;
        if value.is_some() {
            record_keyring_sticky_mode();
        }
        Ok(value)
    }

    fn read_batch_with_access(
        &mut self,
        accounts: &[&str],
    ) -> Result<Vec<crate::macos_keychain::KeychainItemWithAccess>, String> {
        let values = crate::macos_keychain::read_bytes_batch_with_access(&service(), accounts)?;
        if values.iter().any(Option::is_some) {
            record_keyring_sticky_mode();
        }
        Ok(values)
    }

    fn claimed_access(&mut self, account: &str) -> Result<Option<ClaimedAccess>, String> {
        crate::macos_keychain::claimed_access(&service(), account)
    }

    fn probe(&mut self, account: &str, open_accounts: &[&str]) -> ProbeOutcome {
        crate::macos_keychain::probe(&service(), account, open_accounts)
    }

    fn require_approval(&mut self, account: &str, open_accounts: &[&str]) -> Result<(), String> {
        crate::macos_keychain::require_approval(&service(), account, open_accounts)
    }
}

#[cfg(test)]
fn apply_project_transaction(
    storage: &mut impl ProjectStorage,
    mutations: Vec<ProjectStorageMutation>,
) -> Result<(), String> {
    recover_project_transaction(storage)?;
    apply_project_transaction_after_recovery(storage, mutations)
}

fn apply_project_transaction_after_recovery(
    storage: &mut impl ProjectStorage,
    mutations: Vec<ProjectStorageMutation>,
) -> Result<(), String> {
    crate::storage_transaction::ensure_vault_lock_healthy()?;
    if mutations.is_empty() {
        return Ok(());
    }
    if mutations.len() > MAX_TRANSACTION_OPERATIONS {
        return Err("vault transaction contains too many operations".to_owned());
    }
    if mutations
        .iter()
        .filter_map(ProjectStorageMutation::value)
        .map(<[u8]>::len)
        .sum::<usize>()
        > crate::companion::lifecycle::MAX_TRANSACTION_PAYLOAD_BYTES
    {
        return Err("vault transaction writes too many bytes".to_owned());
    }
    let transaction_id = generate_project_storage_id();
    let mut targets = HashSet::with_capacity(mutations.len());
    let mut operations = Vec::with_capacity(mutations.len());
    for (index, mutation) in mutations.iter().enumerate() {
        if !targets.insert(mutation.account()) {
            return Err(format!(
                "vault transaction contains duplicate target {}",
                mutation.account()
            ));
        }
        match mutation {
            ProjectStorageMutation::Write { account, value } => {
                validate_transaction_target(account, Some(value))?;
                let staged_account = transaction_stage_account(&transaction_id, index);
                operations.push(TransactionJournalOperation {
                    action: "write".to_owned(),
                    target_account: account.clone(),
                    staged_account: Some(staged_account),
                    operation_sha256: transaction_operation_sha256("write", account, Some(value)),
                });
            }
            ProjectStorageMutation::ValidatedVaultWrite(payload) => {
                let staged_account = transaction_stage_account(&transaction_id, index);
                operations.push(TransactionJournalOperation {
                    action: "write".to_owned(),
                    target_account: payload.vault_id().to_owned(),
                    staged_account: Some(staged_account),
                    operation_sha256: transaction_operation_sha256(
                        "write",
                        payload.vault_id(),
                        Some(payload.encoded().as_bytes()),
                    ),
                });
            }
            ProjectStorageMutation::Delete { account } => {
                validate_transaction_target(account, None)?;
                operations.push(TransactionJournalOperation {
                    action: "delete".to_owned(),
                    target_account: account.clone(),
                    staged_account: None,
                    operation_sha256: transaction_operation_sha256("delete", account, None),
                });
            }
        }
    }
    let stage_accounts: Vec<String> = operations
        .iter()
        .filter_map(|op| op.staged_account.clone())
        .collect();
    let _stage_guard = crate::broker::enter_allowed_stage_accounts(stage_accounts);

    let companion_changes: Vec<(&str, Option<&[u8]>)> = mutations
        .iter()
        .filter(|mutation| crate::companion::account::is_in_companion_namespace(mutation.account()))
        .map(|mutation| (mutation.account(), mutation.value()))
        .collect();
    if !companion_changes.is_empty() {
        check_companion_invariants(storage, &companion_changes)?;
    }

    let mut journal = TransactionJournal {
        schema_version: TRANSACTION_SCHEMA_VERSION,
        transaction_id,
        state: TransactionState::Preparing,
        operations,
    };
    // Keep `.vault-keychain.lock` pinned for the entire lifetime of the open
    // journal so no other process can observe, discard, or roll forward an
    // in-progress transaction.
    let _journal_pin = crate::storage_transaction::enter_vault_lock_pin();
    let mut commit_was_verified = false;
    let mut foreign_journal_present = false;
    let result = (|| {
        if !write_new_journal(storage, &journal)? {
            foreign_journal_present = true;
            return Err(
                "another vault transaction journal is present; refusing to overwrite it".to_owned(),
            );
        }
        let mut values_access = HashMap::new();
        let mut staged_accesses = Vec::with_capacity(journal.operations.len());
        for (mutation, operation) in mutations.iter().zip(&journal.operations) {
            let staged_access = if let Some(value) = mutation.value() {
                let staged_account = operation
                    .staged_account
                    .as_deref()
                    .ok_or_else(|| "vault transaction write stage is missing".to_owned())?;
                stage_write(
                    storage,
                    staged_account,
                    &operation.target_account,
                    value,
                    &mutations,
                    &mut values_access,
                )?
            } else {
                None
            };
            staged_accesses.push(staged_access);
        }

        journal.state = TransactionState::Committed;
        write_journal(storage, &journal, true)?;
        commit_was_verified = true;
        roll_forward_prepared_project_transaction(storage, &journal, &mutations, &staged_accesses)
    })();

    if let Err(error) = result {
        if foreign_journal_present {
            return Err(error);
        }
        return match recover_project_transaction(storage) {
            Ok(TransactionRecovery::RolledForwardCommitted) => Ok(()),
            Ok(TransactionRecovery::None)
                if commit_was_verified && transaction_is_fully_applied(storage, &journal)? =>
            {
                Ok(())
            }
            Ok(_) => Err(error),
            Err(recovery_error) => Err(format!(
                "{error}; vault transaction recovery failed: {recovery_error}"
            )),
        };
    }
    Ok(())
}

/// Whether `account` has the CLI approval of its project's values item: the
/// values item itself, and every companion record that follows values.
fn carries_values_access(account: &str) -> bool {
    validate_vault_id(account).is_ok()
        || CompanionAccount::parse(account).is_some_and(|parsed| follows_values(&parsed))
}

fn follows_values(account: &CompanionAccount) -> bool {
    match account {
        CompanionAccount::Marker { .. } => false,
        CompanionAccount::Record { kind, part, .. }
        | CompanionAccount::Staged { kind, part, .. } => {
            record_access_class(kind, *part) == AccessClass::FollowsValues
        }
    }
}

/// Write `target`'s stage. A companion record that follows values takes the
/// values item's approval as a probe verifies it, so a weak item claiming
/// approval can't pass a weaker one on, and so does the values stage of a
/// transaction that also changes companion records, whose probe that
/// verification shares. A values stage alone copies the values item's
/// claimed approval, as it always has.
fn stage_write(
    storage: &mut impl ProjectStorage,
    stage: &str,
    target: &str,
    value: &[u8],
    mutations: &[ProjectStorageMutation],
    values_access: &mut HashMap<String, CliAccess>,
) -> Result<Option<CliAccess>, String> {
    let companion = CompanionAccount::parse(target);
    let verified_for = match companion.as_ref() {
        Some(parsed) if follows_values(parsed) => Some(parsed.vault_id().to_owned()),
        None if validate_vault_id(target).is_ok()
            && mutations
                .iter()
                .any(|mutation| CompanionAccount::parse(mutation.account()).is_some()) =>
        {
            Some(target.to_owned())
        }
        _ => None,
    };
    if let Some(vault_id) = verified_for {
        let access = match values_access.get(&vault_id) {
            Some(access) => *access,
            None => {
                let creates_values = mutations
                    .iter()
                    .any(|mutation| mutation.value().is_some() && mutation.account() == vault_id);
                let access = verified_values_access(storage, &vault_id, creates_values)?;
                values_access.insert(vault_id, access);
                access
            }
        };
        crate::macos_keychain::prompting_as(target, || {
            storage.write_verified_with_access(stage, value, access)
        })?;
        return Ok(Some(access));
    }
    crate::macos_keychain::prompting_as(target, || {
        storage.write_verified_with_access_from(stage, value, target)
    })
}

/// The values item's CLI approval, verified by a probe rather than read
/// from its attributes.
fn verified_values_access(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    written_in_transaction: bool,
) -> Result<CliAccess, String> {
    probe_values_access(storage, vault_id, written_in_transaction)?
        .ok_or_else(|| companion_gate::APPROVAL_UNCONFIRMED.to_owned())
}

/// [`verified_values_access`], with `None` when the Keychain is unavailable,
/// so nothing about the values item's access can be concluded.
fn probe_values_access(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    written_in_transaction: bool,
) -> Result<Option<CliAccess>, String> {
    let marker = crate::companion::account::marker_account(vault_id);
    let open = [PROJECT_INDEX_MARKER_ACCOUNT, marker.as_str()];
    Ok(Some(match storage.probe(vault_id, &open) {
        // A weak item that claims approval gets the approval it claims, and
        // passes approval on, never its weakness.
        ProbeOutcome::Automatic => match storage.claimed_access(vault_id)? {
            Some(ClaimedAccess::Automatic) | None => CliAccess::Automatic,
            Some(ClaimedAccess::RequireApproval) => {
                storage.require_approval(vault_id, &open)?;
                tracing::warn!(
                    "this env project's values claimed CLI approval that the macOS Keychain wasn't enforcing; LPM now requires it, as they claimed"
                );
                CliAccess::RequireApproval
            }
            Some(ClaimedAccess::Contradictory) => {
                tracing::warn!(
                    "this env project's values have approval attributes that contradict each other, so its newer data is stored with approval; switch the project's CLI approval in LPM Vault to set it again"
                );
                CliAccess::RequireApproval
            }
        },
        ProbeOutcome::Protected => CliAccess::RequireApproval,
        ProbeOutcome::Absent if written_in_transaction => CliAccess::Automatic,
        ProbeOutcome::Absent => {
            return Err(format!(
                "env project {vault_id} has no values, so its newer data can't be written"
            ));
        }
        ProbeOutcome::Inconclusive => return Ok(None),
    }))
}

/// Check a transaction's companion changes as both its commit and its
/// recovery do: each record it writes is listed by the marker it leaves
/// (I1, I5), and a marker change leaves no record the old marker listed
/// without a feature (I2). The service is listed only for that, once.
fn check_companion_invariants(
    storage: &mut impl ProjectStorage,
    changes: &[(&str, Option<&[u8]>)],
) -> Result<(), String> {
    let storage = std::cell::RefCell::new(storage);
    let mut names: Option<Vec<String>> = None;
    crate::companion::invariants::check_transaction(
        changes,
        |vault_id| {
            storage
                .borrow_mut()
                .read(&crate::companion::account::marker_account(vault_id))
        },
        |vault_id| {
            let names = match &mut names {
                Some(names) => names,
                None => names.insert(storage.borrow_mut().account_names()?),
            };
            Ok(names
                .iter()
                .filter_map(|name| crate::companion::account::CompanionAccount::parse(name))
                .filter(|account| {
                    account.vault_id() == vault_id
                        && !matches!(
                            account,
                            crate::companion::account::CompanionAccount::Marker { .. }
                        )
                })
                .collect())
        },
    )
    .map_err(|refusal| refusal.describe("vault transaction"))
}

fn recover_project_transaction(
    storage: &mut impl ProjectStorage,
) -> Result<TransactionRecovery, String> {
    crate::storage_transaction::ensure_vault_lock_healthy()?;
    let Some(encoded) = storage.read(TRANSACTION_MARKER_ACCOUNT)? else {
        return Ok(TransactionRecovery::None);
    };
    let _journal_pin = crate::storage_transaction::enter_vault_lock_pin();
    if encoded.len() > MAX_TRANSACTION_MARKER_BYTES {
        return Err("vault transaction marker exceeds its size limit".to_owned());
    }
    let journal: TransactionJournal = serde_json::from_slice(&encoded)
        .map_err(|error| format!("vault transaction marker is not valid JSON: {error}"))?;
    validate_transaction_journal(&journal)?;
    match journal.state {
        TransactionState::Preparing => {
            discard_preparing_project_transaction(storage, &journal)?;
            Ok(TransactionRecovery::DiscardedPreparing)
        }
        TransactionState::Committed => {
            if journal.operations.iter().any(operation_is_vault_only) {
                return Err("Open LPM Vault to finish an interrupted change".to_owned());
            }
            let mut changed: Vec<String> = Vec::new();
            for account in journal
                .operations
                .iter()
                .filter_map(|operation| CompanionAccount::parse(&operation.target_account))
                .filter(crate::companion::changes_overrides)
            {
                if !changed
                    .iter()
                    .any(|vault_id| vault_id == account.vault_id())
                {
                    crate::companion::report_replayed_change(account.vault_id())?;
                    changed.push(account.vault_id().to_owned());
                }
            }
            roll_forward_persisted_project_transaction(storage, &journal)?;
            Ok(TransactionRecovery::RolledForwardCommitted)
        }
    }
}

fn write_new_journal(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
) -> Result<bool, String> {
    let encoded = serde_json::to_vec(journal)
        .map_err(|error| format!("failed to serialize vault transaction marker: {error}"))?;
    if encoded.len() > MAX_TRANSACTION_MARKER_BYTES {
        return Err("vault transaction marker exceeds its size limit".to_owned());
    }
    storage.add_new_verified(TRANSACTION_MARKER_ACCOUNT, &encoded)
}

fn write_journal(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
    update_first: bool,
) -> Result<(), String> {
    let encoded = serde_json::to_vec(journal)
        .map_err(|error| format!("failed to serialize vault transaction marker: {error}"))?;
    if encoded.len() > MAX_TRANSACTION_MARKER_BYTES {
        return Err("vault transaction marker exceeds its size limit".to_owned());
    }
    if update_first {
        storage.write_existing_verified(TRANSACTION_MARKER_ACCOUNT, &encoded)
    } else {
        write_verified(storage, TRANSACTION_MARKER_ACCOUNT, &encoded)
    }
}

fn validate_transaction_journal(journal: &TransactionJournal) -> Result<(), String> {
    if journal.schema_version != TRANSACTION_SCHEMA_VERSION
        || !is_canonical_transaction_id(&journal.transaction_id)
        || journal.operations.is_empty()
        || journal.operations.len() > MAX_TRANSACTION_OPERATIONS
    {
        return Err("vault transaction marker is invalid".to_owned());
    }
    let mut targets = HashSet::with_capacity(journal.operations.len());
    for (index, operation) in journal.operations.iter().enumerate() {
        if !targets.insert(operation.target_account.as_str()) {
            return Err("vault transaction marker has duplicate targets".to_owned());
        }
        validate_transaction_target_structure(&operation.target_account, None)?;
        match operation.action.as_str() {
            "write" => {
                let expected_stage = transaction_stage_account(&journal.transaction_id, index);
                if operation.staged_account.as_deref() != Some(expected_stage.as_str())
                    || !is_lower_hex_sha256(&operation.operation_sha256)
                {
                    return Err("vault transaction write operation is invalid".to_owned());
                }
            }
            "delete"
                if operation.staged_account.is_none()
                    && operation.operation_sha256
                        == transaction_operation_sha256(
                            "delete",
                            &operation.target_account,
                            None,
                        ) => {}
            _ => return Err("vault transaction operation is invalid".to_owned()),
        }
    }
    Ok(())
}

/// A `preparing` journal is discarded with whichever of its stages exist:
/// a crash can come before all of them are written, and the live records
/// were never touched, so no invariant applies.
fn discard_preparing_project_transaction(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
) -> Result<(), String> {
    // Verify the journal still belongs to this transaction_id before deleting
    // its stages or marker.
    if let Some(encoded) = storage.read(TRANSACTION_MARKER_ACCOUNT)? {
        let stored: TransactionJournal = serde_json::from_slice(&encoded)
            .map_err(|error| format!("vault transaction marker changed unexpectedly: {error}"))?;
        if stored.transaction_id != journal.transaction_id {
            return Err(
                "vault transaction marker transaction_id changed unexpectedly; refusing to delete another transaction's journal"
                    .to_owned(),
            );
        }
    }
    delete_stages(storage, journal)?;
    delete_verified(storage, TRANSACTION_MARKER_ACCOUNT)
}

fn roll_forward_prepared_project_transaction(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
    mutations: &[ProjectStorageMutation],
    staged_accesses: &[Option<CliAccess>],
) -> Result<(), String> {
    if journal.operations.len() != mutations.len()
        || journal.operations.len() != staged_accesses.len()
    {
        return Err("vault transaction mutation set changed after preparation".to_owned());
    }
    for ((operation, mutation), &known_access) in journal
        .operations
        .iter()
        .zip(mutations)
        .zip(staged_accesses)
    {
        if operation.target_account != mutation.account() {
            return Err("vault transaction mutation target changed after preparation".to_owned());
        }
        match (operation.action.as_str(), mutation.value()) {
            ("write", Some(value)) => {
                storage.write_existing_verified_with_access_from(
                    &operation.target_account,
                    value,
                    operation
                        .staged_account
                        .as_deref()
                        .ok_or_else(|| "vault transaction stage is missing".to_owned())?,
                    known_access,
                )?;
            }
            ("delete", None) => {
                delete_verified(storage, &operation.target_account)?;
            }
            _ => return Err("vault transaction mutation changed after preparation".to_owned()),
        }
    }
    // Atomic add + `_journal_pin` guarantee this transaction owns the marker
    // throughout roll-forward; recovery still verifies `transaction_id`.
    finish_project_transaction_checked(storage, journal, false)
}

/// Replay a `committed` journal. When it changes companion records, the
/// marker it leaves is checked against I1 and I5 first. A write whose stage
/// is gone already reached its target, since replay deletes stages only
/// after every target is written.
fn roll_forward_persisted_project_transaction(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
) -> Result<(), String> {
    let mut checked_markers = check_persisted_companion_invariants(storage, journal)?;
    for (index, operation) in journal.operations.iter().enumerate() {
        match operation.action.as_str() {
            "write" => {
                let stage = operation
                    .staged_account
                    .as_deref()
                    .ok_or_else(|| "vault transaction stage is missing".to_owned())?;
                let value = match checked_markers.remove(&index) {
                    Some(CheckedMarker::Staged(value)) => Some(value),
                    Some(CheckedMarker::Applied) => None,
                    None => read_validated_stage(storage, operation, stage)?,
                };
                if let Some(value) = value {
                    storage.write_verified_with_access_from(
                        &operation.target_account,
                        &value,
                        stage,
                    )?;
                } else if !journal_marker_was_checked(operation) {
                    read_validated_applied_target(storage, operation)?;
                }
            }
            "delete" => {
                if transaction_operation_sha256("delete", &operation.target_account, None)
                    != operation.operation_sha256
                {
                    return Err("vault transaction delete operation is invalid".to_owned());
                }
                delete_verified(storage, &operation.target_account)?;
            }
            _ => return Err("vault transaction operation is invalid".to_owned()),
        }
    }
    finish_project_transaction(storage, journal)
}

/// A journal's staged bytes, checked against the journal. They may be a
/// key, so they're wiped once dropped, a refusal included.
fn read_validated_stage(
    storage: &mut impl ProjectStorage,
    operation: &TransactionJournalOperation,
    stage: &str,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    let Some(value) =
        crate::macos_keychain::prompting_as(&operation.target_account, || storage.read(stage))?
            .map(zeroize::Zeroizing::new)
    else {
        return Ok(None);
    };
    if value.len() > MAX_TRANSACTION_VALUE_BYTES
        || transaction_operation_sha256("write", &operation.target_account, Some(&value))
            != operation.operation_sha256
    {
        return Err("vault transaction stage is invalid".to_owned());
    }
    validate_transaction_target(&operation.target_account, Some(&value))?;
    Ok(Some(value))
}

fn read_validated_applied_target(
    storage: &mut impl ProjectStorage,
    operation: &TransactionJournalOperation,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    let target = storage
        .read(&operation.target_account)?
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| "committed vault transaction lost both stage and target".to_owned())?;
    validate_transaction_target(&operation.target_account, Some(&target))?;
    if transaction_operation_sha256("write", &operation.target_account, Some(&target))
        != operation.operation_sha256
    {
        return Err("committed vault transaction target is invalid".to_owned());
    }
    Ok(target)
}

/// A marker write the invariant check already validated, by the index of
/// its journal operation, so replay reads it no more.
enum CheckedMarker {
    /// The stage's bytes, still to be written.
    Staged(zeroize::Zeroizing<Vec<u8>>),
    /// The target already holds the journal's bytes.
    Applied,
}

fn journal_marker_was_checked(operation: &TransactionJournalOperation) -> bool {
    operation
        .target_account
        .starts_with(crate::companion::account::MARKER_PREFIX)
}

/// The invariant check needs only the marker each project is left with and
/// the names of the records written, so record bodies aren't held. Returns
/// the marker writes it validated.
fn check_persisted_companion_invariants(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
) -> Result<HashMap<usize, CheckedMarker>, String> {
    let mut checked = HashMap::new();
    let mut changes: Vec<(&str, Option<zeroize::Zeroizing<Vec<u8>>>)> = Vec::new();
    for (index, operation) in journal.operations.iter().enumerate() {
        let account = operation.target_account.as_str();
        if !crate::companion::account::is_in_companion_namespace(account) {
            continue;
        }
        let value = match (operation.action.as_str(), &operation.staged_account) {
            ("write", Some(stage)) if journal_marker_was_checked(operation) => {
                Some(match read_validated_stage(storage, operation, stage)? {
                    Some(value) => {
                        checked.insert(index, CheckedMarker::Staged(value.clone()));
                        value
                    }
                    None => {
                        checked.insert(index, CheckedMarker::Applied);
                        read_validated_applied_target(storage, operation)?
                    }
                })
            }
            ("write", _) => Some(zeroize::Zeroizing::new(Vec::new())),
            _ => None,
        };
        changes.push((account, value));
    }
    if changes.is_empty() {
        return Ok(checked);
    }
    let changes: Vec<(&str, Option<&[u8]>)> = changes
        .iter()
        .map(|(account, value)| (*account, value.as_ref().map(|value| value.as_slice())))
        .collect();
    check_companion_invariants(storage, &changes)?;
    Ok(checked)
}

fn finish_project_transaction(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
) -> Result<(), String> {
    finish_project_transaction_checked(storage, journal, true)
}

fn finish_project_transaction_checked(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
    verify_marker_owner: bool,
) -> Result<(), String> {
    delete_stages(storage, journal)?;
    if verify_marker_owner && let Some(encoded) = storage.read(TRANSACTION_MARKER_ACCOUNT)? {
        let stored: TransactionJournal = serde_json::from_slice(&encoded)
            .map_err(|error| format!("vault transaction marker changed unexpectedly: {error}"))?;
        if stored.transaction_id != journal.transaction_id {
            return Err(
                "vault transaction marker transaction_id changed unexpectedly; refusing to delete another transaction's journal"
                    .to_owned(),
            );
        }
    }
    delete_verified(storage, TRANSACTION_MARKER_ACCOUNT)
}

/// Delete `journal`'s stages, each read back, as it's checked gone, in the
/// name of the item it stands for, which an approval prompt shows.
fn delete_stages(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
) -> Result<(), String> {
    for operation in &journal.operations {
        if let Some(stage) = &operation.staged_account {
            crate::macos_keychain::prompting_as(&operation.target_account, || {
                delete_verified(storage, stage)
            })?;
        }
    }
    Ok(())
}

fn transaction_is_fully_applied(
    storage: &mut impl ProjectStorage,
    journal: &TransactionJournal,
) -> Result<bool, String> {
    if storage.read(TRANSACTION_MARKER_ACCOUNT)?.is_some() {
        return Ok(false);
    }
    for operation in &journal.operations {
        if let Some(stage) = &operation.staged_account
            && crate::macos_keychain::prompting_as(&operation.target_account, || {
                storage.read(stage)
            })?
            .is_some()
        {
            return Ok(false);
        }
        match operation.action.as_str() {
            "write" => {
                let Some(target) = storage.read(&operation.target_account)? else {
                    return Ok(false);
                };
                if transaction_operation_sha256("write", &operation.target_account, Some(&target))
                    != operation.operation_sha256
                {
                    return Ok(false);
                }
            }
            "delete" => {
                if storage.read(&operation.target_account)?.is_some() {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

fn write_verified(
    storage: &mut impl ProjectStorage,
    account: &str,
    value: &[u8],
) -> Result<(), String> {
    storage.write_verified(account, value)
}

fn delete_verified(storage: &mut impl ProjectStorage, account: &str) -> Result<(), String> {
    storage.delete(account)?;
    if storage.read(account)?.is_some() {
        return Err(format!("vault transaction could not delete {account}"));
    }
    Ok(())
}

fn account_is_vault_only(account: &str, is_write: bool) -> bool {
    if account == crate::protection_records::PAIRING_ALLOWANCE_ACCOUNT {
        return is_write;
    }
    if crate::companion::account::is_in_companion_namespace(account)
        && let Some(CompanionAccount::Record { kind, .. } | CompanionAccount::Staged { kind, .. }) =
            CompanionAccount::parse(account)
        && crate::companion::graph::PROTECTED
            .kinds
            .contains(&kind.as_str())
    {
        return true;
    }
    false
}

fn operation_is_vault_only(operation: &TransactionJournalOperation) -> bool {
    account_is_vault_only(&operation.target_account, operation.action == "write")
}

fn validate_transaction_target(account: &str, value: Option<&[u8]>) -> Result<(), String> {
    validate_transaction_target_structure(account, value)?;
    if account == crate::protection_records::PAIRING_ALLOWANCE_ACCOUNT && value.is_some() {
        return Err("pairing allowance is written by LPM Vault only".to_owned());
    }
    if account_is_vault_only(account, value.is_some()) {
        return Err(
            "this project's secret protection can only be changed or repaired in LPM Vault"
                .to_owned(),
        );
    }
    Ok(())
}

fn validate_transaction_target_structure(
    account: &str,
    value: Option<&[u8]>,
) -> Result<(), String> {
    if account.len() > 512
        || account == TRANSACTION_MARKER_ACCOUNT
        || account.starts_with(TRANSACTION_STAGE_PREFIX)
    {
        return Err("vault transaction target account is invalid".to_owned());
    }
    if let Some(value) = value
        && value.len() > MAX_TRANSACTION_VALUE_BYTES
    {
        return Err("vault transaction value exceeds its size limit".to_owned());
    }
    if crate::companion::account::is_in_companion_namespace(account) {
        let parsed = CompanionAccount::parse(account)
            .ok_or_else(|| "vault transaction companion account is invalid".to_owned())?;
        if let (CompanionAccount::Marker { vault_id }, Some(value)) = (&parsed, value) {
            Marker::parse(vault_id, value)
                .map_err(|error| format!("vault transaction feature marker is invalid: {error}"))?;
        }
        return Ok(());
    }
    if account == crate::protection_records::CACHE_HMAC_ACCOUNT {
        if let Some(value) = value {
            crate::protection_records::validate_cache_hmac_bytes(value)?;
        }
        return Ok(());
    }
    if account == crate::protection_records::PAIRING_ALLOWANCE_ACCOUNT {
        return Ok(());
    }
    let value = value
        .map(|value| {
            std::str::from_utf8(value)
                .map_err(|_| "vault transaction value is not valid UTF-8".to_owned())
        })
        .transpose()?;
    if validate_vault_id(account).is_ok() {
        if let Some(value) = value {
            parse_vault_environments(value)
                .map_err(|error| format!("vault transaction payload is invalid: {error}"))?;
        }
        return Ok(());
    }
    if account == PROJECT_INDEX_MARKER_ACCOUNT {
        if let Some(value) = value {
            decode_project_index_marker(value.to_owned())?;
        }
        return Ok(());
    }
    if account.starts_with(PROJECT_METADATA_PREFIX) {
        return validate_transaction_project_metadata(account, value);
    }
    if account.starts_with(PROJECT_DISCOVERY_PREFIX) {
        return validate_transaction_project_discovery(account, value);
    }
    if account == ORG_ASSOCIATIONS_ACCOUNT {
        if let Some(value) = value {
            let associations: HashMap<String, String> = serde_json::from_str(value)
                .map_err(|_| "vault organization associations are invalid".to_owned())?;
            if associations.iter().any(|(vault_id, slug)| {
                validate_vault_id(vault_id).is_err() || !is_valid_org_slug(slug)
            }) {
                return Err("vault organization associations are invalid".to_owned());
            }
        }
        return Ok(());
    }
    if account.starts_with(SYNC_METADATA_RECORD_PREFIX) {
        return validate_transaction_sync_metadata(account, value);
    }
    Err("vault transaction target account is not permitted".to_owned())
}

fn validate_transaction_project_metadata(account: &str, value: Option<&str>) -> Result<(), String> {
    let suffix = account
        .strip_prefix(PROJECT_METADATA_PREFIX)
        .ok_or_else(|| "vault project metadata account is invalid".to_owned())?;
    let (storage_id, encoded_id) = suffix
        .split_once(':')
        .ok_or_else(|| "vault project metadata account is invalid".to_owned())?;
    if !is_valid_project_storage_id(storage_id) {
        return Err("vault project metadata account is invalid".to_owned());
    }
    let decoded_id = decode_account_vault_id(encoded_id)?;
    if let Some(value) = value {
        let record: ProjectMetadataRecord = serde_json::from_str(value)
            .map_err(|_| "vault project metadata is invalid".to_owned())?;
        if record.schema_version != PROJECT_INDEX_SCHEMA_VERSION
            || record.storage_id != storage_id
            || record.id != decoded_id
            || record.discovery_shard >= PROJECT_DISCOVERY_SHARD_COUNT
            || !are_valid_environment_summaries(&record.environment_summaries)
            || account != project_metadata_account(storage_id, &record.id)
        {
            return Err("vault project metadata is invalid".to_owned());
        }
    }
    Ok(())
}

fn validate_transaction_project_discovery(
    account: &str,
    value: Option<&str>,
) -> Result<(), String> {
    let suffix = account
        .strip_prefix(PROJECT_DISCOVERY_PREFIX)
        .ok_or_else(|| "vault project discovery account is invalid".to_owned())?;
    let (storage_id, encoded_shard) = suffix
        .split_once(':')
        .ok_or_else(|| "vault project discovery account is invalid".to_owned())?;
    let shard = usize::from_str_radix(encoded_shard, 16)
        .map_err(|_| "vault project discovery account is invalid".to_owned())?;
    if !is_valid_project_storage_id(storage_id)
        || encoded_shard.len() != 3
        || shard >= PROJECT_DISCOVERY_SHARD_COUNT
    {
        return Err("vault project discovery account is invalid".to_owned());
    }
    if let Some(value) = value {
        let envelope: ProjectDiscoveryShard = serde_json::from_str(value)
            .map_err(|_| "vault project discovery is invalid".to_owned())?;
        if envelope.schema_version != PROJECT_INDEX_SCHEMA_VERSION
            || envelope.storage_id != storage_id
            || envelope.shard != shard
            || envelope.ids.len() > MAX_PROJECT_DISCOVERY_SHARD_SIZE
            || !envelope.ids.windows(2).all(|window| window[0] < window[1])
            || envelope
                .ids
                .iter()
                .any(|vault_id| validate_vault_id(vault_id).is_err())
            || account != project_discovery_account(storage_id, shard)
        {
            return Err("vault project discovery is invalid".to_owned());
        }
    }
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SyncMetadataRecord {
    schema_version: u8,
    vault_id: String,
    metadata: CurrentSyncMetadata,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CurrentSyncMetadata {
    last_synced_at: Option<f64>,
    last_action: Option<String>,
    last_version: Option<i64>,
    #[serde(rename = "isDirty")]
    _is_dirty: bool,
    binding: Option<CurrentSyncBinding>,
    checkpoints: Vec<CurrentSyncCheckpoint>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CurrentSyncCheckpoint {
    binding: CurrentSyncBinding,
    last_synced_at: f64,
    last_action: String,
    last_version: i64,
}

#[derive(Clone, PartialEq, Eq, Hash, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CurrentSyncBinding {
    #[serde(rename = "registryURL")]
    registry_url: String,
    #[serde(rename = "principalID")]
    principal_id: String,
    scope: String,
}

fn validate_transaction_sync_metadata(account: &str, value: Option<&str>) -> Result<(), String> {
    let encoded_id = account
        .strip_prefix(SYNC_METADATA_RECORD_PREFIX)
        .ok_or_else(|| "vault sync metadata account is invalid".to_owned())?;
    let vault_id = decode_account_vault_id(encoded_id)?;
    let canonical_account = format!(
        "{SYNC_METADATA_RECORD_PREFIX}{}",
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            vault_id.as_bytes()
        )
    );
    if account != canonical_account {
        return Err("vault sync metadata account is invalid".to_owned());
    }
    if let Some(value) = value {
        let record: SyncMetadataRecord = serde_json::from_str(value)
            .map_err(|_| "vault sync metadata record is invalid".to_owned())?;
        if record.schema_version != SYNC_METADATA_SCHEMA_VERSION
            || record.vault_id != vault_id
            || !is_valid_current_sync_metadata(&record.metadata)
        {
            return Err("vault sync metadata record is invalid".to_owned());
        }
    }
    Ok(())
}

fn is_valid_current_sync_metadata(metadata: &CurrentSyncMetadata) -> bool {
    if metadata.checkpoints.len() > 64 {
        return false;
    }
    let mut bindings = HashSet::with_capacity(metadata.checkpoints.len());
    let mut authorities = HashSet::with_capacity(metadata.checkpoints.len());
    for checkpoint in &metadata.checkpoints {
        if !is_valid_current_sync_binding(&checkpoint.binding)
            || !checkpoint.last_synced_at.is_finite()
            || !matches!(checkpoint.last_action.as_str(), "push" | "pull")
            || !(1..=i64::from(i32::MAX)).contains(&checkpoint.last_version)
            || !bindings.insert(checkpoint.binding.clone())
            || !authorities.insert((
                checkpoint.binding.registry_url.as_str(),
                checkpoint.binding.scope.as_str(),
            ))
        {
            return false;
        }
    }
    if metadata.checkpoints.is_empty() {
        return metadata.last_synced_at.is_none()
            && metadata.last_action.is_none()
            && metadata.last_version.is_none()
            && metadata.binding.is_none();
    }
    let (Some(last_synced_at), Some(last_action), Some(last_version), Some(binding)) = (
        metadata.last_synced_at,
        metadata.last_action.as_deref(),
        metadata.last_version,
        metadata.binding.as_ref(),
    ) else {
        return false;
    };
    if !last_synced_at.is_finite()
        || !matches!(last_action, "push" | "pull")
        || !(1..=i64::from(i32::MAX)).contains(&last_version)
        || !is_valid_current_sync_binding(binding)
    {
        return false;
    }
    metadata.checkpoints.iter().any(|checkpoint| {
        checkpoint.binding == *binding
            && checkpoint.last_synced_at == last_synced_at
            && checkpoint.last_action == last_action
            && checkpoint.last_version == last_version
    })
}

fn is_valid_current_sync_binding(binding: &CurrentSyncBinding) -> bool {
    matches!(binding.scope.as_str(), "personal" | "organization")
        && !binding.principal_id.is_empty()
        && binding.principal_id.len() <= 256
        && !binding.principal_id.chars().any(char::is_control)
        && is_canonical_registry_url(&binding.registry_url)
}

fn decode_account_vault_id(encoded: &str) -> Result<String, String> {
    use base64::Engine as _;

    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "vault transaction account encoding is invalid".to_owned())?;
    let vault_id = String::from_utf8(bytes)
        .map_err(|_| "vault transaction account encoding is invalid".to_owned())?;
    validate_vault_id(&vault_id)?;
    Ok(vault_id)
}

fn transaction_stage_account(transaction_id: &str, index: usize) -> String {
    format!("{TRANSACTION_STAGE_PREFIX}{transaction_id}:{index}")
}

fn transaction_operation_sha256(
    action: &str,
    target_account: &str,
    value: Option<&[u8]>,
) -> String {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"lpm-vault-transaction-operation\0");
    hasher.update(action.as_bytes());
    hasher.update([0]);
    hasher.update(target_account.as_bytes());
    hasher.update([0]);
    if let Some(value) = value {
        hasher.update(value);
    }
    hex::encode(hasher.finalize())
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_canonical_transaction_id(value: &str) -> bool {
    is_valid_project_storage_id(value) && value.bytes().all(|byte| !byte.is_ascii_uppercase())
}

#[cfg(test)]
#[derive(serde::Serialize, serde::Deserialize)]
struct EnvironmentsWrapper {
    environments: EnvironmentMap,
}

/// Result of reading one environment from Keychain storage, distinguishing
/// "Keychain holds this project (values item or protection marker exists)" from
/// "project does not exist in Keychain at all" so legacy-file fallback never
/// fires on protected/brokered projects whose requested env has no raw keys.
pub(crate) struct KeychainEnvRead {
    pub(crate) present_in_keychain: bool,
    pub(crate) secrets: Option<SecretMap>,
}

pub fn try_read_vault(vault_id: &str) -> Result<Option<SecretMap>, String> {
    try_read_vault_env(vault_id, "default")
}

pub fn try_read_vault_env(vault_id: &str, env: &str) -> Result<Option<SecretMap>, String> {
    with_keychain_transaction(|| {
        try_read_vault_env_unlocked_with_fallback(vault_id, env, false).map(|r| r.secrets)
    })
}

pub(crate) fn try_read_vault_env_for_dispatch(
    vault_id: &str,
    env: &str,
    default_fallback: bool,
) -> Result<KeychainEnvRead, String> {
    with_keychain_transaction(|| {
        try_read_vault_env_unlocked_with_fallback(vault_id, env, default_fallback)
    })
}

fn try_read_vault_env_unlocked_with_fallback(
    vault_id: &str,
    env: &str,
    default_fallback: bool,
) -> Result<KeychainEnvRead, String> {
    let (gate, values) = companion_gate::read_values_excluding_overrides_with_gate(
        &mut KeychainProjectStorage,
        vault_id,
    )?;
    let is_protected_or_brokered = crate::companion::protection::is_protected_marker(gate.marker())
        || crate::companion::brokered::is_brokered_marker(gate.marker());
    let Some((json, values_access)) = values else {
        return Ok(KeychainEnvRead {
            present_in_keychain: is_protected_or_brokered,
            secrets: None,
        });
    };

    // Fast path: unprotected projects and non-fallback / `default` reads parse
    // the payload once with zero extra Keychain reads. Only when `default_fallback`
    // is requested on a protected/brokered project for `env != "default"` and
    // `env` has no non-empty raw values do we read `brokered`.
    if !default_fallback || env == lpm_env::DEFAULT_ENVIRONMENT {
        let own = crate::selected_environment::parse(&json, env)
            .map(crate::selected_environment::SelectedVaultPayload::into_selected)
            .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))?;
        return Ok(KeychainEnvRead {
            present_in_keychain: true,
            secrets: own,
        });
    }
    if !is_protected_or_brokered {
        let fallback = crate::selected_environment::parse_with_default_fallback(&json, env)
            .map(crate::selected_environment::SelectedVaultPayload::into_selected)
            .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))?;
        return Ok(KeychainEnvRead {
            present_in_keychain: true,
            secrets: fallback,
        });
    }

    let own = crate::selected_environment::parse(&json, env)
        .map(crate::selected_environment::SelectedVaultPayload::into_selected)
        .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))?;
    if own.as_ref().is_some_and(|map| !map.is_empty()) {
        return Ok(KeychainEnvRead {
            present_in_keychain: true,
            secrets: own,
        });
    }

    let brokered = companion_gate::read_keychain_brokered(
        &mut KeychainProjectStorage,
        gate.marker(),
        vault_id,
        Some(values_access),
    );
    if crate::env_has_own_brokered(&brokered, env) {
        return Ok(KeychainEnvRead {
            present_in_keychain: true,
            secrets: own,
        });
    }

    let fallback = crate::selected_environment::parse_with_default_fallback(&json, env)
        .map(crate::selected_environment::SelectedVaultPayload::into_selected)
        .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))?;
    Ok(KeychainEnvRead {
        present_in_keychain: true,
        secrets: fallback,
    })
}

#[cfg(test)]
fn take_environment(mut environments: EnvironmentMap, env: &str) -> Option<SecretMap> {
    environments.remove(env)
}

pub fn try_read_all_environments(vault_id: &str) -> Result<Option<EnvironmentMap>, String> {
    with_keychain_transaction(|| try_read_all_environments_unlocked(vault_id))
}

pub(crate) fn try_read_all_environments_unlocked(
    vault_id: &str,
) -> Result<Option<EnvironmentMap>, String> {
    try_read_all_environments_with_digest_unlocked(vault_id).map(|(environments, _)| environments)
}

/// Checks non-interactively whether a committed Keychain transaction journal
/// is pending for `vault_id`'s companion marker, so a read-only marker probe
/// fails closed instead of reading a stale pre-protection marker.
pub(crate) fn has_pending_transaction_affecting_marker(vault_id: &str) -> Result<bool, String> {
    let Some(encoded) = crate::macos_keychain::read_open_bytes_non_interactive(
        &service(),
        TRANSACTION_MARKER_ACCOUNT,
    )?
    else {
        return Ok(false);
    };
    if encoded.len() > MAX_TRANSACTION_MARKER_BYTES {
        return Err("vault transaction marker exceeds its size limit".to_owned());
    }
    let journal: TransactionJournal = serde_json::from_slice(&encoded)
        .map_err(|error| format!("vault transaction marker is not valid JSON: {error}"))?;
    validate_transaction_journal(&journal)?;
    if journal.state != TransactionState::Committed {
        return Ok(false);
    }
    let marker_acct = lpm_env_companion::account::marker_account(vault_id);
    Ok(journal
        .operations
        .iter()
        .any(|op| op.target_account == marker_acct))
}

pub(crate) fn try_read_all_environments_with_digest_unlocked(
    vault_id: &str,
) -> Result<(Option<EnvironmentMap>, Option<[u8; 32]>), String> {
    let (environments, digest) =
        read_environments_with_digest(&mut KeychainProjectStorage, vault_id)?;
    crate::history::scope::observe_read(vault_id, environments.as_ref());
    Ok((environments, digest))
}

pub(crate) fn try_read_all_environments_excluding_overrides_unlocked(
    vault_id: &str,
) -> Result<
    (
        Option<EnvironmentMap>,
        crate::EffectiveProtection,
        crate::EffectiveBrokered,
    ),
    String,
> {
    try_read_all_environments_excluding_overrides_from(&mut KeychainProjectStorage, vault_id)
}

fn try_read_all_environments_excluding_overrides_from(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<
    (
        Option<EnvironmentMap>,
        crate::EffectiveProtection,
        crate::EffectiveBrokered,
    ),
    String,
> {
    let (json, protection, brokered) =
        companion_gate::read_values_excluding_overrides_with_protection(storage, vault_id)?;
    let projected =
        crate::broker::with_current_operation_scope(|s| s.last_values_projected).unwrap_or(false);
    let environments = json
        .map(|json| {
            if projected {
                crate::selected_environment::parse_all_exact(&json)
            } else {
                crate::selected_environment::parse_all(&json)
            }
            .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))
        })
        .transpose()?;
    crate::history::scope::observe_read(vault_id, environments.as_ref());
    Ok((environments, protection, brokered))
}

pub(crate) fn read_effective_protection_unlocked(
    vault_id: &str,
) -> Result<crate::EffectiveProtection, String> {
    companion_gate::read_effective_protection_only(&mut KeychainProjectStorage, vault_id)
}

/// Checks whether ANY project in the macOS Keychain service for this LPM home
/// has secret hiding enabled (or a damaged marker / pending journal).
///
/// Strictly non-interactive: never triggers Touch ID prompts even when an
/// unrelated project in the same LPM home has Approval On.
pub(crate) fn any_project_protected() -> Result<bool, String> {
    let service = service();
    if let Some(bytes) = crate::macos_keychain::read_open_bytes_non_interactive(
        &service,
        TRANSACTION_MARKER_ACCOUNT,
    )? {
        if bytes.len() > MAX_TRANSACTION_MARKER_BYTES {
            return Ok(true);
        }
        match serde_json::from_slice::<TransactionJournal>(&bytes) {
            Ok(journal) if journal.state == TransactionState::Committed => return Ok(true),
            Ok(_) => {}
            Err(_) => return Ok(true),
        }
    }
    if let Some(accounts) = crate::macos_keychain::accounts_with_access_non_interactive(&service)? {
        for (account, _) in accounts {
            let Some(parsed) = lpm_env_companion::account::CompanionAccount::parse(&account) else {
                continue;
            };
            match parsed {
                lpm_env_companion::account::CompanionAccount::Record { kind, .. }
                    if kind == crate::companion::protection::PROTECTION_KIND
                        || kind == crate::companion::protection::BROKERED_KIND =>
                {
                    return Ok(true);
                }
                lpm_env_companion::account::CompanionAccount::Marker { vault_id } => {
                    match crate::macos_keychain::read_open_bytes_non_interactive(&service, &account)
                    {
                        Ok(Some(bytes)) => {
                            match crate::companion::marker::Marker::parse(&vault_id, &bytes) {
                                Ok(marker) => {
                                    if crate::companion::protection::is_protected_marker(Some(
                                        &marker,
                                    )) {
                                        return Ok(true);
                                    }
                                }
                                Err(_) => return Ok(true),
                            }
                        }
                        Ok(None) => {}
                        Err(_) => return Ok(true),
                    }
                }
                _ => {}
            }
        }
        return Ok(false);
    }

    // At least one item in `service` requires approval, so a whole-service
    // non-interactive listing returned InteractionNotAllowed. Inspect every
    // indexed project's open marker and protection-record attributes strictly
    // non-interactively, failing closed if the index or any shard is missing
    // or corrupt.
    let Some(marker_bytes) = crate::macos_keychain::read_open_bytes_non_interactive(
        &service,
        PROJECT_INDEX_MARKER_ACCOUNT,
    )?
    else {
        return Ok(true);
    };
    let Ok(marker_text) = String::from_utf8(marker_bytes.to_vec()) else {
        return Ok(true);
    };
    let Ok(index_state) = decode_project_index_marker(marker_text) else {
        return Ok(true);
    };
    for shard_id in index_state.marker.active_shards {
        let shard_acct = project_discovery_account(&index_state.marker.storage_id, shard_id);
        let Some(shard_bytes) =
            crate::macos_keychain::read_open_bytes_non_interactive(&service, &shard_acct)?
        else {
            return Ok(true);
        };
        let Ok(shard) = serde_json::from_slice::<ProjectDiscoveryShard>(&shard_bytes) else {
            return Ok(true);
        };
        for vault_id in shard.ids {
            let marker_acct = lpm_env_companion::account::marker_account(&vault_id);
            match crate::macos_keychain::read_open_bytes_non_interactive(&service, &marker_acct) {
                Ok(Some(bytes)) => {
                    match crate::companion::marker::Marker::parse(&vault_id, &bytes) {
                        Ok(marker) => {
                            if crate::companion::protection::is_protected_marker(Some(&marker)) {
                                return Ok(true);
                            }
                        }
                        Err(_) => return Ok(true),
                    }
                }
                Ok(None) => {}
                Err(_) => return Ok(true),
            }
            let prot_acct = lpm_env_companion::account::record_account(
                crate::companion::protection::PROTECTION_KIND,
                &vault_id,
                None,
            );
            if crate::macos_keychain::item_exists_non_interactive(&service, &prot_acct)? {
                return Ok(true);
            }
            let brokered_acct = lpm_env_companion::account::record_account(
                crate::companion::protection::BROKERED_KIND,
                &vault_id,
                None,
            );
            if crate::macos_keychain::item_exists_non_interactive(&service, &brokered_acct)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// A project's values and their payload digest, which history doesn't see:
/// the caller says what its operation read.
fn read_environments_with_digest(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<(Option<EnvironmentMap>, Option<[u8; 32]>), String> {
    use sha2::Digest as _;

    let Some(json) = companion_gate::read_values_excluding_overrides(storage, vault_id)? else {
        return Ok((None, None));
    };
    let digest = sha2::Sha256::digest(json.as_bytes()).into();
    let environments = crate::selected_environment::parse_all(&json)
        .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))?;
    Ok((Some(environments), Some(digest)))
}

/// The values a one-environment change starts from: the Keychain's, or,
/// when it holds none, the file store's. History's "before" is whichever
/// the change read.
///
/// Re-reads once under a pinned lock if `.vault-keychain.lock` was temporarily
/// released during approval, refuses projected partial views fail-closed, and
/// returns the [`VaultLockPinGuard`] so callers keep the lock held through
/// commit.
fn read_mutation_base(
    storage: &mut impl ProjectStorage,
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<
    (
        EnvironmentMap,
        crate::storage_transaction::VaultLockPinGuard,
    ),
    String,
> {
    let (environments, _, pin) = read_mutation_base_with_digest(storage, directory, vault_id)?;
    Ok((environments, pin))
}

fn read_mutation_base_with_digest(
    storage: &mut impl ProjectStorage,
    directory: &crate::storage_transaction::VaultStorageDirectory,
    vault_id: &str,
) -> Result<
    (
        EnvironmentMap,
        Option<[u8; 32]>,
        crate::storage_transaction::VaultLockPinGuard,
    ),
    String,
> {
    let gen_before = crate::storage_transaction::vault_lock_release_generation();
    let mut read = read_environments_with_digest(storage, vault_id)?;
    let pin = crate::storage_transaction::enter_vault_lock_pin();
    if crate::storage_transaction::vault_lock_release_generation() != gen_before {
        recover_project_transaction(storage)?;
        read = read_environments_with_digest(storage, vault_id)?;
    }
    let (projected, _) = crate::broker::take_current_scope_values_projection();
    if projected {
        return Err(crate::broker::format_env_broker_error(
            &crate::broker::BrokerError::new(
                crate::broker::BrokerErrorCode::ScopeDenied,
                "refusing to read-modify-write from a projected partial environment view; approve all environment classes in LPM Vault",
            ),
        ));
    }
    let (environments, digest) = match read.0 {
        Some(environments) => {
            crate::history::scope::observe_read(vault_id, Some(&environments));
            (environments, read.1)
        }
        None => {
            let (fallback_envs, fallback_digest) =
                crate::fallback::read_all_environments_with_digest_unlocked(directory, vault_id)?;
            (fallback_envs.unwrap_or_default(), fallback_digest)
        }
    };
    Ok((environments, digest, pin))
}

pub(crate) fn vault_payload_digest_unlocked(vault_id: &str) -> Result<Option<[u8; 32]>, String> {
    use sha2::Digest as _;

    companion_gate::read_values_excluding_overrides(&mut KeychainProjectStorage, vault_id)
        .map(|json| json.map(|json| sha2::Sha256::digest(json.as_bytes()).into()))
}

pub(crate) fn write_all_environments(
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: &EnvironmentMap,
    source: &crate::history::Source,
) -> Result<(), String> {
    with_keychain_transaction(|| {
        let recording = crate::history::scope::begin(vault_id, source);
        write_all_environments_unlocked(
            vault_id,
            project_name,
            project_path,
            environments,
            &recording,
        )
    })
}

pub(crate) fn write_all_environments_unlocked(
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: &EnvironmentMap,
    recording: &crate::history::scope::Recording,
) -> Result<(), String> {
    write_all_environments_with_storage_after_recovery(
        &mut KeychainProjectStorage,
        vault_id,
        project_name,
        project_path,
        std::borrow::Cow::Borrowed(environments),
        recording,
        Vec::new(),
    )
}

/// [`write_all_environments_unlocked`], carrying `edits`, the environments
/// the write renames and removes, over to the project's personal overrides:
/// planned before anything is written, so a refusal leaves both as they
/// were, and committed in the values write's own journal transaction, so
/// neither lands without the other. The plan and the write share one
/// listing and one probe of the values.
pub(crate) fn write_all_environments_following_unlocked(
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: &EnvironmentMap,
    recording: &crate::history::scope::Recording,
    edits: &[crate::companion::overrides::change::Edit],
) -> Result<(), String> {
    write_all_environments_following_with_storage(
        &mut KeychainProjectStorage,
        vault_id,
        project_name,
        project_path,
        environments,
        recording,
        edits,
    )
}

fn write_all_environments_following_with_storage(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: &EnvironmentMap,
    recording: &crate::history::scope::Recording,
    edits: &[crate::companion::overrides::change::Edit],
) -> Result<(), String> {
    validate_vault_id(vault_id)?;
    let gen_before = crate::storage_transaction::vault_lock_release_generation();
    let mut listed = ListedStorage::new(storage);
    let mut following = overrides::plan_listed(
        &mut listed,
        vault_id,
        edits,
        crate::overrides::Expect::Nothing,
    )?;
    let _pin = crate::storage_transaction::enter_vault_lock_pin();
    if crate::storage_transaction::vault_lock_release_generation() != gen_before {
        recover_project_transaction(storage)?;
        listed = ListedStorage::new(storage);
        following = overrides::plan_listed(
            &mut listed,
            vault_id,
            edits,
            crate::overrides::Expect::Nothing,
        )?;
    }
    let mutations: Vec<ProjectStorageMutation> = std::mem::take(&mut following.mutations)
        .into_iter()
        .map(companion_gate::storage_mutation)
        .collect();
    let changes_overrides = !mutations.is_empty();
    let written = write_all_environments_with_storage_after_recovery(
        &mut listed,
        vault_id,
        project_name,
        project_path,
        std::borrow::Cow::Borrowed(environments),
        recording,
        mutations,
    );
    if changes_overrides {
        match &written {
            Ok(()) => crate::companion::remember(vault_id, &following.gate),
            Err(_) => crate::companion::forget(vault_id),
        }
    }
    written
}

pub(crate) fn read_brokered_for_write_unlocked(
    vault_id: &str,
) -> Result<crate::EffectiveBrokered, String> {
    let gate = companion_gate::authorize(&mut KeychainProjectStorage, vault_id, Operation::Write)?;
    companion_gate::read_keychain_brokered_for_write_with_gate(
        &mut KeychainProjectStorage,
        vault_id,
        &gate,
    )
}

pub(crate) fn check_keys_writable_unlocked(
    vault_id: &str,
    env: &str,
    keys: &[&str],
) -> Result<(), String> {
    let gate = companion_gate::authorize(&mut KeychainProjectStorage, vault_id, Operation::Write)?;
    if keys.is_empty() {
        return Ok(());
    }
    let brokered = companion_gate::read_keychain_brokered_for_write_with_gate(
        &mut KeychainProjectStorage,
        vault_id,
        &gate,
    )?;
    crate::check_keys_against_brokered(&brokered, env, keys)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn try_mutate_vault_env_with_brokered<T, E>(
    project_dir: &std::path::Path,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    env: &str,
    operation: impl FnOnce(
        &EnvironmentMap,
        Option<[u8; 32]>,
        &crate::EffectiveBrokered,
        &mut SecretMap,
    ) -> Result<(T, bool), E>,
    source: &crate::history::Source,
    map_storage_err: impl Fn(String) -> E,
) -> Result<T, E> {
    let mut inner_err: Option<E> = None;
    let outer = crate::storage_transaction::with_vault_transaction(|directory| {
        recover_project_transaction(&mut KeychainProjectStorage)?;
        let folder_path = crate::links::link_folder_path(project_dir);
        let link_gen_before = crate::storage_transaction::vault_lock_release_generation();
        let prechecked_listed = if !crate::is_listed(vault_id, &folder_path) {
            crate::links::require(directory, project_dir, vault_id)?
        } else {
            None
        };
        let recording = crate::history::scope::begin(vault_id, source);
        let (environments_raw, payload_digest, _pin) =
            read_mutation_base_with_digest(&mut KeychainProjectStorage, directory, vault_id)?;
        let mut environments = crate::ZeroizingEnvironments(environments_raw);
        let gate =
            companion_gate::authorize(&mut KeychainProjectStorage, vault_id, Operation::Write)?;
        let brokered = companion_gate::read_keychain_brokered_for_write_with_gate(
            &mut KeychainProjectStorage,
            vault_id,
            &gate,
        )?;
        let mut next_env =
            crate::ZeroizingSecretMap(environments.0.get(env).cloned().unwrap_or_default());
        match operation(&environments.0, payload_digest, &brokered, &mut next_env.0) {
            Ok((result, changed)) => {
                if changed {
                    let lock_released = crate::storage_transaction::vault_lock_release_generation()
                        != link_gen_before;
                    let current_folder = crate::links::link_folder_path(project_dir);
                    let newly_linked = if crate::is_listed(vault_id, &current_folder) {
                        None
                    } else if let Some(folder) = prechecked_listed
                        && !lock_released
                        && current_folder == folder
                    {
                        Some(folder)
                    } else {
                        Some(crate::links::require_for_write(
                            directory,
                            project_dir,
                            vault_id,
                        )?)
                    };
                    let moved_next = std::mem::take(&mut next_env.0);
                    if let Some(mut old_env) = environments.0.insert(env.to_owned(), moved_next) {
                        crate::history::wipe_environment(&mut old_env);
                    }
                    write_all_environments_with_storage_and_brokered(
                        &mut KeychainProjectStorage,
                        vault_id,
                        project_name,
                        project_path,
                        std::borrow::Cow::Borrowed(&environments.0),
                        &recording,
                        Vec::new(),
                        &brokered,
                    )?;
                    if let Some(folder) = newly_linked {
                        crate::remember_listed(vault_id, folder);
                    }
                }
                Ok(Some(result))
            }
            Err(error) => {
                inner_err = Some(error);
                Ok(None)
            }
        }
    });
    match outer {
        Ok(Some(result)) => Ok(result),
        Ok(None) => Err(inner_err.expect("inner error stored on abort")),
        Err(error) => Err(map_storage_err(error)),
    }
}

pub(crate) fn mutate_vault_env<T>(
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    env: &str,
    operation: impl FnOnce(&mut SecretMap) -> T,
    source: &crate::history::Source,
) -> Result<T, String> {
    crate::storage_transaction::with_vault_transaction(|directory| {
        recover_project_transaction(&mut KeychainProjectStorage)?;
        let recording = crate::history::scope::begin(vault_id, source);
        let (mut environments, _pin) =
            read_mutation_base(&mut KeychainProjectStorage, directory, vault_id)?;
        let result = operation(environments.entry(env.to_owned()).or_default());
        write_all_environments_with_storage_after_recovery(
            &mut KeychainProjectStorage,
            vault_id,
            project_name,
            project_path,
            std::borrow::Cow::Owned(environments),
            &recording,
            Vec::new(),
        )?;
        Ok(result)
    })
}

/// Deletes `keys` from `env` in Keychain storage, refusing to delete any key
/// that is converted to a brokered credential in `env` and keeping the values
/// item intact (as `{"environments":{}}` when empty) when removing raw keys.
pub(crate) fn delete_vault_env_keys(
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    env: &str,
    keys: &[&str],
    source: &crate::history::Source,
) -> Result<Vec<String>, String> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    crate::storage_transaction::with_vault_transaction(|directory| {
        recover_project_transaction(&mut KeychainProjectStorage)?;
        let recording = crate::history::scope::begin(vault_id, source);
        let (mut environments, _pin) =
            read_mutation_base(&mut KeychainProjectStorage, directory, vault_id)?;
        let gate =
            companion_gate::authorize(&mut KeychainProjectStorage, vault_id, Operation::Write)?;
        // Evaluate `EffectiveBrokered` once for both the deleted-key check and
        // the commit write check (no duplicate Keychain/XPC reads).
        let brokered = companion_gate::read_keychain_brokered_for_write_with_gate(
            &mut KeychainProjectStorage,
            vault_id,
            &gate,
        )?;
        crate::check_keys_against_brokered(&brokered, env, keys)?;
        let Some(secrets) = environments.get_mut(env) else {
            return Ok(Vec::new());
        };
        let removed: Vec<String> = keys
            .iter()
            .filter(|key| secrets.remove(**key).is_some())
            .map(|key| (*key).to_owned())
            .collect();
        if !removed.is_empty() {
            write_all_environments_with_storage_and_brokered(
                &mut KeychainProjectStorage,
                vault_id,
                project_name,
                project_path,
                std::borrow::Cow::Owned(environments),
                &recording,
                Vec::new(),
                &brokered,
            )?;
        }
        Ok(removed)
    })
}

fn warn_if_large(size: usize) {
    if let Some(warning) = large_env_warning(size) {
        tracing::warn!("{warning}");
    }
}

fn large_env_warning(size: usize) -> Option<String> {
    (size > MAX_VAULT_SIZE_WARNING).then(|| {
        format!(
            "env data is {} (approaching the Keychain's ~100 KiB limit)",
            lpm_common::format_bytes(size as u64)
        )
    })
}

/// The commit primitive every Keychain values write goes through. It takes
/// the write's [`Recording`](crate::history::scope::Recording), so a write
/// without a source doesn't compile, and tells history what it stored.
fn write_all_environments_with_storage_after_recovery(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: std::borrow::Cow<'_, EnvironmentMap>,
    recording: &crate::history::scope::Recording,
    following: Vec<ProjectStorageMutation>,
) -> Result<(), String> {
    let gate = companion_gate::authorize(storage, vault_id, Operation::Write)?;
    let brokered =
        companion_gate::read_keychain_brokered_for_write_with_gate(storage, vault_id, &gate)?;
    write_all_environments_with_storage_and_brokered(
        storage,
        vault_id,
        project_name,
        project_path,
        environments,
        recording,
        following,
        &brokered,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "internal commit helper reusing an already-evaluated brokered mirror"
)]
fn write_all_environments_with_storage_and_brokered(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    environments: std::borrow::Cow<'_, EnvironmentMap>,
    recording: &crate::history::scope::Recording,
    following: Vec<ProjectStorageMutation>,
    brokered: &crate::EffectiveBrokered,
) -> Result<(), String> {
    crate::check_environments_against_brokered(brokered, &environments)?;
    let encoded = crate::selected_environment::serialize(&environments)?;
    warn_if_large(encoded.len());
    let payload =
        ValidatedVaultPayload::from_serialized_environments(vault_id, encoded, &environments)?;
    crate::history::scope::observe_before(recording, || read_before(storage, vault_id));
    save_validated_vault_data_with_storage_authorized(
        storage,
        project_name,
        project_path,
        payload,
        following,
    )?;
    crate::history::scope::committed(recording, environments);
    crate::broker::notify_project_changed_if_protected_in_scope(vault_id);
    Ok(())
}

/// The values a write replaces, read for history only.
fn read_before(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<Option<EnvironmentMap>, String> {
    let Some(stored) = storage.read(vault_id)? else {
        return Ok(None);
    };
    let json =
        crate::zeroizing_text(stored).map_err(|_| "vault keychain data is not UTF-8".to_owned())?;
    crate::selected_environment::parse_all(&json)
        .map(Some)
        .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))
}

#[cfg(test)]
fn save_vault_data_with_storage(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    data: &str,
) -> Result<(), String> {
    recover_project_transaction(storage)?;
    save_vault_data_with_storage_after_recovery(storage, vault_id, project_name, project_path, data)
}

#[cfg(test)]
fn save_vault_data_with_storage_after_recovery(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    project_name: &str,
    project_path: &str,
    data: &str,
) -> Result<(), String> {
    let payload = ValidatedVaultPayload::parse(vault_id, data)?;
    companion_gate::authorize(storage, vault_id, Operation::Write)?;
    save_validated_vault_data_with_storage_authorized(
        storage,
        project_name,
        project_path,
        payload,
        Vec::new(),
    )
}

fn save_validated_vault_data_with_storage_authorized(
    storage: &mut impl ProjectStorage,
    project_name: &str,
    project_path: &str,
    payload: ValidatedVaultPayload,
    following: Vec<ProjectStorageMutation>,
) -> Result<(), String> {
    let vault_id = payload.vault_id().to_owned();
    let state = ensure_project_index_after_recovery(storage)?;
    if let Some(mut metadata) = read_project_metadata(storage, &vault_id, &state)? {
        if metadata.record.environment_summaries == payload.environment_summaries() {
            let mut mutations = Vec::with_capacity(1 + following.len());
            mutations.push(ProjectStorageMutation::validated_vault_write(payload));
            mutations.extend(following);
            return apply_project_transaction_after_recovery(storage, mutations);
        }
        storage
            .claimed_access(&vault_id)?
            .ok_or_else(|| format!("indexed vault payload {vault_id} is missing"))?;
        metadata.record.environment_summaries = payload.environment_summaries().to_vec();
        let metadata_data = serde_json::to_string(&metadata.record)
            .map_err(|error| format!("failed to serialize vault project metadata: {error}"))?;
        let metadata_account = project_metadata_account(&state.marker.storage_id, &vault_id);
        let mut mutations = Vec::with_capacity(2 + following.len());
        mutations.push(ProjectStorageMutation::validated_vault_write(payload));
        mutations.push(ProjectStorageMutation::write(
            metadata_account,
            metadata_data,
        ));
        mutations.extend(following);
        return apply_project_transaction_after_recovery(storage, mutations);
    }
    create_project_records(
        storage,
        project_name,
        project_path,
        payload,
        state,
        following,
    )
}

/// What's damaged in `vault_id`'s newer data in the Keychain.
pub(crate) fn review_companion_data(
    vault_id: &str,
) -> Result<crate::companion::repair::CompanionReview, String> {
    with_keychain_transaction(|| {
        review_companion_data_with_storage(&mut KeychainProjectStorage, vault_id)
    })
}

/// Repair what `reviewed` lists in the Keychain.
pub(crate) fn repair_companion_data(
    vault_id: &str,
    reviewed: &crate::companion::repair::CompanionReview,
) -> Result<Vec<crate::companion::repair::CompanionRepair>, String> {
    with_keychain_transaction(|| {
        repair_companion_data_with_storage(&mut KeychainProjectStorage, vault_id, reviewed)
    })
}

/// Finish `vault_id`'s interrupted step if it can be finished, then report
/// why its access is damaged, if it is, and why the step can never be
/// finished, if it can't. Access is damaged when the values' approval
/// attributes contradict each other, or, beside values, the overrides or
/// protection record's do; a record left without values is never read,
/// whatever it claims.
fn open_for_repair(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<(Option<&'static str>, crate::companion::Opened), String> {
    validate_vault_id(vault_id)?;
    let opened = crate::companion::open_project_or_unfinished(
        &mut companion_gate::KeychainCompanion(&mut *storage),
        vault_id,
    )?;
    let access = match storage.claimed_access(vault_id)? {
        Some(ClaimedAccess::Contradictory) => Some(companion_gate::CONTRADICTORY_VALUES),
        None => None,
        Some(_) => {
            if storage.claimed_access(&crate::companion::account::record_account(
                crate::companion::overrides::OVERRIDES_KIND,
                vault_id,
                None,
            ))? == Some(ClaimedAccess::Contradictory)
            {
                Some(companion_gate::CONTRADICTORY_RECORD)
            } else if storage.claimed_access(&crate::companion::account::record_account(
                crate::companion::protection::PROTECTION_KIND,
                vault_id,
                None,
            ))? == Some(ClaimedAccess::Contradictory)
            {
                Some(companion_gate::CONTRADICTORY_PROTECTION)
            } else {
                None
            }
        }
    };
    Ok((access, opened))
}

fn review_companion_data_with_storage(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<crate::companion::repair::CompanionReview, String> {
    let storage = &mut ListedStorage::new(storage);
    let (access, opened) = open_for_repair(storage, vault_id)?;
    crate::companion::repair::review(
        &mut companion_gate::KeychainCompanion(storage),
        vault_id,
        access,
        opened,
    )
}

fn repair_companion_data_with_storage(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    reviewed: &crate::companion::repair::CompanionReview,
) -> Result<Vec<crate::companion::repair::CompanionRepair>, String> {
    let storage = &mut ListedStorage::new(storage);
    let (access, opened) = open_for_repair(storage, vault_id)?;
    crate::companion::repair::repair(
        &mut companion_gate::KeychainCompanion(storage),
        vault_id,
        access,
        opened,
        reviewed,
    )
}

/// Plant `state` for `vault_id` in the Keychain, past the gate and the
/// transaction check, once any pending journal is recovered.
#[cfg(debug_assertions)]
pub(crate) fn plant_debug_companion_state(
    vault_id: &str,
    state: &crate::companion::debug_states::DebugCompanionState,
) -> Result<String, String> {
    validate_vault_id(vault_id)?;
    with_keychain_transaction(|| {
        plant_debug_companion_state_with_storage(
            &mut KeychainProjectStorage,
            vault_id,
            state,
            |_, account, claim| {
                crate::macos_keychain::plant_approval_claim(&service(), account, claim)
            },
        )
    })
}

/// [`plant_debug_companion_state`] on `storage`, `claim` leaving an
/// approval claim on an item. Records that follow values take the values
/// item's approval as they're written.
#[cfg(debug_assertions)]
fn plant_debug_companion_state_with_storage<S: ProjectStorage>(
    storage: &mut S,
    vault_id: &str,
    state: &crate::companion::debug_states::DebugCompanionState,
    mut claim: impl FnMut(
        &mut S,
        &str,
        crate::companion::debug_states::PlantedClaim,
    ) -> Result<(), String>,
) -> Result<String, String> {
    use crate::companion::lifecycle::Mutation;
    recover_project_transaction(storage)?;
    let names = storage.account_names()?;
    let existing = names
        .iter()
        .filter_map(|name| CompanionAccount::parse(name))
        .filter(|account| {
            account.vault_id() == vault_id && !matches!(account, CompanionAccount::Marker { .. })
        })
        .collect();
    let planting = crate::companion::debug_states::planting(vault_id, state, existing);
    if planting
        .claims
        .iter()
        .any(|(account, _)| account == vault_id)
        && storage.claimed_access(vault_id)? != Some(ClaimedAccess::Automatic)
    {
        return Err("turn this project's CLI approval off first".to_owned());
    }
    if planting.approve_values {
        if storage.claimed_access(vault_id)?.is_none() {
            return Err(
                "this project has no values on this computer to approve; store one with lpm env set first"
                    .to_owned(),
            );
        }
        if storage.probe(vault_id, &[PROJECT_INDEX_MARKER_ACCOUNT]) == ProbeOutcome::Protected {
            return Ok("This project's values already need CLI approval.".to_owned());
        }
        storage.require_approval(vault_id, &[PROJECT_INDEX_MARKER_ACCOUNT])?;
        return Ok(planting.description);
    }
    let apply = |storage: &mut S, owner: &str, mutations: Vec<Mutation>| -> Result<(), String> {
        for mutation in mutations {
            match mutation {
                Mutation::Write { account, value } => {
                    let name = account.name();
                    if matches!(account, CompanionAccount::Marker { .. }) {
                        storage.write_verified(&name, &value)?;
                    } else {
                        storage.write_verified_with_access_from(&name, &value, owner)?;
                    }
                }
                Mutation::Delete { account } => {
                    storage.delete(&account.name())?;
                }
            }
        }
        Ok(())
    };
    // A Keychain write keeps an item's attributes, so every account goes
    // first and no claim of the state before survives.
    for account in &planting.clear {
        storage.delete(&account.name())?;
    }
    apply(
        storage,
        vault_id,
        planting
            .writes
            .into_iter()
            .map(|(account, value)| Mutation::Write {
                account,
                value: value.into(),
            })
            .collect(),
    )?;
    if let Some((orphan, mutations)) = planting.orphans {
        apply(storage, &orphan, mutations)?;
    }
    for (account, planted) in &planting.claims {
        claim(storage, account, *planted)?;
    }
    if matches!(
        state,
        crate::companion::debug_states::DebugCompanionState::Clear
    ) && storage.claimed_access(vault_id)? == Some(ClaimedAccess::RequireApproval)
        && storage.probe(vault_id, &[PROJECT_INDEX_MARKER_ACCOUNT]) == ProbeOutcome::Automatic
    {
        claim(
            storage,
            vault_id,
            crate::companion::debug_states::PlantedClaim::ApprovalOff,
        )?;
    }
    Ok(planting.description)
}

pub fn delete_vault(vault_id: &str) -> Result<(), String> {
    with_keychain_transaction(|| delete_vault_unlocked(vault_id))
}

fn delete_vault_unlocked(vault_id: &str) -> Result<(), String> {
    delete_vault_with_storage_after_recovery(&mut KeychainProjectStorage, vault_id)?;
    crate::forget_listed(vault_id);
    crate::links::forget_in_keychain(vault_id)
}

/// The selected environment's values and personal overrides, read together
/// inside one lock on this thread, so one approval covers both. With
/// `default_fallback`, an environment without values of its own reads
/// `default`'s values; its overrides are always its own.
pub(crate) fn read_for_run_unlocked(
    vault_id: &str,
    env: &str,
    default_fallback: bool,
) -> Result<crate::StoredRunEnvironment, String> {
    read_for_run_from(&mut KeychainProjectStorage, vault_id, env, default_fallback)
}

fn read_for_run_from(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    env: &str,
    default_fallback: bool,
) -> Result<crate::StoredRunEnvironment, String> {
    let read = companion_gate::read_for_run(storage, vault_id)?;
    let overrides = read.overrides(vault_id, env)?;
    let overrides_identity = read
        .overrides_record
        .as_deref()
        .map(|record| crate::OverridesIdentity::of(record));
    let protection = read.effective_protection(vault_id);
    let brokered = read.brokered().clone();
    let has_brokered_credentials = brokered.is_present();
    let values_blob_projected = read.values_blob_projected;
    let values_projected = read.values_projected;
    let cross_class_tainted_keys = read.cross_class_tainted_keys.clone();
    let other_env_overrides = if protection.is_protected() && read.values.is_some() {
        let mut all = read.all_overrides(vault_id)?;
        all.remove(env);
        all
    } else {
        std::collections::BTreeMap::new()
    };
    let Some(json) = read.into_values_text()? else {
        return Ok(crate::StoredRunEnvironment {
            values: None,
            values_environment: env.to_owned(),
            overrides,
            overrides_identity,
            protection,
            brokered,
            has_brokered_credentials,
            other_env_values: EnvironmentMap::new(),
            other_env_overrides,
            values_projected,
            cross_class_tainted_keys,
        });
    };
    let allow_fallback = default_fallback && !crate::env_has_own_brokered(&brokered, env);
    let (values, values_environment, other_env_values) =
        crate::selected_environment::extract_run_values(
            &json,
            env,
            allow_fallback,
            protection.is_protected(),
        )
        .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))?;
    if values_blob_projected
        && allow_fallback
        && env != lpm_env::DEFAULT_ENVIRONMENT
        && values_environment == lpm_env::DEFAULT_ENVIRONMENT
        && values.is_none()
    {
        return Err(crate::broker::format_env_broker_error(
            &crate::broker::BrokerError::new(
                crate::broker::BrokerErrorCode::ScopeDenied,
                format!(
                    "environment `{env}` has no values of its own and `default` is absent from this partial approval view; approve all environment classes in LPM Vault or add values for `{env}`"
                ),
            ),
        ));
    }
    Ok(crate::StoredRunEnvironment {
        values,
        values_environment,
        overrides,
        overrides_identity,
        protection,
        brokered,
        has_brokered_credentials,
        other_env_values,
        other_env_overrides,
        values_projected,
        cross_class_tainted_keys,
    })
}

/// Every environment's values and personal overrides, read together inside
/// one lock on this thread.
pub(crate) fn read_all_for_run_unlocked(
    vault_id: &str,
) -> Result<crate::StoredRunEnvironments, String> {
    read_all_for_run_from(&mut KeychainProjectStorage, vault_id)
}

fn read_all_for_run_from(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<crate::StoredRunEnvironments, String> {
    let read = companion_gate::read_for_run(storage, vault_id)?;
    let overrides = read.all_overrides(vault_id)?;
    let overrides_identity = read
        .overrides_record
        .as_deref()
        .map(|record| crate::OverridesIdentity::of(record));
    let protection = read.effective_protection(vault_id);
    let brokered = read.brokered().clone();
    let has_brokered_credentials = brokered.is_present();
    let values_blob_projected = read.values_blob_projected;
    let values_projected = read.values_projected;
    let cross_class_tainted_keys = read.cross_class_tainted_keys.clone();
    use sha2::Digest as _;
    let mut payload_digest = None;
    let values = read
        .into_values_text()?
        .map(|json| {
            if !values_blob_projected {
                payload_digest = Some(sha2::Sha256::digest(json.as_bytes()).into());
            }
            if values_blob_projected {
                crate::selected_environment::parse_all_exact(&json)
            } else {
                crate::selected_environment::parse_all(&json)
            }
            .map_err(|error| format!("vault keychain data is not valid JSON: {error}"))
        })
        .transpose()?;
    Ok(crate::StoredRunEnvironments {
        values,
        payload_digest,
        overrides,
        overrides_identity,
        protection,
        brokered,
        has_brokered_credentials,
        values_projected,
        cross_class_tainted_keys,
    })
}

/// Authorize `operation` on `vault_id` against its Keychain feature marker,
/// finishing any interrupted lifecycle step first.
pub(crate) fn authorize_unlocked(vault_id: &str, operation: Operation) -> Result<(), String> {
    companion_gate::authorize(&mut KeychainProjectStorage, vault_id, operation).map(|_| ())
}

fn try_read_x25519_private_key_for_account_unlocked(
    account: &str,
) -> Result<Option<[u8; 32]>, String> {
    let Some(encoded) = try_read_keychain_password(&service(), account)? else {
        return Ok(None);
    };
    decode_x25519_private_key(&encoded).map(Some)
}

pub(crate) fn try_read_x25519_private_key_for_account(
    account: &str,
) -> Result<Option<[u8; 32]>, String> {
    with_keychain_transaction(|| try_read_x25519_private_key_for_account_unlocked(account))
}

pub(crate) fn write_x25519_private_key_for_account(
    account: &str,
    private_key: &[u8; 32],
) -> Result<(), String> {
    with_keychain_transaction(|| {
        write_x25519_private_key_for_account_unlocked(account, private_key)
    })
}

fn write_x25519_private_key_for_account_unlocked(
    account: &str,
    private_key: &[u8; 32],
) -> Result<(), String> {
    let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, private_key);
    write_keychain_password(&service(), account, &encoded)?;
    record_keyring_sticky_mode();
    Ok(())
}

pub(crate) fn get_or_create_x25519_keypair_for_account(
    account: &str,
) -> Result<([u8; 32], [u8; 32]), String> {
    with_keychain_transaction(|| {
        if let Some(private) = try_read_x25519_private_key_for_account_unlocked(account)? {
            record_keyring_sticky_mode();
            let public = crate::crypto::x25519_public_from_private(&private);
            return Ok((private, public));
        }

        let (candidate, _) = crate::crypto::generate_x25519_keypair();
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, candidate);
        let stored = crate::macos_keychain::get_or_insert_string(&service(), account, &encoded)?;
        record_keyring_sticky_mode();
        let private = decode_x25519_private_key(&stored)?;
        let public = crate::crypto::x25519_public_from_private(&private);
        Ok((private, public))
    })
}

pub(crate) fn promote_x25519_private_key_accounts(
    pending_account: &str,
    live_account: &str,
) -> Result<(), String> {
    with_keychain_transaction(|| {
        promote_x25519_private_key_accounts_with_storage(
            &mut KeychainProjectStorage,
            pending_account,
            live_account,
        )
    })
}

fn promote_x25519_private_key_accounts_with_storage(
    storage: &mut impl ProjectStorage,
    pending_account: &str,
    live_account: &str,
) -> Result<(), String> {
    let encoded = read_text(storage, pending_account)?
        .ok_or_else(|| "no pending key to promote".to_owned())?;
    decode_x25519_private_key(&encoded)?;
    storage.write_verified(live_account, encoded.as_bytes())?;
    storage.delete(pending_account).map(|_| ())
}

pub(crate) fn delete_x25519_private_key_for_account(account: &str) -> Result<(), String> {
    with_keychain_transaction(|| delete_keychain_password(&service(), account).map(|_| ()))
}

fn decode_x25519_private_key(encoded: &str) -> Result<[u8; 32], String> {
    let bytes = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        encoded.as_bytes(),
    )
    .map_err(|_| "vault X25519 key is not valid base64".to_owned())?;
    bytes
        .try_into()
        .map_err(|_| "vault X25519 key must contain exactly 32 bytes".to_owned())
}

#[cfg(test)]
fn list_vaults_with_storage(storage: &mut impl ProjectStorage) -> Result<Vec<IndexEntry>, String> {
    recover_project_transaction(storage)?;
    list_vaults_with_storage_after_recovery(storage)
}

#[cfg(test)]
fn list_vaults_with_storage_after_recovery(
    storage: &mut impl ProjectStorage,
) -> Result<Vec<IndexEntry>, String> {
    let state = ensure_project_index_after_recovery(storage)?;
    let mut ids_by_shard = HashMap::new();
    for shard in &state.marker.active_shards {
        let snapshot = read_project_discovery(storage, *shard, &state)?
            .ok_or_else(|| format!("active vault project discovery shard {shard} is missing"))?;
        for vault_id in snapshot.envelope.ids {
            if ids_by_shard.insert(vault_id.clone(), *shard).is_some() {
                return Err(format!(
                    "vault project {vault_id} appears in multiple discovery shards"
                ));
            }
        }
    }

    let mut vault_ids: Vec<_> = ids_by_shard.keys().cloned().collect();
    vault_ids.sort_unstable();
    let mut entries = Vec::with_capacity(vault_ids.len());
    for vault_id in vault_ids {
        let metadata = read_project_metadata(storage, &vault_id, &state)?
            .ok_or_else(|| format!("vault project metadata for {vault_id} is missing"))?;
        if ids_by_shard.get(&vault_id) != Some(&metadata.record.discovery_shard) {
            return Err(format!(
                "vault project metadata for {vault_id} does not match discovery"
            ));
        }
        entries.push(IndexEntry {
            id: metadata.record.id,
            name: metadata.record.name,
            path: metadata.record.path,
        });
    }
    Ok(entries)
}

fn ensure_project_index_after_recovery(
    storage: &mut impl ProjectStorage,
) -> Result<ProjectIndexState, String> {
    if let Some(data) = read_text(storage, PROJECT_INDEX_MARKER_ACCOUNT)? {
        return decode_project_index_marker(data);
    }
    let marker = ProjectIndexMarker {
        schema_version: PROJECT_INDEX_SCHEMA_VERSION,
        storage_id: generate_project_storage_id(),
        active_shards: Vec::new(),
        writable_shard: None,
    };
    let marker_data = serde_json::to_string(&marker)
        .map_err(|error| format!("failed to serialize vault project-index marker: {error}"))?;
    apply_project_transaction_after_recovery(
        storage,
        vec![ProjectStorageMutation::write(
            PROJECT_INDEX_MARKER_ACCOUNT,
            marker_data,
        )],
    )?;
    Ok(ProjectIndexState { marker })
}

fn decode_project_index_marker(data: String) -> Result<ProjectIndexState, String> {
    let marker: ProjectIndexMarker = serde_json::from_str(&data)
        .map_err(|error| format!("vault project-index marker is not valid JSON: {error}"))?;
    let valid_shards = marker.active_shards.len() <= PROJECT_DISCOVERY_SHARD_COUNT
        && marker
            .active_shards
            .windows(2)
            .all(|window| window[0] < window[1])
        && marker
            .active_shards
            .iter()
            .all(|shard| *shard < PROJECT_DISCOVERY_SHARD_COUNT);
    if marker.schema_version != PROJECT_INDEX_SCHEMA_VERSION
        || !is_valid_project_storage_id(&marker.storage_id)
        || !valid_shards
        || marker
            .writable_shard
            .is_some_and(|shard| !marker.active_shards.contains(&shard))
    {
        return Err("vault project-index marker is invalid".to_owned());
    }
    Ok(ProjectIndexState { marker })
}

fn read_project_metadata(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    state: &ProjectIndexState,
) -> Result<Option<ProjectMetadataSnapshot>, String> {
    let account = project_metadata_account(&state.marker.storage_id, vault_id);
    let Some(data) = read_text(storage, &account)? else {
        return Ok(None);
    };
    let record: ProjectMetadataRecord = serde_json::from_str(&data)
        .map_err(|error| format!("vault project metadata is not valid JSON: {error}"))?;
    if record.schema_version != PROJECT_INDEX_SCHEMA_VERSION
        || record.storage_id != state.marker.storage_id
        || record.id != vault_id
        || record.discovery_shard >= PROJECT_DISCOVERY_SHARD_COUNT
        || !are_valid_environment_summaries(&record.environment_summaries)
        || account != project_metadata_account(&state.marker.storage_id, &record.id)
    {
        return Err(format!("vault project metadata for {vault_id} is invalid"));
    }
    validate_vault_id(&record.id)?;
    Ok(Some(ProjectMetadataSnapshot { record }))
}

/// Whether the Keychain holds values for `vault_id`, found without asking
/// for the user's presence unless the Keychain answers nothing without it.
pub(crate) fn holds_vault_values(vault_id: &str) -> Result<bool, String> {
    let marker = crate::companion::account::marker_account(vault_id);
    crate::macos_keychain::holds(
        &service(),
        vault_id,
        &[PROJECT_INDEX_MARKER_ACCOUNT, marker.as_str()],
    )
}

/// The name and folder the project index records for `vault_id`. The index
/// items need no approval to read.
pub(crate) fn recorded_project(vault_id: &str) -> Result<Option<(String, String)>, String> {
    let mut storage = KeychainProjectStorage;
    let Some(marker) = read_text(&mut storage, PROJECT_INDEX_MARKER_ACCOUNT)? else {
        return Ok(None);
    };
    let state = decode_project_index_marker(marker)?;
    Ok(read_project_metadata(&mut storage, vault_id, &state)?
        .map(|metadata| (metadata.record.name, metadata.record.path)))
}

fn read_project_discovery(
    storage: &mut impl ProjectStorage,
    shard: usize,
    state: &ProjectIndexState,
) -> Result<Option<ProjectDiscoverySnapshot>, String> {
    if !state.marker.active_shards.contains(&shard) {
        return Ok(None);
    }
    let account = project_discovery_account(&state.marker.storage_id, shard);
    let Some(data) = read_text(storage, &account)? else {
        return Err(format!("vault project discovery shard {shard} is missing"));
    };
    let envelope: ProjectDiscoveryShard = serde_json::from_str(&data)
        .map_err(|error| format!("vault project discovery is not valid JSON: {error}"))?;
    let ids_are_valid = envelope.ids.len() <= MAX_PROJECT_DISCOVERY_SHARD_SIZE
        && envelope.ids.windows(2).all(|window| window[0] < window[1])
        && envelope
            .ids
            .iter()
            .all(|vault_id| validate_vault_id(vault_id).is_ok());
    if envelope.schema_version != PROJECT_INDEX_SCHEMA_VERSION
        || envelope.storage_id != state.marker.storage_id
        || envelope.shard != shard
        || account != project_discovery_account(&state.marker.storage_id, envelope.shard)
        || !ids_are_valid
    {
        return Err(format!("vault project discovery shard {shard} is invalid"));
    }
    Ok(Some(ProjectDiscoverySnapshot { envelope }))
}

fn create_project_records(
    storage: &mut impl ProjectStorage,
    project_name: &str,
    project_path: &str,
    payload: ValidatedVaultPayload,
    mut state: ProjectIndexState,
    following: Vec<ProjectStorageMutation>,
) -> Result<(), String> {
    let vault_id = payload.vault_id();
    let metadata_account = project_metadata_account(&state.marker.storage_id, vault_id);
    if storage.read(&metadata_account)?.is_some() {
        return Err(format!(
            "vault project metadata for {vault_id} already exists"
        ));
    }
    let (shard, previous_shard) = select_project_discovery_shard(storage, vault_id, &state)?;
    let mut envelope = previous_shard
        .as_ref()
        .map(|snapshot| snapshot.envelope.clone())
        .unwrap_or(ProjectDiscoveryShard {
            schema_version: PROJECT_INDEX_SCHEMA_VERSION,
            storage_id: state.marker.storage_id.clone(),
            shard,
            ids: Vec::new(),
        });
    if envelope.ids.iter().any(|id| id == vault_id) {
        return Err(format!("vault project {vault_id} is already discoverable"));
    }
    envelope.ids.push(vault_id.to_owned());
    envelope.ids.sort_unstable();
    let metadata = ProjectMetadataRecord {
        schema_version: PROJECT_INDEX_SCHEMA_VERSION,
        storage_id: state.marker.storage_id.clone(),
        id: vault_id.to_owned(),
        name: project_name.to_owned(),
        path: project_path.to_owned(),
        discovery_shard: shard,
        environment_summaries: payload.environment_summaries().to_vec(),
    };
    let metadata_data = serde_json::to_string(&metadata)
        .map_err(|error| format!("failed to serialize vault project metadata: {error}"))?;
    let shard_data = serde_json::to_string(&envelope)
        .map_err(|error| format!("failed to serialize vault project discovery: {error}"))?;
    let shard_account = project_discovery_account(&state.marker.storage_id, shard);
    let activates_shard = previous_shard.is_none();
    if activates_shard {
        state.marker.active_shards.push(shard);
        state.marker.active_shards.sort_unstable();
    }
    let previous_writable_shard = state.marker.writable_shard;
    state.marker.writable_shard =
        (envelope.ids.len() < MAX_PROJECT_DISCOVERY_SHARD_SIZE).then_some(shard);
    let marker_changed = activates_shard || state.marker.writable_shard != previous_writable_shard;
    let updated_marker_data = marker_changed
        .then(|| {
            serde_json::to_string(&state.marker)
                .map_err(|error| format!("failed to serialize vault project-index marker: {error}"))
        })
        .transpose()?;

    let mut mutations = vec![
        ProjectStorageMutation::validated_vault_write(payload),
        ProjectStorageMutation::write(metadata_account, metadata_data),
        ProjectStorageMutation::write(shard_account, shard_data),
    ];
    if let Some(marker_data) = updated_marker_data {
        mutations.push(ProjectStorageMutation::write(
            PROJECT_INDEX_MARKER_ACCOUNT,
            marker_data,
        ));
    }
    mutations.extend(following);
    apply_project_transaction_after_recovery(storage, mutations)
}

fn select_project_discovery_shard(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    state: &ProjectIndexState,
) -> Result<(usize, Option<ProjectDiscoverySnapshot>), String> {
    if let Some(writable_shard) = state.marker.writable_shard {
        let snapshot =
            read_project_discovery(storage, writable_shard, state)?.ok_or_else(|| {
                format!("writable vault project discovery shard {writable_shard} is missing")
            })?;
        if snapshot.envelope.ids.len() >= MAX_PROJECT_DISCOVERY_SHARD_SIZE {
            return Err(format!(
                "writable vault project discovery shard {writable_shard} is full"
            ));
        }
        return Ok((writable_shard, Some(snapshot)));
    }
    let active_shards: HashSet<_> = state.marker.active_shards.iter().copied().collect();
    let probe = project_discovery_probe(vault_id);
    for attempt in 0..PROJECT_DISCOVERY_SHARD_COUNT {
        let shard = project_discovery_shard(probe, attempt);
        if !active_shards.contains(&shard) {
            let account = project_discovery_account(&state.marker.storage_id, shard);
            if storage.read(&account)?.is_some() {
                return Err(format!(
                    "inactive vault project discovery shard {shard} unexpectedly exists"
                ));
            }
            return Ok((shard, None));
        }
    }
    Err("vault project discovery capacity is exhausted".to_owned())
}

#[cfg(test)]
fn delete_vault_with_storage(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<(), String> {
    recover_project_transaction(storage)?;
    delete_vault_with_storage_after_recovery(storage, vault_id)
}

fn delete_vault_with_storage_after_recovery(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<(), String> {
    validate_vault_id(vault_id)?;
    let storage = &mut ListedStorage::new(storage);
    let gate = crate::companion::authorize(
        &mut companion_gate::KeychainCompanion(&mut *storage),
        vault_id,
        Operation::Maintenance,
    )?;
    let inventory = companion_gate::KeychainCompanion(&mut *storage).inventory(vault_id)?;
    let mutations = project_deletion_mutations(storage, vault_id)?;
    if inventory.is_empty() && gate == ProjectGate::Plain {
        return match mutations {
            Some(mutations) => apply_project_transaction_after_recovery(storage, mutations),
            None => storage.delete(vault_id).map(|_| ()),
        };
    }
    delete_project_with_companion_records(storage, vault_id, mutations, &gate, inventory)
}

/// Delete a project with companion records: the first transaction
/// removes the values item, the project's metadata, the shared key and the
/// single records, and either the marker or, when records remain, leaves a
/// `deleting` marker that later transactions finish.
fn delete_project_with_companion_records(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
    project_mutations: Option<Vec<ProjectStorageMutation>>,
    gate: &ProjectGate,
    inventory: Vec<CompanionAccount>,
) -> Result<(), String> {
    use crate::companion::lifecycle::{FoundMarker, Plan};

    let found = FoundMarker::of(gate);
    let mut mutations =
        project_mutations.unwrap_or_else(|| vec![ProjectStorageMutation::delete(vault_id)]);
    let plan =
        crate::companion::lifecycle::plan_deletion(vault_id, found, inventory, mutations.len())?;
    let mut transactions = plan.transactions.into_iter();
    if let Some(first) = transactions.next() {
        mutations.extend(
            first
                .into_deletions(vault_id)?
                .into_iter()
                .map(companion_gate::storage_mutation),
        );
    }
    apply_project_transaction_after_recovery(storage, mutations)?;
    crate::companion::lifecycle::execute(
        &mut companion_gate::KeychainCompanion(&mut *storage),
        Plan {
            vault_id: plan.vault_id,
            transactions: transactions.collect(),
            result: None,
        },
    )?;
    crate::companion::remember(vault_id, &ProjectGate::Plain);
    Ok(())
}

/// The mutations that delete a project's values item and discovery records,
/// or `None` when it has no metadata and only its values item goes.
fn project_deletion_mutations(
    storage: &mut impl ProjectStorage,
    vault_id: &str,
) -> Result<Option<Vec<ProjectStorageMutation>>, String> {
    let mut state = ensure_project_index_after_recovery(storage)?;
    let Some(metadata) = read_project_metadata(storage, vault_id, &state)? else {
        return Ok(None);
    };
    let shard = metadata.record.discovery_shard;
    let shard_snapshot = read_project_discovery(storage, shard, &state)?
        .ok_or_else(|| format!("vault project discovery shard {shard} is missing"))?;
    if shard_snapshot
        .envelope
        .ids
        .iter()
        .filter(|id| id.as_str() == vault_id)
        .count()
        != 1
    {
        return Err(format!(
            "vault project {vault_id} does not have exactly one discovery entry"
        ));
    }
    let metadata_account = project_metadata_account(&state.marker.storage_id, vault_id);
    let shard_account = project_discovery_account(&state.marker.storage_id, shard);
    let mut updated_shard = shard_snapshot.envelope.clone();
    updated_shard.ids.retain(|id| id != vault_id);
    let deactivates_shard = updated_shard.ids.is_empty();
    let previous_writable_shard = state.marker.writable_shard;
    if deactivates_shard {
        state
            .marker
            .active_shards
            .retain(|candidate| *candidate != shard);
        if state.marker.writable_shard == Some(shard) {
            state.marker.writable_shard = None;
        }
    } else if shard_snapshot.envelope.ids.len() == MAX_PROJECT_DISCOVERY_SHARD_SIZE
        && state.marker.writable_shard.is_none()
    {
        state.marker.writable_shard = Some(shard);
    }
    let marker_changed =
        deactivates_shard || state.marker.writable_shard != previous_writable_shard;

    let mut mutations = vec![
        ProjectStorageMutation::delete(vault_id),
        ProjectStorageMutation::delete(metadata_account),
    ];
    if deactivates_shard {
        mutations.push(ProjectStorageMutation::delete(shard_account));
    } else {
        let shard_data = serde_json::to_string(&updated_shard)
            .map_err(|error| format!("failed to serialize vault project discovery: {error}"))?;
        mutations.push(ProjectStorageMutation::write(shard_account, shard_data));
    }
    if marker_changed {
        let marker_data = serde_json::to_string(&state.marker)
            .map_err(|error| format!("failed to serialize vault project-index marker: {error}"))?;
        mutations.push(ProjectStorageMutation::write(
            PROJECT_INDEX_MARKER_ACCOUNT,
            marker_data,
        ));
    }
    Ok(Some(mutations))
}

#[cfg(test)]
fn project_environment_summaries(payload: &str) -> Result<Vec<ProjectEnvironmentSummary>, String> {
    let environments = parse_vault_environments(payload)
        .map_err(|error| format!("vault payload is not valid JSON: {error}"))?;
    Ok(environment_summaries(&environments))
}

fn environment_summaries(environments: &EnvironmentMap) -> Vec<ProjectEnvironmentSummary> {
    let mut summaries: Vec<_> = environments
        .iter()
        .map(|(name, secrets)| ProjectEnvironmentSummary {
            name: name.to_owned(),
            key_count: secrets.len(),
        })
        .collect();
    if summaries.is_empty() {
        summaries.push(ProjectEnvironmentSummary {
            name: "default".to_owned(),
            key_count: 0,
        });
    }
    summaries.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    summaries
}

fn parse_vault_environments(payload: &str) -> Result<EnvironmentMap, String> {
    #[cfg(test)]
    VAULT_PAYLOAD_PARSE_ATTEMPTS.with(|count| count.set(count.get() + 1));
    let parsed = crate::selected_environment::parse_all(payload).map_err(|error| error.to_string());
    #[cfg(test)]
    if parsed.is_ok() {
        VAULT_PAYLOAD_PARSE_SUCCESSES.with(|count| count.set(count.get() + 1));
    }
    parsed
}

#[cfg(test)]
fn reset_vault_payload_parse_counts() {
    VAULT_PAYLOAD_PARSE_ATTEMPTS.with(|count| count.set(0));
    VAULT_PAYLOAD_PARSE_SUCCESSES.with(|count| count.set(0));
}

#[cfg(test)]
fn vault_payload_parse_counts() -> (usize, usize) {
    (
        VAULT_PAYLOAD_PARSE_ATTEMPTS.with(std::cell::Cell::get),
        VAULT_PAYLOAD_PARSE_SUCCESSES.with(std::cell::Cell::get),
    )
}

fn are_valid_environment_summaries(summaries: &[ProjectEnvironmentSummary]) -> bool {
    !summaries.is_empty()
        && summaries
            .windows(2)
            .all(|window| window[0].name < window[1].name)
        && summaries
            .iter()
            .all(|summary| is_valid_environment_name(&summary.name))
}

fn validate_vault_id(vault_id: &str) -> Result<(), String> {
    if is_safe_vault_id(vault_id) {
        Ok(())
    } else {
        Err("vault ID is not safe for protected storage".to_owned())
    }
}

fn generate_project_storage_id() -> String {
    let mut bytes = [0_u8; 16];
    rand::Rng::fill_bytes(&mut rand::rng(), &mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let encoded = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &encoded[0..8],
        &encoded[8..12],
        &encoded[12..16],
        &encoded[16..20],
        &encoded[20..32]
    )
}

fn is_valid_project_storage_id(storage_id: &str) -> bool {
    storage_id.len() == 36
        && storage_id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn project_metadata_account(storage_id: &str, vault_id: &str) -> String {
    let encoded = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        vault_id.as_bytes(),
    );
    format!("{PROJECT_METADATA_PREFIX}{storage_id}:{encoded}")
}

fn project_discovery_account(storage_id: &str, shard: usize) -> String {
    format!("{PROJECT_DISCOVERY_PREFIX}{storage_id}:{shard:03x}")
}

fn project_discovery_probe(vault_id: &str) -> (usize, usize) {
    use sha2::Digest as _;

    let digest = sha2::Sha256::digest(vault_id.as_bytes());
    let start =
        (usize::from(digest[0]) << 8 | usize::from(digest[1])) % PROJECT_DISCOVERY_SHARD_COUNT;
    let raw_step =
        (usize::from(digest[2]) << 8 | usize::from(digest[3])) % PROJECT_DISCOVERY_SHARD_COUNT;
    (start, raw_step | 1)
}

fn project_discovery_shard(probe: (usize, usize), attempt: usize) -> usize {
    (probe.0 + attempt * probe.1) % PROJECT_DISCOVERY_SHARD_COUNT
}

#[cfg(test)]
mod tests {
    use super::*;

    mod companion;
    mod history;
    mod overrides;

    #[test]
    fn large_env_data_is_warned_of_in_binary_units() {
        assert_eq!(
            large_env_warning(95 * 1024).as_deref(),
            Some("env data is 95 KiB (approaching the Keychain's ~100 KiB limit)")
        );
        assert_eq!(large_env_warning(MAX_VAULT_SIZE_WARNING), None);
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ProjectIndexFixture {
        schema_version: u8,
        records: Vec<ProjectIndexFixtureRecord>,
        project: ProjectIndexFixtureProject,
    }

    #[derive(serde::Deserialize)]
    struct ProjectIndexFixtureRecord {
        account: String,
        value: String,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ProjectIndexFixtureProject {
        id: String,
        name: String,
        path: String,
        environment_summaries: Vec<ProjectEnvironmentSummary>,
    }

    /// Stored item data, readable as text where tests expect it.
    #[derive(Default)]
    struct TestValues(HashMap<String, Vec<u8>>);

    impl TestValues {
        fn insert(&mut self, account: impl Into<String>, value: impl Into<Vec<u8>>) {
            self.0.insert(account.into(), value.into());
        }

        fn extend<A: Into<String>, V: Into<Vec<u8>>>(
            &mut self,
            entries: impl IntoIterator<Item = (A, V)>,
        ) {
            for (account, value) in entries {
                self.insert(account, value);
            }
        }

        fn get(&self, account: &str) -> Option<&str> {
            self.0
                .get(account)
                .map(|value| std::str::from_utf8(value).expect("a text item"))
        }

        fn get_bytes(&self, account: &str) -> Option<&[u8]> {
            self.0.get(account).map(Vec::as_slice)
        }

        fn contains_key(&self, account: &str) -> bool {
            self.0.contains_key(account)
        }

        fn remove(&mut self, account: &str) -> Option<Vec<u8>> {
            self.0.remove(account)
        }

        fn keys(&self) -> impl Iterator<Item = &String> {
            self.0.keys()
        }

        fn as_text_map(&self) -> HashMap<String, String> {
            self.0
                .iter()
                .map(|(account, value)| {
                    (
                        account.clone(),
                        String::from_utf8(value.clone()).expect("a text item"),
                    )
                })
                .collect()
        }
    }

    #[test]
    fn a_validated_values_write_wipes_its_payload_when_dropped() {
        fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let payload = ValidatedVaultPayload::parse(
            "proj",
            r#"{"environments":{"default":{"TOKEN":"secret"}}}"#,
        )
        .expect("payload");
        wipes_on_drop(payload.encoded_buffer());
    }

    #[cfg(not(miri))]
    #[test]
    fn recovery_reads_a_staged_history_key_without_leaving_a_copy() {
        use crate::freed_memory_probe::{MARKER, watch};
        let target = lpm_env_companion::history::key_account("proj").name();
        let stage = format!("{TRANSACTION_STAGE_PREFIX}history-key");
        let operation = TransactionJournalOperation {
            action: "write".to_owned(),
            target_account: target.clone(),
            staged_account: Some(stage.clone()),
            operation_sha256: transaction_operation_sha256(
                "write",
                &target,
                Some(MARKER.as_bytes()),
            ),
        };
        let mut storage = MemoryProjectStorage::default();
        storage
            .values
            .insert(stage.clone(), MARKER.as_bytes().to_vec());
        let ((), found) = watch(|| {
            let staged = read_validated_stage(&mut storage, &operation, &stage)
                .expect("valid")
                .expect("staged");
            assert_eq!(staged.as_slice(), MARKER.as_bytes());
        });
        assert!(!found, "the staged key is wiped once replayed");

        storage.values.insert(target, MARKER.as_bytes().to_vec());
        let ((), found) = watch(|| {
            read_validated_applied_target(&mut storage, &operation).expect("valid");
        });
        assert!(!found, "the applied key is wiped once checked");
    }

    #[cfg(not(miri))]
    #[test]
    fn a_values_payload_refused_before_it_is_written_is_wiped() {
        use crate::freed_memory_probe::{MARKER, watch};
        let environments = &EnvironmentMap::new();
        let oversized = MARKER.repeat(MAX_TRANSACTION_VALUE_BYTES / MARKER.len() + 1);
        for (vault_id, encoded) in [("../escape", MARKER.to_owned()), ("proj", oversized)] {
            let (refused, found) = watch(move || {
                ValidatedVaultPayload::from_serialized_environments(
                    vault_id,
                    encoded.into(),
                    environments,
                )
                .is_err()
            });
            assert!(refused, "{vault_id}");
            assert!(!found, "{vault_id}: the refused payload is wiped");
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn reading_the_keychain_s_values_leaves_no_copy_of_the_payload() {
        use crate::freed_memory_probe::{MARKER, watch};
        let mut storage = MemoryProjectStorage::default();
        storage.values.insert(
            "proj",
            format!(r#"{{"environments":{{"default":{{"TOKEN":"{MARKER}"}}}}}}"#),
        );
        let (read, found) = watch(|| {
            let mut values = read_environments_with_digest(&mut storage, "proj")
                .expect("read")
                .0
                .expect("stored values");
            let read = values["default"]["TOKEN"] == MARKER;
            crate::history::wipe_values(&mut values);
            read
        });
        assert!(read);
        assert!(!found, "the payload read from the Keychain is wiped");
    }

    #[test]
    fn a_write_that_fails_leaves_no_account_in_the_listing_it_kept() {
        let mut storage = MemoryProjectStorage::default();
        storage.values.insert("kept", "value".to_owned());
        storage.rejected_writes.insert("refused".to_owned());
        let mut listed = ListedStorage::new(&mut storage);
        assert_eq!(listed.account_names().expect("listed"), ["kept"]);

        assert!(listed.write("refused", b"value").is_err());
        listed.write("written", b"value").expect("written");

        let mut names = listed.account_names().expect("listed");
        names.sort();
        assert_eq!(names, ["kept", "written"]);
    }

    #[cfg(not(miri))]
    #[test]
    fn reading_the_keychain_s_values_for_a_run_leaves_no_copy_of_the_payload() {
        use crate::freed_memory_probe::{MARKER, watch};
        let mut storage = MemoryProjectStorage::default();
        // Escaped, as in a PEM private key, in the environment the run
        // reads and in one it doesn't.
        storage.values.insert(
            "proj",
            format!(
                r#"{{"environments":{{"default":{{"TOKEN":"{MARKER}\n-----END-----"}},"live":{{"OTHER":"{MARKER}\n"}}}}}}"#
            ),
        );
        let (read, found) = watch(|| {
            let stored = read_for_run_from(&mut storage, "proj", "default", false).expect("read");
            let mut values = stored.values.expect("stored values");
            let read = values["TOKEN"].starts_with(MARKER);
            crate::history::wipe_environment(&mut values);
            read
        });
        assert!(read);
        assert!(!found, "a run's read of one environment is wiped");

        let (read, found) = watch(|| {
            let mut stored = read_all_for_run_from(&mut storage, "proj").expect("read");
            let mut values = stored.values.take().expect("stored values");
            let read = values["live"]["OTHER"].starts_with(MARKER);
            crate::history::wipe_values(&mut values);
            read
        });
        assert!(read);
        assert!(!found, "a run's read of every environment is wiped");
    }

    #[cfg(not(miri))]
    #[test]
    fn the_values_a_write_replaces_are_read_for_history_without_leaving_a_copy() {
        use crate::freed_memory_probe::{MARKER, watch};
        let mut storage = MemoryProjectStorage::default();
        storage.values.insert(
            "proj",
            format!(r#"{{"environments":{{"default":{{"TOKEN":"{MARKER}"}}}}}}"#),
        );
        let (read, found) = watch(|| {
            let mut before = read_before(&mut storage, "proj")
                .expect("read")
                .expect("stored values");
            let read = before["default"]["TOKEN"] == MARKER;
            crate::history::wipe_values(&mut before);
            read
        });
        assert!(read);
        assert!(!found, "the stored payload read for history is wiped");
    }

    #[derive(Default)]
    struct MemoryProjectStorage {
        access_sources: Vec<(String, String)>,
        rejected_access_sources: HashSet<String>,
        values: TestValues,
        /// The approval each item's attributes claim; absent means automatic.
        claims: HashMap<String, ClaimedAccess>,
        /// Items that really demand user presence, whatever they claim.
        protected: HashSet<String>,
        /// The person cancels every approval, so a protected item's data
        /// can't be read.
        approval_cancelled: bool,
        /// Items another process makes automatic just before their next read
        /// with access.
        weakened_before_read: HashSet<String>,
        keychain_unavailable: bool,
        probes: Vec<String>,
        approvals_required: Vec<String>,
        /// What the approval prompt said each time reading a protected item,
        /// or reading back one just written, would ask.
        prompts: Vec<String>,
        /// Whether a write is reading back what it wrote, which its own
        /// prompt covers.
        reading_back: bool,
        listings: usize,
        reads: HashMap<String, usize>,
        /// Attributes-only reads, by account.
        attribute_reads: HashMap<String, usize>,
        /// Accounts whose reads fail, as a locked Keychain's do.
        failing_reads: HashSet<String>,
        writes: HashMap<String, usize>,
        deletes: HashMap<String, usize>,
        rejected_writes: HashSet<String>,
        ignored_writes: HashSet<String>,
        /// Accounts whose deletes report success but leave them.
        ignored_deletes: HashSet<String>,
        mutation_attempts: usize,
        fail_once_at_mutation: Option<usize>,
        injected_failure: bool,
        fail_committed_marker_verification_once: bool,
        fail_final_marker_delete_verification_once: bool,
        final_marker_was_deleted: bool,
        /// Whether a verified write checks its own result below this
        /// boundary, as the Keychain storage's does, instead of reading it
        /// back through `read`.
        verifies_writes_itself: bool,
    }

    impl ProjectStorage for MemoryProjectStorage {
        fn write_verified_with_access_from(
            &mut self,
            account: &str,
            value: &[u8],
            source: &str,
        ) -> Result<Option<CliAccess>, String> {
            if self.rejected_access_sources.contains(source) {
                return Err("env access approval was cancelled".to_owned());
            }
            if self.protected.contains(source) {
                self.prompts
                    .push(crate::macos_keychain::operation_prompt(account));
            }
            self.access_sources
                .push((account.to_owned(), source.to_owned()));
            if !self.values.contains_key(account) {
                if let Some(claim) = self.claims.get(source).copied() {
                    self.claims.insert(account.to_owned(), claim);
                }
                if self.protected.contains(source) {
                    self.protected.insert(account.to_owned());
                }
            }
            self.write_verified(account, value).map(|()| None)
        }

        fn write_verified_with_access(
            &mut self,
            account: &str,
            value: &[u8],
            access: CliAccess,
        ) -> Result<(), String> {
            if access == CliAccess::RequireApproval {
                self.prompts
                    .push(crate::macos_keychain::operation_prompt(account));
            }
            if !self.values.contains_key(account) && access == CliAccess::RequireApproval {
                self.claims
                    .insert(account.to_owned(), ClaimedAccess::RequireApproval);
                self.protected.insert(account.to_owned());
            }
            self.write_verified(account, value)
        }

        fn read(&mut self, account: &str) -> Result<Option<Vec<u8>>, String> {
            *self.reads.entry(account.to_owned()).or_default() += 1;
            if self.failing_reads.contains(account) {
                return Err("the macOS Keychain is locked".to_owned());
            }
            if self.approval_cancelled && self.protected.contains(account) {
                return Err("env access approval was cancelled".to_owned());
            }
            if !self.reading_back
                && self.protected.contains(account)
                && self.values.contains_key(account)
            {
                self.prompts
                    .push(crate::macos_keychain::operation_prompt(account));
            }
            if account == TRANSACTION_MARKER_ACCOUNT
                && self.fail_committed_marker_verification_once
                && self
                    .values
                    .get(account)
                    .is_some_and(|value| value.contains(r#""state":"committed""#))
            {
                self.fail_committed_marker_verification_once = false;
                return Err("injected committed-marker verification failure".to_owned());
            }
            if account == TRANSACTION_MARKER_ACCOUNT
                && self.fail_final_marker_delete_verification_once
                && self.final_marker_was_deleted
                && !self.values.contains_key(account)
            {
                self.fail_final_marker_delete_verification_once = false;
                return Err("injected final-marker deletion verification failure".to_owned());
            }
            Ok(self.values.get_bytes(account).map(<[u8]>::to_vec))
        }

        fn add_new_verified(&mut self, account: &str, value: &[u8]) -> Result<bool, String> {
            if self.values.contains_key(account) {
                return Ok(false);
            }
            self.write_verified(account, value)?;
            Ok(true)
        }

        fn write_verified(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
            self.write(account, value)?;
            let verified = if self.verifies_writes_itself {
                self.values.get_bytes(account) == Some(value)
            } else {
                self.reading_back = true;
                let read = self.read(account);
                self.reading_back = false;
                read?.as_deref() == Some(value)
            };
            if verified {
                Ok(())
            } else {
                Err(format!("vault transaction could not verify {account}"))
            }
        }

        fn write(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
            *self.writes.entry(account.to_owned()).or_default() += 1;
            self.mutation_attempts += 1;
            if self.fail_once_at_mutation == Some(self.mutation_attempts) {
                self.injected_failure = true;
                return Err(format!("injected mutation failure for {account}"));
            }
            if self.rejected_writes.contains(account) {
                return Err(format!("injected write failure for {account}"));
            }
            if self.ignored_writes.contains(account) {
                return Ok(());
            }
            self.values.insert(account, value);
            Ok(())
        }

        fn delete(&mut self, account: &str) -> Result<bool, String> {
            *self.deletes.entry(account.to_owned()).or_default() += 1;
            self.mutation_attempts += 1;
            if self.fail_once_at_mutation == Some(self.mutation_attempts) {
                self.injected_failure = true;
                return Err(format!("injected mutation failure for {account}"));
            }
            if self.ignored_deletes.contains(account) {
                return Ok(true);
            }
            let marker_was_committed = account == TRANSACTION_MARKER_ACCOUNT
                && self
                    .values
                    .get(account)
                    .is_some_and(|value| value.contains(r#""state":"committed""#));
            let deleted = self.values.remove(account).is_some();
            if deleted {
                self.claims.remove(account);
                self.protected.remove(account);
            }
            if marker_was_committed && deleted {
                self.final_marker_was_deleted = true;
            }
            Ok(deleted)
        }

        fn accounts_with_access(&mut self) -> Result<Vec<(String, ClaimedAccess)>, String> {
            self.listings += 1;
            Ok(self
                .values
                .keys()
                .map(|name| {
                    (
                        name.clone(),
                        self.claims
                            .get(name)
                            .copied()
                            .unwrap_or(ClaimedAccess::Automatic),
                    )
                })
                .collect())
        }

        fn read_with_access(
            &mut self,
            account: &str,
        ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String> {
            if self.weakened_before_read.remove(account) {
                self.claims.remove(account);
                self.protected.remove(account);
            }
            let claim = self
                .claims
                .get(account)
                .copied()
                .unwrap_or(ClaimedAccess::Automatic);
            Ok(self.read(account)?.map(|value| (value, claim)))
        }

        fn claimed_access(&mut self, account: &str) -> Result<Option<ClaimedAccess>, String> {
            *self.attribute_reads.entry(account.to_owned()).or_default() += 1;
            Ok(self.values.contains_key(account).then(|| {
                self.claims
                    .get(account)
                    .copied()
                    .unwrap_or(ClaimedAccess::Automatic)
            }))
        }

        fn probe(&mut self, account: &str, open_accounts: &[&str]) -> ProbeOutcome {
            self.probes.push(account.to_owned());
            if !self.values.contains_key(account) {
                return ProbeOutcome::Absent;
            }
            if !self.protected.contains(account) {
                return if self.keychain_unavailable {
                    ProbeOutcome::Inconclusive
                } else {
                    ProbeOutcome::Automatic
                };
            }
            let open_item_reads = !self.keychain_unavailable
                && open_accounts
                    .iter()
                    .any(|open| self.values.contains_key(open));
            if open_item_reads {
                ProbeOutcome::Protected
            } else {
                ProbeOutcome::Inconclusive
            }
        }

        fn require_approval(
            &mut self,
            account: &str,
            open_accounts: &[&str],
        ) -> Result<(), String> {
            self.approvals_required.push(account.to_owned());
            self.claims
                .insert(account.to_owned(), ClaimedAccess::RequireApproval);
            self.protected.insert(account.to_owned());
            match self.probe(account, open_accounts) {
                ProbeOutcome::Protected => Ok(()),
                outcome => Err(format!("approval couldn't be confirmed: {outcome:?}")),
            }
        }
    }

    fn seed_committed_payload_recovery(
        storage: &mut MemoryProjectStorage,
        vault_id: &str,
        payload: &str,
    ) {
        let transaction_id = "00000000-0000-4000-8000-000000000001";
        let stage = transaction_stage_account(transaction_id, 0);
        let journal = TransactionJournal {
            schema_version: TRANSACTION_SCHEMA_VERSION,
            transaction_id: transaction_id.to_owned(),
            state: TransactionState::Committed,
            operations: vec![TransactionJournalOperation {
                action: "write".to_owned(),
                target_account: vault_id.to_owned(),
                staged_account: Some(stage.clone()),
                operation_sha256: transaction_operation_sha256(
                    "write",
                    vault_id,
                    Some(payload.as_bytes()),
                ),
            }],
        };
        storage.values.insert(
            TRANSACTION_MARKER_ACCOUNT.to_owned(),
            serde_json::to_string(&journal).expect("encode committed journal"),
        );
        storage.values.insert(stage, payload.to_owned());
    }

    #[test]
    fn committed_recovery_precedes_a_higher_level_payload_read() {
        let payload = r#"{"environments":{"default":{"RECOVERED":"yes"}}}"#;
        let mut storage = MemoryProjectStorage::default();
        storage.values.insert(
            "vault".to_owned(),
            r#"{"environments":{"default":{"STALE":"yes"}}}"#.to_owned(),
        );
        seed_committed_payload_recovery(&mut storage, "vault", payload);

        recover_project_transaction(&mut storage).expect("recover before read");
        let visible = storage.read("vault").expect("read recovered payload");

        assert_eq!(visible.as_deref(), Some(payload.as_bytes()));
    }

    #[test]
    fn committed_recovery_precedes_a_higher_level_read_modify_write() {
        let payload = r#"{"environments":{"default":{"RECOVERED":"yes"}}}"#;
        let mut storage = MemoryProjectStorage::default();
        storage.values.insert(
            "vault".to_owned(),
            r#"{"environments":{"default":{"STALE":"yes"}}}"#.to_owned(),
        );
        seed_committed_payload_recovery(&mut storage, "vault", payload);

        recover_project_transaction(&mut storage).expect("recover before mutation");
        let current = storage
            .read("vault")
            .expect("read recovered payload")
            .expect("recovered payload exists");
        let mut environments = crate::selected_environment::parse_all(
            std::str::from_utf8(&current).expect("text payload"),
        )
        .expect("parse recovered payload");
        environments
            .entry("default".to_owned())
            .or_default()
            .insert("LOCAL".to_owned(), "change".to_owned());
        let updated = crate::selected_environment::serialize(&environments)
            .expect("serialize updated payload");
        storage
            .write("vault", updated.as_bytes())
            .expect("write update");

        let final_payload = crate::selected_environment::parse_all(
            storage.values.get("vault").expect("final payload exists"),
        )
        .expect("parse final payload");
        assert_eq!(final_payload["default"].len(), 2);
        assert_eq!(final_payload["default"]["RECOVERED"], "yes");
        assert_eq!(final_payload["default"]["LOCAL"], "change");
    }

    #[test]
    fn swift_current_project_index_fixture_is_discoverable() {
        let fixture: ProjectIndexFixture =
            serde_json::from_str(include_str!("../tests/fixtures/project-index-v3.json"))
                .expect("shared project-index fixture should decode");
        assert_eq!(fixture.schema_version, 1);
        let mut storage = MemoryProjectStorage::default();
        storage.values.extend(
            fixture
                .records
                .into_iter()
                .map(|record| (record.account, record.value)),
        );

        assert_eq!(
            list_vaults_with_storage(&mut storage).expect("Swift fixture should decode"),
            [IndexEntry {
                id: fixture.project.id.clone(),
                name: fixture.project.name,
                path: fixture.project.path,
            }]
        );
        let state = ensure_project_index_after_recovery(&mut storage)
            .expect("project index should remain valid");
        let metadata = read_project_metadata(&mut storage, &fixture.project.id, &state)
            .expect("project metadata should decode")
            .expect("project metadata should exist");
        assert_eq!(
            metadata.record.environment_summaries,
            fixture.project.environment_summaries
        );
    }

    #[test]
    fn indexed_project_save_recovers_once_and_parses_the_payload_once() {
        let fixture: ProjectIndexFixture =
            serde_json::from_str(include_str!("../tests/fixtures/project-index-v3.json"))
                .expect("shared project-index fixture should decode");
        let vault_id = fixture.project.id.clone();
        let mut storage = MemoryProjectStorage::default();
        storage.values.extend(
            fixture
                .records
                .into_iter()
                .map(|record| (record.account, record.value)),
        );
        let payload = storage
            .values
            .get(&vault_id)
            .expect("fixture payload should exist")
            .to_owned();
        storage.reads.clear();
        reset_vault_payload_parse_counts();

        save_vault_data_with_storage(
            &mut storage,
            &vault_id,
            &fixture.project.name,
            &fixture.project.path,
            &payload,
        )
        .expect("indexed payload save should succeed");

        assert_eq!(storage.reads.get(TRANSACTION_MARKER_ACCOUNT), Some(&4));
        assert_eq!(vault_payload_parse_counts(), (1, 1));
    }

    #[test]
    fn new_project_save_recovers_once_and_parses_the_payload_once() {
        let mut storage = MemoryProjectStorage::default();
        let payload = r#"{"environments":{"default":{"TOKEN":"secret"}}}"#;
        reset_vault_payload_parse_counts();

        save_vault_data_with_storage(
            &mut storage,
            "new-vault",
            "New Vault",
            "/workspace/new",
            payload,
        )
        .expect("new project save should succeed");

        assert_eq!(storage.reads.get(TRANSACTION_MARKER_ACCOUNT), Some(&7));
        assert_eq!(vault_payload_parse_counts(), (1, 1));
        assert!(!storage.values.contains_key(TRANSACTION_MARKER_ACCOUNT));
        assert!(
            !storage
                .values
                .keys()
                .any(|account| account.starts_with(TRANSACTION_STAGE_PREFIX))
        );
    }

    #[test]
    fn locally_serialized_environments_move_into_storage_without_reparsing() {
        let mut storage = MemoryProjectStorage::default();
        let environments = HashMap::from([(
            "default".to_owned(),
            HashMap::from([("TOKEN".to_owned(), "secret".to_owned())]),
        )]);
        reset_vault_payload_parse_counts();

        write_all_environments_with_storage_after_recovery(
            &mut storage,
            "new-vault",
            "New Vault",
            "/workspace/new",
            std::borrow::Cow::Borrowed(&environments),
            &crate::history::scope::begin(
                "new-vault",
                &crate::history::Source::new(crate::history::Action::Set),
            ),
            Vec::new(),
        )
        .expect("locally generated project save should succeed");

        assert_eq!(vault_payload_parse_counts(), (0, 0));
        assert_eq!(
            storage.values.get("new-vault"),
            Some(r#"{"environments":{"default":{"TOKEN":"secret"}}}"#)
        );
    }

    #[test]
    fn persisted_committed_transaction_reparses_the_staged_payload_once() {
        let payload = r#"{"environments":{"default":{"TOKEN":"secret"}}}"#;
        let mut storage = MemoryProjectStorage::default();
        seed_committed_payload_recovery(&mut storage, "vault", payload);
        reset_vault_payload_parse_counts();

        recover_project_transaction(&mut storage)
            .expect("persisted committed payload should recover");

        assert_eq!(vault_payload_parse_counts(), (1, 1));
        assert_eq!(storage.values.get("vault"), Some(payload));
    }

    #[test]
    fn project_updates_copy_access_control_to_staging_and_back_to_the_live_record() {
        let mut storage = MemoryProjectStorage::default();
        apply_project_transaction(
            &mut storage,
            vec![ProjectStorageMutation::Write {
                account: "vault".to_owned(),
                value: r#"{"environments":{"default":{"TOKEN":"fixture"}}}"#
                    .as_bytes()
                    .to_vec()
                    .into(),
            }],
        )
        .expect("project update should succeed");
        let [(stage, source), (target, stage_source)] = storage.access_sources.as_slice() else {
            panic!("expected exactly one staged write and one live write");
        };
        assert!(stage.starts_with(TRANSACTION_STAGE_PREFIX));
        assert_eq!(source, "vault");
        assert_eq!(target, "vault");
        assert_eq!(stage_source, stage);
    }

    #[test]
    fn committed_recovery_restores_access_control_from_the_stage_when_the_target_is_absent() {
        let mut storage = MemoryProjectStorage::default();
        seed_committed_payload_recovery(
            &mut storage,
            "vault",
            r#"{"environments":{"default":{"TOKEN":"fixture"}}}"#,
        );
        recover_project_transaction(&mut storage).expect("committed update should recover");
        let [(target, source)] = storage.access_sources.as_slice() else {
            panic!("expected one recovered protected write");
        };
        assert_eq!(target, "vault");
        assert!(source.starts_with(TRANSACTION_STAGE_PREFIX));
    }

    #[test]
    fn denied_access_control_copy_leaves_the_original_project_and_no_staged_secret() {
        let original = r#"{"environments":{"default":{"TOKEN":"original"}}}"#;
        let mut storage = MemoryProjectStorage::default();
        storage
            .values
            .insert("vault".to_owned(), original.to_owned());
        storage.rejected_access_sources.insert("vault".to_owned());
        apply_project_transaction(
            &mut storage,
            vec![ProjectStorageMutation::Write {
                account: "vault".to_owned(),
                value: r#"{"environments":{"default":{"TOKEN":"replacement"}}}"#
                    .as_bytes()
                    .to_vec()
                    .into(),
            }],
        )
        .expect_err("cancelled approval must abort the update");
        assert_eq!(
            storage.values.as_text_map(),
            HashMap::from([("vault".to_owned(), original.to_owned())])
        );
    }

    #[test]
    fn persisted_committed_transaction_rejects_malformed_payload_before_target_write() {
        let malformed = r#"{"environments":{"default":{"TOKEN":"first","TOKEN":"second"}}}"#;
        let original = r#"{"environments":{"default":{"TOKEN":"original"}}}"#;
        let mut storage = MemoryProjectStorage::default();
        storage
            .values
            .insert("vault".to_owned(), original.to_owned());
        seed_committed_payload_recovery(&mut storage, "vault", malformed);
        reset_vault_payload_parse_counts();

        recover_project_transaction(&mut storage)
            .expect_err("malformed persisted payload must fail closed");

        assert_eq!(vault_payload_parse_counts(), (1, 0));
        assert_eq!(storage.values.get("vault"), Some(original));
        assert!(storage.values.contains_key(TRANSACTION_MARKER_ACCOUNT));
    }

    #[test]
    fn persisted_committed_transaction_checks_the_digest_before_parsing() {
        let payload = r#"{"environments":{"default":{"TOKEN":"secret"}}}"#;
        let mut storage = MemoryProjectStorage::default();
        seed_committed_payload_recovery(&mut storage, "vault", payload);
        let staged_account = storage
            .values
            .keys()
            .find(|account| account.starts_with(TRANSACTION_STAGE_PREFIX))
            .expect("staged payload should exist")
            .clone();
        storage.values.insert(
            staged_account,
            r#"{"environments":{"default":{"TOKEN":"tampered"}}}"#.to_owned(),
        );
        reset_vault_payload_parse_counts();

        recover_project_transaction(&mut storage)
            .expect_err("a digest mismatch must fail closed before parsing");

        assert_eq!(vault_payload_parse_counts(), (0, 0));
        assert!(!storage.values.contains_key("vault"));
    }

    #[test]
    fn failed_project_metadata_write_never_exposes_a_partial_vault_update() {
        let fixture: ProjectIndexFixture =
            serde_json::from_str(include_str!("../tests/fixtures/project-index-v3.json"))
                .expect("shared project-index fixture should decode");
        let vault_id = fixture.project.id.clone();
        let mut storage = MemoryProjectStorage::default();
        storage.values.extend(
            fixture
                .records
                .into_iter()
                .map(|record| (record.account, record.value)),
        );
        let state =
            ensure_project_index_after_recovery(&mut storage).expect("project index should decode");
        let metadata_account = project_metadata_account(&state.marker.storage_id, &vault_id);
        storage.rejected_writes.insert(metadata_account.clone());
        let updated_payload = r#"{"environments":{"default":{"ADDED":"value","TOKEN":"secret"}}}"#;

        save_vault_data_with_storage(
            &mut storage,
            &vault_id,
            &fixture.project.name,
            &fixture.project.path,
            updated_payload,
        )
        .expect_err("injected metadata failure should reject the update");
        storage.rejected_writes.clear();
        recover_project_transaction(&mut storage)
            .expect("the next process should roll the committed transaction forward");

        assert_eq!(storage.values.get(&vault_id), Some(updated_payload));
        let metadata: ProjectMetadataRecord = serde_json::from_str(
            storage
                .values
                .get(&metadata_account)
                .expect("metadata should survive recovery"),
        )
        .expect("metadata should decode after recovery");
        assert_eq!(metadata.environment_summaries[0].key_count, 2);
        assert!(!storage.values.contains_key(TRANSACTION_MARKER_ACCOUNT));
    }

    #[test]
    fn project_transaction_recovers_after_every_mutation_boundary() {
        let fixture_source = include_str!("../tests/fixtures/project-index-v3.json");
        let updated_payload = r#"{"environments":{"default":{"ADDED":"value","TOKEN":"secret"}}}"#;

        for failure_point in 1..=9 {
            let fixture: ProjectIndexFixture =
                serde_json::from_str(fixture_source).expect("shared fixture should decode");
            let vault_id = fixture.project.id.clone();
            let mut storage = MemoryProjectStorage::default();
            storage.values.extend(
                fixture
                    .records
                    .into_iter()
                    .map(|record| (record.account, record.value)),
            );
            storage.fail_once_at_mutation = Some(failure_point);

            let _ = save_vault_data_with_storage(
                &mut storage,
                &vault_id,
                &fixture.project.name,
                &fixture.project.path,
                updated_payload,
            );
            assert!(
                storage.injected_failure,
                "failure point {failure_point} was not reached"
            );
            storage.fail_once_at_mutation = None;
            recover_project_transaction(&mut storage)
                .expect("a restarted client should recover the transaction");

            let state = ensure_project_index_after_recovery(&mut storage)
                .expect("project index should decode");
            let metadata = read_project_metadata(&mut storage, &vault_id, &state)
                .expect("metadata should decode")
                .expect("metadata should remain present");
            let payload = storage
                .values
                .get(&vault_id)
                .expect("vault payload should remain present");
            assert_eq!(
                metadata.record.environment_summaries,
                project_environment_summaries(payload).expect("payload should decode"),
                "failure point {failure_point} left mismatched records"
            );
            assert!(!storage.values.contains_key(TRANSACTION_MARKER_ACCOUNT));
            assert!(
                !storage
                    .values
                    .keys()
                    .any(|account| account.starts_with(TRANSACTION_STAGE_PREFIX))
            );
        }
    }

    #[test]
    fn committed_marker_recovery_reports_transaction_success() {
        let mut storage = MemoryProjectStorage {
            fail_committed_marker_verification_once: true,
            ..MemoryProjectStorage::default()
        };
        let payload = r#"{"environments":{"default":{"TOKEN":"secret"}}}"#;

        apply_project_transaction(
            &mut storage,
            vec![ProjectStorageMutation::write("vault-id", payload)],
        )
        .expect("successful committed recovery must acknowledge the transaction");

        assert_eq!(storage.values.get("vault-id"), Some(payload));
        assert!(!storage.values.contains_key(TRANSACTION_MARKER_ACCOUNT));
    }

    #[test]
    fn final_marker_delete_verification_failure_reports_transaction_success() {
        let mut storage = MemoryProjectStorage {
            fail_final_marker_delete_verification_once: true,
            ..MemoryProjectStorage::default()
        };
        let payload = r#"{"environments":{"default":{"TOKEN":"secret"}}}"#;

        apply_project_transaction(
            &mut storage,
            vec![ProjectStorageMutation::write("vault-id", payload)],
        )
        .expect("a durable committed transaction must report success");

        assert_eq!(storage.values.get("vault-id"), Some(payload));
        assert!(!storage.values.contains_key(TRANSACTION_MARKER_ACCOUNT));
    }

    #[test]
    fn committed_journal_rejects_a_redirected_write_target() {
        let transaction_id = "00000000-0000-4000-8000-000000000001";
        let stage = transaction_stage_account(transaction_id, 0);
        let payload = r#"{"environments":{"default":{"TOKEN":"secret"}}}"#;
        let journal = TransactionJournal {
            schema_version: TRANSACTION_SCHEMA_VERSION,
            transaction_id: transaction_id.to_owned(),
            state: TransactionState::Committed,
            operations: vec![TransactionJournalOperation {
                action: "write".to_owned(),
                target_account: "redirected-vault".to_owned(),
                staged_account: Some(stage.clone()),
                operation_sha256: transaction_operation_sha256(
                    "write",
                    "original-vault",
                    Some(payload.as_bytes()),
                ),
            }],
        };
        let mut storage = MemoryProjectStorage::default();
        storage.values.insert(
            TRANSACTION_MARKER_ACCOUNT.to_owned(),
            serde_json::to_string(&journal).expect("journal should encode"),
        );
        storage.values.insert(stage, payload.to_owned());

        assert!(
            recover_project_transaction(&mut storage).is_err(),
            "a target not bound by the operation digest must be rejected"
        );

        assert!(!storage.values.contains_key("redirected-vault"));
    }

    #[test]
    fn committed_journal_rejects_a_redirected_delete_target() {
        let transaction_id = "00000000-0000-4000-8000-000000000001";
        let journal = TransactionJournal {
            schema_version: TRANSACTION_SCHEMA_VERSION,
            transaction_id: transaction_id.to_owned(),
            state: TransactionState::Committed,
            operations: vec![TransactionJournalOperation {
                action: "delete".to_owned(),
                target_account: "redirected-vault".to_owned(),
                staged_account: None,
                operation_sha256: transaction_operation_sha256("delete", "original-vault", None),
            }],
        };
        let mut storage = MemoryProjectStorage::default();
        storage.values.insert(
            TRANSACTION_MARKER_ACCOUNT.to_owned(),
            serde_json::to_string(&journal).expect("journal should encode"),
        );
        storage.values.insert(
            "redirected-vault".to_owned(),
            r#"{"environments":{"default":{}}}"#.to_owned(),
        );

        assert!(
            recover_project_transaction(&mut storage).is_err(),
            "a delete target not bound by the operation digest must be rejected"
        );

        assert!(storage.values.contains_key("redirected-vault"));
    }

    #[test]
    fn current_project_deletion_removes_its_discovery_records() {
        let fixture: ProjectIndexFixture =
            serde_json::from_str(include_str!("../tests/fixtures/project-index-v3.json"))
                .expect("shared project-index fixture should decode");
        let vault_id = fixture.project.id;
        let mut storage = MemoryProjectStorage::default();
        storage.values.extend(
            fixture
                .records
                .into_iter()
                .map(|record| (record.account, record.value)),
        );

        delete_vault_with_storage(&mut storage, &vault_id).expect("project should delete");

        assert!(
            list_vaults_with_storage(&mut storage)
                .expect("remaining index should decode")
                .is_empty()
        );
    }

    #[test]
    fn project_discovery_keeps_active_shards_densely_packed() {
        let mut storage = MemoryProjectStorage::default();
        let payload = r#"{"environments":{"default":{"TOKEN":"secret"}}}"#;

        for index in 0..1_000 {
            let vault_id = format!("vault-{index:04}");
            save_vault_data_with_storage(
                &mut storage,
                &vault_id,
                &format!("Project {index}"),
                &format!("/workspace/{vault_id}"),
                payload,
            )
            .expect("project should save");
        }

        let state =
            ensure_project_index_after_recovery(&mut storage).expect("project index should decode");
        storage.reads.clear();
        let project_count = list_vaults_with_storage(&mut storage)
            .expect("project index should remain discoverable")
            .len();
        let discovery_reads: usize = storage
            .reads
            .iter()
            .filter(|(account, _)| account.starts_with(PROJECT_DISCOVERY_PREFIX))
            .map(|(_, count)| count)
            .sum();

        assert_eq!(
            (
                state.marker.active_shards.len(),
                discovery_reads,
                project_count
            ),
            (8, 8, 1_000)
        );
    }

    #[test]
    fn project_deletion_reopens_a_full_discovery_shard() {
        let mut storage = MemoryProjectStorage::default();
        let payload = r#"{"environments":{"default":{"TOKEN":"secret"}}}"#;

        for index in 0..MAX_PROJECT_DISCOVERY_SHARD_SIZE {
            let vault_id = format!("vault-{index:04}");
            save_vault_data_with_storage(
                &mut storage,
                &vault_id,
                &format!("Project {index}"),
                &format!("/workspace/{vault_id}"),
                payload,
            )
            .expect("project should save");
        }
        delete_vault_with_storage(&mut storage, "vault-0000").expect("project should delete");
        save_vault_data_with_storage(
            &mut storage,
            "replacement",
            "Replacement",
            "/workspace/replacement",
            payload,
        )
        .expect("replacement project should save");

        let state =
            ensure_project_index_after_recovery(&mut storage).expect("project index should decode");
        let shard = state.marker.active_shards[0];
        let project_count = read_project_discovery(&mut storage, shard, &state)
            .expect("project discovery should decode")
            .expect("project discovery should exist")
            .envelope
            .ids
            .len();

        assert_eq!(
            (
                state.marker.active_shards.len(),
                state.marker.writable_shard,
                project_count,
            ),
            (1, None, MAX_PROJECT_DISCOVERY_SHARD_SIZE)
        );
    }

    #[test]
    fn environments_wrapper_round_trips_multiple_environments() {
        let environments = HashMap::from([
            (
                "default".to_owned(),
                HashMap::from([("TOKEN".to_owned(), "one".to_owned())]),
            ),
            (
                "staging".to_owned(),
                HashMap::from([("TOKEN".to_owned(), "two".to_owned())]),
            ),
        ]);

        let json = serde_json::to_string(&EnvironmentsWrapper {
            environments: environments.clone(),
        })
        .unwrap();
        let decoded: EnvironmentsWrapper = serde_json::from_str(&json).unwrap();

        assert_eq!(decoded.environments, environments);
    }

    #[test]
    fn selected_environment_transfers_owned_secret_values() {
        let value = "secret-value".to_owned();
        let value_pointer = value.as_ptr();
        let environments = HashMap::from([(
            "default".to_owned(),
            HashMap::from([("TOKEN".to_owned(), value)]),
        )]);

        let selected = take_environment(environments, "default").unwrap();

        assert_eq!(selected["TOKEN"].as_ptr(), value_pointer);
    }

    #[test]
    fn x25519_promotion_verifies_the_live_write_once_before_deleting_pending() {
        let pending_account = "pending-x25519";
        let live_account = "live-x25519";
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32]);
        let mut storage = MemoryProjectStorage::default();
        storage
            .values
            .insert(pending_account.to_owned(), encoded.clone());

        promote_x25519_private_key_accounts_with_storage(
            &mut storage,
            pending_account,
            live_account,
        )
        .expect("verified promotion should succeed");

        assert_eq!(storage.writes.get(live_account), Some(&1));
        assert_eq!(storage.reads.get(live_account), Some(&1));
        assert_eq!(storage.values.get(live_account), Some(encoded.as_str()));
        assert!(!storage.values.contains_key(pending_account));
    }

    #[test]
    fn x25519_promotion_preserves_pending_when_live_verification_fails() {
        let pending_account = "pending-x25519";
        let live_account = "live-x25519";
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32]);
        let mut storage = MemoryProjectStorage::default();
        storage
            .values
            .insert(pending_account.to_owned(), encoded.clone());
        storage.ignored_writes.insert(live_account.to_owned());

        promote_x25519_private_key_accounts_with_storage(
            &mut storage,
            pending_account,
            live_account,
        )
        .expect_err("an unverified live key must not be promoted");

        assert_eq!(storage.values.get(pending_account), Some(encoded.as_str()));
        assert!(!storage.values.contains_key(live_account));
        assert!(!storage.deletes.contains_key(pending_account));
    }

    #[test]
    fn shared_access_group_matches_the_native_app_contract() {
        assert_eq!(
            crate::macos_keychain::SHARED_ACCESS_GROUP,
            "823S8YKMRW.dev.lpm.vault.shared"
        );
    }

    #[test]
    fn keychain_delete_outcomes_remain_distinct() {
        assert_ne!(
            crate::macos_keychain::KeychainDeleteOutcome::Deleted,
            crate::macos_keychain::KeychainDeleteOutcome::NotFound
        );
    }

    #[test]
    fn organization_slug_validation_matches_the_current_portable_contract() {
        assert!(is_valid_org_slug("a"));
        assert!(is_valid_org_slug(&"a".repeat(120)));
        assert!(!is_valid_org_slug(&"a".repeat(121)));
        assert!(!is_valid_org_slug("-team"));
        assert!(!is_valid_org_slug("_team"));
        assert!(!is_valid_org_slug("téam"));
    }

    #[test]
    fn current_project_index_records_reject_unknown_fields() {
        assert!(serde_json::from_str::<ProjectIndexMarker>(
            r#"{"schemaVersion":3,"storageId":"00000000-0000-4000-8000-000000000001","activeShards":[],"extra":true}"#
        )
        .is_err());
        assert!(serde_json::from_str::<ProjectMetadataRecord>(
            r#"{"schemaVersion":3,"storageId":"00000000-0000-4000-8000-000000000001","id":"vault","name":"Vault","path":"/tmp/vault","discoveryShard":0,"environmentSummaries":[],"extra":true}"#
        )
        .is_err());
        assert!(serde_json::from_str::<ProjectDiscoveryShard>(
            r#"{"schemaVersion":3,"storageId":"00000000-0000-4000-8000-000000000001","shard":0,"ids":[],"extra":true}"#
        )
        .is_err());
    }

    #[test]
    fn sync_metadata_transaction_target_requires_the_current_wire_contract() {
        let account = "__sync_metadata__:dmF1bHQ";
        let valid = r#"{"schemaVersion":3,"vaultId":"vault","metadata":{"lastSyncedAt":1.5,"lastAction":"pull","lastVersion":2,"isDirty":false,"binding":{"registryURL":"https://lpm.dev","principalID":"user-1","scope":"personal"},"checkpoints":[{"binding":{"registryURL":"https://lpm.dev","principalID":"user-1","scope":"personal"},"lastSyncedAt":1.5,"lastAction":"pull","lastVersion":2}]}}"#;
        let result = validate_transaction_sync_metadata(account, Some(valid));
        assert!(result.is_ok(), "{result:?}");

        let arbitrary = r#"{"schemaVersion":3,"vaultId":"vault","metadata":{}}"#;
        assert!(validate_transaction_sync_metadata(account, Some(arbitrary)).is_err());
        assert!(
            validate_transaction_sync_metadata("__sync_metadata__:dmF1bHQ=", Some(valid)).is_err()
        );

        assert!(
            validate_transaction_target("__sync_metadata_v2__:dmF1bHQ", Some(valid.as_bytes()))
                .is_err()
        );
        assert!(validate_transaction_target("__sync_metadata_v2_marker__", None).is_err());

        for invalid in [
            valid.replace("https://lpm.dev", "https://LPM.dev/"),
            valid.replace("\"personal\"", "\"team\""),
            valid.replace("\"pull\"", "\"merge\""),
            valid.replacen("\"lastVersion\":2", "\"lastVersion\":0", 1),
            valid.replacen("\"lastVersion\":2", "\"lastVersion\":3", 1),
            valid.replace("\"isDirty\":false", "\"isDirty\":false,\"extra\":true"),
        ] {
            assert!(
                validate_transaction_sync_metadata(account, Some(&invalid)).is_err(),
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn mac_level_open_records_validate_in_vault_transactions() {
        use crate::protection_records::{
            CACHE_HMAC_ACCOUNT, PAIRING_ALLOWANCE_ACCOUNT, PairingAllowance,
        };

        // Raw non-UTF-8 32-byte cache HMAC key is accepted; wrong lengths are rejected.
        let key = [0xffu8; 32];
        assert!(validate_transaction_target(CACHE_HMAC_ACCOUNT, Some(&key)).is_ok());
        assert!(validate_transaction_target(CACHE_HMAC_ACCOUNT, None).is_ok());
        assert!(validate_transaction_target(CACHE_HMAC_ACCOUNT, Some(&[0xffu8; 31])).is_err());
        assert!(validate_transaction_target(CACHE_HMAC_ACCOUNT, Some(&[0xffu8; 33])).is_err());

        // Pairing allowance writes are refused on the CLI transaction path; deletions are allowed.
        let allowance =
            PairingAllowance::new("AB12CD", "usr_123", "https://lpm.dev", 1_797_100_600)
                .expect("valid allowance");
        let encoded = allowance.encode().expect("encode");
        assert!(validate_transaction_target(PAIRING_ALLOWANCE_ACCOUNT, Some(&encoded)).is_err());
        assert!(validate_transaction_target(PAIRING_ALLOWANCE_ACCOUNT, None).is_ok());

        // Protection and brokered companion records cannot be modified by CLI transactions,
        // and the refusal directs the caller to LPM Vault.
        for kind in ["protection", "brokered"] {
            let account = crate::companion::account::record_account(kind, "proj-1", None);
            let write_err = validate_transaction_target(&account, Some(b"{}")).unwrap_err();
            let delete_err = validate_transaction_target(&account, None).unwrap_err();
            assert!(write_err.contains("LPM Vault"), "{write_err}");
            assert!(delete_err.contains("LPM Vault"), "{delete_err}");
        }
    }

    #[test]
    fn interrupted_vault_journal_on_protection_records_discards_preparing_and_guides_committed() {
        for kind in ["protection", "brokered"] {
            let target = crate::companion::account::record_account(kind, "proj-1", None);
            let tx_id = generate_project_storage_id();
            let stage = transaction_stage_account(&tx_id, 0);
            let payload = b"{}";

            // Preparing journal touching protection/brokered is cleanly discarded so
            // unrelated CLI commands stay unblocked.
            let mut storage = MemoryProjectStorage::default();
            storage.write_verified("other-proj", b"{}").expect("seed");
            storage.write_verified(&stage, payload).expect("stage");
            let preparing = TransactionJournal {
                schema_version: TRANSACTION_SCHEMA_VERSION,
                transaction_id: tx_id.to_owned(),
                state: TransactionState::Preparing,
                operations: vec![TransactionJournalOperation {
                    action: "write".to_owned(),
                    target_account: target.clone(),
                    staged_account: Some(stage.clone()),
                    operation_sha256: transaction_operation_sha256("write", &target, Some(payload)),
                }],
            };
            write_journal(&mut storage, &preparing, false).expect("write preparing journal");
            assert_eq!(
                recover_project_transaction(&mut storage).expect("discard preparing"),
                TransactionRecovery::DiscardedPreparing
            );
            assert!(
                storage
                    .read(TRANSACTION_MARKER_ACCOUNT)
                    .expect("read")
                    .is_none()
            );
            assert_eq!(
                storage.read("other-proj").expect("read unrelated"),
                Some(b"{}".to_vec())
            );

            // Committed journal touching protection/brokered fails closed with a
            // Vault-specific message instead of corrupting ACLs or claiming CLI misuse.
            storage.write_verified(&stage, payload).expect("stage");
            let committed = TransactionJournal {
                state: TransactionState::Committed,
                ..preparing
            };
            write_journal(&mut storage, &committed, false).expect("write committed journal");
            let err = recover_project_transaction(&mut storage)
                .expect_err("committed vault-only journal must wait for LPM Vault");
            assert_eq!(err, "Open LPM Vault to finish an interrupted change");
        }
    }

    #[test]
    fn finish_project_transaction_refuses_deleting_journal_with_mismatched_transaction_id() {
        let mut storage = MemoryProjectStorage::default();
        let make_journal = |tx_id: &str| TransactionJournal {
            schema_version: TRANSACTION_SCHEMA_VERSION,
            transaction_id: tx_id.to_owned(),
            state: TransactionState::Committed,
            operations: vec![TransactionJournalOperation {
                action: "delete".to_owned(),
                target_account: "proj-a".to_owned(),
                staged_account: None,
                operation_sha256: transaction_operation_sha256("delete", "proj-a", None),
            }],
        };
        let j1 = make_journal("11111111-1111-4111-8111-111111111111");
        let j2 = make_journal("22222222-2222-4222-8222-222222222222");
        // Simulate another transaction's journal currently stored on disk.
        write_journal(&mut storage, &j2, false).expect("write j2");

        let err = finish_project_transaction(&mut storage, &j1)
            .expect_err("must refuse deleting another transaction's journal");
        assert!(err.contains("transaction_id changed"), "got: {err}");
        assert!(
            storage
                .read(TRANSACTION_MARKER_ACCOUNT)
                .expect("read")
                .is_some(),
            "j2's journal must remain intact"
        );

        let j1_preparing = TransactionJournal {
            state: TransactionState::Preparing,
            ..j1
        };
        let err_prep = discard_preparing_project_transaction(&mut storage, &j1_preparing)
            .expect_err("discard_preparing must refuse deleting another transaction's journal");
        assert!(
            err_prep.contains("transaction_id changed"),
            "got: {err_prep}"
        );
        assert!(
            storage
                .read(TRANSACTION_MARKER_ACCOUNT)
                .expect("read")
                .is_some(),
            "j2's journal must remain intact after preparing discard refusal"
        );
    }

    #[test]
    fn read_mutation_base_refuses_projected_view_and_rereads_under_pin_after_lock_release() {
        struct LockReleaseAndProjectionStorage {
            reads: usize,
            mark_projected: bool,
            release_lock_on_first_read: bool,
        }

        impl ProjectStorage for LockReleaseAndProjectionStorage {
            fn read(&mut self, _account: &str) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }

            fn read_with_access(
                &mut self,
                account: &str,
            ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String> {
                if account != "proj-rmw" {
                    return Ok(None);
                }
                self.reads += 1;
                if self.release_lock_on_first_read && self.reads == 1 {
                    crate::storage_transaction::with_vault_lock_released(|| ())?;
                    return Ok(Some((
                        br#"{"environments":{"default":{"A":"stale"}}}"#.to_vec(),
                        ClaimedAccess::Automatic,
                    )));
                }
                if self.mark_projected {
                    crate::broker::note_current_scope_values_projection(true, Vec::new());
                }
                Ok(Some((
                    br#"{"environments":{"default":{"A":"fresh","CONCURRENT":"kept"}}}"#.to_vec(),
                    ClaimedAccess::Automatic,
                )))
            }

            fn write(&mut self, _account: &str, _value: &[u8]) -> Result<(), String> {
                Ok(())
            }
            fn delete(&mut self, _account: &str) -> Result<bool, String> {
                Ok(false)
            }
            fn accounts_with_access(&mut self) -> Result<Vec<(String, ClaimedAccess)>, String> {
                Ok(Vec::new())
            }
            fn claimed_access(&mut self, _account: &str) -> Result<Option<ClaimedAccess>, String> {
                Ok(None)
            }
            fn probe(&mut self, _account: &str, _open_accounts: &[&str]) -> ProbeOutcome {
                ProbeOutcome::Absent
            }
            fn require_approval(
                &mut self,
                _account: &str,
                _open_accounts: &[&str],
            ) -> Result<(), String> {
                Ok(())
            }
        }

        crate::fallback::tests::with_temp_vault_home(|_home| {
            crate::storage_transaction::with_vault_transaction(|directory| {
                // 1. Projected read is refused fail-closed before any write.
                crate::broker::with_operation_scope(
                    "proj-rmw",
                    crate::broker::EnvironmentScope::AllProjectEnvironments,
                    || {
                        let mut storage = LockReleaseAndProjectionStorage {
                            reads: 0,
                            mark_projected: true,
                            release_lock_on_first_read: false,
                        };
                        let err = read_mutation_base(&mut storage, directory, "proj-rmw")
                            .expect_err("projected base must be refused");
                        let parsed = crate::broker::parse_env_broker_error(&err)
                            .expect("structured broker refusal");
                        assert_eq!(parsed.code, lpm_common::ENV_BROKER_SCOPE_DENIED);
                    },
                );

                // 2. Lock release during read triggers one pinned re-read and keeps
                //    the lock pinned while the returned guard is alive.
                crate::broker::with_operation_scope(
                    "proj-rmw",
                    crate::broker::EnvironmentScope::AllProjectEnvironments,
                    || {
                        let mut storage = LockReleaseAndProjectionStorage {
                            reads: 0,
                            mark_projected: false,
                            release_lock_on_first_read: true,
                        };
                        let (envs, _pin) = read_mutation_base(&mut storage, directory, "proj-rmw")
                            .expect("fresh base after lock release");
                        assert_eq!(storage.reads, 2, "must re-read once after lock release");
                        assert_eq!(
                            envs.get("default").and_then(|m| m.get("CONCURRENT")).map(String::as_str),
                            Some("kept")
                        );
                        let gen_pinned = crate::storage_transaction::vault_lock_release_generation();
                        crate::storage_transaction::with_vault_lock_released(|| ())
                            .expect("pinned release is a no-op");
                        assert_eq!(
                            crate::storage_transaction::vault_lock_release_generation(),
                            gen_pinned,
                            "returned VaultLockPinGuard must keep `.vault-keychain.lock` pinned through commit"
                        );
                    },
                );
                Ok(())
            })
            .expect("vault transaction");
        });
    }

    #[test]
    fn read_mutation_base_recovers_foreign_committed_journal_after_lock_release_and_apply_refuses_overwrite()
     {
        struct ForeignJournalStorage {
            inner: MemoryProjectStorage,
            reads: usize,
            foreign_journal: Option<(TransactionJournal, String, Vec<u8>)>,
        }

        impl ProjectStorage for ForeignJournalStorage {
            fn read(&mut self, account: &str) -> Result<Option<Vec<u8>>, String> {
                self.inner.read(account)
            }

            fn read_with_access(
                &mut self,
                account: &str,
            ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String> {
                if account == "proj-j" {
                    self.reads += 1;
                    if self.reads == 1 {
                        crate::storage_transaction::with_vault_lock_released(|| ())?;
                        if let Some((journal, stage_acct, stage_bytes)) =
                            self.foreign_journal.take()
                        {
                            self.inner.write_verified(&stage_acct, &stage_bytes)?;
                            write_journal(&mut self.inner, &journal, false)?;
                        }
                    }
                }
                self.inner.read_with_access(account)
            }

            fn write(&mut self, account: &str, value: &[u8]) -> Result<(), String> {
                self.inner.write(account, value)
            }
            fn delete(&mut self, account: &str) -> Result<bool, String> {
                self.inner.delete(account)
            }
            fn accounts_with_access(&mut self) -> Result<Vec<(String, ClaimedAccess)>, String> {
                self.inner.accounts_with_access()
            }
            fn claimed_access(&mut self, account: &str) -> Result<Option<ClaimedAccess>, String> {
                self.inner.claimed_access(account)
            }
            fn probe(&mut self, account: &str, open_accounts: &[&str]) -> ProbeOutcome {
                self.inner.probe(account, open_accounts)
            }
            fn require_approval(
                &mut self,
                account: &str,
                open_accounts: &[&str],
            ) -> Result<(), String> {
                self.inner.require_approval(account, open_accounts)
            }
        }

        crate::fallback::tests::with_temp_vault_home(|_home| {
            crate::storage_transaction::with_vault_transaction(|directory| {
                let mut inner = MemoryProjectStorage::default();
                inner
                    .write_verified("proj-j", br#"{"environments":{"default":{"A":"before"}}}"#)
                    .unwrap();
                let updated_bytes =
                    br#"{"environments":{"default":{"A":"before","FROM_B":"rolled_forward"}}}"#
                        .to_vec();
                let tx_id = "33333333-3333-4333-8333-333333333333";
                let stage_acct = format!("{TRANSACTION_STAGE_PREFIX}{tx_id}:0");
                let make_foreign = || TransactionJournal {
                    schema_version: TRANSACTION_SCHEMA_VERSION,
                    transaction_id: tx_id.to_owned(),
                    state: TransactionState::Committed,
                    operations: vec![TransactionJournalOperation {
                        action: "write".to_owned(),
                        target_account: "proj-j".to_owned(),
                        staged_account: Some(stage_acct.clone()),
                        operation_sha256: transaction_operation_sha256(
                            "write",
                            "proj-j",
                            Some(&updated_bytes),
                        ),
                    }],
                };
                let mut storage = ForeignJournalStorage {
                    inner,
                    reads: 0,
                    foreign_journal: Some((
                        make_foreign(),
                        stage_acct.clone(),
                        updated_bytes.clone(),
                    )),
                };
                crate::broker::with_operation_scope(
                    "proj-j",
                    crate::broker::EnvironmentScope::AllProjectEnvironments,
                    || {
                        let (envs, _pin) = read_mutation_base(&mut storage, directory, "proj-j")
                            .expect("foreign committed journal must roll forward before re-read");
                        assert_eq!(
                            envs.get("default")
                                .and_then(|m| m.get("FROM_B"))
                                .map(String::as_str),
                            Some("rolled_forward"),
                            "re-read must observe rolled-forward foreign transaction"
                        );
                        assert!(
                            storage
                                .inner
                                .read(TRANSACTION_MARKER_ACCOUNT)
                                .unwrap()
                                .is_none(),
                            "foreign journal must be cleaned up after roll-forward"
                        );
                    },
                );

                // Backstop: apply_project_transaction_after_recovery refuses overwriting
                // any existing journal and leaves it byte-identical.
                let foreign = make_foreign();
                let foreign_bytes = serde_json::to_vec(&foreign).unwrap();
                write_journal(&mut storage.inner, &foreign, false).unwrap();
                let err = apply_project_transaction_after_recovery(
                    &mut storage.inner,
                    vec![ProjectStorageMutation::Write {
                        account: "proj-j".to_owned(),
                        value: zeroize::Zeroizing::new(br#"{"environments":{}}"#.to_vec()),
                    }],
                )
                .expect_err("must refuse overwriting an existing journal");
                assert!(err.contains("refusing to overwrite"), "got: {err}");
                assert_eq!(
                    storage
                        .inner
                        .read(TRANSACTION_MARKER_ACCOUNT)
                        .unwrap()
                        .as_deref(),
                    Some(foreign_bytes.as_slice()),
                    "refused transaction must leave the foreign journal byte-identical and unrecovered"
                );
                Ok(())
            })
            .expect("vault transaction");
        });
    }

    #[test]
    fn read_for_run_surfaces_overrides_only_projection() {
        struct OverridesOnlyProjectedStorage;
        impl ProjectStorage for OverridesOnlyProjectedStorage {
            fn read(&mut self, _account: &str) -> Result<Option<Vec<u8>>, String> {
                Ok(None)
            }
            fn read_with_access(
                &mut self,
                account: &str,
            ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String> {
                if account == "proj-ov-only" {
                    crate::broker::note_current_scope_values_projection(false, Vec::new());
                    Ok(Some((
                        br#"{"environments":{"default":{"A":"1"}}}"#.to_vec(),
                        ClaimedAccess::Automatic,
                    )))
                } else if account
                    == lpm_env_companion::account::record_account("overrides", "proj-ov-only", None)
                {
                    crate::broker::note_current_scope_overrides_projection(true, Vec::new());
                    Ok(Some((
                        br#"{"schemaVersion":2,"vaultId":"proj-ov-only","environments":{"default":{"set":{},"unset":[]}}}"#.to_vec(),
                        ClaimedAccess::Automatic,
                    )))
                } else {
                    Ok(None)
                }
            }
            fn write(&mut self, _account: &str, _value: &[u8]) -> Result<(), String> {
                Ok(())
            }
            fn delete(&mut self, _account: &str) -> Result<bool, String> {
                Ok(false)
            }
            fn accounts_with_access(&mut self) -> Result<Vec<(String, ClaimedAccess)>, String> {
                Ok(Vec::new())
            }
            fn claimed_access(&mut self, _account: &str) -> Result<Option<ClaimedAccess>, String> {
                Ok(None)
            }
            fn probe(&mut self, _account: &str, _open_accounts: &[&str]) -> ProbeOutcome {
                ProbeOutcome::Absent
            }
            fn require_approval(
                &mut self,
                _account: &str,
                _open_accounts: &[&str],
            ) -> Result<(), String> {
                Ok(())
            }
        }

        let _lock = crate::companion::LockScope::enter();
        crate::broker::with_operation_scope(
            "proj-ov-only",
            crate::broker::EnvironmentScope::single("default"),
            || {
                let mut storage = OverridesOnlyProjectedStorage;
                let run_read = companion_gate::read_for_run(&mut storage, "proj-ov-only")
                    .expect("read_for_run");
                assert!(
                    run_read.values_projected,
                    "overrides-only projection must surface via values_projected"
                );
            },
        );
    }

    struct BrokerBackedTestStorage {
        local_open_items: HashMap<String, Vec<u8>>,
        vault_id: String,
    }

    impl ProjectStorage for BrokerBackedTestStorage {
        fn read(&mut self, account: &str) -> Result<Option<Vec<u8>>, String> {
            if let Some(bytes) = self.local_open_items.get(account) {
                return Ok(Some(bytes.clone()));
            }
            let env_scope = crate::broker::with_current_operation_scope(|s| s.environments.clone())
                .unwrap_or(crate::broker::EnvironmentScope::AllProjectEnvironments);
            match crate::broker::try_forward_typed_op(
                crate::broker::TypedKeychainOp::ReadData {
                    account: account.to_owned(),
                    include_access: false,
                    environments: env_scope,
                },
                crate::broker::RequestMode::Normal,
                |res| match res {
                    crate::broker::TypedKeychainResult::Data { data, .. } => {
                        Ok(data.map(|mut b| std::mem::take(&mut *b)))
                    }
                    _ => Err(crate::broker::BrokerError::default_for(
                        crate::broker::BrokerErrorCode::HelperIncompatible,
                    )),
                },
            ) {
                crate::broker::ForwardOutcome::Served(val) => Ok(val),
                crate::broker::ForwardOutcome::TerminalError(err) => {
                    Err(crate::broker::format_env_broker_error(&err))
                }
                other => Err(format!("unexpected forward outcome: {other:?}")),
            }
        }

        fn write(&mut self, _account: &str, _value: &[u8]) -> Result<(), String> {
            unimplemented!("read-only test storage")
        }

        fn delete(&mut self, _account: &str) -> Result<bool, String> {
            unimplemented!("read-only test storage")
        }

        fn accounts_with_access(&mut self) -> Result<Vec<(String, ClaimedAccess)>, String> {
            Ok(Vec::new())
        }

        fn read_with_access(
            &mut self,
            account: &str,
        ) -> Result<Option<(Vec<u8>, ClaimedAccess)>, String> {
            Ok(self
                .read_batch_with_access(&[account])?
                .pop()
                .flatten()
                .map(|(mut bytes, access)| (std::mem::take(&mut *bytes), access)))
        }

        fn read_batch_with_access(
            &mut self,
            accounts: &[&str],
        ) -> Result<Vec<crate::macos_keychain::KeychainItemWithAccess>, String> {
            let env_scope = crate::broker::with_current_operation_scope(|s| s.environments.clone())
                .unwrap_or(crate::broker::EnvironmentScope::AllProjectEnvironments);
            let ops: Vec<crate::broker::TypedKeychainOp> = accounts
                .iter()
                .map(|acct| crate::broker::TypedKeychainOp::ReadData {
                    account: (*acct).to_owned(),
                    include_access: true,
                    environments: env_scope.clone(),
                })
                .collect();
            match crate::broker::try_forward_typed_batch(ops, crate::broker::RequestMode::Normal) {
                crate::broker::ForwardOutcome::Served(results) => {
                    let mut out = Vec::with_capacity(results.len());
                    for (acct, res) in accounts.iter().zip(results) {
                        let crate::broker::TypedKeychainResult::Data {
                            data,
                            access,
                            projected,
                            cross_class_tainted_keys,
                        } = res
                        else {
                            return Err("expected Data result".to_owned());
                        };
                        if *acct == self.vault_id {
                            crate::broker::note_current_scope_values_projection(
                                projected,
                                cross_class_tainted_keys,
                            );
                        }
                        out.push(data.map(|b| {
                            (
                                b,
                                match access {
                                    Some(crate::broker::KeychainAccessClass::Automatic) => {
                                        ClaimedAccess::Automatic
                                    }
                                    Some(crate::broker::KeychainAccessClass::RequireApproval) => {
                                        ClaimedAccess::RequireApproval
                                    }
                                    _ => ClaimedAccess::Contradictory,
                                },
                            )
                        }));
                    }
                    Ok(out)
                }
                crate::broker::ForwardOutcome::TerminalError(err) => {
                    Err(crate::broker::format_env_broker_error(&err))
                }
                other => Err(format!("unexpected batch outcome: {other:?}")),
            }
        }

        fn claimed_access(&mut self, _account: &str) -> Result<Option<ClaimedAccess>, String> {
            Ok(None)
        }

        fn probe(&mut self, _account: &str, _open_accounts: &[&str]) -> ProbeOutcome {
            ProbeOutcome::Automatic
        }

        fn require_approval(
            &mut self,
            _account: &str,
            _open_accounts: &[&str],
        ) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn read_for_run_batches_approval_on_items_in_one_round_trip_and_routes_locked_screen_end_to_end()
     {
        use lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV;
        use lpm_broker_client::fake_agent::{FakeAgentState, FakeBrokerAgent};
        use lpm_env_companion::account::{marker_account, record_account};
        use lpm_env_companion::marker::{Marker, ProjectState};
        use lpm_env_companion::protection::{
            BROKERED_KIND, BrokeredMirror, PROTECTION_FEATURE, PROTECTION_KIND, ProtectionRecord,
            protected_feature_entry,
        };

        crate::fallback::tests::with_temp_vault_home(|home| {
            let vault_id = "proj-batch-test";
            let mut marker = Marker::empty(vault_id, ProjectState::Active);
            marker
                .features
                .insert(PROTECTION_FEATURE.to_owned(), protected_feature_entry());
            let marker_bytes = marker.encode().expect("encode marker");
            let mut prot = ProtectionRecord::empty(vault_id);
            prot.public.insert(
                "default".to_owned(),
                std::collections::BTreeSet::from(["DEV_PUBLIC_MIRROR".to_owned()]),
            );
            let prot_bytes = prot.encode().expect("encode protection");
            let brokered_bytes = BrokeredMirror::default().encode().expect("encode brokered");
            let values_bytes = br#"{"environments":{"default":{"DEV_KEY":"dev_val_1","DEV_PUBLIC_MIRROR":"prod_secret_xyz999"},"production":{"PROD_KEY":"prod_secret_xyz999"}}}"#.to_vec();

            // Part A: Approval-On unlocked — marker is local open item, all
            // protected items (values, overrides, protection, brokered) are
            // fetched in ONE single broker batch (`batch_count == 1`).
            let sock_a = home.join("batch-a.sock");
            let mut state_a = FakeAgentState::default();
            state_a.insert_item(
                vault_id,
                values_bytes.clone(),
                crate::broker::KeychainAccessClass::RequireApproval,
            );
            state_a.insert_item(
                record_account(PROTECTION_KIND, vault_id, None),
                prot_bytes.clone(),
                crate::broker::KeychainAccessClass::RequireApproval,
            );
            state_a.insert_item(
                record_account(BROKERED_KIND, vault_id, None),
                brokered_bytes.clone(),
                crate::broker::KeychainAccessClass::RequireApproval,
            );
            state_a.approved_classes.insert(
                vault_id.to_owned(),
                std::collections::BTreeSet::from([crate::broker::EnvironmentClass::Development]),
            );
            let agent_a = FakeBrokerAgent::start(sock_a.clone(), state_a).unwrap();
            let prev = std::env::var_os(ACCEPTANCE_BROKER_SOCKET_ENV);
            unsafe { std::env::set_var(ACCEPTANCE_BROKER_SOCKET_ENV, sock_a.as_os_str()) };
            crate::broker::reset_broker_client_for_tests();

            let mut storage_a = BrokerBackedTestStorage {
                local_open_items: HashMap::from([(marker_account(vault_id), marker_bytes.clone())]),
                vault_id: vault_id.to_owned(),
            };
            let run_a = crate::broker::with_operation_scope(
                vault_id,
                crate::broker::EnvironmentScope::single("default"),
                || read_for_run_from(&mut storage_a, vault_id, "default", false),
            )
            .expect("batched read_for_run succeeds");
            assert_eq!(
                agent_a.state().lock().unwrap().batch_count,
                1,
                "read_for_run must fetch values, overrides, protection, and brokered in ONE single broker batch"
            );
            assert!(run_a.protection.is_protected());
            assert!(run_a.values_projected);
            assert!(
                run_a
                    .cross_class_tainted_keys
                    .contains(&("default".to_owned(), "DEV_PUBLIC_MIRROR".to_owned()))
            );
            assert!(
                !run_a.other_env_values.contains_key("production"),
                "production secrets must not leak into development run"
            );

            // Part B: Screen locked — even the marker is NOT locally readable,
            // so read_for_run routes marker + batched items to LockedScreenCacheOnly.
            let sock_b = home.join("batch-b.sock");
            let mut state_b = FakeAgentState::default();
            state_b.screen_locked = true;
            state_b.cache_for_locked_screen(
                marker_account(vault_id),
                marker_bytes,
                crate::broker::KeychainAccessClass::Automatic,
            );
            state_b.cache_for_locked_screen(
                vault_id,
                values_bytes,
                crate::broker::KeychainAccessClass::RequireApproval,
            );
            state_b.cache_for_locked_screen(
                record_account(PROTECTION_KIND, vault_id, None),
                prot_bytes,
                crate::broker::KeychainAccessClass::RequireApproval,
            );
            state_b.cache_for_locked_screen(
                record_account(BROKERED_KIND, vault_id, None),
                brokered_bytes,
                crate::broker::KeychainAccessClass::RequireApproval,
            );
            state_b.approved_classes.insert(
                vault_id.to_owned(),
                std::collections::BTreeSet::from([crate::broker::EnvironmentClass::Development]),
            );
            let agent_b = FakeBrokerAgent::start(sock_b.clone(), state_b).unwrap();
            unsafe { std::env::set_var(ACCEPTANCE_BROKER_SOCKET_ENV, sock_b.as_os_str()) };
            crate::broker::reset_broker_client_for_tests();
            crate::companion::forget_all();

            let mut storage_b = BrokerBackedTestStorage {
                local_open_items: HashMap::new(),
                vault_id: vault_id.to_owned(),
            };
            let run_b = crate::broker::with_operation_scope(
                vault_id,
                crate::broker::EnvironmentScope::single("default"),
                || read_for_run_from(&mut storage_b, vault_id, "default", false),
            )
            .expect("locked-screen read_for_run must succeed end-to-end from cache");
            assert!(run_b.protection.is_protected());
            assert_eq!(
                run_b
                    .values
                    .as_ref()
                    .and_then(|v| v.get("DEV_KEY"))
                    .map(String::as_str),
                Some("dev_val_1")
            );
            assert!(run_b.values_projected);

            unsafe {
                match prev {
                    Some(v) => std::env::set_var(ACCEPTANCE_BROKER_SOCKET_ENV, v),
                    None => std::env::remove_var(ACCEPTANCE_BROKER_SOCKET_ENV),
                }
            }
            crate::broker::reset_broker_client_for_tests();
            drop(agent_a);
            drop(agent_b);
        });
    }

    #[test]
    fn overrides_plan_records_protected_scope_and_existing_marker() {
        use lpm_env_companion::account::{marker_account, record_account};
        use lpm_env_companion::marker::{FeatureEntry, FeatureState, Level, Marker, ProjectState};
        use lpm_env_companion::protection::{BROKERED_KIND, PROTECTION_FEATURE, PROTECTION_KIND};

        let vault_id = "proj-ovr-scope";
        let mut storage = MemoryProjectStorage::default();
        storage
            .write_verified(vault_id, br#"{"environments":{"default":{"A":"1"}}}"#)
            .unwrap();
        let mut marker = Marker::empty(vault_id, ProjectState::Active);
        marker.features.insert(
            PROTECTION_FEATURE.to_owned(),
            FeatureEntry {
                version: 1,
                state: FeatureState::Active,
                if_unsupported: Level::Refuse,
                kinds: vec![PROTECTION_KIND.to_owned(), BROKERED_KIND.to_owned()],
            },
        );
        let marker_bytes = marker.encode().unwrap();
        storage
            .write_verified(&marker_account(vault_id), &marker_bytes)
            .unwrap();
        let prot_bytes = lpm_env_companion::protection::ProtectionRecord::empty(vault_id)
            .encode()
            .unwrap();
        storage
            .write_verified(
                &record_account(PROTECTION_KIND, vault_id, None),
                &prot_bytes,
            )
            .unwrap();
        crate::companion::forget_all();
        crate::broker::clear_protected_vaults_in_scope();

        crate::broker::with_operation_scope(
            vault_id,
            crate::broker::EnvironmentScope::AllProjectEnvironments,
            || {
                let mut listed = ListedStorage::new(&mut storage);
                let _plan = super::overrides::plan_listed(
                    &mut listed,
                    vault_id,
                    &[crate::companion::overrides::change::Edit::Set {
                        environment: "default".to_owned(),
                        key: "LOCAL_ONLY".to_owned(),
                        value: zeroize::Zeroizing::new("val".to_owned()),
                    }],
                    crate::overrides::Expect::Nothing,
                )
                .expect("plan_listed should succeed on protected project");

                let (is_protected, existing_marker) =
                    crate::broker::with_current_operation_scope(|s| {
                        (s.is_protected, s.existing_marker.clone())
                    })
                    .expect("operation scope active");
                assert!(
                    is_protected,
                    "overrides::writable must mark the active broker scope protected"
                );
                assert_eq!(
                    existing_marker,
                    crate::broker::ExistingMarkerState::Present(marker_bytes.clone()),
                    "overrides::writable must record the existing marker bytes in broker scope"
                );
            },
        );
        crate::broker::clear_protected_vaults_in_scope();
    }

    #[cfg(unix)]
    #[test]
    fn single_env_run_and_excluding_overrides_enforce_scope_and_default_fallback_through_fake_agent()
     {
        use lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV;
        use lpm_broker_client::fake_agent::{FakeAgentState, FakeBrokerAgent};

        crate::fallback::tests::with_temp_vault_home(|home| {
            let vault_id = "proj-single-e2e";
            let prev = std::env::var_os(ACCEPTANCE_BROKER_SOCKET_ENV);

            // Scenario A: Dev-only window over `{default, production}`.
            let sock_dev = home.join("single-dev.sock");
            let mut state_dev = FakeAgentState::default();
            state_dev.insert_item(
                vault_id,
                br#"{"environments":{"default":{"DEV":"from-default"},"production":{"PROD":"secret"}}}"#
                    .to_vec(),
                crate::broker::KeychainAccessClass::RequireApproval,
            );
            state_dev.approved_classes.insert(
                vault_id.to_owned(),
                std::collections::BTreeSet::from([crate::broker::EnvironmentClass::Development]),
            );
            let agent_dev = FakeBrokerAgent::start(sock_dev.clone(), state_dev).unwrap();
            unsafe { std::env::set_var(ACCEPTANCE_BROKER_SOCKET_ENV, sock_dev.as_os_str()) };
            crate::broker::reset_broker_client_for_tests();
            crate::companion::forget_all();

            // 1) Requesting `production` under a dev-only window gets ScopeDenied from FakeBrokerAgent.
            let mut storage = BrokerBackedTestStorage {
                local_open_items: HashMap::new(),
                vault_id: vault_id.to_owned(),
            };
            let err_run_prod = crate::broker::with_operation_scope(
                vault_id,
                crate::broker::EnvironmentScope::single("production"),
                || read_for_run_from(&mut storage, vault_id, "production", true),
            )
            .err()
            .expect("dev-only window must refuse single(production) run read");
            assert_eq!(
                crate::broker::parse_env_broker_error(&err_run_prod)
                    .unwrap()
                    .code,
                lpm_common::ENV_BROKER_SCOPE_DENIED
            );

            let err_excl_prod = crate::broker::with_operation_scope(
                vault_id,
                crate::broker::EnvironmentScope::single("production"),
                || try_read_all_environments_excluding_overrides_from(&mut storage, vault_id),
            )
            .expect_err("dev-only window must refuse single(production) excluding-overrides read");
            assert_eq!(
                crate::broker::parse_env_broker_error(&err_excl_prod)
                    .unwrap()
                    .code,
                lpm_common::ENV_BROKER_SCOPE_DENIED
            );

            // 2) Requesting absent dev env `preview` under a dev-only window falls back cleanly to `default`.
            let preview_run = crate::broker::with_operation_scope(
                vault_id,
                crate::broker::EnvironmentScope::single("preview"),
                || read_for_run_from(&mut storage, vault_id, "preview", true),
            )
            .expect("absent in-window dev env must fall back to default on run path");
            assert_eq!(preview_run.values_environment, "default");
            assert_eq!(
                preview_run
                    .values
                    .as_ref()
                    .and_then(|v| v.get("DEV"))
                    .map(String::as_str),
                Some("from-default")
            );

            let preview_excl = crate::broker::with_operation_scope(
                vault_id,
                crate::broker::EnvironmentScope::single("preview"),
                || {
                    let (envs, protection, brokered) =
                        try_read_all_environments_excluding_overrides_from(&mut storage, vault_id)?;
                    let (values_projected, cross_class_tainted_keys) =
                        crate::broker::take_current_scope_values_projection();
                    crate::select_run_environment_excluding_overrides(
                        crate::StoredEnvironmentsWithProtection {
                            values: envs.unwrap_or_default(),
                            overrides: std::collections::BTreeMap::new(),
                            protection,
                            brokered,
                            values_projected,
                            cross_class_tainted_keys,
                        },
                        values_projected,
                        Some("preview"),
                    )
                },
            )
            .expect(
                "absent in-window dev env must fall back to default on excluding-overrides path",
            );
            assert_eq!(preview_excl.values_environment, "default");
            assert_eq!(
                preview_excl.values.get("DEV").map(String::as_str),
                Some("from-default")
            );

            // Scenario B: Production-only window over `{default, production: {}}`
            // (empty production + omitted default) refuses silent empty fallback
            // on BOTH Run (Apply) and Outbound (Exclude) paths.
            let sock_prod = home.join("single-prod.sock");
            let mut state_prod = FakeAgentState::default();
            state_prod.insert_item(
                vault_id,
                br#"{"environments":{"default":{"DEV":"from-default"},"production":{}}}"#.to_vec(),
                crate::broker::KeychainAccessClass::RequireApproval,
            );
            state_prod.approved_classes.insert(
                vault_id.to_owned(),
                std::collections::BTreeSet::from([crate::broker::EnvironmentClass::Production]),
            );
            let agent_prod = FakeBrokerAgent::start(sock_prod.clone(), state_prod).unwrap();
            unsafe { std::env::set_var(ACCEPTANCE_BROKER_SOCKET_ENV, sock_prod.as_os_str()) };
            crate::broker::reset_broker_client_for_tests();
            crate::companion::forget_all();

            let err_prod_run_fallback = crate::broker::with_operation_scope(
                vault_id,
                crate::broker::EnvironmentScope::single("production"),
                || read_for_run_from(&mut storage, vault_id, "production", true),
            )
            .err()
            .expect("empty production with omitted default must fail closed on run path");
            assert_eq!(
                crate::broker::parse_env_broker_error(&err_prod_run_fallback)
                    .unwrap()
                    .code,
                lpm_common::ENV_BROKER_SCOPE_DENIED
            );

            let err_prod_excl_fallback = crate::broker::with_operation_scope(
                vault_id,
                crate::broker::EnvironmentScope::single("production"),
                || {
                    let (envs, protection, brokered) =
                        try_read_all_environments_excluding_overrides_from(&mut storage, vault_id)?;
                    let (values_projected, cross_class_tainted_keys) =
                        crate::broker::take_current_scope_values_projection();
                    crate::select_run_environment_excluding_overrides(
                        crate::StoredEnvironmentsWithProtection {
                            values: envs.unwrap_or_default(),
                            overrides: std::collections::BTreeMap::new(),
                            protection,
                            brokered,
                            values_projected,
                            cross_class_tainted_keys,
                        },
                        values_projected,
                        Some("production"),
                    )
                },
            )
            .expect_err(
                "empty production with omitted default must fail closed on excluding-overrides path",
            );
            assert_eq!(
                crate::broker::parse_env_broker_error(&err_prod_excl_fallback)
                    .unwrap()
                    .code,
                lpm_common::ENV_BROKER_SCOPE_DENIED
            );

            unsafe {
                match prev {
                    Some(v) => std::env::set_var(ACCEPTANCE_BROKER_SOCKET_ENV, v),
                    None => std::env::remove_var(ACCEPTANCE_BROKER_SOCKET_ENV),
                }
            }
            crate::broker::reset_broker_client_for_tests();
            drop(agent_dev);
            drop(agent_prod);
        });
    }

    #[test]
    fn macos_keychain_vault_state_reports_sticky_marker_and_non_interactive_probes() {
        let _env_guard = crate::test_env_lock::acquire_env_lock();
        let temp = tempfile::tempdir().unwrap();
        let lpm_home = temp.path().join(".lpm");
        std::fs::create_dir_all(&lpm_home).unwrap();
        let prev_home = std::env::var_os("LPM_HOME");
        let prev_force = std::env::var_os("LPM_FORCE_FILE_VAULT");
        unsafe {
            std::env::set_var("LPM_HOME", &lpm_home);
            std::env::remove_var("LPM_FORCE_FILE_VAULT");
        }
        lpm_common::key_storage::invalidate_key_storage_cache();

        use crate::macos_keychain::NonInteractiveKeychainPresence;

        // Empty isolated home with empty Keychain listing reports false.
        assert!(
            !has_existing_macos_keychain_vault_state_with(|| {
                NonInteractiveKeychainPresence::Absent
            })
            .unwrap()
        );

        // Non-empty Keychain listing or locked Keychain reports true.
        assert!(
            has_existing_macos_keychain_vault_state_with(|| {
                NonInteractiveKeychainPresence::Present
            })
            .unwrap()
        );

        // Unsigned debug/test binary MissingEntitlement reports false when no sticky marker exists.
        assert!(
            !has_existing_macos_keychain_vault_state_with(|| {
                NonInteractiveKeychainPresence::MissingEntitlement
            })
            .unwrap()
        );

        // Sandbox, broker, and Security.framework errors fail closed.
        let err = has_existing_macos_keychain_vault_state_with(|| {
            NonInteractiveKeychainPresence::Unavailable(
                "a sandbox around this process closes the macOS Keychain".to_owned(),
            )
        })
        .unwrap_err();
        assert!(err.contains("sandbox"));

        // Recording keyring sticky mode writes `.key-storage-mode = keyring` and makes detection return true without probing.
        record_keyring_sticky_mode();
        assert_eq!(
            std::fs::read_to_string(lpm_home.join(".key-storage-mode"))
                .unwrap()
                .trim(),
            "keyring"
        );
        let mut probed = false;
        assert!(
            has_existing_macos_keychain_vault_state_with(|| {
                probed = true;
                NonInteractiveKeychainPresence::Absent
            })
            .unwrap()
        );
        assert!(
            !probed,
            "sticky keyring marker should short-circuit Keychain probing"
        );

        unsafe {
            match prev_home {
                Some(v) => std::env::set_var("LPM_HOME", v),
                None => std::env::remove_var("LPM_HOME"),
            }
            match prev_force {
                Some(v) => std::env::set_var("LPM_FORCE_FILE_VAULT", v),
                None => std::env::remove_var("LPM_FORCE_FILE_VAULT"),
            }
        }
        lpm_common::key_storage::invalidate_key_storage_cache();
    }
}
