//! `lpm env history` and `lpm env rollback`: local history on this computer, and
//! the notice every command that writes values gives when a change wasn't
//! added to it.

use std::collections::{BTreeSet, HashSet};

use lpm_common::LpmError;
use lpm_common::Timestamp;
use lpm_vault::history::{
    Action, Choices, ChosenSide, Device, EntryInfo, EnvironmentInfo, EnvironmentKindInfo,
    EnvironmentName, EnvironmentPlan, Filter, HistoryError, HistoryState, KeyKindInfo, KeyMatch,
    KeysInfo, Outcome, Paused, Place, PlaceGroup, Platform, RelatedSide, RemoteInfo, RemoteName,
    RemovalReview, RevealedValues, RollbackKind, RollbackPlan, Row, SideInfo, SourceGroup, Target,
    TargetValue, Timeline, TimelineRow, UnknownReason,
};
use serde::Serialize;
use time::{OffsetDateTime, UtcOffset};

use super::arguments::HistoryAction;
use lpm_cli_ui::prompt::PromptResultExt as _;
use lpm_cli_ui::{install_ui, output};

/// What removing a value from history means on `device`.
fn removal_warning(device: Device) -> String {
    let readers = match device {
        Device::Mac => "LPM Vault and the LPM CLI",
        Device::Computer => "The LPM CLI",
    };
    format!(
        "{readers} can't read it any more. {} Current values don't change.",
        device.backups()
    )
}

/// What turning history off means on `device`.
fn off_warning(device: Device) -> String {
    let readers = match device {
        Device::Mac => "LPM Vault and the LPM CLI",
        Device::Computer => "the LPM CLI",
    };
    format!(
        "LPM deletes this project's history on {} and stops recording changes. Values stay as they are. Deleting means {readers} can't read the history any more. {} Turning history back on starts an empty history.",
        device.this(),
        device.backups()
    )
}
const ROLLBACK_FOOTER: &str =
    "The rollback is saved as a new change in this project's history. Nothing is pushed.";

/// Report what history did after a command wrote values: a line on stderr
/// when the change wasn't recorded, and once per command when the computer
/// holds so much LPM data that history keeps less. Returns the `history` field
/// the command's JSON gains, if any.
pub(super) fn report_write() -> Option<serde_json::Value> {
    let mut field = None;
    let mut crowded_warned = false;
    for recorded in lpm_vault::history::take_outcomes() {
        match recorded.outcome {
            Outcome::NotRecorded(reason) => {
                eprintln!("lpm: this change wasn't added to local history: {reason}");
                field = Some(serde_json::json!({
                    "recorded": false,
                    "reason": reason.code(),
                    "message": reason.to_string(),
                }));
            }
            Outcome::Recorded {
                crowded: Some(records),
                ..
            } if !crowded_warned => {
                crowded_warned = true;
                eprintln!(
                    "lpm: {} holds a lot of LPM data ({records} records), so LPM keeps less local history for each project.",
                    Device::CURRENT.this()
                );
            }
            Outcome::Recorded { .. } | Outcome::Nothing | Outcome::Off => {}
        }
    }
    field
}

/// Add `history` to a command's JSON output when the change wasn't recorded.
pub(super) fn with_history_field(mut json: serde_json::Value) -> serde_json::Value {
    if let Some(field) = report_write()
        && let Some(object) = json.as_object_mut()
    {
        object.insert("history".to_owned(), field);
    }
    json
}

/// The CLI's error for `error`, which its error handler prints: the shared
/// envelope with the `history.*` code in JSON, "Local history error" in text.
fn fail(error: &HistoryError) -> LpmError {
    if let HistoryError::Storage(message) = error {
        let classified = lpm_runner::dotenv::vault_error(LpmError::Env)(message.clone());
        if !matches!(classified, LpmError::Env(_)) {
            return classified;
        }
    }
    LpmError::History {
        code: error.qualified_code(),
        message: error.to_string(),
    }
}

/// A review was printed, but there's no terminal to confirm it on and no
/// `--yes`, so `command` didn't `change` anything. JSON output carries the
/// review.
fn confirmation_required(
    json_output: bool,
    review: &impl Serialize,
    command: &'static str,
    change: String,
    host: &dyn crate::EnvHost,
) -> LpmError {
    let error = LpmError::ConfirmationRequired {
        command,
        change,
        help: "Read the review, then run it again with `--yes`. It asks only in an interactive terminal, and never with `--json`.",
        agent_command: None,
    };
    if !json_output {
        return error;
    }
    // The shared envelope, as the error handler would print it, with the
    // review beside it.
    #[derive(Serialize)]
    struct Required<'a, R> {
        #[serde(flatten)]
        envelope: serde_json::Value,
        review: &'a R,
    }
    if let Err(failed) = print_json(&Required {
        envelope: host.json_error_value(&error),
        review,
    }) {
        return failed;
    }
    LpmError::ExitCode(1)
}

/// Ask a yes-or-no question that defaults to No, or skip it with `yes`.
/// `Ok(None)` means there's no terminal to ask on.
fn confirm(question: &str, yes: bool, json_output: bool) -> Result<Option<bool>, LpmError> {
    use std::io::IsTerminal as _;
    if yes {
        return Ok(Some(true));
    }
    if json_output || !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Ok(None);
    }
    cliclack::confirm(question)
        .initial_value(false)
        .interact()
        .map(Some)
        .map_prompt_err(|error| LpmError::Env(format!("prompt failed: {error}")))
}

/// Returns `ms` on this computer's clock. An offset the system won't tell
/// is taken as UTC.
fn local_time(ms: i64) -> OffsetDateTime {
    let time = Timestamp::from_unix_milliseconds(ms)
        .unwrap_or_else(|| Timestamp::from_unix_seconds(0).expect("the epoch"));
    let utc = time.at_offset(UtcOffset::UTC);
    time.at_offset(UtcOffset::local_offset_at(utc).unwrap_or(UtcOffset::UTC))
}

fn utc(ms: i64) -> String {
    Timestamp::from_unix_milliseconds(ms)
        .map_or_else(String::new, Timestamp::to_rfc3339_milliseconds)
}

/// Formats the month and day as `Jan 2`.
fn month_and_day(time: OffsetDateTime) -> String {
    let month = time.month().to_string();
    format!("{} {}", &month[..3], time.day())
}

fn day_of(time: OffsetDateTime) -> String {
    format!("{}, {:04}", month_and_day(time), time.year())
}

fn clock_of(time: OffsetDateTime) -> String {
    format!("{:02}:{:02}", time.hour(), time.minute())
}

fn day(ms: i64) -> String {
    day_of(local_time(ms))
}

fn clock(ms: i64) -> String {
    clock_of(local_time(ms))
}

fn moment(ms: i64) -> String {
    let time = local_time(ms);
    format!("{}, {}", month_and_day(time), clock_of(time))
}

/// Formats `ms` as `Jan 2, 2026 at 03:04:05`.
fn day_and_second(ms: i64) -> String {
    let time = local_time(ms);
    format!(
        "{} at {}:{:02}",
        day_of(time),
        clock_of(time),
        time.second()
    )
}

fn platform_name(platform: Platform) -> &'static str {
    match platform {
        Platform::Vercel => "Vercel",
        Platform::Coolify => "Coolify",
        Platform::Fly => "Fly.io",
        Platform::Railway => "Railway",
        Platform::GithubActions => "GitHub Actions",
    }
}

fn actor_name(info: &EntryInfo) -> &'static str {
    match info.actor {
        lpm_vault::history::Actor::App => "LPM Vault",
        lpm_vault::history::Actor::Cli => "LPM CLI",
        lpm_vault::history::Actor::Outside => "outside local history",
    }
}

/// What an entry did, as the timeline says it.
/// How text output names an entry. A file name and an organization come
/// from outside LPM, so their control characters show escaped; JSON keeps
/// them exact in `detail`.
fn describe(info: &EntryInfo) -> String {
    let detail = &info.detail;
    match info.action {
        Action::Import => match (&detail.file_name, detail.pasted) {
            (Some(name), _) => format!("Imported {}", lpm_common::sanitize_terminal_inline(name)),
            (None, true) => "Imported pasted text".to_owned(),
            (None, false) => "Imported a file".to_owned(),
        },
        Action::Restore => "Restored from a backup".to_owned(),
        Action::Pull => {
            let remote = match &detail.remote {
                Some(RemoteInfo::Org(slug)) => {
                    lpm_common::sanitize_terminal_inline(slug).into_owned()
                }
                Some(RemoteInfo::Personal) | None => "personal".to_owned(),
            };
            match detail.remote_version {
                Some(version) => format!("Pulled from lpm.dev ({remote}, v{version})"),
                None => format!("Pulled from lpm.dev ({remote})"),
            }
        }
        Action::PlatformPull => match detail.platform {
            Some(platform) => format!("Pulled from {}", platform_name(platform)),
            None => "Pulled from a platform".to_owned(),
        },
        Action::ProjectImport => "Added from lpm.dev".to_owned(),
        Action::Rollback => match detail.related {
            Some(related) if related.side == RelatedSide::After => {
                format!("Rolled back to {}", moment(related.time))
            }
            Some(related) => format!("Rolled back to before {}", moment(related.time)),
            None => "Rolled back".to_owned(),
        },
        Action::Undo => match detail.related {
            Some(related) => format!("Undid a change from {}", moment(related.time)),
            None => "Undid a change".to_owned(),
        },
        Action::Outside => "Changed outside local history".to_owned(),
        action => format!("{} · {}", actor_name(info), action.name()),
    }
}

fn key_names(environments: &[EnvironmentInfo]) -> Vec<&str> {
    let mut names: Vec<&str> = environments
        .iter()
        .flat_map(|environment| match &environment.keys {
            KeysInfo::Changes(changes) => changes.as_slice(),
            KeysInfo::Count(_) => &[],
        })
        .map(|change| change.key.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

fn keys_column(info_keys: &[&str], count: usize) -> String {
    match info_keys.len() {
        0 if count == 0 => String::new(),
        0 => format!("{count} keys"),
        1 | 2 if info_keys.len() == count => info_keys.join(", "),
        _ => {
            let shown = &info_keys[..info_keys.len().min(2)];
            format!(
                "{count} keys: {}, +{}",
                shown.join(", "),
                count.saturating_sub(shown.len())
            )
        }
    }
}

/// Print `value` as one line of JSON on stdout. A failed write fails the
/// command, so a script never takes a truncated export for a whole one.
fn print_json(value: &impl Serialize) -> Result<(), LpmError> {
    write_json_line(&mut std::io::stdout().lock(), value)
}

/// Write `value` to `out` as one line of JSON. The line may hold revealed
/// values, so it's built in a buffer wiped when dropped and written in one
/// call, which passes straight through stdout's line buffer.
fn write_json_line(out: &mut impl std::io::Write, value: &impl Serialize) -> Result<(), LpmError> {
    let line = lpm_vault::json_line(value).map_err(LpmError::Json)?;
    out.write_all(&line)
        .and_then(|()| out.flush())
        .map_err(LpmError::Io)
}

#[derive(Serialize)]
struct SideJson<'a> {
    kept: bool,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<&'a str>,
}

fn side_json(side: SideInfo, value: Option<&str>) -> SideJson<'_> {
    SideJson {
        kept: side == SideInfo::Kept,
        state: match side {
            SideInfo::Absent => "absent",
            SideInfo::Kept => "kept",
            SideInfo::NotRecorded => "not_recorded",
            SideInfo::TooLarge => "too_large",
            SideInfo::Removed => "removed",
        },
        value,
    }
}

#[derive(Serialize)]
struct KeyJson<'a> {
    key: &'a str,
    change: &'static str,
    before: SideJson<'a>,
    after: SideJson<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    renamed_from: Option<&'a str>,
}

#[derive(Serialize)]
struct EnvironmentJson<'a> {
    name: &'a str,
    change: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    renamed_from: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keys: Option<Vec<KeyJson<'a>>>,
}

#[derive(Serialize)]
struct SourceJson {
    actor: &'static str,
    action: &'static str,
    group: &'static str,
}

#[derive(Serialize)]
#[serde(untagged)]
enum RemoteJson<'a> {
    Personal(&'static str),
    Org { org: &'a str },
}

#[derive(Serialize)]
struct RelatedJson {
    id: String,
    side: &'static str,
    time: String,
}

#[derive(Serialize)]
struct EntryJson<'a> {
    id: String,
    short_id: String,
    seq: u64,
    time: String,
    source: SourceJson,
    description: String,
    values_kept: bool,
    environments: Vec<EnvironmentJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote: Option<RemoteJson<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    related: Option<RelatedJson>,
}

fn side_name(side: RelatedSide) -> &'static str {
    match side {
        RelatedSide::Before => "before",
        RelatedSide::After => "after",
    }
}

fn entry_json<'a>(
    info: &'a EntryInfo,
    revealed: Option<&'a [Vec<RevealedValues>]>,
) -> EntryJson<'a> {
    let environments = info
        .environments
        .iter()
        .enumerate()
        .map(|(environment_index, environment)| {
            let (change, renamed_from) = match &environment.kind {
                EnvironmentKindInfo::Unchanged => ("unchanged", None),
                EnvironmentKindInfo::Created => ("created", None),
                EnvironmentKindInfo::Removed => ("removed", None),
                EnvironmentKindInfo::RenamedFrom(from) => ("renamed", Some(from.as_str())),
            };
            let (key_count, keys) = match &environment.keys {
                KeysInfo::Count(count) => (Some(*count), None),
                KeysInfo::Changes(changes) => (
                    None,
                    Some(
                        changes
                            .iter()
                            .enumerate()
                            .map(|(key_index, key)| {
                                let values = revealed
                                    .and_then(|revealed| revealed.get(environment_index))
                                    .and_then(|values| values.get(key_index));
                                let (change, renamed_from) = match &key.kind {
                                    KeyKindInfo::Added => ("added", None),
                                    KeyKindInfo::Changed => ("changed", None),
                                    KeyKindInfo::Removed => ("removed", None),
                                    KeyKindInfo::RenamedFrom(from) => {
                                        ("renamed", Some(from.as_str()))
                                    }
                                };
                                KeyJson {
                                    key: &key.key,
                                    change,
                                    before: side_json(
                                        key.before,
                                        values
                                            .and_then(|values| values.before.as_deref())
                                            .map(String::as_str),
                                    ),
                                    after: side_json(
                                        key.after,
                                        values
                                            .and_then(|values| values.after.as_deref())
                                            .map(String::as_str),
                                    ),
                                    renamed_from,
                                }
                            })
                            .collect(),
                    ),
                ),
            };
            EnvironmentJson {
                name: &environment.name,
                change,
                renamed_from,
                key_count,
                keys,
            }
        })
        .collect();
    let detail = &info.detail;
    EntryJson {
        id: hex::encode(info.id),
        short_id: hex::encode(&info.id[..4]),
        seq: info.seq,
        time: utc(info.time),
        source: SourceJson {
            actor: match info.actor {
                lpm_vault::history::Actor::App => "app",
                lpm_vault::history::Actor::Cli => "cli",
                lpm_vault::history::Actor::Outside => "outside",
            },
            action: info.action.name(),
            group: info.source().name(),
        },
        description: describe(info),
        values_kept: !info.flags.values_not_kept,
        environments,
        since: info.since.map(utc),
        file_name: detail.file_name.as_deref(),
        remote: detail.remote.as_ref().map(|remote| match remote {
            RemoteInfo::Personal => RemoteJson::Personal("personal"),
            RemoteInfo::Org(slug) => RemoteJson::Org { org: slug },
        }),
        remote_version: detail.remote_version,
        platform: detail.platform.map(Platform::name),
        related: detail.related.map(|related| RelatedJson {
            id: hex::encode(related.id),
            side: side_name(related.side),
            time: utc(related.time),
        }),
    }
}

pub(super) struct ListArgs<'a> {
    pub key: Option<&'a str>,
    pub environment: Option<&'a str>,
    pub source: Option<SourceGroup>,
    pub limit: Option<usize>,
    pub reveal: bool,
}

pub(super) fn env_history(
    action: Option<HistoryAction>,
    list: ListArgs<'_>,
    project_dir: &std::path::Path,
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<(), LpmError> {
    match action {
        None => history_list(&list, project_dir, json_output),
        Some(HistoryAction::Show { entry, reveal }) => {
            history_show(&entry, reveal, project_dir, json_output)
        }
        Some(HistoryAction::Status) => history_status(project_dir, json_output),
        Some(HistoryAction::On) => {
            lpm_vault::history::turn_on(project_dir).map_err(|error| fail(&error))?;
            if json_output {
                println!("{}", serde_json::json!({"success": true, "state": "on"}));
            } else {
                output::success(&format!(
                    "local history is on; it starts with the next change on {}",
                    Device::CURRENT.this()
                ));
            }
            Ok(())
        }
        Some(HistoryAction::Off { yes }) => history_off(yes, project_dir, json_output, host),
        Some(HistoryAction::Forget {
            entry,
            key,
            environment,
            before,
            only_env,
            all_keys,
            yes,
        }) => history_forget(
            &ForgetArgs {
                entry: &entry,
                key: &key,
                environment: environment.env.as_deref(),
                before,
                only_env,
                all_keys,
                yes,
            },
            project_dir,
            json_output,
            host,
        ),
    }
}

fn project_name(project_dir: &std::path::Path) -> String {
    lpm_vault::vault_id::read_project_name(project_dir)
}

fn canonical_environment(
    environment: Option<&str>,
    project_dir: &std::path::Path,
) -> Result<Option<String>, LpmError> {
    super::local::resolve_env_from_flag(environment, project_dir).map(|(resolved, _)| resolved)
}

struct LazyHistoryClassifier {
    protection: lpm_vault::EffectiveProtection,
    config: Option<lpm_runner::lpm_json::LpmJsonConfig>,
    loaded: Option<(lpm_vault::EffectiveProtection, lpm_vault::EffectiveBrokered)>,
    taint_patterns: Option<Option<std::sync::Arc<lpm_common::secret_mask::PatternSet>>>,
}

impl LazyHistoryClassifier {
    fn load(
        project_dir: &std::path::Path,
        preloaded_config: Option<Option<lpm_runner::lpm_json::LpmJsonConfig>>,
    ) -> Result<Option<Self>, LpmError> {
        let protection = lpm_vault::read_effective_protection(project_dir)
            .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
        if !protection.is_protected() {
            return Ok(None);
        }
        let config = match preloaded_config {
            Some(config) => config,
            None => {
                lpm_runner::lpm_json::read_lpm_json_with_workspace_env_contract_typed(project_dir)
                    .map_err(|err| {
                    err.into_lpm_error_with_read_fallback(lpm_runner::dotenv::vault_error(
                        LpmError::Env,
                    ))
                })?
            }
        };
        Ok(Some(Self {
            protection,
            config,
            loaded: None,
            taint_patterns: None,
        }))
    }

    fn schema(&self) -> Option<&lpm_env::EnvSchema> {
        self.config.as_ref().and_then(|c| c.env_schema.as_ref())
    }

    /// Cheap pre-history-decryption check against `EffectiveProtection` and
    /// `lpm.json` schema alone (zero vault values or overrides decrypted).
    fn precheck(
        &self,
        environment: Option<&str>,
        requested_key: Option<&str>,
    ) -> Result<(), LpmError> {
        if matches!(
            self.protection,
            lpm_vault::EffectiveProtection::FailClosed { .. }
        ) {
            return Err(LpmError::env_hidden_reveal_unavailable(
                requested_key.map(str::to_owned),
            ));
        }
        let Some(key) = requested_key else {
            return Ok(());
        };
        if self.schema().is_some_and(|s| s.is_secret(key)) {
            return Err(LpmError::env_hidden_reveal_unavailable(Some(
                key.to_owned(),
            )));
        }
        if let Some(env_name) = environment {
            if !self.protection.is_key_public(env_name, key) {
                return Err(LpmError::env_hidden_reveal_unavailable(Some(
                    key.to_owned(),
                )));
            }
        } else if let lpm_vault::EffectiveProtection::Protected(record) = &self.protection
            && record.public.values().all(|keys| !keys.contains(key))
        {
            return Err(LpmError::env_hidden_reveal_unavailable(Some(
                key.to_owned(),
            )));
        }
        Ok(())
    }

    fn is_statically_hidden_by_policy(
        &self,
        environment: &str,
        renamed_environment_from: Option<&str>,
        key: &str,
        renamed_key_from: Option<&str>,
    ) -> bool {
        if matches!(
            self.protection,
            lpm_vault::EffectiveProtection::FailClosed { .. }
        ) {
            return true;
        }
        let schema = self.schema();
        for env_name in [Some(environment), renamed_environment_from]
            .into_iter()
            .flatten()
        {
            for key_name in [Some(key), renamed_key_from].into_iter().flatten() {
                if schema.is_some_and(|s| s.is_secret(key_name)) {
                    return true;
                }
                if !self.protection.is_key_public(env_name, key_name) {
                    return true;
                }
            }
        }
        false
    }

    fn check_entry(
        &mut self,
        project_dir: &std::path::Path,
        info: &EntryInfo,
        revealed: &mut [Vec<RevealedValues>],
        requested_key: Option<&str>,
    ) -> Result<(), LpmError> {
        for (environment, values) in info.environments.iter().zip(revealed.iter_mut()) {
            let KeysInfo::Changes(changes) = &environment.keys else {
                continue;
            };
            let renamed_env_from = match &environment.kind {
                EnvironmentKindInfo::RenamedFrom(from) => Some(from.as_str()),
                _ => None,
            };
            for (change, vals) in changes.iter().zip(values.iter_mut()) {
                let has_value = change.before == SideInfo::Kept
                    || change.after == SideInfo::Kept
                    || vals.before.is_some()
                    || vals.after.is_some();
                if !has_value {
                    continue;
                }
                let renamed_key_from = match &change.kind {
                    KeyKindInfo::RenamedFrom(from) => Some(from.as_str()),
                    _ => None,
                };
                let hidden = if self.is_statically_hidden_by_policy(
                    &environment.name,
                    renamed_env_from,
                    &change.key,
                    renamed_key_from,
                ) {
                    true
                } else {
                    if self.loaded.is_none() {
                        let mut all = lpm_vault::try_get_all_run_environments(project_dir)
                            .map_err(lpm_runner::dotenv::vault_error(LpmError::Env))?;
                        if !all.protection.is_protected() {
                            all.protection = lpm_vault::EffectiveProtection::FailClosed {
                                reason: "protection state changed during history reveal".to_owned(),
                            };
                        } else if all.values_projected {
                            all.protection = lpm_vault::EffectiveProtection::FailClosed {
                                reason: "cannot verify historical values against excluded environment classes; approve all environments in LPM Vault".to_owned(),
                            };
                        }
                        let schema = self.config.as_ref().and_then(|c| c.env_schema.as_ref());
                        self.taint_patterns = Some(
                            if matches!(
                                all.protection,
                                lpm_vault::EffectiveProtection::Protected(_)
                            ) {
                                lpm_runner::dotenv::build_all_environments_pattern_set(&all, schema)
                            } else {
                                None
                            },
                        );
                        self.loaded = Some((all.protection, all.brokered));
                    }
                    let (protection, brokered) = self.loaded.as_ref().expect("loaded above");
                    let schema = self.config.as_ref().and_then(|c| c.env_schema.as_ref());
                    let taint_patterns = self
                        .taint_patterns
                        .as_ref()
                        .and_then(|cached| cached.as_deref());
                    super::protection::is_history_entry_hidden(
                        protection,
                        brokered,
                        schema,
                        taint_patterns,
                        &environment.name,
                        renamed_env_from,
                        &change.key,
                        renamed_key_from,
                        vals.before.as_deref().map(String::as_str),
                        vals.after.as_deref().map(String::as_str),
                    )
                };
                if hidden {
                    let matches_requested = requested_key.is_none_or(|target| {
                        change.key == target || renamed_key_from == Some(target)
                    });
                    if matches_requested {
                        return Err(LpmError::env_hidden_reveal_unavailable(Some(
                            change.key.clone(),
                        )));
                    }
                    vals.before = None;
                    vals.after = None;
                }
            }
        }
        Ok(())
    }
}

fn history_list(
    list: &ListArgs<'_>,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let (environment, config) = super::local::resolve_env_from_flag(list.environment, project_dir)?;
    let mut reveal_guard = if list.reveal {
        let guard = LazyHistoryClassifier::load(project_dir, Some(config))?;
        if let Some(guard) = &guard {
            guard.precheck(environment.as_deref(), list.key)?;
        }
        guard
    } else {
        None
    };
    let filter = Filter {
        environment: environment.as_deref(),
        key: list.key.map(KeyMatch::Exact),
        source: list.source,
        limit: list.limit,
    };
    let timeline = lpm_vault::history::timeline(project_dir, &filter, list.reveal)
        .map_err(|error| fail(&error))?;
    let Some(mut timeline) = timeline else {
        if json_output {
            println!(
                "{}",
                serde_json::json!({
                    "success": true,
                    "project": project_name(project_dir),
                    "state": "on",
                    "retained": 0,
                    "oldest": null,
                    "entries": [],
                    "live_gap": null,
                })
            );
        } else {
            output::info(&format!(
                "no changes recorded yet; local history starts with the next change on {}",
                Device::CURRENT.this()
            ));
        }
        return Ok(());
    };
    if let Some(guard) = &mut reveal_guard {
        for row in &timeline.rows {
            let TimelineRow::Entry(info) = row else {
                continue;
            };
            if let Some(values) = timeline.values.get_mut(&info.id) {
                guard.check_entry(project_dir, info, values, list.key)?;
            }
        }
    }
    drop(reveal_guard);
    if json_output {
        print_timeline_json(&timeline, project_dir)?;
        return Ok(());
    }
    print_timeline(&timeline, project_dir, list.reveal);
    Ok(())
}

// Unreadable rows are rare, and boxing every entry would cost an allocation
// per row of every listing.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize)]
#[serde(untagged)]
enum TimelineRowJson<'a> {
    Entry(EntryJson<'a>),
    Unreadable {
        unreadable: bool,
        after: Option<String>,
        before: Option<String>,
    },
}

#[derive(Serialize)]
struct LiveGapJson<'a> {
    since: Option<String>,
    keys: Vec<&'a str>,
    environments: Vec<&'a str>,
}

#[derive(Serialize)]
struct TimelineJson<'a> {
    success: bool,
    project: String,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    retained: usize,
    oldest: Option<String>,
    counts: serde_json::Map<String, serde_json::Value>,
    unreadable_parts: usize,
    entries: Vec<TimelineRowJson<'a>>,
    live_gap: Option<LiveGapJson<'a>>,
}

fn print_timeline_json(timeline: &Timeline, project_dir: &std::path::Path) -> Result<(), LpmError> {
    let entries = timeline
        .rows
        .iter()
        .map(|row| match row {
            TimelineRow::Entry(info) => TimelineRowJson::Entry(entry_json(
                info,
                timeline.values.get(&info.id).map(Vec::as_slice),
            )),
            TimelineRow::Unreadable { after, before, .. } => TimelineRowJson::Unreadable {
                unreadable: true,
                after: after.map(utc),
                before: before.map(utc),
            },
        })
        .collect();
    let (state, reason) = if timeline.damaged_tail {
        ("paused", Some(Paused::Damaged.code()))
    } else {
        ("on", None)
    };
    print_json(&TimelineJson {
        success: true,
        project: project_name(project_dir),
        state,
        reason,
        retained: timeline.readable,
        oldest: timeline.oldest.map(utc),
        counts: timeline
            .counts
            .iter()
            .map(|(group, count)| (group.name().to_owned(), serde_json::json!(count)))
            .collect(),
        unreadable_parts: timeline.unreadable_parts,
        entries,
        live_gap: timeline.live_gap.as_ref().map(|gap| LiveGapJson {
            since: gap.since.map(utc),
            keys: key_names(&gap.environments),
            environments: gap
                .environments
                .iter()
                .map(|environment| environment.name.as_str())
                .collect(),
        }),
    })
}

fn print_timeline(timeline: &Timeline, project_dir: &std::path::Path, reveal: bool) {
    println!(
        "Local history for {} on {}.{}",
        install_ui::bold(&project_name(project_dir)),
        Device::CURRENT.this(),
        if reveal {
            ""
        } else {
            " Values are hidden; add --reveal to show them."
        }
    );
    if let Some(gap) = &timeline.live_gap {
        println!();
        output::warn_line(install_ui::terminal_line!(
            "changed outside local history{}: {}",
            gap.since
                .map(|since| format!(" since {}", moment(since)))
                .unwrap_or_default(),
            key_names(&gap.environments).join(", ")
        ));
    }
    let columns: Vec<Option<(install_ui::TerminalFragment, install_ui::TerminalFragment)>> =
        timeline
            .rows
            .iter()
            .map(|row| match row {
                TimelineRow::Entry(info) => Some((
                    install_ui::field(&describe(info)),
                    install_ui::field(
                        &info
                            .environments
                            .iter()
                            .map(|environment| environment.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                )),
                TimelineRow::Unreadable { .. } => None,
            })
            .collect();
    let (description_width, environments_width) = columns.iter().flatten().fold(
        (0, 0),
        |(description_width, environments_width), (description, environments)| {
            (
                description_width.max(description.visible_width()),
                environments_width.max(environments.visible_width()),
            )
        },
    );
    let mut current_day = None;
    for (row, columns) in timeline.rows.iter().zip(&columns) {
        match row {
            TimelineRow::Entry(info) => {
                let entry_time = local_time(info.time);
                let this_day = day_of(entry_time);
                if current_day.as_ref() != Some(&this_day) {
                    println!();
                    println!("{this_day}");
                    current_day = Some(this_day);
                }
                let Some((description, environments)) = columns else {
                    continue;
                };
                let entry_clock = clock_of(entry_time);
                let mut line = format!(
                    "  {}  {}  {:<description_width$}  {:<environments_width$}  {}",
                    entry_clock,
                    hex::encode(&info.id[..4]),
                    description,
                    environments,
                    keys_column(&key_names(&info.environments), info.key_count()),
                );
                line.truncate(line.trim_end().len());
                if let (Some(since), Action::Outside) = (info.since, info.action) {
                    line.push_str(&format!("   ({} to {})", clock(since), entry_clock));
                }
                println!("{line}");
                if let Some(values) = timeline.values.get(&info.id) {
                    print_values(info, values);
                }
            }
            TimelineRow::Unreadable { after, before, .. } => {
                println!();
                output::warn_line(install_ui::terminal_line!(
                    "part of this project's history couldn't be read{}",
                    match (after, before) {
                        (Some(after), Some(before)) =>
                            format!(" · {} to {}", moment(*after), moment(*before)),
                        _ => String::new(),
                    }
                ));
                current_day = None;
            }
        }
    }
    println!();
    println!(
        "{}.",
        kept_summary(
            timeline.readable,
            timeline.unreadable_parts,
            timeline.oldest
        )
    );
}

/// How many changes history keeps, or can read when part of it won't, and
/// since when.
fn kept_summary(count: usize, unreadable_parts: usize, oldest: Option<i64>) -> String {
    let mut summary = format!(
        "{count} {} {}",
        if count == 1 { "change" } else { "changes" },
        if unreadable_parts > 0 {
            "readable"
        } else {
            "kept"
        }
    );
    if let Some(oldest) = oldest {
        summary.push_str(&format!(" since {}", day(oldest)));
    }
    summary
}

fn print_values(info: &EntryInfo, revealed: &[Vec<RevealedValues>]) {
    for (environment, values) in info.environments.iter().zip(revealed) {
        let KeysInfo::Changes(changes) = &environment.keys else {
            continue;
        };
        for (change, values) in changes.iter().zip(values) {
            fn show(side: SideInfo, value: Option<&str>) -> &str {
                match (side, value) {
                    (_, Some(value)) => value,
                    (SideInfo::Absent, None) => "(not set)",
                    (SideInfo::NotRecorded, None) => "(not recorded)",
                    (SideInfo::TooLarge, None) => "(too large to keep)",
                    (SideInfo::Removed, None) => "(removed from history)",
                    (SideInfo::Kept, None) => "(hidden)",
                }
            }
            println!(
                "          {} {}: {} → {}",
                install_ui::dim(&environment.name),
                change.key,
                show(change.before, values.before.as_deref().map(String::as_str)),
                show(change.after, values.after.as_deref().map(String::as_str)),
            );
        }
    }
}

fn history_show(
    prefix: &str,
    reveal: bool,
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let mut reveal_guard = if reveal {
        let guard = LazyHistoryClassifier::load(project_dir, None)?;
        if let Some(guard) = &guard {
            guard.precheck(None, None)?;
        }
        guard
    } else {
        None
    };
    let mut shown =
        lpm_vault::history::show(project_dir, prefix, reveal).map_err(|error| fail(&error))?;
    if let (Some(revealed), Some(guard)) = (&mut shown.revealed, &mut reveal_guard) {
        guard.check_entry(project_dir, &shown.info, &mut revealed.values, None)?;
    }
    drop(reveal_guard);
    let info = &shown.info;
    if json_output {
        #[derive(Serialize)]
        struct ShowJson<'a> {
            success: bool,
            entry: EntryJson<'a>,
        }
        print_json(&ShowJson {
            success: true,
            entry: entry_json(
                info,
                shown
                    .revealed
                    .as_ref()
                    .map(|revealed| revealed.values.as_slice()),
            ),
        })?;
        return Ok(());
    }
    println!(
        "{}  {}  {}",
        install_ui::bold(&hex::encode(info.id)),
        day_and_second(info.time),
        describe(info)
    );
    for environment in &info.environments {
        let heading = match &environment.kind {
            EnvironmentKindInfo::Unchanged => environment.name.clone(),
            EnvironmentKindInfo::Created => format!("{} (created)", environment.name),
            EnvironmentKindInfo::Removed => format!("{} (removed)", environment.name),
            EnvironmentKindInfo::RenamedFrom(from) => {
                format!("{} (renamed from {from})", environment.name)
            }
        };
        println!("  {heading}");
        match &environment.keys {
            KeysInfo::Count(count) => println!("    {count} keys changed; too large to keep"),
            KeysInfo::Changes(changes) => {
                for change in changes {
                    let mark = match &change.kind {
                        KeyKindInfo::Added => "+".to_owned(),
                        KeyKindInfo::Changed => "~".to_owned(),
                        KeyKindInfo::Removed => "-".to_owned(),
                        KeyKindInfo::RenamedFrom(from) => format!("~ (renamed from {from})"),
                    };
                    println!("    {mark} {}", change.key);
                }
            }
        }
    }
    if let Some(revealed) = &shown.revealed {
        print_values(info, &revealed.values);
    } else {
        println!("Values are hidden; add --reveal to show them.");
    }
    Ok(())
}

fn history_status(project_dir: &std::path::Path, json_output: bool) -> Result<(), LpmError> {
    let status = lpm_vault::history::status(project_dir).map_err(|error| fail(&error))?;
    let paused = match &status.state {
        HistoryState::Paused(reason) => Some(reason),
        HistoryState::On | HistoryState::Off => None,
    };
    if json_output {
        let mut object = serde_json::json!({
            "success": true,
            "project": project_name(project_dir),
            "state": match status.state {
                HistoryState::On => "on",
                HistoryState::Off => "off",
                HistoryState::Paused(_) => "paused",
            },
            "retained": status.retained,
            "oldest": status.oldest.map(utc),
            "unreadable_parts": status.unreadable_parts,
        });
        if let Some(reason) = paused {
            object["reason"] = serde_json::json!(reason.code());
            if let Paused::Unavailable(message) = reason {
                object["message"] = serde_json::json!(message);
            }
        }
        println!("{object}");
        return Ok(());
    }
    let name = project_name(project_dir);
    match &status.state {
        HistoryState::Off => output::info(&format!("local history is off for {name}")),
        HistoryState::Paused(Paused::NewerVersion) => output::warn(&format!(
            "local history is paused for {name}: a newer LPM keeps it; update the LPM CLI: lpm self-update"
        )),
        HistoryState::Paused(Paused::Damaged) => output::warn(&format!(
            "local history is paused for {name}: it's damaged; repair it with lpm env repair"
        )),
        HistoryState::Paused(Paused::Limit) => output::warn(&format!(
            "local history is paused for {name}: {} holds too much LPM data to keep history for it",
            Device::CURRENT.this()
        )),
        HistoryState::Paused(Paused::TooManyValues) => output::warn(&format!(
            "local history is paused for {name}: it has too many values to keep history"
        )),
        HistoryState::Paused(Paused::Unavailable(message)) => output::warn(&format!(
            "local history for {name} can't be read right now: {} ({message})",
            Device::CURRENT.unreadable()
        )),
        HistoryState::On if status.retained == 0 => output::success(&format!(
            "local history is on for {name}; it starts with the next change on {}",
            Device::CURRENT.this()
        )),
        HistoryState::On => {
            output::success(&format!(
                "local history is on for {name}: {}",
                kept_summary(status.retained, status.unreadable_parts, status.oldest)
            ));
            if status.unreadable_parts > 0 {
                output::warn("part of this project's history couldn't be read");
            }
        }
    }
    Ok(())
}

fn history_off(
    yes: bool,
    project_dir: &std::path::Path,
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<(), LpmError> {
    let name = project_name(project_dir);
    if !json_output {
        output::warn(&format!("Turn off local history for {name}?"));
        println!("    {}", off_warning(Device::CURRENT));
    }
    match confirm("Turn off local history and delete it?", yes, json_output)? {
        None => {
            return Err(confirmation_required(
                json_output,
                &serde_json::json!({ "action": "off", "message": off_warning(Device::CURRENT) }),
                "lpm env history off",
                format!("delete the local history of {name}"),
                host,
            ));
        }
        Some(false) => {
            return Err(LpmError::ConfirmationDeclined(
                "Turning off local history cancelled; nothing changed.".into(),
            ));
        }
        Some(true) => {}
    }
    lpm_vault::history::turn_off(project_dir).map_err(|error| fail(&error))?;
    if json_output {
        println!("{}", serde_json::json!({"success": true, "state": "off"}));
    } else {
        output::success(&format!(
            "local history is off for {name}, and its history is deleted"
        ));
    }
    Ok(())
}

struct ForgetArgs<'a> {
    entry: &'a str,
    key: &'a str,
    environment: Option<&'a str>,
    before: bool,
    only_env: bool,
    all_keys: bool,
    yes: bool,
}

/// The environment of `info` a removal starts from, as the entry names it:
/// the one `--env` names, under the name the entry has for it or the one it
/// had before the entry renamed it, or the entry's only one. An alias names
/// the environment it resolves to, as other env commands read it, before
/// one that happens to have the alias as its name.
fn forget_environment(
    info: &EntryInfo,
    environment: Option<&str>,
    canonical: Option<&str>,
) -> Result<String, HistoryError> {
    let named = |wanted: &str| {
        info.environments.iter().find(|environment| {
            environment.name == wanted
                || matches!(&environment.kind, EnvironmentKindInfo::RenamedFrom(from) if from == wanted)
        })
    };
    match environment {
        Some(typed) => canonical
            .and_then(named)
            .or_else(|| named(typed))
            .map(|environment| environment.name.clone())
            .ok_or(HistoryError::UnknownEnvironment),
        None => match info.environments.as_slice() {
            [only] => Ok(only.name.clone()),
            _ => Err(HistoryError::EnvironmentRequired),
        },
    }
}

/// The environment a rollback to `side` of `info` acts on: the one `--env`
/// names as it's named now, or the entry's only one as it was named at that
/// point.
fn rollback_environment(
    info: &EntryInfo,
    environment: Option<&str>,
    side: RelatedSide,
) -> Result<EnvironmentName, HistoryError> {
    if let Some(environment) = environment {
        return Ok(EnvironmentName::Now(environment.to_owned()));
    }
    let [only] = info.environments.as_slice() else {
        return Err(HistoryError::EnvironmentRequired);
    };
    Ok(EnvironmentName::AtPoint(match (&only.kind, side) {
        (EnvironmentKindInfo::RenamedFrom(from), RelatedSide::Before) => from.clone(),
        _ => only.name.clone(),
    }))
}

fn occurrences(place: &Place) -> String {
    place
        .occurrences
        .iter()
        .map(|occurrence| match (occurrence.set, occurrence.replaced) {
            (Some(set), Some(replaced)) => {
                format!("set {}, replaced {}", moment(set), moment(replaced))
            }
            (Some(set), None) => format!("set {}", moment(set)),
            (None, Some(replaced)) => format!("replaced {}", moment(replaced)),
            (None, None) => String::new(),
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

fn forget_selection(
    review: &RemovalReview,
    environment: &str,
    args: &ForgetArgs<'_>,
) -> BTreeSet<usize> {
    review
        .places
        .iter()
        .enumerate()
        .filter(|(_, place)| !place.current)
        .filter(|(_, place)| match place.group {
            PlaceGroup::ThisKey => true,
            PlaceGroup::OtherKey => args.all_keys,
        })
        .filter(|(_, place)| {
            !args.only_env
                || place.environment == environment
                || place
                    .renamed_environments
                    .iter()
                    .any(|name| name == environment)
        })
        .map(|(index, _)| index)
        .collect()
}

fn history_forget(
    args: &ForgetArgs<'_>,
    project_dir: &std::path::Path,
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<(), LpmError> {
    let canonical = canonical_environment(args.environment, project_dir)?;
    let mut environment = String::new();
    let (info, review) = lpm_vault::history::review_forget(project_dir, args.entry, |info| {
        environment = forget_environment(info, args.environment, canonical.as_deref())?;
        Ok(ChosenSide {
            environment: environment.clone(),
            key: args.key.to_owned(),
            side: if args.before {
                RelatedSide::Before
            } else {
                RelatedSide::After
            },
        })
    })
    .map_err(|error| fail(&error))?;
    let selection = forget_selection(&review, &environment, args);
    #[derive(Serialize)]
    struct PlaceJson<'a> {
        environment: &'a str,
        key: &'a str,
        renamed_from: &'a [String],
        group: &'static str,
        current: bool,
        removed: bool,
    }
    #[derive(Serialize)]
    struct PlacesJson<'a> {
        #[serde(skip_serializing_if = "Option::is_none")]
        action: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        success: Option<bool>,
        places: Vec<PlaceJson<'a>>,
    }
    let places_json = |action: Option<&'static str>, success: Option<bool>| PlacesJson {
        action,
        success,
        places: review
            .places
            .iter()
            .enumerate()
            .map(|(index, place)| PlaceJson {
                environment: &place.environment,
                key: &place.key,
                renamed_from: &place.renamed_from,
                group: match place.group {
                    PlaceGroup::ThisKey => "this_key",
                    PlaceGroup::OtherKey => "other_key",
                },
                current: place.current,
                removed: selection.contains(&index),
            })
            .collect(),
    };
    if !json_output {
        println!(
            "Remove {}'s value {} {} from local history:",
            install_ui::bold(args.key),
            if args.before { "before" } else { "after" },
            moment(info.time)
        );
        for (index, place) in review.places.iter().enumerate() {
            let verdict = if selection.contains(&index) {
                install_ui::red("removes")
            } else {
                install_ui::dim("keeps  ")
            };
            let mut line = format!("  {verdict}  {} in {}", place.key, place.environment);
            if !place.renamed_from.is_empty() {
                line.push_str(&format!(
                    " (renamed from {})",
                    place.renamed_from.join(", ")
                ));
            }
            let occurrences = occurrences(place);
            if !occurrences.is_empty() {
                line.push_str(&format!(": {occurrences}"));
            }
            if place.current {
                line.push_str(" — still its current value; change it first");
            } else if place.group == PlaceGroup::OtherKey && !selection.contains(&index) {
                line.push_str(" — another key with the same value; add --all-keys to remove it");
            }
            println!("{line}");
        }
        println!("{}", removal_warning(Device::CURRENT));
    }
    if selection.is_empty() {
        return Err(fail(&HistoryError::ValueIsCurrent));
    }
    match confirm(
        "Remove this value from local history?",
        args.yes,
        json_output,
    )? {
        None => {
            return Err(confirmation_required(
                json_output,
                &places_json(Some("forget"), None),
                "lpm env history forget",
                format!("remove the value of {} from local history", args.key),
                host,
            ));
        }
        Some(false) => {
            return Err(LpmError::ConfirmationDeclined(
                "Removing the value from local history cancelled; nothing changed.".into(),
            ));
        }
        Some(true) => {}
    }
    lpm_vault::history::forget(project_dir, &review, &selection).map_err(|error| fail(&error))?;
    if json_output {
        print_json(&places_json(None, Some(true)))?;
    } else {
        output::success(&format!(
            "removed the value from {} {}",
            selection.len(),
            if selection.len() == 1 {
                "place"
            } else {
                "places"
            }
        ));
    }
    Ok(())
}

pub(super) struct RollbackArgs<'a> {
    pub to: Option<&'a str>,
    pub before: Option<&'a str>,
    pub undo: Option<&'a str>,
    pub environment: Option<&'a str>,
    pub keys: &'a [String],
    pub yes: bool,
}

fn row_change(row: &Row) -> (&'static str, Option<UnknownReason>) {
    match (&row.target, &row.current) {
        (TargetValue::Unknown(reason), _) => ("unknown", Some(*reason)),
        (TargetValue::Known(_), Some(_)) => ("changed", None),
        (TargetValue::Known(_), None) => ("added", None),
        (TargetValue::Absent, _) => ("removed", None),
    }
}

fn unknown_reason_text(reason: UnknownReason) -> &'static str {
    match reason {
        UnknownReason::NotRecorded => {
            "Its earlier value wasn't recorded: it changed outside local history."
        }
        UnknownReason::TooLarge => "Too large to keep.",
        UnknownReason::Removed => "Removed from history.",
        UnknownReason::Unreadable => "Part of history couldn't be read.",
    }
}

fn pulled_notice(device: Device, key: &str, pulled: &lpm_vault::history::Pulled) -> String {
    let source = match pulled.version {
        Some(version) => format!("pulled {}, v{version}", moment(pulled.time)),
        None => format!("pulled {}", moment(pulled.time)),
    };
    let reach = match pulled.remote {
        Some(RemoteName::Org(_)) => "replaces that value for everyone on the team".to_owned(),
        Some(RemoteName::Personal) | None => format!(
            "replaces that value on lpm.dev and on {} when they pull",
            device.others()
        ),
    };
    format!(
        "{key}'s current value came from lpm.dev ({source}). If you push this rollback, it {reach}, and the value it replaces then stays only in the local history on {}. Until you push, pulling again brings lpm.dev's value back.",
        device.this()
    )
}

#[derive(Serialize)]
struct GapJson {
    since: Option<String>,
    until: Option<String>,
}

#[derive(Serialize)]
struct PulledJson<'a> {
    remote: RemoteJson<'a>,
    version: Option<u64>,
    time: String,
}

#[derive(Serialize)]
struct RollbackRowJson<'a> {
    key: &'a str,
    change: &'static str,
    reason: Option<&'static str>,
    applied: bool,
    gaps: Vec<GapJson>,
    pulled: Option<PulledJson<'a>>,
    changed_again: Option<String>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    linked: &'a [String],
}

#[derive(Serialize)]
struct EnvironmentPlanJson<'a> {
    current: Option<&'a str>,
    target: Option<&'a str>,
    recreates: bool,
    renames: bool,
    deletes_when_empty: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    unnamed_keys: Option<&'static str>,
    rows: Vec<RollbackRowJson<'a>>,
}

#[derive(Serialize)]
struct PointJson {
    entry: String,
    side: &'static str,
    time: String,
}

#[derive(Serialize)]
struct RollbackJson<'a> {
    kind: &'static str,
    point: PointJson,
    environments: Vec<EnvironmentPlanJson<'a>>,
}

fn unknown_reason(reason: UnknownReason) -> &'static str {
    match reason {
        UnknownReason::NotRecorded => "not_recorded",
        UnknownReason::TooLarge => "too_large",
        UnknownReason::Removed => "removed",
        UnknownReason::Unreadable => "unreadable",
    }
}

/// The keys of an environment's rows that are switched off.
fn skipped_keys<'a>(
    environment: &'a EnvironmentPlan,
    environment_index: usize,
    choices: &Choices,
) -> HashSet<&'a str> {
    environment
        .rows
        .iter()
        .enumerate()
        .filter(|(row_index, _)| choices.skipped.contains(&(environment_index, *row_index)))
        .map(|(_, row)| row.key.as_str())
        .collect()
}

/// Whether a row applies: it changes a value, and neither it nor a row it's
/// linked to is switched off.
fn applies(row: &Row, skipped: &HashSet<&str>) -> bool {
    row.changes()
        && !skipped.contains(row.key.as_str())
        && !row.linked.iter().any(|key| skipped.contains(key.as_str()))
}

fn rollback_json<'a>(plan: &'a RollbackPlan, choices: &Choices) -> RollbackJson<'a> {
    RollbackJson {
        kind: match plan.kind {
            RollbackKind::Environment => "environment",
            RollbackKind::Key => "key",
            RollbackKind::Undo => "undo",
        },
        point: PointJson {
            entry: hex::encode(plan.point.entry),
            side: side_name(plan.point.side),
            time: utc(plan.point_time),
        },
        environments: plan
            .environments
            .iter()
            .enumerate()
            .map(|(environment_index, environment)| {
                (
                    environment,
                    skipped_keys(environment, environment_index, choices),
                )
            })
            .map(|(environment, skipped)| EnvironmentPlanJson {
                current: environment.current.as_deref(),
                target: environment.target.as_deref(),
                recreates: environment.recreates(),
                renames: environment.renames(),
                deletes_when_empty: environment.offers_deletion(),
                unnamed_keys: environment.unnamed_keys.map(unknown_reason),
                rows: environment
                    .rows
                    .iter()
                    .map(|row| {
                        let (change, reason) = row_change(row);
                        RollbackRowJson {
                            key: &row.key,
                            change,
                            reason: reason.map(unknown_reason),
                            applied: applies(row, &skipped),
                            gaps: row
                                .gaps
                                .iter()
                                .map(|gap| GapJson {
                                    since: gap.since.map(utc),
                                    until: gap.until.map(utc),
                                })
                                .collect(),
                            pulled: row.pulled.as_ref().map(|pulled| PulledJson {
                                remote: match &pulled.remote {
                                    Some(RemoteName::Org(slug)) => RemoteJson::Org { org: slug },
                                    Some(RemoteName::Personal) | None => {
                                        RemoteJson::Personal("personal")
                                    }
                                },
                                version: pulled.version,
                                time: utc(pulled.time),
                            }),
                            changed_again: row
                                .changed_again
                                .as_ref()
                                .map(|changed| utc(changed.time)),
                            linked: &row.linked,
                        }
                    })
                    .collect(),
            })
            .collect(),
    }
}

fn print_rollback(plan: &RollbackPlan, choices: &Choices, title: &str) {
    println!("{title}");
    let mut changing = 0;
    let mut total = 0;
    for (environment_index, environment) in plan.environments.iter().enumerate() {
        if plan.environments.len() > 1 {
            println!(
                "  {}",
                install_ui::bold(
                    environment
                        .current
                        .as_deref()
                        .or(environment.target.as_deref())
                        .unwrap_or("")
                )
            );
        }
        let note = |text: String| println!("    {}", install_ui::dim(&text));
        let skipped_rows = skipped_keys(environment, environment_index, choices);
        if environment.recreates() {
            note(format!(
                "{} was deleted. Rolling back recreates it.",
                environment.target.as_deref().unwrap_or("")
            ));
        }
        if environment.renames() {
            note(format!(
                "{} was named {} then. Rolling back renames it back.",
                environment.current.as_deref().unwrap_or(""),
                environment.target.as_deref().unwrap_or("")
            ));
        }
        if environment.offers_deletion() {
            note(format!(
                "{} didn't exist at that point; it's deleted once it's empty.",
                environment.current.as_deref().unwrap_or("")
            ));
        }
        if environment.unnamed_keys.is_some() {
            note(
                "Some keys it had then can't be named: the change that removed them was too large to keep. They stay as they are."
                    .to_owned(),
            );
        }
        for (row_index, row) in environment.rows.iter().enumerate() {
            total += 1;
            let skipped = choices.skipped.contains(&(environment_index, row_index));
            let applied = applies(row, &skipped_rows);
            let (change, reason) = row_change(row);
            let mark = match change {
                "changed" => "~",
                "added" => "+",
                "removed" => "-",
                _ => "?",
            };
            if applied {
                changing += 1;
            }
            let mut line = format!("    {mark} {}", row.key);
            if !row.linked.is_empty() {
                line.push_str(&format!("  (renamed, with {})", row.linked.join(", ")));
            }
            if row.changes() && !applied {
                line.push_str(if skipped {
                    "  (kept)"
                } else {
                    "  (kept with its rename)"
                });
            }
            if let Some(reason) = reason {
                line.push_str(&format!("  ({})", unknown_reason_text(reason)));
            }
            println!("{line}");
            for gap in &row.gaps {
                let window = match (gap.since, gap.until) {
                    (Some(since), Some(until)) => {
                        format!(" between {} and {}", moment(since), clock(until))
                    }
                    (Some(since), None) => format!(" since {}", moment(since)),
                    _ => String::new(),
                };
                println!(
                    "        {}",
                    install_ui::dim(&format!(
                        "This also replaces a change made outside local history{window}."
                    ))
                );
            }
            if let Some(changed) = &row.changed_again {
                println!(
                    "        {}",
                    install_ui::dim(&format!(
                        "Changed again on {}. Undoing this replaces that change too.",
                        moment(changed.time)
                    ))
                );
            }
            if let Some(pulled) = &row.pulled
                && row.changes()
            {
                println!(
                    "        {}",
                    install_ui::dim(&pulled_notice(Device::CURRENT, &row.key, pulled))
                );
            }
        }
    }
    println!("{} {ROLLBACK_FOOTER}", changing_summary(changing, total));
}

/// How many of the review's keys change, in words that agree with the
/// counts.
fn changing_summary(changing: usize, total: usize) -> String {
    format!(
        "{changing} of {total} {} {}.",
        if total == 1 { "key" } else { "keys" },
        if changing == 1 { "changes" } else { "change" }
    )
}

/// What applying a reviewed rollback with the chosen rows does.
#[derive(Debug, PartialEq, Eq)]
enum Effect {
    /// It changes values or an environment.
    Changes,
    /// Every value it covers already has its target, and no environment
    /// changes.
    AlreadyMatches,
    /// History doesn't know the values it would change.
    Unknown,
}

fn effect(plan: &RollbackPlan, choices: &Choices) -> Effect {
    if changing_rows(plan, choices) > 0 || changes_an_environment(plan, choices) {
        return Effect::Changes;
    }
    // A plan lists only rows that change a value or whose target is
    // unknown, so a chosen row that changes nothing is an unknown one.
    let chosen = plan
        .environments
        .iter()
        .enumerate()
        .any(|(environment_index, environment)| {
            let skipped = skipped_keys(environment, environment_index, choices);
            environment
                .rows
                .iter()
                .any(|row| !skipped.contains(row.key.as_str()))
        });
    if chosen {
        Effect::Unknown
    } else {
        Effect::AlreadyMatches
    }
}

/// The rows a rollback leaves out when the person names keys: all but
/// those keys' rows, and the rows a renamed key's rows are linked to.
fn choices_for_keys(plan: &RollbackPlan, keys: &[String]) -> Choices {
    let mut choices = Choices::default();
    if keys.is_empty() {
        return choices;
    }
    let wanted: HashSet<&str> = keys.iter().map(String::as_str).collect();
    for (environment_index, environment) in plan.environments.iter().enumerate() {
        for (row_index, row) in environment.rows.iter().enumerate() {
            let asked = wanted.contains(row.key.as_str())
                || row.linked.iter().any(|key| wanted.contains(key.as_str()));
            if !asked {
                choices.skipped.insert((environment_index, row_index));
            }
        }
    }
    choices
}

/// How many rows applying `plan` with `choices` changes.
fn changing_rows(plan: &RollbackPlan, choices: &Choices) -> usize {
    plan.environments
        .iter()
        .enumerate()
        .map(|(environment_index, environment)| {
            let skipped = skipped_keys(environment, environment_index, choices);
            environment
                .rows
                .iter()
                .filter(|row| applies(row, &skipped))
                .count()
        })
        .sum()
}

/// Whether the rollback renames, recreates or deletes an environment, which
/// changes the project even when no value changes. One is deleted only when
/// the rows that apply empty it.
fn changes_an_environment(plan: &RollbackPlan, choices: &Choices) -> bool {
    plan.environments
        .iter()
        .enumerate()
        .any(|(environment_index, environment)| {
            environment.renames()
                || environment.recreates()
                || (environment.offers_deletion() && {
                    let skipped = skipped_keys(environment, environment_index, choices);
                    environment
                        .rows
                        .iter()
                        .filter(|row| row.current.is_some())
                        .all(|row| applies(row, &skipped))
                })
        })
}

pub(super) fn env_rollback(
    args: &RollbackArgs<'_>,
    project_dir: &std::path::Path,
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<(), LpmError> {
    let prefix = args.to.or(args.before).or(args.undo).unwrap_or_default();
    let environment = canonical_environment(args.environment, project_dir)?;
    let side = if args.to.is_some() {
        RelatedSide::After
    } else {
        RelatedSide::Before
    };
    let (info, plan) = lpm_vault::history::review_rollback(project_dir, prefix, |info| {
        if args.undo.is_some() {
            return Ok(Target::Undo {
                only: environment.clone().map(EnvironmentName::Now),
            });
        }
        let environment = rollback_environment(info, environment.as_deref(), side)?;
        Ok(match (side, args.keys) {
            (RelatedSide::Before, [key]) => Target::Key {
                environment,
                key: key.clone(),
            },
            _ => Target::Environment { environment, side },
        })
    })
    .map_err(|error| fail(&error))?;
    let target_name = plan
        .environments
        .first()
        .and_then(|environment| environment.target.clone().or(environment.current.clone()))
        .unwrap_or_default();
    let title = match plan.kind {
        RollbackKind::Undo => format!("Undo \"{}\" from {}:", describe(&info), moment(info.time)),
        RollbackKind::Key => format!(
            "Roll back {} in {target_name} to its value before {}:",
            args.keys.first().map(String::as_str).unwrap_or_default(),
            moment(info.time)
        ),
        RollbackKind::Environment => format!(
            "Roll back {target_name} to {}{}:",
            if side == RelatedSide::Before {
                "before "
            } else {
                ""
            },
            moment(info.time)
        ),
    };
    #[derive(Serialize)]
    struct RolledBack<'a> {
        success: bool,
        rolled_back: &'a [String],
        rollback: RollbackJson<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        history: Option<serde_json::Value>,
    }
    let choices = choices_for_keys(&plan, args.keys);
    let effect = effect(&plan, &choices);
    if effect == Effect::AlreadyMatches {
        if json_output {
            print_json(&RolledBack {
                success: true,
                rolled_back: &[],
                rollback: rollback_json(&plan, &choices),
                history: None,
            })?;
        } else {
            output::info(&match plan.kind {
                RollbackKind::Undo => format!(
                    "nothing to undo: the keys \"{}\" changed already have the values they had before it",
                    describe(&info)
                ),
                RollbackKind::Key => format!(
                    "nothing to roll back: {} in {target_name} already has the value it had before {}",
                    args.keys.first().map(String::as_str).unwrap_or_default(),
                    moment(info.time)
                ),
                RollbackKind::Environment => format!(
                    "nothing to roll back: {target_name} already has the values it had {} {}",
                    if side == RelatedSide::Before {
                        "before"
                    } else {
                        "at"
                    },
                    moment(info.time)
                ),
            });
        }
        return Ok(());
    }
    if !json_output {
        print_rollback(&plan, &choices, &title);
    }
    if effect == Effect::Unknown {
        return Err(fail(&HistoryError::TargetUnknown));
    }
    let changing = changing_rows(&plan, &choices);
    match confirm("Roll back these values?", args.yes, json_output)? {
        None => {
            return Err(confirmation_required(
                json_output,
                &rollback_json(&plan, &choices),
                "lpm env rollback",
                match plan.kind {
                    RollbackKind::Undo => format!("undo \"{}\"", describe(&info)),
                    RollbackKind::Key | RollbackKind::Environment => {
                        format!("roll back {target_name}")
                    }
                },
                host,
            ));
        }
        Some(false) => {
            return Err(LpmError::ConfirmationDeclined(
                "Rollback cancelled; nothing changed.".into(),
            ));
        }
        Some(true) => {}
    }
    let written = lpm_vault::history::commit_rollback(project_dir, &plan, &choices)
        .map_err(|error| fail(&error))?;
    if json_output {
        print_json(&RolledBack {
            success: true,
            rolled_back: &written,
            rollback: rollback_json(&plan, &choices),
            history: report_write(),
        })?;
    } else {
        report_write();
        output::success(&format!(
            "rolled back {} ({} {}); nothing was pushed",
            written.join(", "),
            changing,
            if changing == 1 { "key" } else { "keys" }
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_vault::history::{Binding, DetailInfo, Flags, Point};

    /// What only a Mac has, which text for Linux and Windows never names.
    const MAC_ONLY: [&str; 5] = ["Mac", "Time Machine", "APFS", "LPM Vault", "Keychain"];

    #[test]
    fn history_text_names_only_what_the_computer_has() {
        let pulled = lpm_vault::history::Pulled {
            remote: None,
            version: Some(3),
            time: 0,
        };
        let computer = [
            removal_warning(Device::Computer),
            off_warning(Device::Computer),
            pulled_notice(Device::Computer, "API_KEY", &pulled),
        ];
        for text in &computer {
            for word in MAC_ONLY {
                assert!(!text.contains(word), "{word:?} in {text:?}");
            }
            assert!(text.contains("this computer"), "{text:?}");
        }
        assert!(removal_warning(Device::Mac).contains("Time Machine, APFS snapshots"));
        assert!(off_warning(Device::Mac).contains("LPM Vault and the LPM CLI"));
        assert!(pulled_notice(Device::Mac, "API_KEY", &pulled).contains("your other Macs"));
    }

    #[test]
    fn a_review_with_no_terminal_and_no_yes_asks_for_yes_as_other_commands_do() {
        let error = confirmation_required(
            false,
            &(),
            "lpm env rollback",
            "roll back default".to_owned(),
            &crate::TestEnvHost,
        );
        assert!(
            matches!(
                error,
                LpmError::ConfirmationRequired {
                    command: "lpm env rollback",
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "`lpm env rollback` needs `--yes` to roll back default without asking"
        );
    }

    #[test]
    fn one_kept_change_is_counted_as_one_change() {
        assert_eq!(kept_summary(1, 0, None), "1 change kept");
        assert_eq!(kept_summary(2, 0, None), "2 changes kept");
        assert_eq!(kept_summary(3, 1, None), "3 changes readable");
    }

    #[test]
    fn history_text_is_written_for_the_computer_the_cli_runs_on() {
        let expected = if cfg!(target_os = "macos") {
            Device::Mac
        } else {
            Device::Computer
        };
        assert_eq!(Device::CURRENT, expected);
    }

    fn row(key: &str, current: Option<&str>, target: TargetValue, linked: &[&str]) -> Row {
        Row {
            key: key.to_owned(),
            current: current.map(|value| lpm_vault::history::Zeroizing::new(value.to_owned())),
            target,
            gaps: Vec::new(),
            pulled: None,
            changed_again: None,
            linked: linked.iter().map(|key| (*key).to_owned()).collect(),
        }
    }

    fn known(value: &str) -> TargetValue {
        TargetValue::Known(lpm_vault::history::Zeroizing::new(value.to_owned()))
    }

    fn plan(environments: Vec<EnvironmentPlan>) -> RollbackPlan {
        RollbackPlan {
            kind: RollbackKind::Environment,
            point: Point {
                entry: [1; 16],
                side: RelatedSide::After,
            },
            point_time: 0,
            generation: 1,
            key_id: [9; 16],
            environments,
        }
    }

    fn environment(current: &str, target: &str, rows: Vec<Row>) -> EnvironmentPlan {
        EnvironmentPlan {
            current: Some(current.to_owned()),
            target: Some(target.to_owned()),
            rows,
            binding: Binding::Environment(None),
            unnamed_keys: None,
        }
    }

    #[test]
    fn naming_a_renamed_key_keeps_both_of_its_rows() {
        let plan = plan(vec![environment(
            "e",
            "e",
            vec![
                row("NEW", Some("1"), TargetValue::Absent, &["OLD"]),
                row("OLD", None, known("1"), &["NEW"]),
                row("OTHER", Some("p"), known("o"), &[]),
            ],
        )]);
        let choices = choices_for_keys(&plan, &["NEW".to_owned()]);
        assert_eq!(choices.skipped, HashSet::from([(0, 2)]));
        assert_eq!(
            changing_rows(&plan, &choices),
            2,
            "the rename applies whole"
        );
    }

    #[test]
    fn a_rollback_review_gives_the_reason_a_key_stays_as_a_code() {
        let reasons = [
            (UnknownReason::NotRecorded, "not_recorded"),
            (UnknownReason::TooLarge, "too_large"),
            (UnknownReason::Removed, "removed"),
            (UnknownReason::Unreadable, "unreadable"),
        ];
        let plan = plan(vec![environment(
            "default",
            "default",
            reasons
                .iter()
                .enumerate()
                .map(|(index, (reason, _))| {
                    row(
                        &format!("KEY_{index}"),
                        Some("1"),
                        TargetValue::Unknown(*reason),
                        &[],
                    )
                })
                .collect(),
        )]);
        let review = serde_json::to_value(rollback_json(&plan, &Choices::default())).unwrap();
        let rows = review["environments"][0]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), reasons.len());
        for (row, (_, code)) in rows.iter().zip(reasons) {
            assert_eq!(row["change"], "unknown", "{row}");
            assert_eq!(row["reason"], code, "{row}");
            assert_eq!(row["applied"], false, "{row}");
        }
    }

    #[test]
    fn a_rollback_to_values_an_environment_already_has_is_not_unknown() {
        let matching = plan(vec![environment("default", "default", Vec::new())]);
        assert_eq!(
            effect(&matching, &Choices::default()),
            Effect::AlreadyMatches
        );
        let unknown = plan(vec![environment(
            "default",
            "default",
            vec![row(
                "A",
                Some("1"),
                TargetValue::Unknown(UnknownReason::NotRecorded),
                &[],
            )],
        )]);
        assert_eq!(effect(&unknown, &Choices::default()), Effect::Unknown);
        let changing = plan(vec![environment(
            "default",
            "default",
            vec![
                row("A", Some("2"), known("1"), &[]),
                row("B", None, known("b"), &[]),
            ],
        )]);
        assert_eq!(effect(&changing, &Choices::default()), Effect::Changes);
        assert_eq!(
            effect(&changing, &choices_for_keys(&changing, &["C".to_owned()])),
            Effect::AlreadyMatches,
            "a key the plan doesn't list already has its value"
        );
    }

    #[test]
    fn the_review_counts_keys_in_words_that_agree() {
        assert_eq!(changing_summary(1, 1), "1 of 1 key changes.");
        assert_eq!(changing_summary(1, 3), "1 of 3 keys changes.");
        assert_eq!(changing_summary(2, 3), "2 of 3 keys change.");
        assert_eq!(changing_summary(0, 2), "0 of 2 keys change.");
    }

    #[test]
    fn a_rollback_that_only_renames_an_environment_changes_something() {
        let plan = plan(vec![environment("staging", "stage", Vec::new())]);
        assert_eq!(changing_rows(&plan, &Choices::default()), 0);
        assert!(changes_an_environment(&plan, &Choices::default()));
    }

    fn entry(environments: Vec<EnvironmentInfo>) -> EntryInfo {
        EntryInfo {
            seq: 1,
            id: [2; 16],
            time: 0,
            actor: lpm_vault::history::Actor::App,
            action: Action::RenameEnvironment,
            flags: Flags::default(),
            since: None,
            detail: DetailInfo::default(),
            environments,
        }
    }

    #[test]
    fn a_description_shows_a_file_name_s_control_characters_without_running_them() {
        let mut imported = entry(Vec::new());
        imported.action = Action::Import;
        imported.detail.file_name = Some(".env.\u{1b}[2J\u{1b}[HFORGED".to_owned());
        let text = describe(&imported);
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(
            text.contains("FORGED"),
            "the rest of the name stays: {text:?}"
        );

        let mut pulled = entry(Vec::new());
        pulled.action = Action::Pull;
        pulled.detail.remote = Some(RemoteInfo::Org("acme\u{7}\u{1b}]0;x".to_owned()));
        let text = describe(&pulled);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{7}'),
            "{text:?}"
        );
    }

    #[test]
    fn json_that_can_t_be_written_fails_the_command() {
        struct Failing {
            at_flush: bool,
        }
        impl std::io::Write for Failing {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.at_flush {
                    Ok(bytes.len())
                } else {
                    Err(std::io::Error::other("the disk is full"))
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if self.at_flush {
                    Err(std::io::Error::other("the disk is full"))
                } else {
                    Ok(())
                }
            }
        }
        let value = serde_json::json!({ "success": true });
        for at_flush in [false, true] {
            assert!(
                matches!(
                    write_json_line(&mut Failing { at_flush }, &value),
                    Err(LpmError::Io(_))
                ),
                "a failure {}",
                if at_flush {
                    "at the final flush"
                } else {
                    "while writing"
                }
            );
        }
        let mut out = Vec::new();
        write_json_line(&mut out, &value).expect("written");
        assert_eq!(out, b"{\"success\":true}\n");
    }

    #[test]
    fn a_rollback_names_the_entry_s_environment_as_it_was_at_the_point() {
        let renamed = entry(vec![EnvironmentInfo {
            name: "staging".to_owned(),
            kind: EnvironmentKindInfo::RenamedFrom("stage".to_owned()),
            keys: KeysInfo::Changes(Vec::new()),
        }]);
        assert_eq!(
            rollback_environment(&renamed, None, RelatedSide::Before),
            Ok(EnvironmentName::AtPoint("stage".to_owned()))
        );
        assert_eq!(
            rollback_environment(&renamed, None, RelatedSide::After),
            Ok(EnvironmentName::AtPoint("staging".to_owned()))
        );
        assert_eq!(
            rollback_environment(&renamed, Some("prod"), RelatedSide::After),
            Ok(EnvironmentName::Now("prod".to_owned())),
            "--env names an environment as it is now"
        );
        let two = entry(vec![
            EnvironmentInfo {
                name: "a".to_owned(),
                kind: EnvironmentKindInfo::Unchanged,
                keys: KeysInfo::Changes(Vec::new()),
            },
            EnvironmentInfo {
                name: "b".to_owned(),
                kind: EnvironmentKindInfo::Unchanged,
                keys: KeysInfo::Changes(Vec::new()),
            },
        ]);
        assert_eq!(
            rollback_environment(&two, None, RelatedSide::After),
            Err(HistoryError::EnvironmentRequired)
        );
        assert_eq!(
            forget_environment(&renamed, Some("stage"), None),
            Ok("staging".to_owned()),
            "an entry's environment under the name it had before the entry"
        );
        assert_eq!(
            forget_environment(&two, None, None),
            Err(HistoryError::EnvironmentRequired)
        );
    }

    #[test]
    fn an_environment_a_key_filter_keeps_from_emptying_isn_t_deleted() {
        let mut leaving = environment(
            "preview",
            "preview",
            vec![
                row("A", Some("1"), TargetValue::Absent, &[]),
                row("B", Some("2"), TargetValue::Absent, &[]),
            ],
        );
        leaving.target = None;
        let plan = plan(vec![leaving]);
        assert!(changes_an_environment(&plan, &Choices::default()));
        let choices = choices_for_keys(&plan, &["A".to_owned()]);
        assert!(
            !changes_an_environment(&plan, &choices),
            "B stays, so the environment does"
        );
    }

    #[test]
    fn forget_only_env_with_all_keys_keeps_to_the_chosen_environment() {
        let place = |environment: &str, key: &str, group, renamed_environments: &[&str]| {
            lpm_vault::history::Place {
                environment: environment.to_owned(),
                key: key.to_owned(),
                renamed_from: Vec::new(),
                renamed_environments: renamed_environments
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
                group,
                occurrences: Vec::new(),
                current: false,
                digests: Vec::new(),
            }
        };
        let review = RemovalReview {
            value: [1; 16],
            generation: 1,
            key_id: [2; 16],
            places: vec![
                place("production", "A", PlaceGroup::ThisKey, &[]),
                place("production", "C", PlaceGroup::OtherKey, &[]),
                place("staging", "B", PlaceGroup::OtherKey, &[]),
                place("live", "D", PlaceGroup::OtherKey, &["production"]),
            ],
        };
        let args = ForgetArgs {
            entry: "abcdef12",
            key: "A",
            environment: Some("production"),
            before: false,
            only_env: true,
            all_keys: true,
            yes: true,
        };
        assert_eq!(
            forget_selection(&review, "production", &args),
            BTreeSet::from([0, 1, 3]),
            "staging's B holds the value too, but --only-env keeps to production"
        );
        let everywhere = ForgetArgs {
            only_env: false,
            ..args
        };
        assert_eq!(
            forget_selection(&review, "production", &everywhere),
            BTreeSet::from([0, 1, 2, 3])
        );
    }

    #[test]
    fn forget_resolves_an_alias_to_the_environment_it_names_before_a_namesake() {
        // One entry changed both an environment named dev and development,
        // which dev is now an alias for.
        let both = entry(vec![
            EnvironmentInfo {
                name: "dev".to_owned(),
                kind: EnvironmentKindInfo::Unchanged,
                keys: KeysInfo::Changes(Vec::new()),
            },
            EnvironmentInfo {
                name: "development".to_owned(),
                kind: EnvironmentKindInfo::Unchanged,
                keys: KeysInfo::Changes(Vec::new()),
            },
        ]);
        assert_eq!(
            forget_environment(&both, Some("dev"), Some("development")),
            Ok("development".to_owned()),
            "--env dev selects development, as env get --env dev does"
        );
        assert_eq!(
            forget_environment(&both, Some("dev"), None),
            Ok("dev".to_owned()),
            "without an alias, dev is dev"
        );
    }

    #[test]
    fn forget_names_the_entry_s_environment_by_its_alias() {
        let entry = entry(vec![EnvironmentInfo {
            name: "development".to_owned(),
            kind: EnvironmentKindInfo::Unchanged,
            keys: KeysInfo::Changes(Vec::new()),
        }]);
        assert_eq!(
            forget_environment(&entry, Some("dev"), Some("development")),
            Ok("development".to_owned())
        );
    }
}
