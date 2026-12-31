//! Tools that act on a project on this machine by running the LPM CLI:
//! `lpm_install`, `lpm_add`, and `lpm_audit`.

use lpm_common::PackageName;
use lpm_common::process_output::CaptureSession;
use lpm_registry::RegistryClient;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject, Tool};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// How long `lpm install` and `lpm add` may run.
const CHANGE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long `lpm audit` may run.
const AUDIT_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// How long a stopped command has to stop what it started before it is
/// killed. `lpm install` stops a lifecycle script's process group of its own,
/// which a kill of the command's group doesn't reach.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// The most output kept from each of a command's stdout and stderr.
const OUTPUT_LIMIT: usize = 8 * 1024 * 1024;

/// The most of a failed command's stderr quoted back to the agent.
const STDERR_TAIL_CHARS: usize = 4_000;

/// Commands running at once. Each is a whole CLI run, and an agent can ask
/// for many in one turn.
const CONCURRENT_COMMANDS: usize = 4;

/// The longest version, path, alias, target, or configuration value taken.
const MAX_ARGUMENT_CHARS: usize = 1_024;

/// The most configuration entries `lpm_add` takes.
const MAX_CONFIG_ENTRIES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LocalTool {
    Install,
    Add,
    Audit,
}

impl LocalTool {
    const ALL: [Self; 3] = [Self::Install, Self::Add, Self::Audit];

    pub(super) fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|tool| tool.name() == name)
    }

    fn name(self) -> &'static str {
        match self {
            Self::Install => "lpm_install",
            Self::Add => "lpm_add",
            Self::Audit => "lpm_audit",
        }
    }

    fn command(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Add => "add",
            Self::Audit => "audit",
        }
    }

    fn timeout(self) -> Duration {
        match self {
            Self::Install | Self::Add => CHANGE_TIMEOUT,
            Self::Audit => AUDIT_TIMEOUT,
        }
    }
}

const PROJECT_PATH: &str =
    "Absolute path of the project's directory, which holds its package.json or Package.swift.";
const PACKAGE_NAME: &str = "Package name, as owner.package-name or @lpm.dev/owner.package-name.";

/// The local tools' definitions, in the order they are listed.
pub(super) fn definitions() -> &'static [Tool] {
    static DEFINITIONS: LazyLock<Vec<Tool>> = LazyLock::new(|| {
        let definitions = serde_json::json!([
            {
                "name": "lpm_install",
                "title": "Install an LPM.dev package",
                "description": "Install an LPM.dev package into a project as a dependency, with `lpm install`. A JavaScript package goes into node_modules and package.json, and a Swift package into Package.swift. Use it for libraries, utilities, and SDKs. Returns the command's JSON result.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "projectPath": { "type": "string", "description": PROJECT_PATH },
                        "name": { "type": "string", "description": PACKAGE_NAME },
                        "version": { "type": "string", "description": "Version or range to install. Defaults to the latest version." }
                    },
                    "required": ["projectPath", "name"],
                    "additionalProperties": false
                },
                "annotations": {
                    "title": "Install an LPM.dev package",
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            },
            {
                "name": "lpm_add",
                "title": "Add an LPM.dev package's source",
                "description": "Copy an LPM.dev package's source files into a project to customize them, with `lpm add`. Use it for UI components, blocks, and templates. Returns the command's JSON result.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "projectPath": { "type": "string", "description": PROJECT_PATH },
                        "name": { "type": "string", "description": PACKAGE_NAME },
                        "version": { "type": "string", "description": "Version or range to add. Defaults to the latest version." },
                        "path": { "type": "string", "description": "Directory for the files, relative to the project, such as src/components/ui." },
                        "alias": { "type": "string", "description": "Import alias prefix for the copied files' imports, such as @/components/ui." },
                        "target": { "type": "string", "description": "For a Swift package, the target that receives the files." },
                        "force": { "type": "boolean", "description": "Overwrite files that already exist." },
                        "installDeps": { "type": "boolean", "description": "Install the package's dependencies too. Defaults to true." },
                        "config": {
                            "type": "object",
                            "additionalProperties": { "type": "string" },
                            "description": "Choices the package's configuration offers, as key-value pairs, such as { \"styling\": \"panda\" }."
                        }
                    },
                    "required": ["projectPath", "name"],
                    "additionalProperties": false
                },
                "annotations": {
                    "title": "Add an LPM.dev package's source",
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "idempotentHint": false,
                    "openWorldHint": true
                }
            },
            {
                "name": "lpm_audit",
                "title": "Audit a project's dependencies",
                "description": "Check a project's installed dependencies with `lpm audit`: known vulnerabilities, behavior such as eval or shell use, AI security findings, quality, and lifecycle scripts. Findings don't make the call fail. Defaults to a compact summary (`detail: \"summary\"`); pass `detail: \"full\"` for the complete CLI JSON report.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "projectPath": { "type": "string", "description": PROJECT_PATH },
                        "detail": {
                            "type": "string",
                            "enum": ["summary", "full"],
                            "description": "Report detail level: \"summary\" (default) keeps all vulnerabilities, counts, coverage, and non-capability issues while collapsing capabilities by rule; \"full\" returns the full CLI JSON report."
                        },
                        "failOn": {
                            "type": "string",
                            "enum": ["vuln", "behavior", "all"],
                            "description": "Optional `--fail-on` policy passed to `lpm audit` (e.g., \"vuln\" skips source scanning and only checks vulnerabilities)."
                        },
                        "level": {
                            "type": "string",
                            "enum": ["info", "low", "moderate", "medium", "high", "critical"],
                            "description": "Optional minimum severity (`--level`) for reported findings."
                        },
                        "query": {
                            "type": "string",
                            "description": "Optional `lpm query` selector (`--query`) restricting which installed packages are audited."
                        }
                    },
                    "required": ["projectPath"],
                    "additionalProperties": false
                },
                "annotations": {
                    "title": "Audit a project's dependencies",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            }
        ]);
        serde_json::from_value(definitions).expect("local MCP tool definitions are valid")
    });
    &DEFINITIONS
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstallArguments {
    project_path: String,
    name: String,
    version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AddArguments {
    project_path: String,
    name: String,
    version: Option<String>,
    path: Option<String>,
    alias: Option<String>,
    target: Option<String>,
    force: Option<bool>,
    install_deps: Option<bool>,
    config: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum AuditDetail {
    #[default]
    Summary,
    Full,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum AuditFailOn {
    Vuln,
    Behavior,
    All,
}

impl AuditFailOn {
    fn as_flag_value(self) -> &'static str {
        match self {
            Self::Vuln => "vuln",
            Self::Behavior => "behavior",
            Self::All => "all",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum AuditLevelArg {
    Info,
    Low,
    Moderate,
    Medium,
    High,
    Critical,
}

impl AuditLevelArg {
    fn as_flag_value(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AuditArguments {
    project_path: String,
    #[serde(default)]
    detail: AuditDetail,
    fail_on: Option<AuditFailOn>,
    level: Option<AuditLevelArg>,
    query: Option<String>,
}

/// A local tool call, checked and ready to run once its project, as given,
/// is resolved.
#[derive(Debug, PartialEq, Eq)]
struct Invocation {
    project: PathBuf,
    args: Vec<String>,
    audit_detail: Option<AuditDetail>,
}

pub(super) struct LocalTools {
    executable: PathBuf,
    /// The registry options this server runs with, which each command it
    /// runs takes too, since a `--registry` flag isn't inherited.
    global_args: Vec<String>,
    /// The `--token` this server runs with. Each command gets it as
    /// `LPM_TOKEN`, which ranks above a stored login as the flag does, and
    /// stays out of the command line, where other users can read it.
    token: Option<SecretString>,
    permits: Arc<tokio::sync::Semaphore>,
    spawn: Spawn,
}

impl LocalTools {
    pub(super) fn new(
        executable: PathBuf,
        client: &RegistryClient,
        explicit_token: Option<String>,
    ) -> Self {
        let mut global_args = vec![format!("--registry={}", client.base_url())];
        if client.allow_insecure() {
            global_args.push("--insecure".to_owned());
        }
        Self {
            executable,
            global_args,
            token: explicit_token
                .filter(|token| !token.is_empty())
                .map(SecretString::from),
            permits: Arc::new(tokio::sync::Semaphore::new(CONCURRENT_COMMANDS)),
            spawn: std::process::Command::spawn,
        }
    }

    /// Run `tool`. A call the tool can't run, such as one with a missing
    /// project, is a tool result that says why, so the agent can correct it.
    pub(super) async fn call(
        &self,
        tool: LocalTool,
        arguments: Option<JsonObject>,
        cancel: CancellationToken,
    ) -> CallToolResult {
        let mut invocation = match invocation(tool, arguments.unwrap_or_default()) {
            Ok(invocation) => invocation,
            Err(reason) => return tool_error(reason),
        };
        invocation
            .args
            .splice(0..0, self.global_args.iter().cloned());
        let command = format!("lpm {}", tool.command());
        // Resolving the project can stall on an unresponsive network mount,
        // so it runs on a blocking thread, and before the call takes a command
        // slot, so a stalled path never holds one.
        let requested = std::mem::take(&mut invocation.project);
        let resolving = tokio::task::spawn_blocking(move || project_directory(&requested));
        invocation.project = tokio::select! {
            biased;
            () = cancel.cancelled() => return tool_error(format!("`{command}` was cancelled.")),
            resolved = resolving => match resolved {
                Ok(Ok(project)) => project,
                Ok(Err(reason)) => return tool_error(reason),
                Err(error) => return tool_error(format!("`{command}` couldn't run: {error}")),
            },
        };
        let permit = tokio::select! {
            biased;
            () = cancel.cancelled() => return tool_error(format!("`{command}` was cancelled.")),
            permit = self.permits.acquire() => permit,
        };
        let Ok(_permit) = permit else {
            return tool_error(format!("`{}` is unavailable", tool.name()));
        };
        let project_for_mask = invocation.project.clone();
        let audit_detail = invocation.audit_detail;
        let token = self.token.as_ref().map(ExposeSecret::expose_secret);
        match run(
            &self.executable,
            invocation,
            token,
            tool.timeout(),
            cancel,
            self.spawn,
        )
        .await
        {
            Ok(Ran::Finished(output)) => {
                let masking_state = tokio::task::spawn_blocking(move || {
                    lpm_runner::script::load_project_mask_patterns(
                        &project_for_mask,
                        None,
                        None,
                        true,
                    )
                })
                .await
                .unwrap_or_else(|error| {
                    lpm_runner::script::ProjectMaskingState::FailClosed {
                        kind: lpm_runner::script::ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                        reason: error.to_string(),
                    }
                });
                result_of_with_masking_state_and_detail(
                    tool,
                    &command,
                    &output,
                    &masking_state,
                    audit_detail,
                )
            }
            Ok(Ran::TimedOut) => tool_error(format!(
                "`{command}` didn't finish within {} minutes and was stopped.",
                tool.timeout().as_secs() / 60
            )),
            Ok(Ran::Cancelled) => tool_error(format!("`{command}` was cancelled.")),
            Err(error) => tool_error(format!("`{command}` couldn't run: {error}")),
        }
    }
}

fn tool_error(text: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(text.into())])
}

fn invocation(tool: LocalTool, arguments: JsonObject) -> Result<Invocation, String> {
    let arguments = serde_json::Value::Object(arguments);
    let invalid =
        |error: serde_json::Error| format!("Invalid arguments for `{}`: {error}", tool.name());
    match tool {
        LocalTool::Install => {
            let arguments: InstallArguments = serde_json::from_value(arguments).map_err(invalid)?;
            Ok(Invocation {
                project: PathBuf::from(arguments.project_path),
                args: vec![
                    "install".to_owned(),
                    package_spec(&arguments.name, arguments.version.as_deref(), None)?,
                    "--json".to_owned(),
                ],
                audit_detail: None,
            })
        }
        LocalTool::Add => {
            let arguments: AddArguments = serde_json::from_value(arguments).map_err(invalid)?;
            let mut args = vec![
                "add".to_owned(),
                package_spec(
                    &arguments.name,
                    arguments.version.as_deref(),
                    arguments.config.as_ref(),
                )?,
                "--yes".to_owned(),
                "--json".to_owned(),
            ];
            if let Some(path) = &arguments.path {
                args.push(format!("--path={}", project_relative_path(path)?));
            }
            if let Some(alias) = &arguments.alias {
                args.push(format!("--alias={}", plain_value("alias", alias)?));
            }
            if let Some(target) = &arguments.target {
                args.push(format!("--target={}", plain_value("target", target)?));
            }
            if arguments.force == Some(true) {
                args.push("--force".to_owned());
            }
            if arguments.install_deps == Some(false) {
                args.push("--no-install-deps".to_owned());
            }
            Ok(Invocation {
                project: PathBuf::from(arguments.project_path),
                args,
                audit_detail: None,
            })
        }
        LocalTool::Audit => {
            let arguments: AuditArguments = serde_json::from_value(arguments).map_err(invalid)?;
            let mut args = vec!["audit".to_owned(), "--json".to_owned()];
            if let Some(fail_on) = arguments.fail_on {
                args.push(format!("--fail-on={}", fail_on.as_flag_value()));
            }
            if let Some(level) = arguments.level {
                args.push(format!("--level={}", level.as_flag_value()));
            }
            if let Some(query) = &arguments.query {
                let query = query.trim();
                if query.is_empty()
                    || query.chars().count() > MAX_ARGUMENT_CHARS
                    || query.chars().any(|c| c.is_control())
                {
                    return Err(
                        "query must be a non-empty selector without control characters.".to_owned(),
                    );
                }
                args.push(format!("--query={query}"));
            }
            Ok(Invocation {
                project: PathBuf::from(arguments.project_path),
                args,
                audit_detail: Some(arguments.detail),
            })
        }
    }
}

/// The project directory a call names, resolved through any links. An
/// agent's own working directory may not be the user's project, so the path
/// is required and must be absolute.
fn project_directory(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!(
            "projectPath must be an absolute path to the project's directory, not {}.",
            path.display()
        ));
    }
    let directory = path
        .canonicalize()
        .map_err(|error| format!("projectPath {} can't be used: {error}.", path.display()))?;
    if !directory.is_dir() {
        return Err(format!(
            "projectPath {} is not a directory.",
            directory.display()
        ));
    }
    Ok(directory)
}

/// `@lpm.dev/owner.name[@version][?config]`, from a name given with or
/// without its `@lpm.dev/` scope.
fn package_spec(
    name: &str,
    version: Option<&str>,
    config: Option<&BTreeMap<String, String>>,
) -> Result<String, String> {
    let scoped = if name.starts_with("@lpm.dev/") {
        name.to_owned()
    } else if name.starts_with('@') {
        return Err(format!(
            "{name} isn't an LPM.dev package. These tools take LPM.dev packages, named owner.package-name or @lpm.dev/owner.package-name."
        ));
    } else {
        format!("@lpm.dev/{name}")
    };
    let mut spec = PackageName::parse(&scoped)
        .map_err(|error| format!("{name} isn't a valid LPM.dev package name: {error}"))?
        .scoped();
    if let Some(version) = version {
        let version = version.trim();
        if version.is_empty()
            || version.chars().count() > MAX_ARGUMENT_CHARS
            || version.chars().any(|character| {
                !(' '..='~').contains(&character) || matches!(character, '?' | '#')
            })
        {
            return Err(format!(
                "version must be a version, range, or tag in printable ASCII, not {version:?}."
            ));
        }
        spec.push('@');
        spec.push_str(version);
    }
    if let Some(config) = config.filter(|config| !config.is_empty()) {
        if config.len() > MAX_CONFIG_ENTRIES {
            return Err(format!(
                "config takes at most {MAX_CONFIG_ENTRIES} entries."
            ));
        }
        for (index, (key, value)) in config.iter().enumerate() {
            if key.is_empty() {
                return Err("config keys can't be empty.".to_owned());
            }
            if key.chars().count() > MAX_ARGUMENT_CHARS
                || value.chars().count() > MAX_ARGUMENT_CHARS
            {
                return Err(format!(
                    "config keys and values are at most {MAX_ARGUMENT_CHARS} characters."
                ));
            }
            spec.push(if index == 0 { '?' } else { '&' });
            spec.push_str(&urlencoding::encode(key));
            spec.push('=');
            spec.push_str(&urlencoding::encode(value));
        }
    }
    Ok(spec)
}

/// A directory inside the project, given relative to it.
fn project_relative_path(path: &str) -> Result<&str, String> {
    let relative = Path::new(path);
    if path.is_empty()
        || path.chars().count() > MAX_ARGUMENT_CHARS
        || path.chars().any(char::is_control)
        || relative.is_absolute()
        || relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
    {
        return Err(format!(
            "path must be a directory inside the project, relative to it, such as src/components/ui, not {path:?}."
        ));
    }
    Ok(path)
}

fn plain_value<'a>(field: &str, value: &'a str) -> Result<&'a str, String> {
    if value.is_empty()
        || value.chars().count() > MAX_ARGUMENT_CHARS
        || value.chars().any(char::is_control)
    {
        return Err(format!(
            "{field} must be text of at most {MAX_ARGUMENT_CHARS} characters, without control characters."
        ));
    }
    Ok(value)
}

/// Starts a command's process. Tests count starts through it.
type Spawn = fn(&mut std::process::Command) -> std::io::Result<std::process::Child>;

enum Ran {
    Finished(std::process::Output),
    TimedOut,
    Cancelled,
}

/// Run the CLI for `invocation` in its project, stopping the command and
/// every process it started when `timeout` passes or `cancel` fires.
async fn run(
    executable: &Path,
    invocation: Invocation,
    token: Option<&str>,
    timeout: Duration,
    cancel: CancellationToken,
    spawn: Spawn,
) -> std::io::Result<Ran> {
    if cancel.is_cancelled() {
        return Ok(Ran::Cancelled);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let stop_on_drop = StopOnDrop(Arc::clone(&stop));
    let mut command = std::process::Command::new(executable);
    command
        .args(&invocation.args)
        .current_dir(&invocation.project)
        .env("NO_COLOR", "1");
    if let Some(token) = token {
        command.env("LPM_TOKEN", token);
    }
    let deadline = Instant::now() + timeout;
    let watcher = {
        let stop = Arc::clone(&stop);
        tokio::spawn(async move {
            cancel.cancelled().await;
            stop.store(true, Ordering::Release);
        })
    };
    let worker_stop = Arc::clone(&stop);
    let outcome = lpm_common::own_thread::run_on_own_thread(
        "lpm-mcp-tool",
        Some(lpm_common::own_thread::RUNTIME_THREAD_STACK_BYTES),
        move || {
            let mut timed_out = false;
            let mut session = CaptureSession::default();
            let output = session.capture_output_with_spawn_and_grace(
                &mut command,
                OUTPUT_LIMIT,
                |_| {
                    if worker_stop.load(Ordering::Acquire) {
                        return Some(STOP_SIGNAL);
                    }
                    if Instant::now() >= deadline {
                        timed_out = true;
                        return Some(STOP_SIGNAL);
                    }
                    None
                },
                spawn,
                STOP_GRACE,
            );
            (output, timed_out)
        },
    )
    .await;
    watcher.abort();
    // Read before the guard drops, since dropping it stops a command too.
    let cancelled = stop.load(Ordering::Acquire);
    drop(stop_on_drop);
    let (output, timed_out) = outcome.map_err(std::io::Error::other)?;
    let output = output?;
    Ok(if timed_out {
        Ran::TimedOut
    } else if cancelled {
        Ran::Cancelled
    } else {
        Ran::Finished(output)
    })
}

#[cfg(unix)]
const STOP_SIGNAL: i32 = libc::SIGTERM;
#[cfg(not(unix))]
const STOP_SIGNAL: i32 = 15;

/// Stops the command when the call is dropped, as when a client cancels it
/// or disconnects, so no command outlives the request that started it.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Streaming zero-DOM check that `input` is a valid top-level JSON object and
/// whether its `"success"` field (if present as a boolean) is `false`.
struct ReportObjectStatus {
    reported_failure: bool,
}

enum SuccessField {
    Bool(bool),
    Other,
}

impl<'de> Deserialize<'de> for SuccessField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = SuccessField;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("any JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(SuccessField::Bool(v))
            }

            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(SuccessField::Other)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(SuccessField::Other)
            }

            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(SuccessField::Other)
            }

            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(SuccessField::Other)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(SuccessField::Other)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(SuccessField::Other)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                while seq
                    .next_element::<lpm_cli_ui::json_stream::StrictIgnoredJson>()?
                    .is_some()
                {}
                Ok(SuccessField::Other)
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<lpm_cli_ui::json_stream::StrictIgnoredJson, lpm_cli_ui::json_stream::StrictIgnoredJson>()?
                    .is_some()
                {}
                Ok(SuccessField::Other)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

impl<'de> Deserialize<'de> for ReportObjectStatus {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = ReportObjectStatus;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut reported_failure = false;
                while let Some(key) =
                    map.next_key::<lpm_cli_ui::json_stream::BorrowedJsonKey<'de>>()?
                {
                    if &*key == "success" {
                        let value: SuccessField = map.next_value()?;
                        reported_failure = matches!(value, SuccessField::Bool(false));
                    } else {
                        let _: lpm_cli_ui::json_stream::StrictIgnoredJson = map.next_value()?;
                    }
                }
                Ok(ReportObjectStatus { reported_failure })
            }
        }

        deserializer.deserialize_map(Visitor)
    }
}

fn tail_chars(text: &str, max_chars: usize) -> &str {
    if max_chars == 0 {
        return "";
    }
    match text.char_indices().rev().nth(max_chars - 1) {
        Some((byte_idx, _)) => &text[byte_idx..],
        None => text,
    }
}

#[cfg(all(test, unix))]
fn result_of_with_masking_state(
    tool: LocalTool,
    command: &str,
    output: &std::process::Output,
    masking_state: &lpm_runner::script::ProjectMaskingState,
) -> CallToolResult {
    result_of_with_masking_state_and_detail(tool, command, output, masking_state, None)
}

fn result_of_with_masking_state_and_detail(
    tool: LocalTool,
    command: &str,
    output: &std::process::Output,
    masking_state: &lpm_runner::script::ProjectMaskingState,
    audit_detail: Option<AuditDetail>,
) -> CallToolResult {
    match masking_state {
        lpm_runner::script::ProjectMaskingState::Unprotected => {
            result_of_with_detail(tool, command, output, None, audit_detail)
        }
        lpm_runner::script::ProjectMaskingState::Protected(patterns) => {
            result_of_with_detail(tool, command, output, patterns.as_ref(), audit_detail)
        }
        lpm_runner::script::ProjectMaskingState::FailClosed { kind, reason } => {
            tracing::warn!(
                "could not load secret-masking patterns for MCP tool `{command}` ({reason}); failing closed"
            );
            let status = output
                .status
                .code()
                .map_or_else(|| "a signal".to_owned(), |code| format!("status {code}"));
            let category = match kind {
                lpm_runner::script::ProjectMaskingFailClosedKind::InvalidConfig => {
                    "project lpm.json could not be parsed"
                }
                lpm_runner::script::ProjectMaskingFailClosedKind::PartialApprovalWindow => {
                    "the active LPM Vault approval window excludes one or more environment classes; approve all environment classes in LPM Vault to allow full-project secret masking"
                }
                lpm_runner::script::ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged => {
                    "project secret-protection vault state is unavailable or damaged"
                }
            };
            tool_error(format!(
                "`{command}` finished ({status}), but output was redacted because {category}."
            ))
        }
    }
}

/// The tool result for a command that ran to the end: its JSON output, which
/// is an error when the command reports failure. `lpm audit` exits 1 when it
/// finds problems, which is its report, not a failure.
#[cfg(all(test, unix))]
fn result_of(
    tool: LocalTool,
    command: &str,
    output: &std::process::Output,
    extra_patterns: Option<&Arc<lpm_common::secret_mask::PatternSet>>,
) -> CallToolResult {
    result_of_with_detail(tool, command, output, extra_patterns, None)
}

fn result_of_with_detail(
    tool: LocalTool,
    command: &str,
    output: &std::process::Output,
    extra_patterns: Option<&Arc<lpm_common::secret_mask::PatternSet>>,
    audit_detail: Option<AuditDetail>,
) -> CallToolResult {
    let parsed = (output.stdout.len() < OUTPUT_LIMIT)
        .then(|| {
            let trimmed = std::str::from_utf8(&output.stdout).ok()?.trim();
            let report = serde_json::from_str::<ReportObjectStatus>(trimmed).ok()?;
            Some((trimmed, report))
        })
        .flatten();
    let Some((trimmed, report)) = parsed else {
        let status = output
            .status
            .code()
            .map_or_else(|| "a signal".to_owned(), |code| format!("status {code}"));
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = lpm_common::secret_mask::mask_str_with_active(extra_patterns, stderr.trim());
        let stderr = lpm_common::sanitize_terminal_multiline(&stderr);
        let tail = tail_chars(&stderr, STDERR_TAIL_CHARS);
        return tool_error(if tail.is_empty() {
            format!("`{command}` exited with {status} without a JSON result.")
        } else {
            format!("`{command}` exited with {status} without a JSON result:\n{tail}")
        });
    };
    let reported_findings = tool == LocalTool::Audit && output.status.code() == Some(1);
    let failed = report.reported_failure || !(output.status.success() || reported_findings);
    let needs_json_mask = extra_patterns
        .is_some_and(|p| lpm_common::secret_mask::matches_any(p, trimmed.as_bytes()))
        || lpm_common::secret_mask::matches_any_active(trimmed.as_bytes());
    let summarize =
        tool == LocalTool::Audit && !failed && matches!(audit_detail, Some(AuditDetail::Summary));

    // Secret masking always runs before summary projection so no secret value
    // can survive into collapsed capability labels or issue entries.
    let text = if needs_json_mask {
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(mut value) => {
                lpm_common::secret_mask::mask_json_value_with(extra_patterns, &mut value);
                let final_value = if summarize {
                    summarize_audit_report(&value)
                } else {
                    value
                };
                serde_json::to_string(&final_value).unwrap_or_else(|_| {
                    lpm_common::secret_mask::mask_str_with_active(extra_patterns, trimmed)
                        .into_owned()
                })
            }
            Err(_) => {
                lpm_common::secret_mask::mask_str_with_active(extra_patterns, trimmed).into_owned()
            }
        }
    } else if summarize {
        match serde_json::from_str::<serde_json::Value>(trimmed) {
            Ok(value) => serde_json::to_string(&summarize_audit_report(&value))
                .unwrap_or_else(|_| trimmed.to_owned()),
            Err(_) => trimmed.to_owned(),
        }
    } else {
        trimmed.to_owned()
    };
    if failed {
        CallToolResult::error(vec![ContentBlock::text(text)])
    } else {
        CallToolResult::success(vec![ContentBlock::text(text)])
    }
}

const MAX_CAPABILITY_SAMPLE_PACKAGES: usize = 5;

/// Collapse a masked `lpm audit --json` report into a compact summary while
/// preserving all vulnerabilities, counts, coverage, policy fields, and
/// non-capability issues (without code-excerpt evidence).
fn summarize_audit_report(full: &serde_json::Value) -> serde_json::Value {
    let Some(obj) = full.as_object() else {
        return full.clone();
    };
    if !obj.contains_key("packages") && !obj.contains_key("vulnerabilities") {
        return full.clone();
    }
    let mut out = serde_json::Map::new();
    out.insert(
        "detail".to_owned(),
        serde_json::Value::String("summary".to_owned()),
    );

    for key in [
        "success",
        "behavioral_coverage",
        "manager",
        "degraded",
        "osv_degraded",
        "osv_degraded_reason",
        "scanned",
        "checked_lpm",
        "packages_with_issues",
        "total_issues",
        "total_capabilities",
        "osv_vulnerabilities",
        "ignored_osv_vulnerabilities",
        "counts",
        "vulnerabilities",
        "ignored_vulnerabilities",
        "expired_ignores",
        "unused_ignores",
        "incomplete_ignores",
        "ignores_disabled",
        "unused_ignores_checked",
        "ignore_policy_failures",
        "policy_failures",
    ] {
        if let Some(value) = obj.get(key) {
            out.insert(key.to_owned(), value.clone());
        }
    }

    let mut truncated = false;
    let mut issue_packages: Vec<serde_json::Value> = Vec::new();
    let mut cap_groups: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();

    if let Some(packages) = obj.get("packages").and_then(serde_json::Value::as_array) {
        for pkg in packages {
            let Some(pkg_obj) = pkg.as_object() else {
                continue;
            };
            let name = pkg_obj
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let version = pkg_obj
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let pkg_label = if version.is_empty() {
                name.to_owned()
            } else {
                format!("{name}@{version}")
            };

            if let Some(caps) = pkg_obj
                .get("capabilities")
                .and_then(serde_json::Value::as_array)
            {
                for cap in caps {
                    truncated = true;
                    let rule_id = cap
                        .get("rule_id")
                        .and_then(serde_json::Value::as_str)
                        .or_else(|| cap.get("name").and_then(serde_json::Value::as_str))
                        .unwrap_or("unknown");
                    let entry = cap_groups
                        .entry(rule_id.to_owned())
                        .or_insert_with(|| (0, Vec::new()));
                    entry.0 += 1;
                    if entry.1.len() < MAX_CAPABILITY_SAMPLE_PACKAGES
                        && !entry.1.contains(&pkg_label)
                    {
                        entry.1.push(pkg_label.clone());
                    }
                }
            }

            if let Some(issues) = pkg_obj.get("issues").and_then(serde_json::Value::as_array)
                && !issues.is_empty()
            {
                let mut stripped_issues = Vec::with_capacity(issues.len());
                for issue in issues {
                    if let Some(issue_obj) = issue.as_object() {
                        let mut clean_issue = serde_json::Map::new();
                        for (k, v) in issue_obj {
                            if k == "evidence" {
                                if v.as_array().is_some_and(|arr| !arr.is_empty()) {
                                    truncated = true;
                                }
                                continue;
                            }
                            clean_issue.insert(k.clone(), v.clone());
                        }
                        stripped_issues.push(serde_json::Value::Object(clean_issue));
                    }
                }
                let mut clean_pkg = serde_json::Map::new();
                for field in ["name", "version", "instance_id", "path", "quality_score"] {
                    if let Some(v) = pkg_obj.get(field) {
                        clean_pkg.insert(field.to_owned(), v.clone());
                    }
                }
                clean_pkg.insert(
                    "issues".to_owned(),
                    serde_json::Value::Array(stripped_issues),
                );
                issue_packages.push(serde_json::Value::Object(clean_pkg));
            }
        }
    }

    let mut capabilities: Vec<(String, usize, Vec<String>)> = cap_groups
        .into_iter()
        .map(|(rule_id, (count, pkgs))| (rule_id, count, pkgs))
        .collect();
    capabilities.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let capabilities_json: Vec<serde_json::Value> = capabilities
        .into_iter()
        .map(|(rule_id, count, packages)| {
            serde_json::json!({
                "rule_id": rule_id,
                "count": count,
                "packages": packages,
            })
        })
        .collect();

    out.insert(
        "packages".to_owned(),
        serde_json::Value::Array(issue_packages),
    );
    out.insert(
        "capabilities".to_owned(),
        serde_json::Value::Array(capabilities_json),
    );
    out.insert("truncated".to_owned(), serde_json::Value::Bool(truncated));
    serde_json::Value::Object(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[cfg(unix)]
    use std::sync::atomic::AtomicUsize;

    fn arguments(value: serde_json::Value) -> JsonObject {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn definitions_list_the_three_local_tools_with_their_required_project() {
        let names: Vec<_> = definitions()
            .iter()
            .map(|tool| tool.name.as_ref())
            .collect();
        assert_eq!(names, ["lpm_install", "lpm_add", "lpm_audit"]);
        for tool in definitions() {
            assert_eq!(LocalTool::named(&tool.name).unwrap().name(), tool.name);
            assert!(
                tool.input_schema["required"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("projectPath")),
                "{} must require projectPath",
                tool.name
            );
        }
        assert_eq!(LocalTool::named("lpm_search"), None);
    }

    #[test]
    fn install_runs_lpm_install_for_the_scoped_package_in_the_canonical_project() {
        let project = tempfile::tempdir().unwrap();

        let invocation = invocation(
            LocalTool::Install,
            arguments(json!({
                "projectPath": project.path().to_str().unwrap(),
                "name": "acme.forms",
                "version": "^2.1.0",
            })),
        )
        .unwrap();

        assert_eq!(
            project_directory(&invocation.project).unwrap(),
            project.path().canonicalize().unwrap()
        );
        assert_eq!(
            invocation.args,
            ["install", "@lpm.dev/acme.forms@^2.1.0", "--json"]
        );
    }

    #[test]
    fn add_passes_every_option_as_one_argument_each() {
        let project = tempfile::tempdir().unwrap();

        let invocation = invocation(
            LocalTool::Add,
            arguments(json!({
                "projectPath": project.path().to_str().unwrap(),
                "name": "@lpm.dev/acme.dialog",
                "path": "src/components/ui",
                "alias": "@/components/ui",
                "target": "App",
                "force": true,
                "installDeps": false,
                "config": { "styling": "panda css", "mode": "a&b=c" },
            })),
        )
        .unwrap();

        assert_eq!(
            invocation.args,
            [
                "add",
                "@lpm.dev/acme.dialog?mode=a%26b%3Dc&styling=panda%20css",
                "--yes",
                "--json",
                "--path=src/components/ui",
                "--alias=@/components/ui",
                "--target=App",
                "--force",
                "--no-install-deps",
            ]
        );
    }

    #[test]
    fn audit_needs_only_the_project() {
        let project = tempfile::tempdir().unwrap();

        let invocation = invocation(
            LocalTool::Audit,
            arguments(json!({ "projectPath": project.path().to_str().unwrap() })),
        )
        .unwrap();

        assert_eq!(invocation.args, ["audit", "--json"]);
    }

    #[test]
    fn calls_without_an_absolute_existing_project_directory_are_refused() {
        let project = tempfile::tempdir().unwrap();
        let file = project.path().join("package.json");
        std::fs::write(&file, "{}").unwrap();

        for (path, expected) in [
            (Path::new("relative/project"), "must be an absolute path"),
            (&project.path().join("missing"), "can't be used"),
            (file.as_path(), "is not a directory"),
        ] {
            let error = project_directory(path).unwrap_err();
            assert!(error.contains(expected), "{}: {error}", path.display());
        }
        let missing = invocation(LocalTool::Audit, JsonObject::new()).unwrap_err();
        assert!(missing.contains("projectPath"), "{missing}");
    }

    #[tokio::test]
    async fn a_missing_project_is_reported_at_once_while_every_command_slot_is_busy() {
        let project = tempfile::tempdir().unwrap();
        let tools = LocalTools::new(
            PathBuf::from("/nonexistent/lpm"),
            &RegistryClient::new(),
            None,
        );
        let _busy = Arc::clone(&tools.permits)
            .acquire_many_owned(CONCURRENT_COMMANDS as u32)
            .await
            .unwrap();
        let arguments = serde_json::json!({
            "projectPath": project.path().join("missing").to_str().unwrap(),
        });

        let result = tokio::time::timeout(
            Duration::from_secs(10),
            tools.call(
                LocalTool::Audit,
                arguments.as_object().cloned(),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("a missing project must not wait for a command slot");

        let text = serde_json::to_value(&result.content[0]).unwrap()["text"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(text.contains("can't be used"), "{text}");
    }

    #[test]
    fn packages_outside_lpm_dev_and_malformed_names_are_refused() {
        for name in ["@other/pkg", "react", "acme..forms", "@lpm.dev/../escape"] {
            assert!(
                package_spec(name, None, None).is_err(),
                "{name} must be refused"
            );
        }
    }

    #[test]
    fn versions_that_could_change_the_spec_are_refused() {
        for version in [
            "",
            "1.0.0?evil=1",
            "1.0.0#frag",
            "1.0.0\n2.0.0",
            "2.0.0\u{7}",
            "ünï",
        ] {
            assert!(
                package_spec("acme.forms", Some(version), None).is_err(),
                "{version:?} must be refused"
            );
        }
        assert_eq!(
            package_spec("acme.forms", Some(">=1.2 <2"), None).unwrap(),
            "@lpm.dev/acme.forms@>=1.2 <2"
        );
    }

    #[test]
    fn add_paths_must_stay_inside_the_project() {
        for path in ["../outside", "/etc", "src/../../outside", "", "a\nb"] {
            assert!(
                project_relative_path(path).is_err(),
                "{path:?} must be refused"
            );
        }
        assert_eq!(project_relative_path("./src/ui").unwrap(), "./src/ui");
    }

    #[test]
    fn unknown_arguments_are_refused_so_a_typo_is_not_ignored() {
        let project = tempfile::tempdir().unwrap();

        let error = invocation(
            LocalTool::Install,
            arguments(json!({
                "projectPath": project.path().to_str().unwrap(),
                "name": "acme.forms",
                "dev": true,
            })),
        )
        .unwrap_err();

        assert!(error.contains("unknown field `dev`"), "{error}");
    }

    #[cfg(unix)]
    fn output(code: i32, stdout: &str, stderr: &str) -> std::process::Output {
        use std::os::unix::process::ExitStatusExt;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[cfg(windows)]
    fn output(code: i32, stdout: &str, stderr: &str) -> std::process::Output {
        use std::os::windows::process::ExitStatusExt;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(code as u32),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn an_audit_with_findings_is_its_report_not_a_failure() {
        let report = r#"{"vulnerabilities":[{"id":"GHSA-1"}]}"#;

        let audit = result_of(LocalTool::Audit, "lpm audit", &output(1, report, ""), None);
        let install = result_of(
            LocalTool::Install,
            "lpm install",
            &output(1, report, ""),
            None,
        );
        let refused = result_of(
            LocalTool::Audit,
            "lpm audit",
            &output(1, r#"{"success":false,"error":"no lockfile"}"#, ""),
            None,
        );

        assert_eq!(audit.is_error, Some(false));
        assert_eq!(install.is_error, Some(true));
        assert_eq!(refused.is_error, Some(true));
    }

    #[cfg(unix)]
    #[test]
    fn an_audit_that_exits_otherwise_than_with_findings_is_a_failure() {
        use std::os::unix::process::ExitStatusExt;
        let report = r#"{"vulnerabilities":[]}"#;
        let killed = std::process::Output {
            status: std::process::ExitStatus::from_raw(libc::SIGKILL),
            stdout: report.as_bytes().to_vec(),
            stderr: Vec::new(),
        };

        for output in [output(2, report, ""), output(101, report, ""), killed] {
            let result = result_of(LocalTool::Audit, "lpm audit", &output, None);
            assert_eq!(result.is_error, Some(true), "{:?}", output.status);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_command_without_json_output_reports_its_status_and_stderr() {
        let result = result_of(
            LocalTool::Install,
            "lpm install",
            &output(2, "", "error: \u{1b}[31mbroken\u{1b}[0m\n"),
            None,
        );

        assert_eq!(result.is_error, Some(true));
        let text = serde_json::to_value(&result.content[0]).unwrap()["text"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(text.contains("exited with status 2"), "{text}");
        assert!(text.contains("broken"), "{text}");
        assert!(!text.contains('\u{1b}'), "{text}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_past_its_deadline_is_stopped_with_everything_it_started() {
        let project = tempfile::tempdir().unwrap();
        let marker = project.path().join("survivor");
        let script = project.path().join("slow.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\n(sleep 2; touch '{}') &\nsleep 30\n",
                marker.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

        let started = Instant::now();
        let ran = run(
            &script,
            Invocation {
                project: project.path().to_path_buf(),
                args: Vec::new(),
                audit_detail: None,
            },
            None,
            Duration::from_millis(300),
            CancellationToken::new(),
            std::process::Command::spawn,
        )
        .await
        .unwrap();

        assert!(matches!(ran, Ran::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            !marker.exists(),
            "a background process the command started must be stopped with it"
        );
    }

    /// An executable script in `dir` that runs `body`.
    #[cfg(unix)]
    fn script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("tool.sh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    static STARTS_WHILE_QUEUED: AtomicUsize = AtomicUsize::new(0);
    #[cfg(unix)]
    static STARTS_AFTER_CANCEL: AtomicUsize = AtomicUsize::new(0);

    #[cfg(unix)]
    fn spawn_counting_queued(
        command: &mut std::process::Command,
    ) -> std::io::Result<std::process::Child> {
        STARTS_WHILE_QUEUED.fetch_add(1, Ordering::SeqCst);
        command.spawn()
    }

    #[cfg(unix)]
    fn spawn_counting_cancelled(
        command: &mut std::process::Command,
    ) -> std::io::Result<std::process::Child> {
        STARTS_AFTER_CANCEL.fetch_add(1, Ordering::SeqCst);
        command.spawn()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_call_cancelled_while_it_waits_for_a_slot_never_starts_its_command() {
        let project = tempfile::tempdir().unwrap();
        let tool = script(project.path(), r#"echo '{"success":true}'"#);
        let mut tools = LocalTools::new(tool, &RegistryClient::new(), None);
        tools.spawn = spawn_counting_queued;
        let busy = Arc::clone(&tools.permits)
            .acquire_many_owned(CONCURRENT_COMMANDS as u32)
            .await
            .unwrap();
        let cancel = CancellationToken::new();
        let arguments = serde_json::json!({ "projectPath": project.path().to_str().unwrap() });

        let (result, ()) = tokio::join!(
            tools.call(
                LocalTool::Audit,
                arguments.as_object().cloned(),
                cancel.clone()
            ),
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                cancel.cancel();
                tokio::time::sleep(Duration::from_millis(100)).await;
                drop(busy);
            },
        );

        assert_eq!(result.is_error, Some(true));
        assert_eq!(
            STARTS_WHILE_QUEUED.load(Ordering::SeqCst),
            0,
            "a call cancelled while queued must not start its command"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_call_cancelled_before_its_command_starts_never_starts_it() {
        let project = tempfile::tempdir().unwrap();
        let tool = script(project.path(), "exit 0");
        let cancel = CancellationToken::new();
        cancel.cancel();

        let ran = run(
            &tool,
            Invocation {
                project: project.path().to_path_buf(),
                args: Vec::new(),
                audit_detail: None,
            },
            None,
            Duration::from_secs(60),
            cancel,
            spawn_counting_cancelled,
        )
        .await
        .unwrap();

        assert!(matches!(ran, Ran::Cancelled));
        assert_eq!(STARTS_AFTER_CANCEL.load(Ordering::SeqCst), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn commands_run_with_the_servers_explicit_token_as_lpm_token() {
        let project = tempfile::tempdir().unwrap();
        let tool = script(
            project.path(),
            r#"printf '{"success":true,"token":"%s","args":"%s"}' "$LPM_TOKEN" "$*""#,
        );
        let tools = LocalTools::new(tool, &RegistryClient::new(), Some("flag-token".to_owned()));
        let arguments = serde_json::json!({ "projectPath": project.path().to_str().unwrap() });

        let result = tools
            .call(
                LocalTool::Audit,
                arguments.as_object().cloned(),
                CancellationToken::new(),
            )
            .await;

        let text = serde_json::to_value(&result.content[0]).unwrap()["text"]
            .as_str()
            .unwrap()
            .to_owned();
        let report: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["token"], "flag-token");
        assert!(
            !report["args"].as_str().unwrap().contains("flag-token"),
            "the token must stay out of the command line: {report}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_command_that_finishes_is_reported_with_its_output() {
        let project = tempfile::tempdir().unwrap();

        let ran = run(
            Path::new("/bin/echo"),
            Invocation {
                project: project.path().to_path_buf(),
                args: vec![r#"{"success":true}"#.to_owned()],
                audit_detail: None,
            },
            None,
            Duration::from_secs(60),
            CancellationToken::new(),
            std::process::Command::spawn,
        )
        .await
        .unwrap();

        let Ran::Finished(output) = ran else {
            panic!("a command that exits on its own has finished");
        };
        assert!(output.status.success());
        assert_eq!(output.stdout, b"{\"success\":true}\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cancelled_call_stops_its_command() {
        let project = tempfile::tempdir().unwrap();
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            trigger.cancel();
        });

        let started = Instant::now();
        let ran = run(
            Path::new("/bin/sleep"),
            Invocation {
                project: project.path().to_path_buf(),
                args: vec!["30".to_owned()],
                audit_detail: None,
            },
            None,
            Duration::from_secs(60),
            cancel,
            std::process::Command::spawn,
        )
        .await
        .unwrap();

        assert!(matches!(ran, Ran::Cancelled));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn result_of_validates_json_object_without_dom_and_checks_success_bool_and_size_limit() {
        let non_object = result_of(
            LocalTool::Audit,
            "lpm audit",
            &output(0, "[1,2,3]", ""),
            None,
        );
        assert_eq!(non_object.is_error, Some(true));

        let non_bool_success = result_of(
            LocalTool::Install,
            "lpm install",
            &output(0, r#"{"success":"false","nested":{"k":[1,2]}}"#, ""),
            None,
        );
        assert_eq!(non_bool_success.is_error, Some(false));

        let last_key_wins = result_of(
            LocalTool::Install,
            "lpm install",
            &output(0, r#"{"success":false,"success":true}"#, ""),
            None,
        );
        assert_eq!(last_key_wins.is_error, Some(false));

        let oversized = std::process::Output {
            status: output(0, "", "").status,
            stdout: vec![b' '; OUTPUT_LIMIT],
            stderr: b"truncated".to_vec(),
        };
        let oversized_result = result_of(LocalTool::Audit, "lpm audit", &oversized, None);
        assert_eq!(oversized_result.is_error, Some(true));
    }

    #[cfg(unix)]
    #[test]
    fn result_of_rejects_json_with_lone_surrogate_in_ignored_field() {
        let invalid = result_of(
            LocalTool::Install,
            "lpm install",
            &output(0, r#"{"success":true,"note":"\uD800"}"#, ""),
            None,
        );
        assert_eq!(
            invalid.is_error,
            Some(true),
            "streaming JSON validation must reject lone UTF-16 surrogates in ignored fields"
        );
    }

    #[test]
    fn tail_chars_preserves_multibyte_boundaries_and_short_strings() {
        assert_eq!(tail_chars("héllo", 4), "éllo");
        assert_eq!(tail_chars("héllo", 10), "héllo");
        assert_eq!(tail_chars("abcdef", 3), "def");
        assert_eq!(tail_chars("abcdef", 0), "");
    }

    #[cfg(unix)]
    #[test]
    fn mcp_stderr_tail_and_json_stdout_mask_active_secrets_before_truncation() {
        let secret = "mcp-stderr-tail-secret-990011";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("MCP_SECRET", secret),
        ]);

        // Place the secret right across the tail boundary so naive post-truncation masking would leak it.
        let padding_before = "a".repeat(STDERR_TAIL_CHARS);
        let padding_after = "b".repeat(STDERR_TAIL_CHARS - 8);
        let raw_stderr = format!("{padding_before}{secret}{padding_after}");
        let err_res = result_of(
            LocalTool::Install,
            "lpm install",
            &output(1, "", &raw_stderr),
            Some(&patterns),
        );
        assert_eq!(err_res.is_error, Some(true));
        let rendered = format!("{err_res:?}");
        assert!(!rendered.contains(secret), "{rendered}");
        assert!(
            !rendered.contains("990011"),
            "suffix of split secret leaked: {rendered}"
        );

        let ok_json = format!(r#"{{"success":true,"detail":"val={secret}"}}"#);
        let ok_res = result_of(
            LocalTool::Audit,
            "lpm audit",
            &output(0, &ok_json, ""),
            Some(&patterns),
        );
        assert_eq!(ok_res.is_error, Some(false));
        let rendered_ok = format!("{ok_res:?}");
        assert!(!rendered_ok.contains(secret), "{rendered_ok}");
        assert!(rendered_ok.contains("[hidden:MCP_SECRET]"), "{rendered_ok}");

        // Clean JSON with no matching secrets is returned verbatim without DOM
        // re-serialization (preserving whitespace and number precision).
        let clean_json = r#"{"success": true, "precision": 1.00000000000000000001}"#;
        let clean_res = result_of(
            LocalTool::Audit,
            "lpm audit",
            &output(0, clean_json, ""),
            Some(&patterns),
        );
        assert_eq!(clean_res.is_error, Some(false));
        let clean_text = clean_res.content[0]
            .as_text()
            .expect("expected text content")
            .text
            .as_str();
        assert_eq!(clean_text, clean_json);

        let fail_closed = result_of_with_masking_state(
            LocalTool::Audit,
            "lpm audit",
            &output(0, &ok_json, &format!("leak={secret}")),
            &lpm_runner::script::ProjectMaskingState::FailClosed {
                kind: lpm_runner::script::ProjectMaskingFailClosedKind::VaultUnavailableOrDamaged,
                reason: "marker damaged".into(),
            },
        );
        assert_eq!(fail_closed.is_error, Some(true));
        let fc_text = fail_closed.content[0]
            .as_text()
            .expect("expected text content")
            .text
            .as_str();
        assert!(!fc_text.contains(secret), "{fc_text}");
        assert!(fc_text.contains("redacted"), "{fc_text}");
        assert!(fc_text.contains("unavailable or damaged"), "{fc_text}");

        let partial_window = result_of_with_masking_state(
            LocalTool::Audit,
            "lpm audit",
            &output(0, &ok_json, &format!("leak={secret}")),
            &lpm_runner::script::ProjectMaskingState::FailClosed {
                kind: lpm_runner::script::ProjectMaskingFailClosedKind::PartialApprovalWindow,
                reason: "partial approval window".into(),
            },
        );
        assert_eq!(partial_window.is_error, Some(true));
        let pw_text = partial_window.content[0]
            .as_text()
            .expect("expected text content")
            .text
            .as_str();
        assert!(!pw_text.contains(secret), "{pw_text}");
        assert!(
            pw_text.contains("approve all environment classes in LPM Vault"),
            "{pw_text}"
        );
        assert!(!pw_text.contains("damaged"), "{pw_text}");

        let bad_config = result_of_with_masking_state(
            LocalTool::Audit,
            "lpm audit",
            &output(0, &ok_json, &format!("leak={secret}")),
            &lpm_runner::script::ProjectMaskingState::FailClosed {
                kind: lpm_runner::script::ProjectMaskingFailClosedKind::InvalidConfig,
                reason: "invalid json".into(),
            },
        );
        let bc_text = bad_config.content[0]
            .as_text()
            .expect("expected text content")
            .text
            .as_str();
        assert!(
            bc_text.contains("lpm.json could not be parsed"),
            "{bc_text}"
        );
    }

    #[test]
    fn audit_arguments_map_optional_filters_and_default_to_summary() {
        let project = tempfile::tempdir().unwrap();
        let default_inv = invocation(
            LocalTool::Audit,
            arguments(json!({ "projectPath": project.path().to_str().unwrap() })),
        )
        .unwrap();
        assert_eq!(default_inv.args, ["audit", "--json"]);
        assert_eq!(default_inv.audit_detail, Some(AuditDetail::Summary));

        let filtered_inv = invocation(
            LocalTool::Audit,
            arguments(json!({
                "projectPath": project.path().to_str().unwrap(),
                "detail": "full",
                "failOn": "vuln",
                "level": "high",
                "query": ":prod"
            })),
        )
        .unwrap();
        assert_eq!(
            filtered_inv.args,
            [
                "audit",
                "--json",
                "--fail-on=vuln",
                "--level=high",
                "--query=:prod"
            ]
        );
        assert_eq!(filtered_inv.audit_detail, Some(AuditDetail::Full));
    }

    #[test]
    fn audit_summary_collapses_large_capability_payload_after_secret_masking() {
        let secret = "sk-live-secret-token-99887766";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("MCP_AUDIT_SECRET", secret),
        ]);
        let excerpt = "x".repeat(400);
        let mut packages = Vec::new();
        for i in 0..400 {
            packages.push(json!({
                "name": format!("dep-{i}"),
                "version": "1.0.0",
                "instance_id": format!("id-{i}"),
                "path": format!("node_modules/dep-{i}"),
                "quality_score": null,
                "capabilities": [{
                    "rule_id": if i % 2 == 0 { "eval" } else { "network" },
                    "name": "capability",
                    "policy_severity": "high",
                    "source": "local",
                    "evidence": [{ "path": "index.js", "line": 1, "excerpt": excerpt }]
                }],
                "issues": if i == 0 {
                    vec![json!({
                        "severity": "critical",
                        "category": "behavior",
                        "message": format!("token {secret}"),
                        "source": "local",
                        "rule_id": "credential-exfil",
                        "evidence": [{ "path": "leak.js", "line": 1, "excerpt": secret }]
                    })]
                } else {
                    vec![]
                }
            }));
        }
        let full_report = json!({
            "success": true,
            "behavioral_coverage": { "complete": true, "scanned_packages": 400 },
            "manager": "lpm",
            "degraded": false,
            "osv_degraded": false,
            "osv_degraded_reason": null,
            "scanned": 400,
            "checked_lpm": 0,
            "packages_with_issues": 1,
            "total_issues": 1,
            "total_capabilities": 400,
            "osv_vulnerabilities": 1,
            "ignored_osv_vulnerabilities": 0,
            "counts": { "critical": 1, "high": 1, "moderate": 0, "low": 0, "info": 0 },
            "packages": packages,
            "vulnerabilities": [{
                "package": "dep-0",
                "version": "1.0.0",
                "id": "GHSA-0001",
                "summary": "critical vuln",
                "severity": "HIGH"
            }],
            "ignored_vulnerabilities": [],
            "expired_ignores": [],
            "unused_ignores": []
        });
        let raw_json = serde_json::to_string(&full_report).unwrap();
        assert!(
            raw_json.len() > 200_000,
            "fixture should represent a large full report ({} bytes)",
            raw_json.len()
        );

        let summarized = result_of_with_detail(
            LocalTool::Audit,
            "lpm audit",
            &output(1, &raw_json, ""),
            Some(&patterns),
            Some(AuditDetail::Summary),
        );
        assert_eq!(summarized.is_error, Some(false));
        let text = summarized.content[0]
            .as_text()
            .expect("expected text content")
            .text
            .as_str();
        assert!(
            text.len() < 4_096,
            "summary must remain compact on a 400-package fixture (got {} bytes)",
            text.len()
        );
        assert!(
            !text.contains(secret),
            "secret must be masked before summary"
        );
        assert!(text.contains("[hidden:MCP_AUDIT_SECRET]"), "{text}");

        let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(parsed["detail"], "summary");
        assert_eq!(parsed["truncated"], true);
        assert_eq!(parsed["vulnerabilities"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["packages"].as_array().unwrap().len(), 1);
        assert!(parsed["packages"][0]["issues"][0].get("evidence").is_none());
        let caps = parsed["capabilities"].as_array().unwrap();
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[0]["count"], 200);
        assert_eq!(caps[0]["packages"].as_array().unwrap().len(), 5);
    }
}
