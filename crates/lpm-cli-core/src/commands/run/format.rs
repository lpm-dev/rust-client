use crate::install_ui;
use lpm_common::LpmError;
use std::collections::HashMap;
use std::sync::Arc;

use super::cache::CompletedTaskCacheIdentity;

fn write_captured_stdout<W: std::io::Write>(writer: &mut W, output: &str) -> Result<(), LpmError> {
    let masked = lpm_common::secret_mask::mask_active_str(output);
    let result = write!(
        writer,
        "{}",
        lpm_common::sanitize_task_output_block(&masked, lpm_common::color::enabled())
    )
    .and_then(|()| writer.flush());
    match result {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(LpmError::Io(err)),
    }
}

pub(super) fn print_captured_stdout(output: &str) -> Result<(), LpmError> {
    write_captured_stdout(&mut std::io::stdout().lock(), output)
}

pub(super) fn print_captured_stderr(output: &str) {
    use std::io::Write as _;
    let masked = lpm_common::secret_mask::mask_active_str(output);
    let _ = write!(
        std::io::stderr().lock(),
        "{}",
        lpm_common::sanitize_task_output_block(&masked, lpm_common::color::enabled())
    );
}

#[derive(Clone, Debug, Default)]
pub(super) struct TaskCacheNotice {
    pub(super) untracked_outputs: Vec<String>,
    pub(super) cache_miss_reason: Option<String>,
    pub(super) conflict_outputs: Vec<String>,
    pub(super) warnings: Vec<serde_json::Value>,
}

pub(super) struct TaskResult {
    pub(super) name: String,
    pub(super) success: bool,
    pub(super) exit_code: Option<i32>,
    pub(super) phase: Option<String>,
    pub(super) duration: std::time::Duration,
    pub(super) cached: bool,
    pub(super) skipped: bool,
    pub(super) failure_tail: Option<String>,
    pub(super) rerun_command: Option<String>,
    pub(super) rerun_argv: Option<Vec<String>>,
    pub(super) cache_notice: TaskCacheNotice,
}

pub(crate) fn emit_untracked_outputs_notice(
    task_name: &str,
    untracked: &[String],
    json_output: bool,
) {
    if untracked.is_empty() || json_output {
        return;
    }
    let safe_task = lpm_common::sanitize_terminal_inline(task_name);
    let shown: Vec<String> = untracked
        .iter()
        .take(5)
        .map(|p| lpm_common::sanitize_terminal_inline(p).into_owned())
        .collect();
    let suffix = if untracked.len() > 5 {
        format!(" (+{} more)", untracked.len() - 5)
    } else {
        String::new()
    };
    install_ui::warn_untrusted(&format!(
        "task '{safe_task}' cache hit kept untracked file(s) in output directory: {}{suffix}",
        shown.join(", ")
    ));
}

pub(crate) fn emit_output_conflict_notice(
    task_name: &str,
    conflicts: &[String],
    json_output: bool,
) {
    if conflicts.is_empty() || json_output {
        return;
    }
    let safe_task = lpm_common::sanitize_terminal_inline(task_name);
    let shown: Vec<String> = conflicts
        .iter()
        .take(5)
        .map(|p| lpm_common::sanitize_terminal_inline(p).into_owned())
        .collect();
    let suffix = if conflicts.len() > 5 {
        format!(" (+{} more)", conflicts.len() - 5)
    } else {
        String::new()
    };
    install_ui::warn_untrusted(&format!(
        "task '{safe_task}' cache restore skipped (output conflict on {}{suffix}); running task",
        shown.join(", ")
    ));
}

const FAILURE_TAIL_MAX_LINES: usize = 30;
const FAILURE_TAIL_MAX_BYTES: usize = 4096;

pub(crate) fn shell_quote_arg(arg: &str) -> String {
    let is_safe_bare = !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'@' | b'/' | b'_' | b'.' | b'-' | b':')
        });
    if is_safe_bare {
        return arg.to_string();
    }
    #[cfg(windows)]
    {
        let escaped = arg.replace('"', "\\\"");
        format!("\"{escaped}\"")
    }
    #[cfg(not(windows))]
    {
        let escaped = arg.replace('\'', "'\\''");
        format!("'{escaped}'")
    }
}

fn split_identifier_words(raw: &str) -> Vec<String> {
    let trimmed = raw.trim_start_matches('-');
    let mut words = Vec::new();
    let mut current = String::new();
    let mut prev_lower = false;
    for ch in trimmed.chars() {
        if ch == '-' || ch == '_' || ch == '.' {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            prev_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && prev_lower && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        current.push(ch.to_ascii_lowercase());
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn looks_like_sensitive_name(raw: &str) -> bool {
    let words = split_identifier_words(raw);
    let Some(last) = words.last().map(String::as_str) else {
        return false;
    };
    if matches!(
        last,
        "token"
            | "secret"
            | "password"
            | "passwd"
            | "pwd"
            | "bearer"
            | "authorization"
            | "credential"
            | "credentials"
            | "apikey"
            | "auth"
    ) {
        return true;
    }
    if last == "key" {
        if words.len() == 1 {
            return true;
        }
        let prev = words[words.len() - 2].as_str();
        return matches!(
            prev,
            "api"
                | "private"
                | "secret"
                | "access"
                | "signing"
                | "auth"
                | "encryption"
                | "session"
                | "master"
                | "client"
                | "ssh"
                | "gpg"
        );
    }
    false
}

fn is_header_flag(arg: &str) -> bool {
    matches!(arg, "-H" | "--header" | "--headers")
}

fn redact_header_value(value: &str) -> String {
    if let Some((header_name, _)) = value.split_once(':') {
        let lower = header_name.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "x-api-key"
                | "x-auth-token"
                | "x-access-token"
        ) || looks_like_sensitive_name(&lower)
        {
            return format!("{header_name}: [REDACTED]");
        }
    }
    redact_url_userinfo_in_arg(value)
}

fn redact_url_userinfo_in_arg(arg: &str) -> String {
    let Some(scheme_pos) = arg.find("://") else {
        return arg.to_string();
    };
    let rest_start = scheme_pos + 3;
    let rest = &arg[rest_start..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return arg.to_string();
    };
    format!("{}[REDACTED]@{}", &arg[..rest_start], &rest[at_pos + 1..])
}

fn sanitize_extra_args_for_rerun(extra_args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(extra_args.len());
    let mut redact_next = false;
    let mut header_next = false;
    for arg in extra_args {
        if redact_next {
            if arg.starts_with('-') {
                // Next token is another flag (e.g. `--auth --watch`), not a secret value.
                redact_next = false;
            } else {
                out.push("[REDACTED]".to_string());
                redact_next = false;
                continue;
            }
        }
        if header_next {
            header_next = false;
            if !arg.starts_with('-') {
                out.push(redact_header_value(arg));
                continue;
            }
        }
        if let Some((lhs, value)) = arg.split_once('=') {
            if is_header_flag(lhs) {
                out.push(format!("{lhs}={}", redact_header_value(value)));
                continue;
            }
            if looks_like_sensitive_name(lhs) {
                out.push(format!("{lhs}=[REDACTED]"));
                continue;
            }
            out.push(format!("{lhs}={}", redact_url_userinfo_in_arg(value)));
            continue;
        }
        if is_header_flag(arg) {
            out.push(arg.clone());
            header_next = true;
            continue;
        }
        if arg.starts_with('-') && looks_like_sensitive_name(arg) {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }
        out.push(redact_url_userinfo_in_arg(arg));
    }
    out
}

pub(crate) fn build_rerun_argv(
    filter: Option<&str>,
    task_name: &str,
    env_mode: Option<&str>,
    no_cache: bool,
    extra_args: &[String],
) -> Vec<String> {
    let mut argv = vec!["lpm".to_string(), "run".to_string()];
    if lpm_runner::shell::explicit_strict_scrub_requested() {
        argv.push("--scrub-env".to_string());
    }
    if let Some(filter) = filter {
        argv.push("--filter".to_string());
        argv.push(filter.to_string());
    }
    if let Some(env_mode) = env_mode {
        argv.push("--env".to_string());
        argv.push(env_mode.to_string());
    }
    if no_cache {
        argv.push("--no-cache".to_string());
    }
    if task_name.starts_with('-') {
        argv.push("--".to_string());
        argv.push(task_name.to_string());
        argv.extend(sanitize_extra_args_for_rerun(extra_args));
    } else {
        argv.push(task_name.to_string());
        if !extra_args.is_empty() {
            argv.push("--".to_string());
            argv.extend(sanitize_extra_args_for_rerun(extra_args));
        }
    }
    argv
}

pub(crate) fn format_rerun_command(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| shell_quote_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_tail_lines(raw: &str, max_lines: usize, max_bytes: usize) -> String {
    if raw.trim().is_empty() || max_lines == 0 || max_bytes == 0 {
        return String::new();
    }
    // Mask secrets BEFORE slicing/truncating so a cut never splits a secret in half.
    let masked = lpm_common::secret_mask::mask_active_str(raw);
    let mut collected: Vec<&str> = Vec::with_capacity(max_lines);
    let mut byte_count = 0usize;
    for line in masked.rsplit('\n') {
        if collected.is_empty() && line.trim().is_empty() {
            continue;
        }
        collected.push(line);
        byte_count = byte_count.saturating_add(line.len() + 1);
        if collected.len() >= max_lines || byte_count >= max_bytes {
            break;
        }
    }
    collected.reverse();
    let joined = collected.join("\n");
    let sanitized = lpm_common::sanitize_terminal_multiline(&joined);
    if sanitized.len() <= max_bytes {
        return sanitized.trim().to_string();
    }
    let mut cut = sanitized.len() - max_bytes;
    while cut < sanitized.len() && !sanitized.is_char_boundary(cut) {
        cut += 1;
    }
    let sliced = &sanitized[cut..];
    // Drop a partial leading line when byte-cap cut lands mid-line.
    let aligned = sliced
        .find('\n')
        .map_or(sliced, |newline| &sliced[newline + 1..]);
    aligned.trim().to_string()
}

pub(crate) fn compact_failure_tail(stdout: &str, stderr: &str) -> Option<String> {
    let has_stderr = !stderr.trim().is_empty();
    let has_stdout = !stdout.trim().is_empty();
    if !has_stderr && !has_stdout {
        return None;
    }
    let result = if has_stderr && !has_stdout {
        extract_tail_lines(stderr, FAILURE_TAIL_MAX_LINES, FAILURE_TAIL_MAX_BYTES)
    } else if !has_stderr && has_stdout {
        extract_tail_lines(stdout, FAILURE_TAIL_MAX_LINES, FAILURE_TAIL_MAX_BYTES)
    } else {
        // Both streams are non-empty: keep stderr tail first, and if stderr is
        // short (e.g. a Node ExperimentalWarning while `tsc` wrote errors to
        // stdout), allocate the remaining budget to stdout tail.
        let stderr_tail =
            extract_tail_lines(stderr, FAILURE_TAIL_MAX_LINES, FAILURE_TAIL_MAX_BYTES);
        let stderr_lines = stderr_tail.lines().count();
        let remaining_lines = FAILURE_TAIL_MAX_LINES.saturating_sub(stderr_lines);
        let remaining_bytes = FAILURE_TAIL_MAX_BYTES.saturating_sub(stderr_tail.len() + 1);
        if remaining_lines >= 4 && remaining_bytes >= 256 {
            let stdout_tail = extract_tail_lines(stdout, remaining_lines, remaining_bytes);
            if stdout_tail.is_empty() {
                stderr_tail
            } else {
                format!("{stdout_tail}\n{stderr_tail}")
            }
        } else {
            stderr_tail
        }
    };
    let trimmed = result.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub(super) fn failure_tail_from_error(error: &LpmError) -> Option<String> {
    match error {
        LpmError::ScriptWithOutput { stdout, stderr, .. }
        | LpmError::ScriptPhase { stdout, stderr, .. } => compact_failure_tail(stdout, stderr),
        LpmError::ExitCode(_) => None,
        other => compact_failure_tail("", &other.to_string()),
    }
}

pub(super) struct TaskRunReport {
    results: Vec<TaskResult>,
    cache_identities: HashMap<String, Arc<CompletedTaskCacheIdentity>>,
}

impl TaskRunReport {
    pub(super) fn new(results: Vec<TaskResult>) -> Self {
        Self {
            results,
            cache_identities: HashMap::new(),
        }
    }

    pub(super) fn with_cache_identities(
        results: Vec<TaskResult>,
        cache_identities: HashMap<String, Arc<CompletedTaskCacheIdentity>>,
    ) -> Self {
        Self {
            results,
            cache_identities,
        }
    }

    pub(super) fn is_successful(&self) -> bool {
        self.results.iter().all(|result| result.success)
    }

    pub(super) fn results(&self) -> &[TaskResult] {
        &self.results
    }

    /// The tasks that succeeded.
    pub(super) fn succeeded_tasks(&self) -> Vec<String> {
        self.results
            .iter()
            .filter(|result| result.success)
            .map(|result| result.name.clone())
            .collect()
    }

    /// The run's JSON report, `injected_copies` added when a refresh ran.
    pub(super) fn print_json_summary(
        &self,
        elapsed: std::time::Duration,
        injected_copies: &super::sync_injected::RefreshReport,
    ) -> Result<(), LpmError> {
        let mut json = json_summary(&self.results, elapsed);
        if !injected_copies.is_empty() {
            json["injected_copies"] = injected_copies.to_json();
        }
        lpm_common::secret_mask::mask_json_values_only(&mut json);
        let rendered = serde_json::to_string_pretty(&json).map_err(|error| {
            crate::output::json_output_error(error, "failed to serialize run summary")
        })?;
        crate::output::write_stdout_line_ignoring_broken_pipe(
            &mut std::io::stdout().lock(),
            &rendered,
        )
        .map_err(LpmError::Io)
    }

    pub(super) fn task_states(&self) -> HashMap<String, bool> {
        self.results
            .iter()
            .map(|result| (result.name.clone(), result.success))
            .collect()
    }

    pub(super) fn task_cache_identity(
        &self,
        task_name: &str,
    ) -> Option<&Arc<CompletedTaskCacheIdentity>> {
        self.cache_identities.get(task_name)
    }

    /// The outcome of a run of one task: its own failure's exit code.
    pub(super) fn single_outcome(&self) -> Result<(), LpmError> {
        if let Some(result) = self.results.iter().find(|r| !r.success && !r.skipped) {
            Err(LpmError::ExitCode(result.exit_code.unwrap_or(1)))
        } else {
            Ok(())
        }
    }

    pub(super) fn outcome(&self) -> Result<(), LpmError> {
        let failure_count = self
            .results
            .iter()
            .filter(|result| !result.success && !result.skipped)
            .count();
        if failure_count == 0 {
            Ok(())
        } else {
            Err(LpmError::ExitCode(
                failure_count.min(u8::MAX as usize) as i32
            ))
        }
    }
}

pub(super) fn print_task_result(result: &TaskResult) {
    print_task_result_as(result, &result.name);
}

/// Prints `result` under `label`, such as `member:task` in a workspace run.
pub(super) fn print_task_result_as(result: &TaskResult, label: &str) {
    let name = lpm_common::sanitize_terminal_inline(label);
    if result.skipped {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} {}   {}",
            install_ui::dim("⊘"),
            install_ui::dim(&name),
            install_ui::dim("skipped"),
        ));
    } else if result.success {
        let timing = format_duration(result.duration);
        let cache_label = if result.cached { ", cached" } else { "" };
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} {}   passed ({}{})",
            install_ui::status_ok("✓"),
            install_ui::yellow(&name),
            timing,
            cache_label,
        ));
    } else {
        let timing = format_duration(result.duration);
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} {}   failed (exit {}, {}{})",
            install_ui::red("✗"),
            install_ui::yellow(&name),
            result.exit_code.unwrap_or(1),
            result
                .phase
                .as_ref()
                .map(|phase| format!("{}, ", lpm_common::sanitize_terminal_inline(phase)))
                .unwrap_or_default(),
            timing,
        ));
    }
}

pub(super) fn format_run_failure_detail(
    subject: &str,
    reason: impl std::fmt::Display,
) -> install_ui::TerminalLine {
    let reason = reason.to_string();
    crate::install_ui::terminal_line!(
        "  {} {}: {}",
        install_ui::red("✗"),
        install_ui::yellow(subject),
        reason
    )
}

pub(super) fn format_failed_task_output_header(name: &str) -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!(
        "  {} {} output {}",
        install_ui::dim("──"),
        install_ui::yellow(name),
        install_ui::dim(&"─".repeat(40))
    )
}

pub(super) fn format_failed_task_output_footer() -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!("  {}", install_ui::dim(&"─".repeat(50)))
}

pub(super) fn format_cache_summary(cached: usize, missed: usize) -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!(
        "  {} {} hit, {} miss",
        install_ui::dim("Cache:"),
        install_ui::status_ok(&cached.to_string()),
        missed
    )
}

pub(super) fn format_workspace_member_scripts_header(
    member_name: &str,
    scripts: &[String],
) -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!(
        "  {} {}",
        install_ui::cyan(&format!("[{member_name}]")),
        install_ui::yellow(&scripts.join(", "))
    )
}

pub(super) fn print_results_summary(results: &[TaskResult], total_elapsed: std::time::Duration) {
    if results.len() <= 1 {
        return; // No summary for single task
    }

    let passed = results.iter().filter(|r| r.success).count();
    let failed = results.iter().filter(|r| !r.success && !r.skipped).count();
    let skipped = results.iter().filter(|r| r.skipped).count();
    let cached = results.iter().filter(|r| r.cached).count();

    // Calculate sequential time — exclude skipped tasks (skipped
    // tasks have 0ms duration which deflates the "% faster" metric).
    let sequential_ms: u128 = results
        .iter()
        .filter(|r| !r.skipped)
        .map(|r| r.duration.as_millis())
        .sum();
    let actual_ms = total_elapsed.as_millis();

    install_ui::detail("");
    if failed == 0 {
        let speedup = if sequential_ms > 0 && actual_ms < sequential_ms {
            let pct = ((sequential_ms - actual_ms) as f64 / sequential_ms as f64 * 100.0) as u32;
            format!(
                " (vs {:.1}s sequential, {}% faster)",
                sequential_ms as f64 / 1000.0,
                pct,
            )
        } else {
            String::new()
        };
        // use ran count (excludes skipped) in summary
        let ran_count = results.iter().filter(|r| !r.skipped).count();
        install_ui::done_line(crate::install_ui::terminal_line!(
            "{} completed in {}{}",
            ran_count,
            format_duration(total_elapsed),
            install_ui::dim(&speedup),
        ));
    } else {
        // denominator excludes skipped tasks
        let ran = results.len() - skipped;
        let skip_note = if skipped > 0 {
            format!(" ({skipped} skipped)")
        } else {
            String::new()
        };
        install_ui::failed_untrusted(&format!("{failed} of {ran} tasks failed.{skip_note}"));
    }

    if skipped > 0 {
        install_ui::detail_untrusted(&format!("  {} skipped (dependency failed)", skipped));
    }
    if cached > 0 {
        install_ui::detail_line(format_cache_summary(
            cached,
            results.len() - cached - skipped,
        ));
    }

    // Per-task breakdown when there's something interesting to show
    let _ = (passed, skipped);
}

pub(super) fn format_duration(d: std::time::Duration) -> String {
    let ms = d.as_millis();
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

/// Print a JSON summary of task results.
pub(super) fn print_json_summary(
    results: &[TaskResult],
    elapsed: std::time::Duration,
) -> Result<(), LpmError> {
    let mut json = json_summary(results, elapsed);
    lpm_common::secret_mask::mask_json_value(&mut json);
    let rendered = serde_json::to_string_pretty(&json).map_err(|error| {
        crate::output::json_output_error(error, "failed to serialize run summary")
    })?;
    crate::output::write_stdout_line_ignoring_broken_pipe(&mut std::io::stdout().lock(), &rendered)
        .map_err(LpmError::Io)
}

fn json_summary(results: &[TaskResult], elapsed: std::time::Duration) -> serde_json::Value {
    let mut warnings: Vec<serde_json::Value> = Vec::new();
    let tasks: Vec<serde_json::Value> = results
        .iter()
        .map(|r| {
            let mut task = serde_json::json!({
                "name": r.name,
                "success": r.success,
                "cached": r.cached,
                "skipped": r.skipped,
                "duration_ms": r.duration.as_millis() as u64,
            });
            if r.cache_notice.cache_miss_reason.is_some()
                || !r.cache_notice.untracked_outputs.is_empty()
            {
                task["cache_hit"] = r.cached.into();
            }
            if let Some(code) = r.exit_code {
                task["exit_code"] = code.into();
            }
            if let Some(phase) = &r.phase {
                task["phase"] = phase.clone().into();
            }
            if let Some(failure_tail) = &r.failure_tail {
                task["failure_tail"] = failure_tail.clone().into();
            }
            if let Some(rerun_command) = &r.rerun_command {
                task["rerun_command"] = rerun_command.clone().into();
            }
            if let Some(rerun_argv) = &r.rerun_argv {
                task["rerun_argv"] = serde_json::json!(rerun_argv);
            }
            if !r.cache_notice.untracked_outputs.is_empty() {
                task["untracked_outputs"] = serde_json::json!(r.cache_notice.untracked_outputs);
                warnings.push(serde_json::json!({
                    "code": "untracked_outputs",
                    "task": r.name,
                    "paths": r.cache_notice.untracked_outputs,
                }));
            }
            if let Some(reason) = &r.cache_notice.cache_miss_reason {
                task["cache_miss_reason"] = reason.clone().into();
            }
            if !r.cache_notice.conflict_outputs.is_empty() {
                task["conflict_outputs"] = serde_json::json!(r.cache_notice.conflict_outputs);
            }
            warnings.extend(r.cache_notice.warnings.iter().cloned());
            task
        })
        .collect();

    let passed = results.iter().filter(|r| r.success).count();
    let failed = results.iter().filter(|r| !r.success && !r.skipped).count();
    let skipped = results.iter().filter(|r| r.skipped).count();
    let cached = results.iter().filter(|r| r.cached).count();

    let mut json = serde_json::json!({
        "success": failed == 0,
        "tasks": tasks,
        "total": results.len(),
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "cached": cached,
        "duration_ms": elapsed.as_millis() as u64,
    });
    if !warnings.is_empty() {
        json["warnings"] = serde_json::Value::Array(warnings);
    }
    let stripped_env = lpm_common::child_env::stripped_inherited_env_names_for_policy(
        lpm_runner::shell::active_child_env_policy(),
    );
    if !stripped_env.is_empty() {
        json["stripped_env"] = serde_json::json!(stripped_env);
    }
    json
}

pub(super) fn task_failure(error: &LpmError) -> (Option<i32>, Option<String>) {
    match error {
        LpmError::ExitCode(code)
        | LpmError::Interrupted {
            exit_code: code, ..
        }
        | LpmError::ScriptWithOutput { code, .. } => (Some(*code), None),
        LpmError::ScriptPhase { code, phase, .. } => (Some(*code), Some(phase.clone())),
        _ => (Some(1), None),
    }
}

pub(super) fn print_task_stdout(output: &str, json_output: bool) -> Result<(), LpmError> {
    if json_output {
        print_captured_stderr(output);
        Ok(())
    } else {
        print_captured_stdout(output)
    }
}

#[derive(Clone, Copy)]
pub(super) struct TaskOutputPolicy {
    pub(super) reserve_stdout: bool,
    pub(super) report_json: bool,
}

impl TaskOutputPolicy {
    pub(super) fn standalone(json: bool) -> Self {
        Self {
            reserve_stdout: json,
            report_json: json,
        }
    }
    /// [`Self::standalone`] whose JSON report the caller prints.
    pub(super) fn standalone_unreported(json: bool) -> Self {
        Self {
            reserve_stdout: json,
            report_json: false,
        }
    }

    pub(super) fn nested(json: bool) -> Self {
        Self {
            reserve_stdout: json,
            report_json: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_failure_preserves_interrupted_signal_exit_code() {
        for code in [129, 130, 143] {
            let error = LpmError::Interrupted {
                message: "Install interrupted".to_string(),
                exit_code: code,
            };
            assert_eq!(task_failure(&error), (Some(code), None));
        }
    }

    #[test]
    fn build_rerun_argv_preserves_no_cache_flag_when_set() {
        let _env_lock =
            crate::test_env::ScopedEnv::set(std::iter::empty::<(&str, std::ffi::OsString)>());
        let _scrub_guard = lpm_runner::shell::scope_strict_scrub_env(false);
        let with_no_cache = build_rerun_argv(Some("web"), "build", Some("prod"), true, &[]);
        assert_eq!(
            with_no_cache,
            vec![
                "lpm",
                "run",
                "--filter",
                "web",
                "--env",
                "prod",
                "--no-cache",
                "build"
            ]
        );

        let cached = build_rerun_argv(None, "test", None, false, &["--watch".into()]);
        assert_eq!(cached, vec!["lpm", "run", "test", "--", "--watch"]);

        let leading_dash =
            build_rerun_argv(None, "-dash", None, true, &["--flag".into(), "1".into()]);
        assert_eq!(
            leading_dash,
            vec!["lpm", "run", "--no-cache", "--", "-dash", "--flag", "1"]
        );
    }

    #[test]
    fn write_captured_stdout_ignores_broken_pipe_and_propagates_other_io_errors() {
        struct FailingWriter {
            write_err: Option<std::io::ErrorKind>,
            flush_err: Option<std::io::ErrorKind>,
            flushed: bool,
        }
        impl std::io::Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if let Some(kind) = self.write_err {
                    Err(std::io::Error::new(kind, "simulated write failure"))
                } else {
                    Ok(buf.len())
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.flushed = true;
                if let Some(kind) = self.flush_err {
                    Err(std::io::Error::new(kind, "simulated flush failure"))
                } else {
                    Ok(())
                }
            }
        }

        let mut ok_writer = FailingWriter {
            write_err: None,
            flush_err: None,
            flushed: false,
        };
        write_captured_stdout(&mut ok_writer, "hello\n").expect("write + flush should succeed");
        assert!(ok_writer.flushed, "write_captured_stdout must flush stdout");

        write_captured_stdout(
            &mut FailingWriter {
                write_err: Some(std::io::ErrorKind::BrokenPipe),
                flush_err: None,
                flushed: false,
            },
            "hello\n",
        )
        .expect("BrokenPipe on write should be tolerated");

        write_captured_stdout(
            &mut FailingWriter {
                write_err: None,
                flush_err: Some(std::io::ErrorKind::BrokenPipe),
                flushed: false,
            },
            "hello\n",
        )
        .expect("BrokenPipe on flush should be tolerated");

        let write_err = write_captured_stdout(
            &mut FailingWriter {
                write_err: Some(std::io::ErrorKind::WriteZero),
                flush_err: None,
                flushed: false,
            },
            "hello\n",
        )
        .expect_err("non-BrokenPipe write error must propagate");
        assert!(
            matches!(write_err, LpmError::Io(io_err) if io_err.kind() == std::io::ErrorKind::WriteZero)
        );

        let flush_err = write_captured_stdout(
            &mut FailingWriter {
                write_err: None,
                flush_err: Some(std::io::ErrorKind::StorageFull),
                flushed: false,
            },
            "hello\n",
        )
        .expect_err("non-BrokenPipe flush error must propagate");
        assert!(
            matches!(flush_err, LpmError::Io(io_err) if io_err.kind() == std::io::ErrorKind::StorageFull)
        );
    }
}
