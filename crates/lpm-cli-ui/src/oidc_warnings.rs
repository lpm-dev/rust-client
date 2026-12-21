//! Process-wide warning state shared between OIDC token exchange and install
//! reporting (firewall spend warnings and deduplicated read-exchange failure
//! notices).

/// Whether this command's npm firewall check spent the job's own fixed
/// token, and whether the command said so.
enum FirewallSpend {
    Unspent,
    /// Spent `LPM_OIDC_TOKEN` or the legacy `LPM_GITLAB_OIDC_TOKEN`; not
    /// reported yet.
    Pending(String),
    Reported,
}

static SPENT_BY_THE_FIREWALL: std::sync::Mutex<FirewallSpend> =
    std::sync::Mutex::new(FirewallSpend::Unspent);

/// Resets the firewall spend warning state for unit tests.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn reset_spent_by_the_firewall() {
    *SPENT_BY_THE_FIREWALL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = FirewallSpend::Unspent;
}

/// Records that the npm firewall check spent the job's own token, unless the
/// command already did. `format_warning` is evaluated only when transitioning
/// from `Unspent`.
pub fn record_spent_by_the_firewall(format_warning: impl FnOnce() -> String) {
    let mut state = SPENT_BY_THE_FIREWALL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if matches!(*state, FirewallSpend::Unspent) {
        *state = FirewallSpend::Pending(format_warning());
    }
}

/// The warning for an npm firewall check of this command that exchanged the
/// job's own OIDC token, once per command: a later call returns `None`.
pub fn take_spent_by_the_firewall_warning() -> Option<String> {
    let mut state = SPENT_BY_THE_FIREWALL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match std::mem::replace(&mut *state, FirewallSpend::Reported) {
        FirewallSpend::Pending(warning) => Some(warning),
        FirewallSpend::Unspent => {
            *state = FirewallSpend::Unspent;
            None
        }
        FirewallSpend::Reported => None,
    }
}

/// The firewall spend warning for a firewall report to print now. None with
/// `--json`, whose document carries it, and none while a caller such as
/// `lpm dev` mutes stderr, so the caller prints it once stderr is back.
pub fn take_spent_by_the_firewall_warning_to_print(json_output: bool) -> Option<String> {
    if json_output || crate::output::stderr_suppressed() {
        return None;
    }
    take_spent_by_the_firewall_warning()
}

/// The firewall spend warning, if this command has one to give, for the
/// command's own JSON document. A document printed while stdout is
/// suppressed, as a global install's nested install prints it, never
/// reaches the reader: the warning stays for the command, or for stderr at
/// exit.
pub fn take_spent_by_the_firewall_warning_for_document() -> Option<String> {
    if crate::output::stdout_suppressed() {
        return None;
    }
    take_spent_by_the_firewall_warning()
}

/// Adds the firewall spend warning, if this command has one to give, to the
/// `warnings` of `report`, the command's own JSON document.
pub fn attach_spent_by_the_firewall_warning(report: &mut serde_json::Value) {
    let Some(warning) = take_spent_by_the_firewall_warning_for_document() else {
        return;
    };
    match report
        .get_mut("warnings")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(warnings) => warnings.push(serde_json::Value::String(warning)),
        None => report["warnings"] = serde_json::json!([warning]),
    }
}

/// Prints the firewall spend warning on stderr, if no report carried it, as
/// when the command failed or prints a JSON document of its own.
pub fn warn_spent_by_the_firewall_if_unreported() {
    if let Some(warning) = take_spent_by_the_firewall_warning() {
        crate::output::warn(&warning);
    }
}

/// Reasons the command already showed, as the npm firewall's monitor-mode
/// warning does, which the end-of-command report leaves out.
static SHOWN_READ_EXCHANGE_FAILURES: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

/// Records that the command showed `reason`, why a read exchange failed.
pub fn read_exchange_failure_shown(reason: &str) {
    SHOWN_READ_EXCHANGE_FAILURES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(reason.to_owned());
}

/// Whether the command already showed `reason`.
pub fn read_exchange_failure_was_shown(reason: &str) -> bool {
    SHOWN_READ_EXCHANGE_FAILURES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .any(|shown| shown == reason)
}
