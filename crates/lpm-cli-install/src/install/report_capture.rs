//! Diversion point for the install JSON envelope.
//!
//! Single-project installs print their envelope straight to stdout. A
//! recursive workspace install runs many install pipelines inside one
//! process and must emit exactly one stdout envelope, so the
//! orchestrator scopes each per-target pipeline with a capture sink;
//! every envelope emission site routes through [`emit_install_json`],
//! which stores the value in the active sink instead of printing when
//! one is set.

use std::future::Future;
use std::sync::{Arc, Mutex};

pub struct CaptureSink {
    summary_fields: Option<&'static [&'static str]>,
    value: Mutex<Option<serde_json::Value>>,
    warnings: Mutex<Vec<String>>,
    warning_details: Mutex<Vec<serde_json::Value>>,
}

pub type CapturedInstallReport = Arc<CaptureSink>;

tokio::task_local! {
    static INSTALL_REPORT_CAPTURE: CapturedInstallReport;
}

static PENDING_WARNING_DETAILS: std::sync::OnceLock<Mutex<Vec<serde_json::Value>>> =
    std::sync::OnceLock::new();

fn pending_warning_details_queue() -> &'static Mutex<Vec<serde_json::Value>> {
    PENDING_WARNING_DETAILS.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn new_capture() -> CapturedInstallReport {
    Arc::new(CaptureSink {
        summary_fields: None,
        value: Mutex::new(None),
        warnings: Mutex::new(Vec::new()),
        warning_details: Mutex::new(Vec::new()),
    })
}

pub fn new_summary_capture(fields: &'static [&'static str]) -> CapturedInstallReport {
    Arc::new(CaptureSink {
        summary_fields: Some(fields),
        value: Mutex::new(None),
        warnings: Mutex::new(Vec::new()),
        warning_details: Mutex::new(Vec::new()),
    })
}

pub fn is_summary_only() -> bool {
    INSTALL_REPORT_CAPTURE
        .try_with(|capture| capture.summary_fields.is_some())
        .unwrap_or(false)
}

pub async fn scope<F>(capture: CapturedInstallReport, future: F) -> F::Output
where
    F: Future,
{
    INSTALL_REPORT_CAPTURE.scope(capture, future).await
}

/// Add `warning` to the `warnings` of the install envelope the active
/// capture scope stores. Returns the warning when no scope is active, for the
/// caller to report another way.
pub fn push_warning(warning: String) -> Option<String> {
    let mut warning = Some(warning);
    let _ = INSTALL_REPORT_CAPTURE.try_with(|capture| {
        if let Some(warning) = warning.take() {
            capture
                .warnings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(warning);
        }
    });
    warning
}

fn push_unique_warning_detail(target: &mut Vec<serde_json::Value>, detail: serde_json::Value) {
    let code = detail.get("code").and_then(serde_json::Value::as_str);
    let message = detail.get("message").and_then(serde_json::Value::as_str);
    let already_present = target.iter().any(|existing| {
        existing.get("code").and_then(serde_json::Value::as_str) == code
            && existing.get("message").and_then(serde_json::Value::as_str) == message
    });
    if !already_present {
        target.push(detail);
    }
}

/// Record a structured warning (`{ "code": "...", "message": "...", ... }`)
/// for inclusion in both `warnings` and `warning_details` on the emitted
/// install JSON envelope.
pub fn push_structured_warning(detail: serde_json::Value) {
    let mut detail = Some(detail);
    let _ = INSTALL_REPORT_CAPTURE.try_with(|capture| {
        if let Some(detail) = detail.take() {
            let mut list = capture
                .warning_details
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            push_unique_warning_detail(&mut list, detail);
        }
    });
    if let Some(detail) = detail {
        let mut queue = pending_warning_details_queue()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        push_unique_warning_detail(&mut queue, detail);
    }
}

pub fn attach_warning_details(
    report: &mut serde_json::Value,
    details: Vec<serde_json::Value>,
    include_warnings: bool,
    include_warning_details: bool,
) {
    if details.is_empty() {
        return;
    }
    if include_warnings {
        let messages: Vec<String> = details
            .iter()
            .filter_map(|detail| {
                detail
                    .get("message")
                    .and_then(serde_json::Value::as_str)
                    .map(ToString::to_string)
            })
            .collect();
        if !messages.is_empty() {
            match report
                .get_mut("warnings")
                .and_then(serde_json::Value::as_array_mut)
            {
                Some(existing) => {
                    for msg in messages {
                        if !existing
                            .iter()
                            .any(|item| item.as_str() == Some(msg.as_str()))
                        {
                            existing.push(serde_json::Value::String(msg));
                        }
                    }
                }
                None => {
                    let mut deduped = Vec::new();
                    for msg in messages {
                        if !deduped
                            .iter()
                            .any(|item: &serde_json::Value| item.as_str() == Some(msg.as_str()))
                        {
                            deduped.push(serde_json::Value::String(msg));
                        }
                    }
                    report["warnings"] = serde_json::Value::Array(deduped);
                }
            }
        }
    }
    if include_warning_details {
        match report
            .get_mut("warning_details")
            .and_then(serde_json::Value::as_array_mut)
        {
            Some(existing) => {
                for detail in details {
                    push_unique_warning_detail(existing, detail);
                }
            }
            None => {
                let mut deduped = Vec::new();
                for detail in details {
                    push_unique_warning_detail(&mut deduped, detail);
                }
                report["warning_details"] = serde_json::Value::Array(deduped);
            }
        }
    }
}

pub(super) fn clear_pending_structured_warnings() {
    pending_warning_details_queue()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

pub fn attach_pending_structured_warnings(report: &mut serde_json::Value) {
    let details = std::mem::take(
        &mut *pending_warning_details_queue()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    attach_warning_details(report, details, true, true);
}

/// Print on the terminal the warnings `capture` holds that no envelope
/// carried, as when the install failed before reporting.
pub fn print_unreported_warnings(capture: &CapturedInstallReport) {
    let warnings = std::mem::take(
        &mut *capture
            .warnings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    for warning in warnings {
        crate::output::warn(&warning);
    }
}

pub fn take(capture: &CapturedInstallReport) -> Option<serde_json::Value> {
    capture
        .value
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

fn filter_summary_fields(
    json: &serde_json::Value,
    fields: &'static [&'static str],
) -> serde_json::Value {
    let Some(object) = json.as_object() else {
        return json.clone();
    };
    let mut filtered = serde_json::Map::with_capacity(fields.len());
    for &field in fields {
        if let Some(value) = object.get(field) {
            filtered.insert(field.to_string(), value.clone());
        }
    }
    serde_json::Value::Object(filtered)
}

pub fn attach_security_warnings(report: &mut serde_json::Value) {
    let warnings = crate::security_approval::take_security_warnings();
    if warnings.is_empty() {
        return;
    }
    let values = warnings
        .into_iter()
        .map(|warning| serde_json::Value::String(warning.message));
    match report
        .get_mut("warnings")
        .and_then(serde_json::Value::as_array_mut)
    {
        Some(existing) => existing.extend(values),
        None => report["warnings"] = serde_json::Value::Array(values.collect()),
    }
}

/// Emit an install JSON envelope: into the active capture scope when
/// one is set, otherwise pretty-printed to stdout.
pub fn emit_install_json(json: &serde_json::Value) {
    let captured = INSTALL_REPORT_CAPTURE.try_with(|capture| {
        let mut stored = match capture.summary_fields {
            Some(fields) => filter_summary_fields(json, fields),
            None => json.clone(),
        };
        let warnings = std::mem::take(
            &mut *capture
                .warnings
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let warning_details = std::mem::take(
            &mut *capture
                .warning_details
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        let includes_warnings = capture
            .summary_fields
            .is_none_or(|fields| fields.contains(&"warnings"));
        let includes_warning_details = capture
            .summary_fields
            .is_none_or(|fields| fields.contains(&"warning_details"));
        if !warnings.is_empty() && includes_warnings {
            let warnings = warnings.into_iter().map(serde_json::Value::String);
            match stored
                .get_mut("warnings")
                .and_then(serde_json::Value::as_array_mut)
            {
                Some(existing) => existing.extend(warnings),
                None => stored["warnings"] = serde_json::Value::Array(warnings.collect()),
            }
        }
        attach_warning_details(
            &mut stored,
            warning_details,
            includes_warnings,
            includes_warning_details,
        );
        *capture
            .value
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stored);
    });
    if captured.is_err() {
        let mut json = json.clone();
        super::lockfile_libc::attach_to_report(&mut json);
        lpm_cli_ui::oidc_warnings::attach_spent_by_the_firewall_warning(&mut json);
        attach_security_warnings(&mut json);
        attach_pending_structured_warnings(&mut json);
        println!("{}", serde_json::to_string_pretty(&json).unwrap());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn summary_capture_retains_only_requested_fields_and_drops_packages() {
        const SUMMARY: &[&str] = &["count", "downloaded", "used_lockfile"];
        let capture = new_summary_capture(SUMMARY);
        scope(Arc::clone(&capture), async {
            assert!(is_summary_only());
            let envelope = serde_json::json!({
                "count": 42,
                "downloaded": 3,
                "used_lockfile": true,
                "packages": [{"name": "next", "version": "16.4.6"}],
                "blocked_packages": [{"name": "esbuild"}]
            });
            emit_install_json(&envelope);
        })
        .await;

        let captured = take(&capture).expect("summary report captured");
        assert_eq!(captured["count"], 42);
        assert_eq!(captured["downloaded"], 3);
        assert_eq!(captured["used_lockfile"], true);
        assert!(captured.get("packages").is_none());
        assert!(captured.get("blocked_packages").is_none());
    }

    #[tokio::test]
    async fn warnings_pushed_during_an_install_join_its_captured_envelope() {
        assert_eq!(
            push_warning("no scope".to_string()).as_deref(),
            Some("no scope"),
            "outside a capture scope the warning comes back to the caller",
        );

        let full = new_capture();
        scope(Arc::clone(&full), async {
            assert_eq!(push_warning("peer left out".to_string()), None);
            emit_install_json(&serde_json::json!({ "warnings": ["earlier"] }));
        })
        .await;
        assert_eq!(
            take(&full).unwrap()["warnings"],
            serde_json::json!(["earlier", "peer left out"])
        );

        let summary = new_summary_capture(&["count", "warnings"]);
        scope(Arc::clone(&summary), async {
            push_warning("peer left out".to_string());
            emit_install_json(&serde_json::json!({ "count": 1 }));
        })
        .await;
        assert_eq!(
            take(&summary).unwrap()["warnings"],
            serde_json::json!(["peer left out"])
        );

        let summary_without_warnings = new_summary_capture(&["count"]);
        scope(Arc::clone(&summary_without_warnings), async {
            push_warning("peer left out".to_string());
            emit_install_json(&serde_json::json!({ "count": 1 }));
        })
        .await;
        assert!(
            take(&summary_without_warnings)
                .unwrap()
                .get("warnings")
                .is_none()
        );
    }

    #[tokio::test]
    async fn full_capture_preserves_packages_and_is_not_summary_only() {
        let capture = new_capture();
        scope(Arc::clone(&capture), async {
            assert!(!is_summary_only());
            let envelope = serde_json::json!({
                "count": 1,
                "packages": [{"name": "react", "version": "19.0.0"}]
            });
            emit_install_json(&envelope);
        })
        .await;

        let captured = take(&capture).expect("full report captured");
        assert_eq!(captured["packages"][0]["name"], "react");
    }

    #[test]
    fn captured_install_envelopes_leave_pending_security_warnings_for_final_report() {
        let _env_lock = lpm_cli_test_support::test_env::lock_env();
        let _ = crate::security_approval::take_security_warnings();
        crate::security_approval::record_security_warning(
            "typosquat_env_invalid",
            "ignoring invalid LPM_TYPOSQUAT_GUARD value `maybe-typo` (typosquat_env_invalid)"
                .to_string(),
            true,
        );

        let discarded = new_capture();
        let kept = new_summary_capture(&["count", "warnings"]);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let ((), ()) = tokio::join!(
                scope(Arc::clone(&discarded), async {
                    emit_install_json(&serde_json::json!({ "count": 1 }));
                }),
                scope(Arc::clone(&kept), async {
                    emit_install_json(&serde_json::json!({ "count": 2 }));
                }),
            );
        });

        assert!(
            take(&discarded).unwrap().get("warnings").is_none(),
            "discarded capture must not steal process-wide security warnings"
        );
        assert!(
            take(&kept).unwrap().get("warnings").is_none(),
            "intermediate summary capture must not steal process-wide security warnings"
        );

        let mut final_report = serde_json::json!({ "success": true, "recursive": true });
        attach_security_warnings(&mut final_report);
        let warnings = final_report["warnings"]
            .as_array()
            .expect("final report must receive pending security warnings");
        assert_eq!(warnings.len(), 1, "warning must appear exactly once");
        assert!(
            warnings[0]
                .as_str()
                .is_some_and(|text| text.contains("typosquat_env_invalid"))
        );
        assert!(
            crate::security_approval::take_security_warnings().is_empty(),
            "final report attachment must drain pending security warnings"
        );
    }
}
