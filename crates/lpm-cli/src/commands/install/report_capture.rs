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

pub(crate) struct CaptureSink {
    summary_fields: Option<&'static [&'static str]>,
    value: Mutex<Option<serde_json::Value>>,
}

pub(crate) type CapturedInstallReport = Arc<CaptureSink>;

tokio::task_local! {
    static INSTALL_REPORT_CAPTURE: CapturedInstallReport;
}

pub(crate) fn new_capture() -> CapturedInstallReport {
    Arc::new(CaptureSink {
        summary_fields: None,
        value: Mutex::new(None),
    })
}

pub(crate) fn new_summary_capture(fields: &'static [&'static str]) -> CapturedInstallReport {
    Arc::new(CaptureSink {
        summary_fields: Some(fields),
        value: Mutex::new(None),
    })
}

pub(crate) fn is_summary_only() -> bool {
    INSTALL_REPORT_CAPTURE
        .try_with(|capture| capture.summary_fields.is_some())
        .unwrap_or(false)
}

pub(crate) async fn scope<F>(capture: CapturedInstallReport, future: F) -> F::Output
where
    F: Future,
{
    INSTALL_REPORT_CAPTURE.scope(capture, future).await
}

pub(crate) fn take(capture: &CapturedInstallReport) -> Option<serde_json::Value> {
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

/// Emit an install JSON envelope: into the active capture scope when
/// one is set, otherwise pretty-printed to stdout.
pub(crate) fn emit_install_json(json: &serde_json::Value) {
    let captured = INSTALL_REPORT_CAPTURE.try_with(|capture| {
        let stored = match capture.summary_fields {
            Some(fields) => filter_summary_fields(json, fields),
            None => json.clone(),
        };
        *capture
            .value
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(stored);
    });
    if captured.is_err() {
        let mut json = json.clone();
        super::lockfile_libc::attach_to_report(&mut json);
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
}
