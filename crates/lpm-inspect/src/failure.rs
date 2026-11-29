//! Failure Intelligence — diagnose, classify, and group request failures.
//!
//! When webhooks fail, developers often don't know if the problem is their
//! code, their server, or the tunnel. This module eliminates the first
//! 5 minutes of every debugging session by answering: "what went wrong?"
//!
//! # Features
//!
//! - **Connection diagnosis**: "server not running", "timeout", "refused"
//! - **Error pattern detection**: group related failures by stack trace / error pattern
//! - **Response body analysis**: surface error messages and stack traces prominently
//! - **Failure timeline**: track when failures started and how many occurred

use lpm_tunnel::webhook::{CapturedWebhook, WebhookProvider};
use memchr::memmem::Finder;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::sync::OnceLock;

/// Static display name matching [`WebhookProvider::Display`] without allocating.
#[inline]
pub(crate) fn provider_name(provider: WebhookProvider) -> &'static str {
    match provider {
        WebhookProvider::Stripe => "Stripe",
        WebhookProvider::GitHub => "GitHub",
        WebhookProvider::Clerk => "Clerk",
        WebhookProvider::Resend => "Resend",
        WebhookProvider::SendGrid => "SendGrid",
        WebhookProvider::Twilio => "Twilio",
        WebhookProvider::Svix => "Svix",
    }
}

/// Analyze a captured request and produce a failure diagnosis.
///
/// `local_port` is the port the tunnel forwarded the request to, when known;
/// server-down guidance names it.
///
/// Returns `None` for successful responses (status < 400).
pub fn diagnose(webhook: &CapturedWebhook, local_port: Option<u16>) -> Option<FailureDiagnosis> {
    if webhook.response_status < 400 {
        return None;
    }

    let category = classify_failure(webhook);
    let error_extract = extract_error_from_body(&webhook.response_body, webhook.response_status);
    let guidance = generate_guidance(&category, webhook, local_port);

    Some(FailureDiagnosis {
        category,
        error_extract,
        guidance,
        status: webhook.response_status,
        auto_acked: webhook.auto_acked,
    })
}

/// Borrowed failure fields fed incrementally into [`PatternAccumulator`].
pub struct FailureSample<'a> {
    pub timestamp: &'a str,
    pub path: &'a str,
    pub response_status: u16,
    pub response_body: &'a [u8],
    pub provider: Option<&'a str>,
    pub has_signature_diagnostic: bool,
    pub auto_acked: bool,
}

/// Incremental accumulator that groups failure captures into [`FailurePattern`]
/// clusters without retaining all response bodies in memory simultaneously.
#[derive(Default)]
pub struct PatternAccumulator {
    groups: std::collections::HashMap<String, FailurePattern>,
    fingerprint_buf: String,
}

impl PatternAccumulator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, webhook: &CapturedWebhook) {
        self.push_sample(FailureSample {
            timestamp: &webhook.timestamp,
            path: &webhook.path,
            response_status: webhook.response_status,
            response_body: &webhook.response_body,
            provider: webhook.provider.map(provider_name),
            has_signature_diagnostic: webhook.signature_diagnostic.is_some(),
            auto_acked: webhook.auto_acked,
        });
    }

    pub fn push_sample(&mut self, sample: FailureSample<'_>) {
        if sample.response_status < 400 {
            return;
        }
        let error_extract = extract_error_from_body(sample.response_body, sample.response_status);
        let error_key = error_extract
            .as_ref()
            .map_or("", |extract| extract.message.as_str());
        write_fingerprint(
            &mut self.fingerprint_buf,
            sample.response_status,
            sample.path,
            error_key,
        );

        match self.groups.get_mut(self.fingerprint_buf.as_str()) {
            Some(pattern) => {
                pattern.count += 1;
                if sample.timestamp < pattern.first_seen.as_str() {
                    pattern.first_seen.clear();
                    pattern.first_seen.push_str(sample.timestamp);
                }
                if sample.timestamp > pattern.last_seen.as_str() {
                    pattern.last_seen.clear();
                    pattern.last_seen.push_str(sample.timestamp);
                }
                if !pattern.paths.iter().any(|p| p == sample.path) {
                    pattern.paths.push(sample.path.to_owned());
                }
            }
            None => {
                let category = classify_failure_fields(
                    sample.auto_acked,
                    sample.has_signature_diagnostic,
                    sample.response_status,
                    sample.response_body,
                );
                let fingerprint = self.fingerprint_buf.clone();
                self.groups.insert(
                    fingerprint.clone(),
                    FailurePattern {
                        fingerprint,
                        category,
                        status: sample.response_status,
                        count: 1,
                        first_seen: sample.timestamp.to_owned(),
                        last_seen: sample.timestamp.to_owned(),
                        paths: vec![sample.path.to_owned()],
                        error_extract,
                        provider: sample.provider.map(str::to_owned),
                    },
                );
            }
        }
    }

    pub fn finish(self) -> Vec<FailurePattern> {
        let mut patterns: Vec<FailurePattern> = self
            .groups
            .into_values()
            .map(|mut pattern| {
                pattern.paths.sort();
                pattern
            })
            .collect();
        patterns.sort_by_key(|pattern| std::cmp::Reverse(pattern.count));
        patterns
    }
}

/// Analyze a batch of requests and detect failure patterns.
///
/// Groups related failures by error fingerprint (status + path + error pattern)
/// and returns incident-like clusters.
pub fn detect_patterns(webhooks: &[CapturedWebhook]) -> Vec<FailurePattern> {
    let mut accumulator = PatternAccumulator::new();
    for wh in webhooks {
        accumulator.push(wh);
    }
    accumulator.finish()
}

/// Failure diagnosis for a single request.
#[derive(Debug, Serialize)]
pub struct FailureDiagnosis {
    /// High-level failure category.
    pub category: FailureCategory,
    /// Extracted error message or stack trace from the response body.
    pub error_extract: Option<ErrorExtract>,
    /// Actionable guidance for the developer.
    pub guidance: String,
    /// The HTTP status code.
    pub status: u16,
    /// Whether this request was auto-acked (server was down).
    pub auto_acked: bool,
}

/// High-level failure classification.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureCategory {
    /// Local dev server returned a 502 "not running" response.
    ServerDown,
    /// Request was auto-acked because the server was unreachable.
    AutoAcked,
    /// Local dev server timed out (no response within 30s).
    Timeout,
    /// Handler returned a 4xx client error.
    ClientError,
    /// Handler returned a 5xx server error with a parseable error/stack trace.
    ServerError,
    /// Handler returned a 5xx with no parseable error info.
    ServerErrorOpaque,
    /// Webhook signature validation failed (based on signature_diagnostic).
    SignatureFailure,
}

/// Extracted error information from a response body.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorExtract {
    /// The error message (first line or `message` field).
    pub message: String,
    /// Stack trace lines (if found).
    pub stack_trace: Option<Vec<String>>,
    /// The raw error type/name (e.g., "TypeError", "ValidationError").
    pub error_type: Option<String>,
}

/// A group of related failures (incident-like cluster).
#[derive(Debug, Serialize)]
pub struct FailurePattern {
    /// Unique fingerprint for this failure group.
    pub fingerprint: String,
    /// Failure category shared by all members.
    pub category: FailureCategory,
    /// HTTP status code (from the first occurrence).
    pub status: u16,
    /// Number of occurrences.
    pub count: usize,
    /// Timestamp of the first occurrence.
    pub first_seen: String,
    /// Timestamp of the most recent occurrence.
    pub last_seen: String,
    /// Unique request paths affected.
    pub paths: Vec<String>,
    /// Error extract from the first occurrence.
    pub error_extract: Option<ErrorExtract>,
    /// Provider name (if detected).
    pub provider: Option<String>,
}

// ── Classification ────────────────────────────────────────────────────

fn classify_failure(webhook: &CapturedWebhook) -> FailureCategory {
    classify_failure_fields(
        webhook.auto_acked,
        webhook.signature_diagnostic.is_some(),
        webhook.response_status,
        &webhook.response_body,
    )
}

#[inline]
fn finder_contains(
    cell: &OnceLock<Finder<'static>>,
    needle: &'static [u8],
    haystack: &[u8],
) -> bool {
    cell.get_or_init(|| Finder::new(needle))
        .find(haystack)
        .is_some()
}

fn classify_failure_fields(
    auto_acked: bool,
    has_signature_diagnostic: bool,
    response_status: u16,
    response_body: &[u8],
) -> FailureCategory {
    static NOT_RUNNING: OnceLock<Finder<'static>> = OnceLock::new();
    static BAD_GATEWAY: OnceLock<Finder<'static>> = OnceLock::new();
    static TIMED_OUT: OnceLock<Finder<'static>> = OnceLock::new();
    static ERROR_UPPER: OnceLock<Finder<'static>> = OnceLock::new();
    static ERROR_LOWER: OnceLock<Finder<'static>> = OnceLock::new();
    static STACK: OnceLock<Finder<'static>> = OnceLock::new();

    if auto_acked {
        return FailureCategory::AutoAcked;
    }

    if has_signature_diagnostic {
        return FailureCategory::SignatureFailure;
    }

    if response_status == 502 {
        if finder_contains(
            &NOT_RUNNING,
            b"local dev server is not running",
            response_body,
        ) || finder_contains(&BAD_GATEWAY, b"502 Bad Gateway", response_body)
        {
            return FailureCategory::ServerDown;
        }
        if finder_contains(&TIMED_OUT, b"timed out", response_body) {
            return FailureCategory::Timeout;
        }
    }

    if (400..500).contains(&response_status) {
        return FailureCategory::ClientError;
    }

    if response_status >= 500 {
        if finder_contains(&ERROR_UPPER, b"Error", response_body)
            || finder_contains(&ERROR_LOWER, b"error", response_body)
            || finder_contains(&STACK, b"stack", response_body)
        {
            return FailureCategory::ServerError;
        }
        return FailureCategory::ServerErrorOpaque;
    }

    FailureCategory::ServerErrorOpaque
}

// ── Error extraction ──────────────────────────────────────────────────

fn extract_error_from_body(body: &[u8], status: u16) -> Option<ErrorExtract> {
    if body.is_empty() || status < 400 {
        return None;
    }

    // Stream-project only error-related JSON fields so large response payloads
    // (up to tens of MiB of unrelated data) never materialize a full DOM tree.
    if let Ok(projected) = serde_json::from_slice::<ProjectedJsonDocument>(body) {
        return projected.into_error_extract();
    }

    // Plain text fallback (stack traces, error messages), borrowing UTF-8 without copying.
    match std::str::from_utf8(body) {
        Ok(text) => extract_from_text(text),
        Err(_) => {
            let text = String::from_utf8_lossy(body);
            extract_from_text(&text)
        }
    }
}

#[cfg(test)]
fn extract_from_json(json: &serde_json::Value) -> Option<ErrorExtract> {
    let bytes = serde_json::to_vec(json).ok()?;
    serde_json::from_slice::<ProjectedJsonDocument>(&bytes)
        .ok()?
        .into_error_extract()
}

/// Strictly validates and discards any JSON value via `deserialize_any`,
/// matching `serde_json::Value`'s rejection of lone UTF-16 surrogates,
/// out-of-range numbers, and nesting depth limits without retaining a DOM tree.
struct StrictIgnoredJson;

impl<'de> Deserialize<'de> for StrictIgnoredJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictIgnoredJson;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any valid JSON value")
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictIgnoredJson)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(StrictIgnoredJson)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<StrictIgnoredJson, StrictIgnoredJson>()?
                    .is_some()
                {}
                Ok(StrictIgnoredJson)
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Captures an optional JSON string value while strictly validating and
/// skipping any non-string value in O(1) memory.
struct OptionalJsonString(Option<String>);

impl<'de> Deserialize<'de> for OptionalJsonString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = OptionalJsonString;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(Some(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(Some(v)))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(OptionalJsonString(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(OptionalJsonString(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<StrictIgnoredJson, StrictIgnoredJson>()?
                    .is_some()
                {}
                Ok(OptionalJsonString(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum ErrorObjKey {
    Message,
    Type,
    Name,
    Other,
}

impl<'de> Deserialize<'de> for ErrorObjKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = ErrorObjKey;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "message" => ErrorObjKey::Message,
                    "type" => ErrorObjKey::Type,
                    "name" => ErrorObjKey::Name,
                    _ => ErrorObjKey::Other,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

enum EntryKey {
    Message,
    Other,
}

impl<'de> Deserialize<'de> for EntryKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = EntryKey;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(if v == "message" {
                    EntryKey::Message
                } else {
                    EntryKey::Other
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

enum TopKey {
    Error,
    Message,
    Errors,
    Name,
    Type,
    Code,
    ErrorType,
    Stack,
    Other,
}

impl<'de> Deserialize<'de> for TopKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = TopKey;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object key")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(match v {
                    "error" => TopKey::Error,
                    "message" => TopKey::Message,
                    "errors" => TopKey::Errors,
                    "name" => TopKey::Name,
                    "type" => TopKey::Type,
                    "code" => TopKey::Code,
                    "errorType" => TopKey::ErrorType,
                    "stack" => TopKey::Stack,
                    _ => TopKey::Other,
                })
            }
        }
        deserializer.deserialize_str(V)
    }
}

enum ProjectedErrorField {
    String(String),
    Object {
        message: Option<String>,
        error_type: Option<String>,
        name: Option<String>,
    },
    Other,
}

impl<'de> Deserialize<'de> for ProjectedErrorField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ProjectedErrorField;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(ProjectedErrorField::String(v.to_owned()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(ProjectedErrorField::String(v))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut message = None;
                let mut error_type = None;
                let mut name = None;
                while let Some(key) = map.next_key::<ErrorObjKey>()? {
                    match key {
                        ErrorObjKey::Message => message = map.next_value::<OptionalJsonString>()?.0,
                        ErrorObjKey::Type => error_type = map.next_value::<OptionalJsonString>()?.0,
                        ErrorObjKey::Name => name = map.next_value::<OptionalJsonString>()?.0,
                        ErrorObjKey::Other => {
                            let _ = map.next_value::<StrictIgnoredJson>()?;
                        }
                    }
                }
                Ok(ProjectedErrorField::Object {
                    message,
                    error_type,
                    name,
                })
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ProjectedErrorField::Other)
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ProjectedErrorField::Other)
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ProjectedErrorField::Other)
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ProjectedErrorField::Other)
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ProjectedErrorField::Other)
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ProjectedErrorField::Other)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(ProjectedErrorField::Other)
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Extracts `errors[0].message` if `errors` is a JSON array whose first element
/// is an object with a string `message`, skipping all remaining elements.
struct FirstArrayErrorMessage(Option<String>);

impl<'de> Deserialize<'de> for FirstArrayErrorMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FirstEntry(Option<String>);
        impl<'de> Deserialize<'de> for FirstEntry {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct EntryV;
                impl<'de> Visitor<'de> for EntryV {
                    type Value = FirstEntry;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value")
                    }
                    fn visit_map<A: MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut message = None;
                        while let Some(key) = map.next_key::<EntryKey>()? {
                            match key {
                                EntryKey::Message => {
                                    message = map.next_value::<OptionalJsonString>()?.0;
                                }
                                EntryKey::Other => {
                                    let _ = map.next_value::<StrictIgnoredJson>()?;
                                }
                            }
                        }
                        Ok(FirstEntry(message))
                    }
                    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                        Ok(FirstEntry(None))
                    }
                    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(FirstEntry(None))
                    }
                    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(FirstEntry(None))
                    }
                    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(FirstEntry(None))
                    }
                    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                        Ok(FirstEntry(None))
                    }
                    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                        Ok(FirstEntry(None))
                    }
                    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                        Ok(FirstEntry(None))
                    }
                    fn visit_seq<A: SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                        Ok(FirstEntry(None))
                    }
                }
                deserializer.deserialize_any(EntryV)
            }
        }

        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FirstArrayErrorMessage;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let first = seq.next_element::<FirstEntry>()?.and_then(|entry| entry.0);
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(FirstArrayErrorMessage(first))
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FirstArrayErrorMessage(None))
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(FirstArrayErrorMessage(None))
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(FirstArrayErrorMessage(None))
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(FirstArrayErrorMessage(None))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(FirstArrayErrorMessage(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FirstArrayErrorMessage(None))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(FirstArrayErrorMessage(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map
                    .next_entry::<StrictIgnoredJson, StrictIgnoredJson>()?
                    .is_some()
                {}
                Ok(FirstArrayErrorMessage(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Default)]
struct ProjectedJsonDocument {
    error: Option<ProjectedErrorField>,
    message: Option<String>,
    first_array_message: Option<String>,
    name: Option<String>,
    kind: Option<String>,
    code: Option<String>,
    error_type: Option<String>,
    stack: Option<String>,
}

impl ProjectedJsonDocument {
    fn into_error_extract(self) -> Option<ErrorExtract> {
        let mut message = None;
        let mut error_type = None;

        if let Some(err) = self.error {
            match err {
                ProjectedErrorField::String(s) => message = Some(s),
                ProjectedErrorField::Object {
                    message: nested_message,
                    error_type: nested_type,
                    name: nested_name,
                } => {
                    message = nested_message;
                    if let Some(t) = nested_type {
                        error_type = Some(t);
                    }
                    if let Some(n) = nested_name {
                        error_type = Some(n);
                    }
                }
                ProjectedErrorField::Other => {}
            }
        }

        if message.is_none() {
            message = self.message;
        }
        if message.is_none() {
            message = self.first_array_message;
        }
        if error_type.is_none() {
            error_type = self.name.or(self.kind).or(self.code).or(self.error_type);
        }

        let stack_trace = self.stack.and_then(|stack| {
            let lines: Vec<String> = stack.lines().map(str::to_owned).collect();
            (lines.len() > 1).then_some(lines)
        });

        message.map(|msg| ErrorExtract {
            message: msg,
            stack_trace,
            error_type,
        })
    }
}

impl<'de> Deserialize<'de> for ProjectedJsonDocument {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ProjectedJsonDocument;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON document")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut doc = ProjectedJsonDocument::default();
                while let Some(key) = map.next_key::<TopKey>()? {
                    match key {
                        TopKey::Error => doc.error = Some(map.next_value::<ProjectedErrorField>()?),
                        TopKey::Message => doc.message = map.next_value::<OptionalJsonString>()?.0,
                        TopKey::Errors => {
                            doc.first_array_message = map.next_value::<FirstArrayErrorMessage>()?.0;
                        }
                        TopKey::Name => doc.name = map.next_value::<OptionalJsonString>()?.0,
                        TopKey::Type => doc.kind = map.next_value::<OptionalJsonString>()?.0,
                        TopKey::Code => doc.code = map.next_value::<OptionalJsonString>()?.0,
                        TopKey::ErrorType => {
                            doc.error_type = map.next_value::<OptionalJsonString>()?.0;
                        }
                        TopKey::Stack => doc.stack = map.next_value::<OptionalJsonString>()?.0,
                        TopKey::Other => {
                            let _ = map.next_value::<StrictIgnoredJson>()?;
                        }
                    }
                }
                Ok(doc)
            }
            fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(ProjectedJsonDocument::default())
            }
            fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(ProjectedJsonDocument::default())
            }
            fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(ProjectedJsonDocument::default())
            }
            fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(ProjectedJsonDocument::default())
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
                Ok(ProjectedJsonDocument::default())
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ProjectedJsonDocument::default())
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(ProjectedJsonDocument::default())
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<StrictIgnoredJson>()?.is_some() {}
                Ok(ProjectedJsonDocument::default())
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Extract error info from plain text (HTML error pages, raw stack traces)
/// in a single streaming pass without collecting every line of the body.
fn extract_from_text(text: &str) -> Option<ErrorExtract> {
    if text.is_empty() {
        return None;
    }

    let mut lines = text.lines();
    let mut first_non_empty: Option<&str> = None;
    let mut prev_line: Option<&str> = None;

    while let Some(line) = lines.next() {
        if first_non_empty.is_none() && !line.trim().is_empty() {
            first_non_empty = Some(line);
        }
        if line.contains("    at ") || line.starts_with("Traceback") {
            let message = prev_line.unwrap_or(line).trim().to_string();
            let mut stack_lines = Vec::with_capacity(20);
            stack_lines.push(line.to_string());
            for extra in lines.take(19) {
                stack_lines.push(extra.to_string());
            }
            let error_type = message
                .split_once(':')
                .filter(|(name, _)| {
                    name.chars().all(|c| c.is_alphanumeric())
                        && name.chars().next().is_some_and(|c| c.is_uppercase())
                })
                .map(|(name, _)| name.to_string());

            return Some(ErrorExtract {
                message,
                stack_trace: Some(stack_lines),
                error_type,
            });
        }
        prev_line = Some(line);
    }

    let first_line = first_non_empty?;
    Some(ErrorExtract {
        message: first_line.trim().to_string(),
        stack_trace: None,
        error_type: None,
    })
}

// ── Fingerprinting ────────────────────────────────────────────────────

/// Compute a fingerprint for grouping related failures into `out`.
fn write_fingerprint(out: &mut String, status: u16, path: &str, error_key: &str) {
    let error_prefix = if error_key.len() > 80 {
        &error_key[..error_key.floor_char_boundary(80)]
    } else {
        error_key
    };
    out.clear();
    let _ = write!(out, "{status}:{path}:{error_prefix}");
}

#[cfg(test)]
fn compute_fingerprint(webhook: &CapturedWebhook) -> String {
    let error_key = extract_error_from_body(&webhook.response_body, webhook.response_status)
        .map(|e| e.message)
        .unwrap_or_default();
    let mut out = String::new();
    write_fingerprint(&mut out, webhook.response_status, &webhook.path, &error_key);
    out
}

// ── Guidance generation ───────────────────────────────────────────────

fn generate_guidance(
    category: &FailureCategory,
    webhook: &CapturedWebhook,
    local_port: Option<u16>,
) -> String {
    match category {
        FailureCategory::ServerDown => {
            let cause = match local_port {
                Some(port) => format!(
                    "Nothing accepted the connection on local port {port}, so your dev server is not running"
                ),
                None => "Your local dev server is not running".to_string(),
            };
            format!(
                "{cause}. Start it and try again, \
                 or use --auto-ack to prevent webhook providers from retrying."
            )
        }
        FailureCategory::AutoAcked => {
            "This request was auto-acknowledged (200 OK) because your local server was down. \
             The provider won't retry. Use 'Replay' to send it to your server when ready."
                .to_string()
        }
        FailureCategory::Timeout => {
            "Your handler didn't respond within 30 seconds. Check for blocking I/O, \
             infinite loops, or missing await statements in your handler."
                .to_string()
        }
        FailureCategory::SignatureFailure => {
            if let Some(ref diag) = webhook.signature_diagnostic {
                diag.clone()
            } else {
                "Webhook signature validation failed. Check that your signing secret \
                 matches the one configured in the provider dashboard."
                    .to_string()
            }
        }
        FailureCategory::ClientError => {
            format!(
                "Your handler returned {}. This is likely a validation error or \
                 missing route. Check your handler for the path '{}'.",
                webhook.response_status, webhook.path
            )
        }
        FailureCategory::ServerError => {
            "Your handler threw an unhandled error. Check the error details below \
             and the stack trace for the exact failure point."
                .to_string()
        }
        FailureCategory::ServerErrorOpaque => {
            format!(
                "Your handler returned {} with no parseable error message. \
                 Add error logging to your handler for '{}' to capture the failure.",
                webhook.response_status, webhook.path
            )
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_webhook(status: u16, body: &[u8]) -> CapturedWebhook {
        CapturedWebhook {
            id: "test".to_string(),
            timestamp: "2026-04-06T12:00:00Z".to_string(),
            method: "POST".to_string(),
            path: "/api/webhook".to_string(),
            request_headers: HashMap::new(),
            request_body: Vec::new(),
            response_status: status,
            response_headers: HashMap::new(),
            response_body: body.to_vec(),
            duration_ms: 42,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        }
    }

    // ── Classification tests ────────────────────────────────

    #[test]
    fn classify_200_returns_none() {
        let wh = make_webhook(200, b"ok");
        assert!(diagnose(&wh, None).is_none());
    }

    #[test]
    fn classify_server_down() {
        let wh = make_webhook(502, b"502 Bad Gateway: local dev server is not running");
        let diag = diagnose(&wh, Some(4321)).unwrap();
        assert_eq!(diag.category, FailureCategory::ServerDown);
        assert!(diag.guidance.contains("not running"));
    }

    #[test]
    fn server_down_guidance_names_the_local_port_the_tunnel_forwarded_to() {
        let wh = make_webhook(502, b"502 Bad Gateway: local dev server is not running");

        let diag = diagnose(&wh, Some(4321)).unwrap();

        assert!(
            diag.guidance.starts_with(
                "Nothing accepted the connection on local port 4321, so your dev server is not running"
            ),
            "{}",
            diag.guidance
        );
    }

    #[test]
    fn server_down_guidance_without_a_known_port_names_no_port() {
        let wh = make_webhook(502, b"502 Bad Gateway: local dev server is not running");

        let diag = diagnose(&wh, None).unwrap();

        assert!(
            diag.guidance
                .starts_with("Your local dev server is not running."),
            "{}",
            diag.guidance
        );
    }

    #[test]
    fn classify_auto_acked() {
        let mut wh = make_webhook(200, br#"{"ok":true}"#);
        wh.auto_acked = true;
        wh.response_status = 200;
        // auto_acked webhooks have 200 status but we still want to diagnose them
        // Actually, diagnose returns None for < 400. Let's test with a real scenario.
        // When auto_acked, the status is 200 (sent to provider), but we want to flag it.
        // The diagnose function only fires for >= 400, so auto_acked 200s won't trigger.
        // This is correct — auto_acked shows up in the UI via the auto_acked field.
        // Let's test a case where the server was temporarily down and returned 502
        // before auto-ack was enabled.
        let mut wh2 = make_webhook(502, b"");
        wh2.auto_acked = true;
        let diag = diagnose(&wh2, None).unwrap();
        assert_eq!(diag.category, FailureCategory::AutoAcked);
    }

    #[test]
    fn classify_timeout() {
        let wh = make_webhook(502, b"request to localhost:3000/api/webhook timed out");
        let diag = diagnose(&wh, None).unwrap();
        assert_eq!(diag.category, FailureCategory::Timeout);
    }

    #[test]
    fn classify_signature_failure() {
        let mut wh = make_webhook(401, b"Unauthorized");
        wh.signature_diagnostic = Some("HMAC mismatch".to_string());
        let diag = diagnose(&wh, None).unwrap();
        assert_eq!(diag.category, FailureCategory::SignatureFailure);
        assert!(diag.guidance.contains("HMAC mismatch"));
    }

    #[test]
    fn classify_client_error() {
        let wh = make_webhook(404, b"Not Found");
        let diag = diagnose(&wh, None).unwrap();
        assert_eq!(diag.category, FailureCategory::ClientError);
    }

    #[test]
    fn classify_server_error_with_message() {
        let body = br#"{"error":"Cannot read property 'id' of undefined"}"#;
        let wh = make_webhook(500, body);
        let diag = diagnose(&wh, None).unwrap();
        assert_eq!(diag.category, FailureCategory::ServerError);
    }

    #[test]
    fn classify_server_error_opaque() {
        let wh = make_webhook(500, b"");
        let diag = diagnose(&wh, None).unwrap();
        assert_eq!(diag.category, FailureCategory::ServerErrorOpaque);
    }

    // ── JSON error extraction ───────────────────────────────

    #[test]
    fn extract_json_error_string() {
        let json = serde_json::json!({"error": "something broke"});
        let extract = extract_from_json(&json).unwrap();
        assert_eq!(extract.message, "something broke");
    }

    #[test]
    fn extract_json_error_object() {
        let json = serde_json::json!({
            "error": {
                "message": "Invalid API key",
                "type": "authentication_error"
            }
        });
        let extract = extract_from_json(&json).unwrap();
        assert_eq!(extract.message, "Invalid API key");
        assert_eq!(extract.error_type, Some("authentication_error".to_string()));
    }

    #[test]
    fn extract_json_message_field() {
        let json = serde_json::json!({"message": "Validation failed", "statusCode": 400});
        let extract = extract_from_json(&json).unwrap();
        assert_eq!(extract.message, "Validation failed");
    }

    #[test]
    fn extract_json_errors_array() {
        let json = serde_json::json!({
            "errors": [
                {"message": "email is required"},
                {"message": "name too short"}
            ]
        });
        let extract = extract_from_json(&json).unwrap();
        assert_eq!(extract.message, "email is required");
    }

    #[test]
    fn extract_json_with_stack() {
        let json = serde_json::json!({
            "error": "TypeError: Cannot read properties of null",
            "stack": "TypeError: Cannot read properties of null\n    at handler (/app/src/webhook.ts:42:10)\n    at processTicksAndRejections (node:internal/process/task_queues:95:5)"
        });
        let extract = extract_from_json(&json).unwrap();
        assert!(extract.stack_trace.is_some());
        assert!(extract.stack_trace.unwrap().len() >= 2);
    }

    #[test]
    fn extract_json_with_name_field() {
        let json = serde_json::json!({
            "message": "something failed",
            "name": "ValidationError"
        });
        let extract = extract_from_json(&json).unwrap();
        assert_eq!(extract.error_type, Some("ValidationError".to_string()));
    }

    #[test]
    fn extract_json_no_error_fields() {
        let json = serde_json::json!({"data": {"id": 123}});
        assert!(extract_from_json(&json).is_none());
    }

    // ── Text error extraction ───────────────────────────────

    #[test]
    fn extract_text_stack_trace() {
        let text = "TypeError: Cannot read property 'id' of null\n    at handler (/app/src/webhook.ts:42:10)\n    at processTicksAndRejections (node:internal)";
        let extract = extract_from_text(text).unwrap();
        assert_eq!(extract.error_type, Some("TypeError".to_string()));
        assert!(extract.stack_trace.is_some());
    }

    #[test]
    fn extract_text_plain_message() {
        let text = "Internal Server Error";
        let extract = extract_from_text(text).unwrap();
        assert_eq!(extract.message, "Internal Server Error");
        assert!(extract.stack_trace.is_none());
    }

    #[test]
    fn extract_text_empty() {
        assert!(extract_from_text("").is_none());
    }

    // ── Pattern detection ───────────────────────────────────

    #[test]
    fn detect_patterns_groups_same_errors() {
        let w1 = {
            let mut w = make_webhook(500, br#"{"error":"db connection lost"}"#);
            w.id = "w1".to_string();
            w.timestamp = "2026-04-06T12:00:00Z".to_string();
            w
        };
        let w2 = {
            let mut w = make_webhook(500, br#"{"error":"db connection lost"}"#);
            w.id = "w2".to_string();
            w.timestamp = "2026-04-06T12:00:05Z".to_string();
            w
        };
        let w3 = {
            let mut w = make_webhook(500, br#"{"error":"null pointer"}"#);
            w.id = "w3".to_string();
            w
        };
        let w4 = make_webhook(200, b"ok"); // Not a failure

        let patterns = detect_patterns(&[w1, w2, w3, w4]);

        // Two groups: "db connection lost" (count=2) and "null pointer" (count=1)
        assert_eq!(patterns.len(), 2);
        assert_eq!(patterns[0].count, 2); // Most frequent first
        assert_eq!(patterns[1].count, 1);
    }

    #[test]
    fn detect_patterns_empty_input() {
        let patterns = detect_patterns(&[]);
        assert!(patterns.is_empty());
    }

    #[test]
    fn detect_patterns_no_failures() {
        let w1 = make_webhook(200, b"ok");
        let w2 = make_webhook(201, b"created");
        let patterns = detect_patterns(&[w1, w2]);
        assert!(patterns.is_empty());
    }

    #[test]
    fn detect_patterns_time_range() {
        let w1 = {
            let mut w = make_webhook(500, br#"{"error":"boom"}"#);
            w.id = "w1".to_string();
            w.timestamp = "2026-04-06T12:00:00Z".to_string();
            w
        };
        let w2 = {
            let mut w = make_webhook(500, br#"{"error":"boom"}"#);
            w.id = "w2".to_string();
            w.timestamp = "2026-04-06T12:05:00Z".to_string();
            w
        };

        let patterns = detect_patterns(&[w1, w2]);
        assert_eq!(patterns.len(), 1);
        assert_eq!(patterns[0].first_seen, "2026-04-06T12:00:00Z");
        assert_eq!(patterns[0].last_seen, "2026-04-06T12:05:00Z");
    }

    // ── Fingerprint stability ───────────────────────────────

    #[test]
    fn fingerprint_stable_across_different_bodies() {
        // Same error, different request bodies → same fingerprint
        let mut w1 = make_webhook(500, br#"{"error":"timeout"}"#);
        w1.request_body = b"body_a".to_vec();
        let mut w2 = make_webhook(500, br#"{"error":"timeout"}"#);
        w2.request_body = b"body_b".to_vec();

        assert_eq!(compute_fingerprint(&w1), compute_fingerprint(&w2));
    }

    #[test]
    fn fingerprint_differs_for_different_errors() {
        let w1 = make_webhook(500, br#"{"error":"timeout"}"#);
        let w2 = make_webhook(500, br#"{"error":"null pointer"}"#);
        assert_ne!(compute_fingerprint(&w1), compute_fingerprint(&w2));
    }

    #[test]
    fn fingerprint_differs_for_different_paths() {
        let mut w1 = make_webhook(500, br#"{"error":"boom"}"#);
        w1.path = "/api/webhook".to_string();
        let mut w2 = make_webhook(500, br#"{"error":"boom"}"#);
        w2.path = "/api/other".to_string();
        assert_ne!(compute_fingerprint(&w1), compute_fingerprint(&w2));
    }

    #[test]
    fn fingerprint_truncates_multibyte_utf8_errors_without_panicking() {
        let message = format!("{}ééé", "a".repeat(79));
        let body = serde_json::json!({ "error": message }).to_string();
        let wh = make_webhook(500, body.as_bytes());
        let fp = compute_fingerprint(&wh);
        assert!(fp.starts_with("500:/api/webhook:"));
        assert!(fp.len() <= "500:/api/webhook:".len() + 80);
    }

    #[test]
    fn projected_json_rejects_lone_surrogate_in_ignored_field_and_falls_back_to_text() {
        let body = br#"{"message":"structured","ignored":"\uD800"}"#;
        assert!(
            serde_json::from_slice::<serde_json::Value>(body).is_err(),
            "serde_json::Value must reject lone surrogate in ignored field"
        );
        let extract = extract_error_from_body(body, 500);
        assert_ne!(
            extract.as_ref().map(|e| e.message.as_str()),
            Some("structured"),
            "projected JSON must reject lone surrogate in ignored field and fall back to text"
        );
    }
}
