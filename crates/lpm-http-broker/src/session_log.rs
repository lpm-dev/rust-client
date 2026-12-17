//! Structured per-session request log and observed-host tracking.
//!
//! Records ONLY metadata (binding key, host, method, path prefix, status class,
//! bytes, duration, outcome) — NEVER secret values, query strings, headers, or
//! request/response bodies.

use std::collections::{BTreeMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::client_hello::PassthroughFailureEvent;

const MAX_LOG_ENTRIES: usize = 2_048;
const MAX_OBSERVED_HOSTS: usize = 512;
const MAX_PASSTHROUGH_EVENTS: usize = 128;
const MAX_LOGGED_PATH_BYTES: usize = 64;
const MAX_LOGGED_PATH_SEGMENTS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionOutcome {
    Substituted,
    Forwarded,
    Passthrough,
    EndpointMismatch,
    PlacementMismatch,
    PathMismatch,
    PathRejected,
    MethodOverrideRefused,
    Misdirected,
    DecodeRefused,
    CredentialUnusable,
    UpstreamError,
    Websocket,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLogEntry {
    pub timestamp_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_key: Option<String>,
    pub host: String,
    pub method: String,
    pub path_prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_class: Option<String>,
    pub bytes: u64,
    pub duration_ms: u64,
    pub outcome: SessionOutcome,
}

/// Snapshot of a session's log entries, observed CONNECT hostnames, per-binding
/// usage counts, and first-failure passthrough events.
#[derive(Debug, Clone, Default)]
pub struct SessionLogSnapshot {
    pub entries: Vec<SessionLogEntry>,
    pub observed_hosts: BTreeMap<String, u64>,
    pub binding_usage: BTreeMap<String, u64>,
    pub passthrough_failures: Vec<PassthroughFailureEvent>,
}

#[derive(Debug, Default)]
pub struct SessionLog {
    inner: Mutex<SessionLogInner>,
}

#[derive(Debug, Default)]
struct SessionLogInner {
    entries: VecDeque<SessionLogEntry>,
    observed_hosts: BTreeMap<String, u64>,
    binding_usage: BTreeMap<String, u64>,
    passthrough_failures: Vec<PassthroughFailureEvent>,
}

impl SessionLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_observed_host(&self, host: &str) {
        let h = host.to_ascii_lowercase();
        let mut guard = self.inner.lock();
        if let Some(count) = guard.observed_hosts.get_mut(&h) {
            *count = count.saturating_add(1);
        } else if guard.observed_hosts.len() < MAX_OBSERVED_HOSTS {
            guard.observed_hosts.insert(h, 1);
        }
    }

    pub fn record_binding_use(&self, env_key: &str) {
        let mut guard = self.inner.lock();
        let entry = guard.binding_usage.entry(env_key.to_owned()).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    pub fn record_passthrough_failure(&self, event: PassthroughFailureEvent) {
        let mut guard = self.inner.lock();
        if guard.passthrough_failures.len() < MAX_PASSTHROUGH_EVENTS {
            guard.passthrough_failures.push(event);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_request(
        &self,
        binding_key: Option<String>,
        host: &str,
        method: &str,
        canonical_path: &str,
        status_code: Option<u16>,
        bytes: u64,
        duration_ms: u64,
        outcome: SessionOutcome,
    ) {
        let entry = SessionLogEntry {
            timestamp_unix_ms: now_unix_ms(),
            binding_key,
            host: host.to_ascii_lowercase(),
            method: method.to_ascii_uppercase(),
            path_prefix: sanitize_path_prefix(canonical_path),
            status_class: status_code.map(status_to_class),
            bytes,
            duration_ms,
            outcome,
        };
        let mut guard = self.inner.lock();
        if guard.entries.len() >= MAX_LOG_ENTRIES {
            guard.entries.pop_front();
        }
        guard.entries.push_back(entry);
    }

    pub fn snapshot(&self) -> SessionLogSnapshot {
        let guard = self.inner.lock();
        SessionLogSnapshot {
            entries: guard.entries.iter().cloned().collect(),
            observed_hosts: guard.observed_hosts.clone(),
            binding_usage: guard.binding_usage.clone(),
            passthrough_failures: guard.passthrough_failures.clone(),
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn status_to_class(code: u16) -> String {
    format!("{}xx", code / 100)
}

/// Strips any query/fragment and truncates to at most 2 path segments / 64 bytes
/// so command arguments encoded in REST paths (e.g. Upstash) are never logged.
fn sanitize_path_prefix(path: &str) -> String {
    let without_query = path.split(['?', '#']).next().unwrap_or("/");
    let mut prefix = String::new();
    for seg in without_query
        .split('/')
        .filter(|s| !s.is_empty())
        .take(MAX_LOGGED_PATH_SEGMENTS)
    {
        prefix.push('/');
        prefix.push_str(seg);
    }
    if prefix.is_empty() {
        prefix.push('/');
    }
    if prefix.len() <= MAX_LOGGED_PATH_BYTES {
        return prefix;
    }
    let mut end = MAX_LOGGED_PATH_BYTES;
    while end > 0 && !prefix.is_char_boundary(end) {
        end -= 1;
    }
    prefix[..end].to_owned()
}
