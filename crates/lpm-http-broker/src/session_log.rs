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

/// Incremental polling cursor into a [`SessionLog`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionLogCursor {
    pub entry_seq: u64,
    pub observed_hosts_count: usize,
    pub passthrough_count: usize,
}

/// Incremental slice of session log events recorded strictly after a
/// [`SessionLogCursor`].
#[derive(Debug, Clone, Default)]
pub struct SessionLogDelta {
    pub entries: Vec<SessionLogEntry>,
    pub observed_hosts: Vec<String>,
    pub passthrough_failures: Vec<PassthroughFailureEvent>,
    pub next_cursor: SessionLogCursor,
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
    next_entry_seq: u64,
    entries: VecDeque<(u64, SessionLogEntry)>,
    observed_hosts: BTreeMap<String, u64>,
    observed_hosts_order: Vec<String>,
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
            guard.observed_hosts.insert(h.clone(), 1);
            guard.observed_hosts_order.push(h);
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
        guard.next_entry_seq = guard.next_entry_seq.saturating_add(1);
        let seq = guard.next_entry_seq;
        if guard.entries.len() >= MAX_LOG_ENTRIES {
            guard.entries.pop_front();
        }
        guard.entries.push_back((seq, entry));
    }

    pub fn snapshot(&self) -> SessionLogSnapshot {
        let guard = self.inner.lock();
        SessionLogSnapshot {
            entries: guard.entries.iter().map(|(_, e)| e.clone()).collect(),
            observed_hosts: guard.observed_hosts.clone(),
            binding_usage: guard.binding_usage.clone(),
            passthrough_failures: guard.passthrough_failures.clone(),
        }
    }

    /// Returns only the log entries, observed hosts, and passthrough failures
    /// recorded strictly after `cursor`, continuing cleanly past the 2,048-entry
    /// ring-buffer wrap point.
    pub fn snapshot_since(&self, cursor: SessionLogCursor) -> SessionLogDelta {
        let guard = self.inner.lock();
        let entries = if guard.next_entry_seq > cursor.entry_seq {
            guard
                .entries
                .iter()
                .filter(|(seq, _)| *seq > cursor.entry_seq)
                .map(|(_, e)| e.clone())
                .collect()
        } else {
            Vec::new()
        };
        let observed_hosts = if guard.observed_hosts_order.len() > cursor.observed_hosts_count {
            guard.observed_hosts_order[cursor.observed_hosts_count..].to_vec()
        } else {
            Vec::new()
        };
        let passthrough_failures = if guard.passthrough_failures.len() > cursor.passthrough_count {
            guard.passthrough_failures[cursor.passthrough_count..].to_vec()
        } else {
            Vec::new()
        };
        SessionLogDelta {
            entries,
            observed_hosts,
            passthrough_failures,
            next_cursor: SessionLogCursor {
                entry_seq: guard.next_entry_seq,
                observed_hosts_count: guard.observed_hosts_order.len(),
                passthrough_count: guard.passthrough_failures.len(),
            },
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_log_cursor_continues_reporting_entries_past_ring_buffer_wrap() {
        let log = SessionLog::new();
        for i in 0..(MAX_LOG_ENTRIES + 5) {
            log.record_request(
                Some("API_KEY".to_owned()),
                "api.example.com",
                "GET",
                &format!("/v1/r{i}"),
                Some(200),
                10,
                1,
                SessionOutcome::Substituted,
            );
        }
        let d1 = log.snapshot_since(SessionLogCursor::default());
        assert_eq!(d1.entries.len(), MAX_LOG_ENTRIES);
        assert_eq!(d1.next_cursor.entry_seq, (MAX_LOG_ENTRIES + 5) as u64);

        log.record_request(
            Some("API_KEY".to_owned()),
            "api.example.com",
            "POST",
            "/v1/after-wrap",
            Some(201),
            42,
            2,
            SessionOutcome::Substituted,
        );
        let d2 = log.snapshot_since(d1.next_cursor);
        assert_eq!(d2.entries.len(), 1);
        assert_eq!(d2.entries[0].path_prefix, "/v1/after-wrap");
        assert_eq!(d2.next_cursor.entry_seq, (MAX_LOG_ENTRIES + 6) as u64);
    }
}
