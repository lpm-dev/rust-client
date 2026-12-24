//! Shared state for the inspector server.
//!
//! Wraps the tunnel's `WebhookBuffer` (in-memory ring buffer) and provides
//! a broadcast channel for SSE streaming. The state is shared between the
//! axum handlers via `Arc`.

use crate::db::InspectorDb;
use lpm_tunnel::webhook::CapturedWebhook;
use lpm_tunnel::webhook_buffer::WebhookBuffer;
use lpm_tunnel::ws_capture::WsEvent;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock as SyncRwLock};
use tokio::sync::{RwLock, broadcast};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DbRefreshEvent {
    Refresh,
    StorageError,
}

/// Maximum number of requests held in the in-memory ring buffer.
const DEFAULT_BUFFER_CAPACITY: usize = 1000;
const DEFAULT_BUFFER_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of WebSocket events held in memory.
const WS_EVENT_CAPACITY: usize = 5000;
const WS_EVENT_BYTE_BUDGET: usize = 32 * 1024 * 1024;

struct WsEventBuffer {
    events: VecDeque<Arc<WsEvent>>,
    retained_bytes: usize,
    dropped_events: u64,
}

impl WsEventBuffer {
    fn new() -> Self {
        Self {
            events: VecDeque::with_capacity(WS_EVENT_CAPACITY),
            retained_bytes: 0,
            dropped_events: 0,
        }
    }

    fn push(&mut self, event: Arc<WsEvent>) -> bool {
        let event_bytes = event.retained_size_bytes();
        if event_bytes > WS_EVENT_BYTE_BUDGET {
            self.dropped_events = self.dropped_events.saturating_add(1);
            return false;
        }
        while self.events.len() >= WS_EVENT_CAPACITY
            || self.retained_bytes.saturating_add(event_bytes) > WS_EVENT_BYTE_BUDGET
        {
            let Some(evicted) = self.events.pop_front() else {
                break;
            };
            self.retained_bytes = self
                .retained_bytes
                .saturating_sub(evicted.retained_size_bytes());
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        self.retained_bytes += event_bytes;
        self.events.push_back(event);
        true
    }
}

#[cfg(test)]
mod ws_event_buffer_tests {
    use super::*;
    use lpm_tunnel::ws_capture::FrameDirection;

    #[test]
    fn repeated_large_frames_stay_within_the_byte_budget() {
        let payload = vec![b'x'; 1024 * 1024];
        let event = WsEvent::captured_frame(
            "connection".to_string(),
            FrameDirection::Inbound,
            &payload,
            false,
            String::new(),
        );
        let event_bytes = event.retained_size_bytes();
        let mut buffer = WsEventBuffer::new();

        for _ in 0..WS_EVENT_CAPACITY * 2 {
            assert!(buffer.push(Arc::new(event.clone())));
        }

        assert!(buffer.retained_bytes <= WS_EVENT_BYTE_BUDGET);
        assert!(buffer.events.len() <= WS_EVENT_BYTE_BUDGET / event_bytes);
        assert!(buffer.dropped_events > 0);
    }
}

/// Capacity of the SSE broadcast channel.
/// Slow consumers that fall behind this many events will receive a lagged error
/// and must re-fetch via the REST API.
///
/// Set to 512 to handle burst scenarios (e.g., Stripe batch actions sending
/// 150+ webhooks/sec). Events contain compact request summaries instead of
/// request and response bodies.
const SSE_BROADCAST_CAPACITY: usize = 512;

/// Shared inspector state, cheaply cloneable via `Arc`.
#[derive(Clone)]
pub struct InspectorState {
    inner: Arc<Inner>,
}

/// Inspector session update that restores the previous state unless accepted.
pub struct PublishedInspectorSession {
    state: InspectorState,
    session_id: String,
    tunnel_url: String,
    inserted_session: bool,
    finalized: bool,
}

struct Inner {
    /// In-memory ring buffer of recent requests. Bounded to prevent OOM.
    buffer: RwLock<WebhookBuffer>,
    /// Broadcast channel for real-time SSE streaming to browser clients.
    /// Uses `broadcast` so multiple browser tabs can subscribe independently.
    sse_tx: broadcast::Sender<Arc<crate::api::RequestSummary>>,
    /// SQLite database for persistent storage and full-text search.
    /// `None` only for explicitly in-memory state.
    db: Option<InspectorDb>,
    /// Whether SSE should watch SQLite for captures written by another process.
    observe_database: bool,
    /// Shared broadcast channel for external-database revision notifications.
    db_refresh_tx: broadcast::Sender<DbRefreshEvent>,
    /// Whether a single shared observer task is currently polling `db_refresh_tx`.
    db_watcher_running: AtomicBool,
    /// WebSocket events ring buffer (bounded, FIFO eviction).
    ws_events: RwLock<WsEventBuffer>,
    /// Broadcast channel for real-time WS event streaming to browser.
    ws_sse_tx: broadcast::Sender<Arc<WsEvent>>,
    /// Active session ID for tagging requests.
    session_id: SyncRwLock<Option<String>>,
    /// Serializes session deletion (flush + delete + live eviction) against
    /// live capture publication so a queued capture for a deleted session can
    /// neither escape eviction nor fail a later batch's foreign key check.
    session_mutation_gate: RwLock<()>,
    /// Incremented under `session_mutation_gate.write()` after every committed
    /// deletion so durable captures (which commit SQLite rows outside the gate)
    /// can detect concurrent deletion before publishing into the live buffer.
    deletion_epoch: AtomicU64,
    /// The local endpoint being tunneled and replayed.
    local_target: Arc<SyncRwLock<lpm_common::LocalTarget>>,
    /// The tunnel URL (set after connection).
    pub tunnel_url: SyncRwLock<Option<String>>,
    /// Per-process random auth token gating every `/api/*` route — closes
    /// the same-UID attacker on shared hosts (loopback bind alone is not
    /// enough on CI runners / dev containers).
    auth_token: String,
    /// Optional explicit masking pattern set attached to this inspector
    /// instance (in addition to globally active process masking patterns).
    mask_patterns: SyncRwLock<Option<Arc<lpm_common::secret_mask::PatternSet>>>,
    /// Lock-free fast-path gate indicating whether `mask_patterns` is `Some`.
    has_explicit_mask_patterns: AtomicBool,
    /// Fail-closed gate set when a protected project's masking patterns could
    /// not be loaded: every captured/read payload is redacted to a placeholder.
    fail_closed_masking: AtomicBool,
}

fn generate_auth_token() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn fail_closed_fingerprint_tag(raw_fingerprint: &str) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher as _;
    use std::sync::LazyLock;

    static STATE: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    format!("{:016x}", STATE.hash_one(raw_fingerprint))
}

impl InspectorState {
    /// Create inspector state whose local endpoint is not resolved yet.
    pub fn pending() -> Self {
        Self::new(0)
    }

    /// Create a new inspector state without persistence.
    pub fn new(local_port: u16) -> Self {
        Self::new_for_target(lpm_common::LocalTarget::loopback(
            lpm_common::LocalScheme::Http,
            local_port,
        ))
    }

    /// Create in-memory inspector state for a complete local endpoint.
    pub fn new_for_target(local_target: lpm_common::LocalTarget) -> Self {
        let (sse_tx, _) = broadcast::channel(SSE_BROADCAST_CAPACITY);
        let (ws_sse_tx, _) = broadcast::channel(SSE_BROADCAST_CAPACITY);
        let (db_refresh_tx, _) = broadcast::channel(16);
        Self {
            inner: Arc::new(Inner {
                buffer: RwLock::new(WebhookBuffer::with_limits(
                    DEFAULT_BUFFER_CAPACITY,
                    DEFAULT_BUFFER_BYTES,
                )),
                sse_tx,
                db: None,
                observe_database: false,
                db_refresh_tx,
                db_watcher_running: AtomicBool::new(false),
                ws_events: RwLock::new(WsEventBuffer::new()),
                ws_sse_tx,
                session_id: SyncRwLock::new(None),
                session_mutation_gate: RwLock::new(()),
                deletion_epoch: AtomicU64::new(0),
                local_target: Arc::new(SyncRwLock::new(local_target)),
                tunnel_url: SyncRwLock::new(None),
                auth_token: generate_auth_token(),
                mask_patterns: SyncRwLock::new(None),
                has_explicit_mask_patterns: AtomicBool::new(false),
                fail_closed_masking: AtomicBool::new(false),
            }),
        }
    }

    /// Create a new inspector state with SQLite persistence.
    pub fn with_db(local_port: u16, db: InspectorDb) -> Self {
        Self::with_db_for_target(
            lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, local_port),
            db,
        )
    }

    /// Create persistent inspector state whose local endpoint is not resolved yet.
    pub fn with_db_pending(db: InspectorDb) -> Self {
        Self::with_db(0, db)
    }

    /// Create persistent inspector state for a complete local endpoint.
    pub fn with_db_for_target(local_target: lpm_common::LocalTarget, db: InspectorDb) -> Self {
        Self::with_database(local_target, db, false)
    }

    /// Create read-oriented state that observes captures written by another process.
    pub fn with_db_observer(local_port: u16, db: InspectorDb) -> Self {
        Self::with_db_observer_for_target(
            lpm_common::LocalTarget::loopback(lpm_common::LocalScheme::Http, local_port),
            db,
        )
    }

    /// Create read-oriented state for a complete replay endpoint.
    pub fn with_db_observer_for_target(
        local_target: lpm_common::LocalTarget,
        db: InspectorDb,
    ) -> Self {
        Self::with_database(local_target, db, true)
    }

    fn with_database(
        local_target: lpm_common::LocalTarget,
        db: InspectorDb,
        observe_database: bool,
    ) -> Self {
        let (sse_tx, _) = broadcast::channel(SSE_BROADCAST_CAPACITY);
        let (ws_sse_tx, _) = broadcast::channel(SSE_BROADCAST_CAPACITY);
        let (db_refresh_tx, _) = broadcast::channel(16);
        Self {
            inner: Arc::new(Inner {
                buffer: RwLock::new(WebhookBuffer::with_limits(
                    DEFAULT_BUFFER_CAPACITY,
                    DEFAULT_BUFFER_BYTES,
                )),
                sse_tx,
                db: Some(db),
                observe_database,
                db_refresh_tx,
                db_watcher_running: AtomicBool::new(false),
                ws_events: RwLock::new(WsEventBuffer::new()),
                ws_sse_tx,
                session_id: SyncRwLock::new(None),
                session_mutation_gate: RwLock::new(()),
                deletion_epoch: AtomicU64::new(0),
                local_target: Arc::new(SyncRwLock::new(local_target)),
                tunnel_url: SyncRwLock::new(None),
                auth_token: generate_auth_token(),
                mask_patterns: SyncRwLock::new(None),
                has_explicit_mask_patterns: AtomicBool::new(false),
                fail_closed_masking: AtomicBool::new(false),
            }),
        }
    }

    /// Per-process auth token required on every `/api/*` request.
    pub fn auth_token(&self) -> &str {
        &self.inner.auth_token
    }

    /// Attaches an explicit masking pattern set to this inspector instance.
    /// Clears fail-closed mode only when a non-empty pattern set is installed
    /// so passing `None` cannot silently reopen a fail-closed inspector.
    pub fn set_mask_patterns(&self, patterns: Option<Arc<lpm_common::secret_mask::PatternSet>>) {
        let has_patterns = patterns.as_ref().is_some_and(|p| !p.is_empty());
        *self
            .inner
            .mask_patterns
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = patterns;
        self.inner
            .has_explicit_mask_patterns
            .store(has_patterns, Ordering::Release);
        if has_patterns {
            self.inner
                .fail_closed_masking
                .store(false, Ordering::Release);
        }
    }

    /// Enables fail-closed masking when a protected project's patterns could
    /// not be loaded; all captured and read payloads are redacted.
    pub fn set_fail_closed_masking(&self) {
        self.inner
            .fail_closed_masking
            .store(true, Ordering::Release);
    }

    #[inline]
    pub fn is_fail_closed_masking(&self) -> bool {
        self.inner.fail_closed_masking.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn has_masking_active(&self) -> bool {
        self.inner.fail_closed_masking.load(Ordering::Acquire)
            || self
                .inner
                .has_explicit_mask_patterns
                .load(Ordering::Acquire)
            || lpm_common::secret_mask::has_active_patterns()
    }

    pub(crate) fn current_mask_patterns(&self) -> Option<Arc<lpm_common::secret_mask::PatternSet>> {
        if !self
            .inner
            .has_explicit_mask_patterns
            .load(Ordering::Acquire)
        {
            return None;
        }
        self.inner
            .mask_patterns
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Masks `webhook` synchronously using this inspector's attached patterns
    /// and any globally active patterns (decompressing HTTP bodies under a cap
    /// before masking). Returns the original `Arc` untouched when no masking
    /// applies.
    pub fn mask_webhook(&self, webhook: Arc<CapturedWebhook>) -> Arc<CapturedWebhook> {
        if !self.has_masking_active() {
            return webhook;
        }
        if self.is_fail_closed_masking() {
            return Arc::new(crate::mask::redact_webhook_fail_closed(&webhook));
        }
        let extra = self.current_mask_patterns();
        match crate::mask::mask_captured_webhook(&webhook, extra.as_ref()) {
            Some(masked) => Arc::new(masked),
            None => webhook,
        }
    }

    /// Async masking wrapper that offloads compressed HTTP body decompression
    /// to Tokio's blocking pool so async worker threads are never starved.
    pub fn mask_webhook_async<'fut>(
        &'fut self,
        webhook: Arc<CapturedWebhook>,
    ) -> lpm_common::BoxFuture<'fut, Arc<CapturedWebhook>> {
        Box::pin(async move {
            if !self.has_masking_active() {
                return webhook;
            }
            if self.is_fail_closed_masking() {
                return Arc::new(crate::mask::redact_webhook_fail_closed(&webhook));
            }
            let extra = self.current_mask_patterns();
            if crate::mask::webhook_needs_decompression(&webhook) {
                let webhook_for_blocking = Arc::clone(&webhook);
                match tokio::task::spawn_blocking(move || {
                    crate::mask::mask_captured_webhook(&webhook_for_blocking, extra.as_ref())
                })
                .await
                {
                    Ok(Some(masked)) => Arc::new(masked),
                    Ok(None) => webhook,
                    Err(_) => Arc::new(crate::mask::redact_webhook_fail_closed(&webhook)),
                }
            } else {
                match crate::mask::mask_captured_webhook(&webhook, extra.as_ref()) {
                    Some(masked) => Arc::new(masked),
                    None => webhook,
                }
            }
        })
    }

    async fn mask_owned_webhook(&self, webhook: CapturedWebhook) -> CapturedWebhook {
        if !self.has_masking_active() {
            return webhook;
        }
        if self.is_fail_closed_masking() {
            return crate::mask::redact_webhook_fail_closed(&webhook);
        }
        let extra = self.current_mask_patterns();
        if crate::mask::webhook_needs_decompression(&webhook) {
            let shared = Arc::new(webhook);
            let for_blocking = Arc::clone(&shared);
            match tokio::task::spawn_blocking(move || {
                crate::mask::mask_captured_webhook(&for_blocking, extra.as_ref())
            })
            .await
            {
                Ok(Some(masked)) => masked,
                Ok(None) => Arc::try_unwrap(shared).unwrap_or_else(|arc| (*arc).clone()),
                Err(_) => crate::mask::redact_webhook_fail_closed(&shared),
            }
        } else {
            match crate::mask::mask_captured_webhook(&webhook, extra.as_ref()) {
                Some(masked) => masked,
                None => webhook,
            }
        }
    }

    pub(crate) fn mask_request_summaries(
        &self,
        mut summaries: Vec<crate::api::RequestSummary>,
    ) -> Vec<crate::api::RequestSummary> {
        if !self.has_masking_active() || summaries.is_empty() {
            return summaries;
        }
        if self.is_fail_closed_masking() {
            for summary in &mut summaries {
                summary.path = crate::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned();
                summary.summary = crate::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned();
            }
            return summaries;
        }
        let extra = self.current_mask_patterns();
        let sets = lpm_common::secret_mask::collect_effective_pattern_sets(extra.as_ref());
        if sets.is_empty() {
            return summaries;
        }
        for summary in &mut summaries {
            if let std::borrow::Cow::Owned(masked) =
                lpm_common::secret_mask::apply_pattern_sets_str(&sets, &summary.path)
            {
                summary.path = masked;
            }
            if let std::borrow::Cow::Owned(masked) =
                lpm_common::secret_mask::apply_pattern_sets_str(&sets, &summary.summary)
            {
                summary.summary = masked;
            }
        }
        summaries
    }

    fn mask_failure_pattern(
        &self,
        mut pattern: crate::failure::FailurePattern,
    ) -> crate::failure::FailurePattern {
        if !self.has_masking_active() {
            return pattern;
        }
        if self.is_fail_closed_masking() {
            let tag = fail_closed_fingerprint_tag(&pattern.fingerprint);
            pattern.fingerprint = format!(
                "{}:{}:{tag}",
                pattern.status,
                crate::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER
            );
            pattern.paths = vec![crate::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned()];
            if let Some(extract) = &mut pattern.error_extract {
                extract.message = crate::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned();
                extract.error_type = extract
                    .error_type
                    .as_ref()
                    .map(|_| crate::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned());
                extract.stack_trace = extract
                    .stack_trace
                    .as_ref()
                    .map(|_| vec![crate::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned()]);
            }
            return pattern;
        }
        let extra = self.current_mask_patterns();
        let sets = lpm_common::secret_mask::collect_effective_pattern_sets(extra.as_ref());
        if sets.is_empty() {
            return pattern;
        }
        if let std::borrow::Cow::Owned(masked) =
            lpm_common::secret_mask::apply_pattern_sets_str(&sets, &pattern.fingerprint)
        {
            pattern.fingerprint = masked;
        }
        for path in &mut pattern.paths {
            if let std::borrow::Cow::Owned(masked) =
                lpm_common::secret_mask::apply_pattern_sets_str(&sets, path)
            {
                *path = masked;
            }
        }
        if let Some(extract) = &mut pattern.error_extract {
            if let std::borrow::Cow::Owned(masked) =
                lpm_common::secret_mask::apply_pattern_sets_str(&sets, &extract.message)
            {
                extract.message = masked;
            }
            if let Some(error_type) = &mut extract.error_type
                && let std::borrow::Cow::Owned(masked) =
                    lpm_common::secret_mask::apply_pattern_sets_str(&sets, error_type)
            {
                *error_type = masked;
            }
            if let Some(lines) = &mut extract.stack_trace {
                for line in lines {
                    if let std::borrow::Cow::Owned(masked) =
                        lpm_common::secret_mask::apply_pattern_sets_str(&sets, line)
                    {
                        *line = masked;
                    }
                }
            }
        }
        pattern
    }

    /// Push a captured request into the buffer, broadcast to SSE, and persist to SQLite.
    pub fn push<'fut>(&'fut self, webhook: CapturedWebhook) -> lpm_common::BoxFuture<'fut, ()> {
        Box::pin(async move {
            self.push_shared(Arc::new(webhook)).await;
        })
    }

    /// Push an already shared request without copying its headers and bodies.
    /// Returns the masked `Arc<CapturedWebhook>` that was stored and broadcast.
    pub fn push_shared<'fut>(
        &'fut self,
        webhook: Arc<CapturedWebhook>,
    ) -> lpm_common::BoxFuture<'fut, Arc<CapturedWebhook>> {
        Box::pin(async move {
            let webhook = self.mask_webhook_async(webhook).await;
            let _gate = self.inner.session_mutation_gate.read().await;
            let session_id = self
                .inner
                .session_id
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();

            // Persist to SQLite (non-blocking — queued for batch write).
            if let Some(ref db) = self.inner.db {
                db.insert_shared_request(Arc::clone(&webhook), session_id.clone());
            }

            self.publish_capture(Arc::clone(&webhook), session_id).await;
            webhook
        })
    }

    async fn publish_capture(&self, webhook: Arc<CapturedWebhook>, session_id: Option<String>) {
        // Broadcast to SSE subscribers (best-effort — if no subscribers, this is a no-op).
        // If the channel is full, lagged subscribers will get an error on next recv.
        let _ = self
            .inner
            .sse_tx
            .send(Arc::new(crate::api::RequestSummary::from_live(
                &webhook, session_id,
            )));

        // Store in ring buffer (evicts oldest if at capacity).
        let mut buf = self.inner.buffer.write().await;
        buf.push_shared(webhook);
    }

    /// Consume a tunnel capture, mask it once, confirm durable storage when
    /// acknowledgment requires it, and return the masked `Arc<CapturedWebhook>`
    /// so callers can forward/display it without re-decompressing or re-masking.
    pub fn push_captured<'fut>(
        &'fut self,
        captured: lpm_tunnel::client::CapturedWebhookEvent,
    ) -> lpm_common::BoxFuture<'fut, Arc<CapturedWebhook>> {
        Box::pin(async move {
            if !captured.requires_persistence() {
                return self.push_shared(Arc::clone(&captured.webhook)).await;
            }
            let masked = self.mask_webhook_async(Arc::clone(&captured.webhook)).await;
            let result = self
                .push_durable_already_masked_with_hook(Arc::clone(&masked), async {})
                .await;
            captured.complete_persistence(result);
            masked
        })
    }

    #[cfg(test)]
    async fn push_durable_with_hook(
        &self,
        webhook: Arc<CapturedWebhook>,
        after_durable_insert: impl std::future::Future<Output = ()>,
    ) -> Result<(), String> {
        let webhook = self.mask_webhook_async(webhook).await;
        self.push_durable_already_masked_with_hook(webhook, after_durable_insert)
            .await
    }

    async fn push_durable_already_masked_with_hook(
        &self,
        webhook: Arc<CapturedWebhook>,
        after_durable_insert: impl std::future::Future<Output = ()>,
    ) -> Result<(), String> {
        // Perform the durable SQLite insert WITHOUT holding `session_mutation_gate`
        // so queued deletions waiting on `control_gate` can never form a writer
        // barrier blocking live `push_shared` captures. Verify against
        // `deletion_epoch` (and SQLite's WAL reader on epoch mismatch) under the
        // short read gate before publishing into the live buffer.
        let epoch_before = self.inner.deletion_epoch.load(Ordering::Acquire);
        let session_id = self
            .inner
            .session_id
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(db) = self.inner.db.as_ref() else {
            let error = "inspector database is unavailable".to_owned();
            tracing::warn!("auto-ack capture persistence failed: {error}");
            return Err(error);
        };
        let result = db
            .insert_durable_request(Arc::clone(&webhook), session_id.clone())
            .await;
        after_durable_insert.await;
        if result.is_ok() {
            loop {
                let epoch = self.inner.deletion_epoch.load(Ordering::Acquire);
                let still_exists = if epoch == epoch_before {
                    true
                } else {
                    db.request_exists(&webhook.id).await.unwrap_or(false)
                };
                let _gate = self.inner.session_mutation_gate.read().await;
                if self.inner.deletion_epoch.load(Ordering::Acquire) != epoch {
                    continue;
                }
                if still_exists {
                    self.publish_capture(webhook, session_id).await;
                }
                break;
            }
        } else if let Err(error) = &result {
            tracing::warn!("auto-ack capture persistence failed: {error}");
        }
        result
    }

    /// Get all requests currently in the buffer (oldest first).
    pub fn get_all<'fut>(&'fut self) -> lpm_common::BoxFuture<'fut, Vec<CapturedWebhook>> {
        Box::pin(async move {
            if self.is_fail_closed_masking() {
                let buf = self.inner.buffer.read().await;
                return buf
                    .iter()
                    .map(crate::mask::redact_webhook_fail_closed)
                    .collect();
            }
            let items: Vec<CapturedWebhook> = {
                let buf = self.inner.buffer.read().await;
                buf.iter().cloned().collect()
            };
            if !self.has_masking_active() {
                return items;
            }
            let mut masked = Vec::with_capacity(items.len());
            for item in items {
                masked.push(self.mask_owned_webhook(item).await);
            }
            masked
        })
    }

    /// Get a single request by ID.
    pub fn get_by_id<'fut>(
        &'fut self,
        id: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Option<CapturedWebhook>> {
        Box::pin(async move {
            if self.is_fail_closed_masking() {
                let buf = self.inner.buffer.read().await;
                return buf
                    .find_by_id(id)
                    .map(crate::mask::redact_webhook_fail_closed);
            }
            let item = {
                let buf = self.inner.buffer.read().await;
                buf.find_by_id(id).cloned()
            }?;
            Some(self.mask_owned_webhook(item).await)
        })
    }

    /// Get a request from SQLite, falling back only to the pending live buffer.
    pub fn get_by_id_persisted<'fut>(
        &'fut self,
        id: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<Option<CapturedWebhook>, rusqlite::Error>> {
        Box::pin(async move {
            if let Some(ref db) = self.inner.db
                && let Some(webhook) = db.get_webhook(id).await?
            {
                return Ok(Some(self.mask_owned_webhook(webhook).await));
            }
            Ok(self.get_by_id(id).await)
        })
    }

    /// Get persisted requests newest first, or the live buffer when persistence is disabled.
    pub fn get_all_persisted<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<Vec<CapturedWebhook>, rusqlite::Error>> {
        Box::pin(async move {
            if let Some(ref db) = self.inner.db {
                let items = db.list_webhooks(DEFAULT_BUFFER_CAPACITY, 0).await?;
                if !self.has_masking_active() {
                    return Ok(items);
                }
                let mut masked = Vec::with_capacity(items.len());
                for item in items {
                    masked.push(self.mask_owned_webhook(item).await);
                }
                return Ok(masked);
            }
            let mut requests = self.get_all().await;
            requests.reverse();
            Ok(requests)
        })
    }

    /// Detect failure patterns across the newest capture window, streaming
    /// SQLite rows one at a time when persistence is enabled.
    pub fn detect_failure_patterns_persisted<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<Vec<crate::failure::FailurePattern>, rusqlite::Error>>
    {
        Box::pin(async move {
            let patterns = if let Some(ref db) = self.inner.db {
                db.detect_failure_patterns(DEFAULT_BUFFER_CAPACITY).await?
            } else {
                let buf = self.inner.buffer.read().await;
                let mut failed: Vec<&CapturedWebhook> =
                    buf.iter().filter(|w| w.response_status >= 400).collect();
                // Match SQLite's `ORDER BY timestamp DESC, id DESC` so persisted and
                // live paths pick the exact same representative on equal timestamps.
                failed.sort_unstable_by(|a, b| {
                    b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id))
                });
                let mut accumulator = crate::failure::PatternAccumulator::new();
                for webhook in failed {
                    accumulator.push(webhook);
                }
                accumulator.finish()
            };
            if !self.has_masking_active() {
                return Ok(patterns);
            }
            Ok(patterns
                .into_iter()
                .map(|pattern| self.mask_failure_pattern(pattern))
                .collect())
        })
    }

    /// Get the number of requests in the buffer.
    pub fn count<'fut>(&'fut self) -> lpm_common::BoxFuture<'fut, usize> {
        Box::pin(async move {
            let buf = self.inner.buffer.read().await;
            buf.len()
        })
    }

    /// Subscribe to the SSE broadcast channel.
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<crate::api::RequestSummary>> {
        self.inner.sse_tx.subscribe()
    }

    /// Set the tunnel URL after connection is established.
    pub fn set_tunnel_url<'fut>(&'fut self, url: String) -> lpm_common::BoxFuture<'fut, ()> {
        Box::pin(async move {
            self.set_tunnel_url_immediate(url);
        })
    }

    /// Set the tunnel URL without yielding to the async scheduler.
    pub fn set_tunnel_url_immediate(&self, url: String) {
        *self
            .inner
            .tunnel_url
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(url);
    }

    /// Get the tunnel URL.
    pub fn get_tunnel_url<'fut>(&'fut self) -> lpm_common::BoxFuture<'fut, Option<String>> {
        Box::pin(async move {
            self.inner
                .tunnel_url
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone()
        })
    }

    /// Get the local port being tunneled.
    pub fn local_port(&self) -> u16 {
        self.local_target().port
    }

    /// Replace the replay endpoint with a port on either loopback family.
    pub fn set_local_port(&self, local_port: u16) {
        self.set_local_target(lpm_common::LocalTarget::loopback_port(
            lpm_common::LocalScheme::Http,
            local_port,
        ));
    }

    /// Return the endpoint currently used for replay.
    pub fn local_target(&self) -> lpm_common::LocalTarget {
        self.inner
            .local_target
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The shared endpoint slot, for a tunnel to keep current as it learns
    /// which loopback family the local server answers on.
    pub fn local_target_slot(&self) -> Arc<SyncRwLock<lpm_common::LocalTarget>> {
        Arc::clone(&self.inner.local_target)
    }

    /// Replace the endpoint used for replay after child discovery completes.
    pub fn set_local_target(&self, local_target: lpm_common::LocalTarget) {
        *self
            .inner
            .local_target
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = local_target;
    }

    /// Push a WebSocket event into the buffer and broadcast to SSE subscribers,
    /// returning the masked event so callers can display it without re-masking.
    pub fn push_ws_event<'fut>(
        &'fut self,
        event: WsEvent,
    ) -> lpm_common::BoxFuture<'fut, Arc<WsEvent>> {
        Box::pin(async move {
            let event = if self.is_fail_closed_masking() {
                Arc::new(crate::mask::redact_ws_event_fail_closed(&event))
            } else if self.has_masking_active() {
                let extra = self.current_mask_patterns();
                Arc::new(crate::mask::mask_ws_event(event, extra.as_ref()))
            } else {
                Arc::new(event)
            };
            let mut buf = self.inner.ws_events.write().await;
            if buf.push(Arc::clone(&event)) {
                let _ = self.inner.ws_sse_tx.send(Arc::clone(&event));
            }
            event
        })
    }

    fn mask_ws_events_for_read(&self, events: Vec<Arc<WsEvent>>) -> Vec<WsEvent> {
        if self.is_fail_closed_masking() {
            return events
                .iter()
                .map(|event| crate::mask::redact_ws_event_fail_closed(event))
                .collect();
        }
        if !self.has_masking_active() {
            return events.into_iter().map(|e| (*e).clone()).collect();
        }
        let extra = self.current_mask_patterns();
        let sets = lpm_common::secret_mask::collect_effective_pattern_sets(extra.as_ref());
        if sets.is_empty() {
            return events.into_iter().map(|e| (*e).clone()).collect();
        }
        events
            .into_iter()
            .map(|event| crate::mask::mask_ws_event_with_sets((*event).clone(), &sets))
            .collect()
    }

    /// Get all WS events (oldest first).
    pub fn get_ws_events<'fut>(&'fut self) -> lpm_common::BoxFuture<'fut, Vec<WsEvent>> {
        Box::pin(async move {
            if self.is_fail_closed_masking() {
                let buf = self.inner.ws_events.read().await;
                return buf
                    .events
                    .iter()
                    .map(|event| crate::mask::redact_ws_event_fail_closed(event))
                    .collect();
            }
            let snapshot: Vec<Arc<WsEvent>> = {
                let buf = self.inner.ws_events.read().await;
                buf.events.iter().cloned().collect()
            };
            self.mask_ws_events_for_read(snapshot)
        })
    }

    /// Get WS events for a specific connection.
    pub fn get_ws_connection_events<'fut>(
        &'fut self,
        connection_id: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Vec<WsEvent>> {
        Box::pin(async move {
            if self.is_fail_closed_masking() {
                let buf = self.inner.ws_events.read().await;
                return buf
                    .events
                    .iter()
                    .filter(|e| e.connection_id() == connection_id)
                    .map(|event| crate::mask::redact_ws_event_fail_closed(event))
                    .collect();
            }
            let snapshot: Vec<Arc<WsEvent>> = {
                let buf = self.inner.ws_events.read().await;
                buf.events
                    .iter()
                    .filter(|e| e.connection_id() == connection_id)
                    .cloned()
                    .collect()
            };
            self.mask_ws_events_for_read(snapshot)
        })
    }

    /// Aggregate WebSocket connection summaries without cloning buffered frame payloads.
    pub fn ws_connection_summaries<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Vec<crate::api::WsConnectionSummary>> {
        Box::pin(async move {
            let buf = self.inner.ws_events.read().await;
            let mut connections: std::collections::HashMap<&str, crate::api::WsConnectionSummary> =
                std::collections::HashMap::new();

            for event in &buf.events {
                let conn_id = event.connection_id();
                let entry = if let Some(entry) = connections.get_mut(conn_id) {
                    entry
                } else {
                    connections
                        .entry(conn_id)
                        .or_insert_with(|| crate::api::WsConnectionSummary {
                            connection_id: conn_id.to_owned(),
                            url: String::new(),
                            started_at: String::new(),
                            ended_at: None,
                            frame_count: 0,
                            inbound_frames: 0,
                            outbound_frames: 0,
                            total_bytes: 0,
                        })
                };

                match event.as_ref() {
                    WsEvent::Connected { url, timestamp, .. } => {
                        if self.is_fail_closed_masking() {
                            entry.url = crate::mask::FAIL_CLOSED_CAPTURE_PLACEHOLDER.to_owned();
                        } else if self.has_masking_active() {
                            let extra = self.current_mask_patterns();
                            entry.url =
                                lpm_common::secret_mask::mask_str_with_active(extra.as_ref(), url)
                                    .into_owned();
                        } else {
                            entry.url.clone_from(url);
                        }
                        entry.started_at.clone_from(timestamp);
                    }
                    WsEvent::Frame {
                        direction, size, ..
                    } => {
                        entry.frame_count += 1;
                        entry.total_bytes += size;
                        match direction {
                            lpm_tunnel::ws_capture::FrameDirection::Inbound => {
                                entry.inbound_frames += 1;
                            }
                            lpm_tunnel::ws_capture::FrameDirection::Outbound => {
                                entry.outbound_frames += 1;
                            }
                        }
                    }
                    WsEvent::Closed { timestamp, .. } => {
                        entry.ended_at = Some(timestamp.clone());
                    }
                }
            }

            let mut result: Vec<crate::api::WsConnectionSummary> =
                connections.into_values().collect();
            result.sort_by(|a, b| b.started_at.cmp(&a.started_at));
            result
        })
    }

    /// Subscribe to the WS SSE broadcast channel.
    pub fn subscribe_ws(&self) -> broadcast::Receiver<Arc<WsEvent>> {
        self.inner.ws_sse_tx.subscribe()
    }

    /// Subscribe to shared external-database revision notifications, lazily
    /// starting a single polling task shared across all connected SSE tabs.
    pub(crate) async fn subscribe_db_refresh(&self) -> broadcast::Receiver<DbRefreshEvent> {
        let rx = self.inner.db_refresh_tx.subscribe();
        if self.inner.observe_database
            && self.inner.db.is_some()
            && !self.inner.db_watcher_running.load(Ordering::Acquire)
        {
            let initial_revision = self.database_revision().await.ok().flatten();
            if self
                .inner
                .db_watcher_running
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let weak = Arc::downgrade(&self.inner);
                tokio::spawn(async move {
                    let mut revision = initial_revision;
                    let mut interval = tokio::time::interval(std::time::Duration::from_millis(500));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let Some(inner) = weak.upgrade() else {
                            break;
                        };
                        if inner.db_refresh_tx.receiver_count() == 0 {
                            inner.db_watcher_running.store(false, Ordering::Release);
                            if inner.db_refresh_tx.receiver_count() > 0
                                && inner
                                    .db_watcher_running
                                    .compare_exchange(
                                        false,
                                        true,
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                    )
                                    .is_ok()
                            {
                                continue;
                            }
                            break;
                        }
                        let Some(db) = inner.db.as_ref() else {
                            inner.db_watcher_running.store(false, Ordering::Release);
                            break;
                        };
                        match db.revision().await {
                            Ok(next) if Some(next) != revision => {
                                revision = Some(next);
                                let _ = inner.db_refresh_tx.send(DbRefreshEvent::Refresh);
                            }
                            Ok(_) => {}
                            Err(error) => {
                                tracing::warn!("inspector database refresh failed: {error}");
                                let _ = inner.db_refresh_tx.send(DbRefreshEvent::StorageError);
                            }
                        }
                    }
                });
            }
        }
        rx
    }

    /// Get a reference to the database (if persistence is enabled).
    pub fn db(&self) -> Option<&InspectorDb> {
        self.inner.db.as_ref()
    }

    /// Whether this state should poll SQLite for writes from another process.
    pub fn observes_database(&self) -> bool {
        self.inner.observe_database
    }

    /// Return the current database revision fingerprint.
    pub fn database_revision<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<Option<i64>, rusqlite::Error>> {
        Box::pin(async move {
            match self.inner.db.as_ref() {
                Some(db) => db.revision().await.map(Some),
                None => Ok(None),
            }
        })
    }

    /// Wait for all queued persistent writes to commit.
    pub fn flush<'fut>(&'fut self) -> lpm_common::BoxFuture<'fut, Result<(), String>> {
        Box::pin(async move {
            match self.inner.db.as_ref() {
                Some(db) => db.flush_pending_writes().await,
                None => Ok(()),
            }
        })
    }

    /// Start a new tunnel session.
    pub fn start_session<'fut>(
        &'fut self,
        id: String,
        domain: Option<String>,
        local_port: u16,
        name: Option<String>,
    ) -> lpm_common::BoxFuture<'fut, Result<(), rusqlite::Error>> {
        Box::pin(async move { self.start_session_immediate(id, domain, local_port, name) })
    }

    /// Start a session synchronously before the relay can deliver its first request.
    pub fn start_session_immediate(
        &self,
        id: String,
        domain: Option<String>,
        local_port: u16,
        name: Option<String>,
    ) -> Result<(), rusqlite::Error> {
        if let Some(ref db) = self.inner.db {
            db.start_session_named(id.clone(), domain, local_port, name)?;
        }
        self.replace_current_session(id);
        Ok(())
    }

    /// Make `id` the session new captures join, ending the one it replaces:
    /// a relay that reconnects under a new session ID never ends the old one.
    fn replace_current_session(&self, id: String) {
        let previous = self
            .inner
            .session_id
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .replace(id.clone());
        if let (Some(previous), Some(db)) = (previous, &self.inner.db)
            && previous != id
            && let Err(error) = db.end_session(previous)
        {
            tracing::warn!("failed to end the superseded inspector session: {error}");
        }
    }

    /// Delete an ended session, with its captures in storage and in memory.
    ///
    /// Runs the database deletion and live-buffer eviction inside a spawned
    /// task so cancelling the caller future after SQLite commits still evicts
    /// the deleted captures from the live in-memory buffer.
    pub fn delete_session<'fut>(
        &'fut self,
        id: &'fut str,
    ) -> lpm_common::BoxFuture<'fut, Result<crate::db::SessionDeletion, rusqlite::Error>> {
        Box::pin(async move {
            self.delete_session_with_before_purge_hook(id, async {})
                .await
        })
    }

    async fn delete_session_with_before_purge_hook(
        &self,
        id: &str,
        before_purge: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<crate::db::SessionDeletion, rusqlite::Error> {
        self.delete_session_with_hooks(id, before_purge, || {})
            .await
    }

    async fn delete_session_with_hooks(
        &self,
        id: &str,
        before_purge: impl std::future::Future<Output = ()> + Send + 'static,
        inside_purge_control: impl FnOnce() + Send + 'static,
    ) -> Result<crate::db::SessionDeletion, rusqlite::Error> {
        let Some(db) = self.inner.db.clone() else {
            return Ok(crate::db::SessionDeletion::NotFound);
        };
        let state = self.clone();
        let id = id.to_owned();
        tokio::spawn(async move {
            let (deletion, need_purge) = {
                // Acquire `control_gate` BEFORE `session_mutation_gate.write()`
                // so a second deletion queued behind an active purge waits on
                // `control_gate` without blocking live `push_shared` readers.
                let permit = db.acquire_control_permit().await;
                let _gate = state.inner.session_mutation_gate.write().await;
                let (deletion, need_purge) = db
                    .delete_session_rows_with_permit(permit, &id, std::time::Duration::from_secs(5))
                    .await?;
                if let crate::db::SessionDeletion::Deleted(ref request_ids) = deletion {
                    state.forget_requests(request_ids).await;
                    state.inner.deletion_epoch.fetch_add(1, Ordering::AcqRel);
                }
                (deletion, need_purge)
            };
            if need_purge {
                before_purge.await;
                db.purge_pending_with_hook(inside_purge_control).await?;
            }
            Ok(deletion)
        })
        .await
        .map_err(|error| {
            rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(format!(
                "inspector session deletion task failed: {error}"
            ))))
        })?
    }

    /// Delete every ended session, with its captures in storage and in memory.
    ///
    /// Runs the database deletion and live-buffer eviction inside a spawned
    /// task so cancelling the caller future after SQLite commits still evicts
    /// the deleted captures from the live in-memory buffer.
    pub fn delete_ended_sessions<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<crate::db::DeletedSessions, rusqlite::Error>> {
        Box::pin(async move {
            let Some(db) = self.inner.db.clone() else {
                return Ok(crate::db::DeletedSessions {
                    sessions: 0,
                    request_ids: Vec::new(),
                });
            };
            let state = self.clone();
            tokio::spawn(async move {
                let (deleted, need_purge) = {
                    let permit = db.acquire_control_permit().await;
                    let _gate = state.inner.session_mutation_gate.write().await;
                    let (deleted, need_purge) = db
                        .delete_ended_sessions_rows_with_permit(
                            permit,
                            std::time::Duration::from_secs(5),
                        )
                        .await?;
                    if deleted.sessions > 0 || !deleted.request_ids.is_empty() {
                        state.forget_requests(&deleted.request_ids).await;
                        state.inner.deletion_epoch.fetch_add(1, Ordering::AcqRel);
                    }
                    (deleted, need_purge)
                };
                if need_purge {
                    db.purge_pending_with_hook(|| {}).await?;
                }
                Ok(deleted)
            })
            .await
            .map_err(|error| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(format!(
                    "inspector ended-sessions deletion task failed: {error}"
                ))))
            })?
        })
    }

    async fn forget_requests(&self, request_ids: &[String]) {
        if request_ids.is_empty() {
            return;
        }
        let request_ids: std::collections::HashSet<&str> =
            request_ids.iter().map(String::as_str).collect();
        self.inner
            .buffer
            .write()
            .await
            .remove_where(|webhook| request_ids.contains(webhook.id.as_str()));
    }

    /// Start a tunnel session that is rolled back unless the caller accepts it.
    pub fn start_session_reversible(
        &self,
        id: String,
        domain: Option<String>,
        local_port: u16,
        name: Option<String>,
        tunnel_url: String,
    ) -> Result<PublishedInspectorSession, rusqlite::Error> {
        let inserted_session = self
            .inner
            .db
            .as_ref()
            .map(|db| db.start_session_named_reversible(id.clone(), domain, local_port, name))
            .transpose()?
            .unwrap_or(false);
        Ok(PublishedInspectorSession {
            state: self.clone(),
            session_id: id,
            tunnel_url,
            inserted_session,
            finalized: false,
        })
    }

    /// End the current tunnel session.
    pub fn end_session<'fut>(
        &'fut self,
    ) -> lpm_common::BoxFuture<'fut, Result<(), rusqlite::Error>> {
        Box::pin(async move {
            let session_id = self
                .inner
                .session_id
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(id) = session_id {
                if let Some(ref db) = self.inner.db {
                    db.end_session(id.clone())?;
                }
                let mut active = self
                    .inner
                    .session_id
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if active.as_ref() == Some(&id) {
                    *active = None;
                }
            }
            Ok(())
        })
    }

    pub fn current_session_id(&self) -> Option<String> {
        self.inner
            .session_id
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl PublishedInspectorSession {
    /// Keep the newly published inspector session.
    pub fn finalize(&mut self) -> Result<(), rusqlite::Error> {
        if self.inserted_session {
            let committed = self
                .state
                .inner
                .db
                .as_ref()
                .map(|db| db.commit_session_start(&self.session_id))
                .transpose()?
                .unwrap_or(true);
            if !committed {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
            self.inserted_session = false;
        }
        *self
            .state
            .inner
            .tunnel_url
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(self.tunnel_url.clone());
        self.state.replace_current_session(self.session_id.clone());
        self.finalized = true;
        Ok(())
    }

    /// Restore the inspector session that preceded this publication.
    pub fn rollback(mut self) -> Result<(), rusqlite::Error> {
        let result = self.rollback_inner();
        if result.is_ok() {
            self.finalized = true;
        }
        result
    }

    fn rollback_inner(&mut self) -> Result<(), rusqlite::Error> {
        if self.inserted_session {
            match self
                .state
                .inner
                .db
                .as_ref()
                .map(|db| db.rollback_session_start(&self.session_id))
                .transpose()
            {
                Ok(Some(true)) => {
                    self.inserted_session = false;
                    Ok(())
                }
                Ok(Some(false)) => Err(rusqlite::Error::QueryReturnedNoRows),
                Ok(None) => {
                    self.inserted_session = false;
                    Ok(())
                }
                Err(error) => Err(error),
            }
        } else {
            Ok(())
        }
    }
}

impl Drop for PublishedInspectorSession {
    fn drop(&mut self) {
        if !self.finalized
            && let Err(error) = self.rollback_inner()
        {
            tracing::error!(%error, "failed to roll back an unaccepted inspector session");
        }
    }
}

#[cfg(test)]
mod inspector_state_tests {
    use super::*;

    #[tokio::test]
    async fn successive_tunnel_publications_leave_the_newest_url_visible() {
        let state = InspectorState::new_for_target(lpm_common::LocalTarget::loopback(
            lpm_common::LocalScheme::Http,
            3000,
        ));

        state.set_tunnel_url_immediate("https://old.lpm.fyi".to_string());
        state.set_tunnel_url_immediate("https://new.lpm.fyi".to_string());

        assert_eq!(
            state.get_tunnel_url().await.as_deref(),
            Some("https://new.lpm.fyi")
        );
    }

    #[tokio::test]
    async fn reversible_tunnel_publication_restores_previous_state_and_database_row() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate(
                "old-session".to_string(),
                Some("old.lpm.fyi".to_string()),
                3000,
                None,
            )
            .unwrap();
        state.set_tunnel_url_immediate("https://old.lpm.fyi".to_string());
        let publication = state
            .start_session_reversible(
                "new-session".to_string(),
                Some("new.lpm.fyi".to_string()),
                4000,
                None,
                "https://new.lpm.fyi".to_string(),
            )
            .unwrap();

        publication.rollback().unwrap();

        assert_eq!(
            state
                .inner
                .session_id
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .as_deref(),
            Some("old-session")
        );
        assert_eq!(
            state.get_tunnel_url().await.as_deref(),
            Some("https://old.lpm.fyi")
        );
        assert!(db.get_session("old-session").await.unwrap().is_some());
        assert!(db.get_session("new-session").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_reconnect_under_a_new_session_id_ends_the_session_it_replaces() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        for session in ["first", "first", "second"] {
            state
                .start_session_immediate(session.to_string(), None, 3000, None)
                .unwrap();
        }
        let mut publication = state
            .start_session_reversible(
                "third".to_string(),
                None,
                3000,
                None,
                "https://third.lpm.fyi".to_string(),
            )
            .unwrap();
        publication.finalize().unwrap();

        let ended = |id: &'static str| {
            let db = db.clone();
            async move {
                db.get_session(id)
                    .await
                    .unwrap()
                    .unwrap()
                    .ended_at
                    .is_some()
            }
        };
        assert!(ended("first").await);
        assert!(ended("second").await);
        assert!(!ended("third").await);
        assert_eq!(state.current_session_id().as_deref(), Some("third"));
    }

    #[tokio::test]
    async fn deleting_a_session_also_forgets_its_requests_held_in_memory() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate("before-reconnect".to_string(), None, 3000, None)
            .unwrap();
        state.push(webhook("old-capture")).await;
        state
            .start_session_immediate("after-reconnect".to_string(), None, 3000, None)
            .unwrap();
        state.push(webhook("new-capture")).await;
        db.flush_pending_writes().await.unwrap();

        let refused = state.delete_session("after-reconnect").await.unwrap();
        let deleted = state.delete_session("before-reconnect").await.unwrap();

        assert_eq!(refused, crate::db::SessionDeletion::Open);
        assert_eq!(
            deleted,
            crate::db::SessionDeletion::Deleted(vec!["old-capture".to_string()])
        );
        assert!(
            state
                .get_by_id_persisted("old-capture")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .get_by_id_persisted("new-capture")
                .await
                .unwrap()
                .is_some()
        );
    }

    fn webhook(id: &str) -> CapturedWebhook {
        CapturedWebhook {
            id: id.to_string(),
            timestamp: "2026-10-30T16:58:35Z".to_string(),
            method: "GET".to_string(),
            path: "/".to_string(),
            request_headers: std::collections::HashMap::new(),
            request_body: Vec::new(),
            response_status: 502,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 1,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        }
    }

    #[tokio::test]
    async fn accepted_tunnel_publication_keeps_the_new_session() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_reversible(
                "new-session".to_string(),
                Some("new.lpm.fyi".to_string()),
                4000,
                None,
                "https://new.lpm.fyi".to_string(),
            )
            .unwrap()
            .finalize()
            .unwrap();

        assert_eq!(
            state.get_tunnel_url().await.as_deref(),
            Some("https://new.lpm.fyi")
        );
        assert_eq!(state.current_session_id().as_deref(), Some("new-session"));
        assert!(db.get_session("new-session").await.unwrap().is_some());
        assert!(
            db.list_sessions(10)
                .await
                .unwrap()
                .iter()
                .any(|session| session.id == "new-session")
        );
    }

    #[tokio::test]
    async fn finalization_failure_keeps_the_prepared_session_out_of_memory_state() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate(
                "old-session".to_string(),
                Some("old.lpm.fyi".to_string()),
                3000,
                None,
            )
            .unwrap();
        state.set_tunnel_url_immediate("https://old.lpm.fyi".to_string());
        let mut publication = state
            .start_session_reversible(
                "new-session".to_string(),
                Some("new.lpm.fyi".to_string()),
                4000,
                None,
                "https://new.lpm.fyi".to_string(),
            )
            .unwrap();
        assert!(db.commit_session_start("new-session").unwrap());

        let error = publication.finalize().unwrap_err();

        assert!(matches!(error, rusqlite::Error::QueryReturnedNoRows));
        assert_eq!(state.current_session_id().as_deref(), Some("old-session"));
        assert_eq!(
            state.get_tunnel_url().await.as_deref(),
            Some("https://old.lpm.fyi")
        );
        publication.rollback().unwrap();
        assert!(db.get_session("new-session").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn prepared_tunnel_publication_is_not_visible_before_finalization() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate(
                "old-session".to_string(),
                Some("old.lpm.fyi".to_string()),
                3000,
                None,
            )
            .unwrap();
        state.set_tunnel_url_immediate("https://old.lpm.fyi".to_string());

        let mut publication = state
            .start_session_reversible(
                "new-session".to_string(),
                Some("new.lpm.fyi".to_string()),
                4000,
                None,
                "https://new.lpm.fyi".to_string(),
            )
            .unwrap();

        assert_eq!(state.current_session_id().as_deref(), Some("old-session"));
        assert_eq!(
            state.get_tunnel_url().await.as_deref(),
            Some("https://old.lpm.fyi")
        );
        assert!(db.get_session("new-session").await.unwrap().is_none());
        assert!(
            db.list_sessions(10)
                .await
                .unwrap()
                .iter()
                .all(|session| session.id != "new-session")
        );

        publication.finalize().unwrap();
        assert_eq!(state.current_session_id().as_deref(), Some("new-session"));
        assert_eq!(
            state.get_tunnel_url().await.as_deref(),
            Some("https://new.lpm.fyi")
        );
    }

    #[tokio::test]
    async fn ws_connection_summaries_aggregate_without_dropping_counts_or_ordering() {
        use lpm_tunnel::ws_capture::FrameDirection;

        let state = InspectorState::new(3000);
        state
            .push_ws_event(WsEvent::Connected {
                connection_id: "c1".to_string(),
                url: "ws://localhost:3000/a".to_string(),
                headers: std::collections::HashMap::new(),
                timestamp: "2026-04-06T12:00:00Z".to_string(),
            })
            .await;
        state
            .push_ws_event(WsEvent::captured_frame(
                "c1".to_string(),
                FrameDirection::Inbound,
                b"hello",
                false,
                "2026-04-06T12:00:01Z".to_string(),
            ))
            .await;
        state
            .push_ws_event(WsEvent::captured_frame(
                "c1".to_string(),
                FrameDirection::Outbound,
                b"world!",
                false,
                "2026-04-06T12:00:02Z".to_string(),
            ))
            .await;
        state
            .push_ws_event(WsEvent::Connected {
                connection_id: "c2".to_string(),
                url: "ws://localhost:3000/b".to_string(),
                headers: std::collections::HashMap::new(),
                timestamp: "2026-04-06T12:05:00Z".to_string(),
            })
            .await;

        let summaries = state.ws_connection_summaries().await;
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].connection_id, "c2");
        assert_eq!(summaries[1].connection_id, "c1");
        assert_eq!(summaries[1].frame_count, 2);
        assert_eq!(summaries[1].inbound_frames, 1);
        assert_eq!(summaries[1].outbound_frames, 1);
        assert_eq!(summaries[1].total_bytes, 11);
    }

    #[tokio::test]
    async fn observer_db_refresh_broadcasts_external_commits_to_all_subscribers() {
        let project = tempfile::tempdir().unwrap();
        let writer = InspectorDb::open(project.path()).unwrap();
        let observer_db = InspectorDb::open_for_review(project.path()).unwrap();
        let state = InspectorState::with_db_observer(3000, observer_db);

        let mut rx1 = state.subscribe_db_refresh().await;
        let mut rx2 = state.subscribe_db_refresh().await;
        assert!(state.inner.db_watcher_running.load(Ordering::Acquire));

        writer
            .start_session("ext-session".to_string(), None, 3000)
            .unwrap();

        let ev1 = tokio::time::timeout(std::time::Duration::from_secs(3), rx1.recv())
            .await
            .expect("first subscriber timed out")
            .unwrap();
        let ev2 = tokio::time::timeout(std::time::Duration::from_secs(3), rx2.recv())
            .await
            .expect("second subscriber timed out")
            .unwrap();
        assert_eq!(ev1, DbRefreshEvent::Refresh);
        assert_eq!(ev2, DbRefreshEvent::Refresh);
    }

    #[tokio::test]
    async fn persisted_failure_window_matches_memory_only_recent_capture_window() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());

        // Insert 1 old failure followed by DEFAULT_BUFFER_CAPACITY (1000) newer successes.
        let mut old_fail = webhook("req-0000");
        old_fail.timestamp = "2026-04-01T00:00:00.000Z".to_string();
        old_fail.response_status = 500;
        old_fail.response_body = br#"{"error":"old failure"}"#.to_vec();
        state.push(old_fail).await;

        for i in 1..=DEFAULT_BUFFER_CAPACITY {
            let mut ok = webhook(&format!("req-{i:04}"));
            ok.timestamp = format!("2026-04-02T00:{:02}:{:02}.{:03}Z", i / 60, i % 60, i % 1000);
            ok.response_status = 200;
            state.push(ok).await;
            if i % 100 == 0 {
                db.flush_pending_writes().await.unwrap();
            }
        }
        db.flush_pending_writes().await.unwrap();
        assert_eq!(db.count().await.unwrap(), DEFAULT_BUFFER_CAPACITY + 1);

        assert!(
            state
                .detect_failure_patterns_persisted()
                .await
                .unwrap()
                .is_empty(),
            "streaming failure pattern detection must apply the same newest-{DEFAULT_BUFFER_CAPACITY} window"
        );
    }

    #[tokio::test]
    async fn cancelling_delete_session_still_evicts_committed_captures_from_live_buffer() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate("ended-cancel-session".to_string(), None, 3000, None)
            .unwrap();
        state.push(webhook("cap-cancel-1")).await;
        state
            .start_session_immediate("next-session".to_string(), None, 3000, None)
            .unwrap();
        db.flush_pending_writes().await.unwrap();

        // Hold an external SQLite write transaction so `delete_session`'s blocking worker
        // starts and waits on SQLite's busy timeout while we abort the awaiting future.
        let blocker = rusqlite::Connection::open(&db.db_path).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE;").unwrap();

        let state_clone = state.clone();
        let handle =
            tokio::spawn(async move { state_clone.delete_session("ended-cancel-session").await });
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        handle.abort();
        let _ = handle.await;

        blocker.execute_batch("COMMIT;").unwrap();
        drop(blocker);

        // Wait briefly for the detached blocking worker to finish committing.
        for _ in 0..40 {
            if db.get_webhook("cap-cancel-1").await.unwrap().is_none() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert!(
            db.get_webhook("cap-cancel-1").await.unwrap().is_none(),
            "worker should have finished deleting the session from SQLite"
        );
        // Allow post-commit buffer eviction to settle if detached.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(
            state
                .get_by_id_persisted("cap-cancel-1")
                .await
                .unwrap()
                .is_none(),
            "deleted capture committed in SQLite must never remain readable via live buffer"
        );
    }

    #[tokio::test]
    async fn failure_pattern_representative_matches_between_persisted_and_memory_only_on_equal_timestamps()
     {
        let db = InspectorDb::open_temp().unwrap();
        let persisted_state = InspectorState::with_db(3000, db.clone());
        let memory_state = InspectorState::new(3000);

        let mut cap_z = webhook("id-z");
        cap_z.timestamp = "2026-04-02T12:00:00.000Z".to_string();
        cap_z.response_status = 500;
        cap_z.provider = Some(lpm_tunnel::webhook::WebhookProvider::Stripe);
        cap_z.response_body = br#"{"message":"boom"}"#.to_vec();

        let mut cap_a = webhook("id-a");
        cap_a.timestamp = "2026-04-02T12:00:00.000Z".to_string();
        cap_a.response_status = 500;
        cap_a.provider = Some(lpm_tunnel::webhook::WebhookProvider::GitHub);
        cap_a.response_body = br#"{"message":"boom"}"#.to_vec();

        for cap in [cap_z, cap_a] {
            persisted_state.push(cap.clone()).await;
            memory_state.push(cap).await;
        }
        db.flush_pending_writes().await.unwrap();

        let persisted = persisted_state
            .detect_failure_patterns_persisted()
            .await
            .unwrap();
        let memory = memory_state
            .detect_failure_patterns_persisted()
            .await
            .unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(memory.len(), 1);
        assert_eq!(
            memory[0].provider, persisted[0].provider,
            "persisted and live failure-pattern representatives must match on equal timestamps"
        );
        assert_eq!(memory[0].category, persisted[0].category);
    }

    #[tokio::test]
    async fn delete_session_before_writer_flush_evicts_queued_capture_and_preserves_other_session()
    {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate("session-old".to_string(), None, 3000, None)
            .unwrap();
        state.push(webhook("cap-old-queued")).await;
        // Switch sessions immediately (ending session-old) and push a capture for the new session
        // before the 50ms background writer flushes either capture.
        state
            .start_session_immediate("session-new".to_string(), None, 3000, None)
            .unwrap();
        state.push(webhook("cap-new-queued")).await;

        let deletion = state.delete_session("session-old").await.unwrap();
        assert!(
            matches!(deletion, crate::db::SessionDeletion::Deleted(_)),
            "ended session deletion should succeed, got {deletion:?}"
        );
        assert!(
            state
                .get_by_id_persisted("cap-old-queued")
                .await
                .unwrap()
                .is_none(),
            "queued capture for deleted session must be evicted from live buffer and storage"
        );
        db.flush_pending_writes()
            .await
            .expect("flushing after deleting ended session must not fail with FK violation");
        assert!(
            db.get_webhook("cap-new-queued").await.unwrap().is_some(),
            "capture for active session in the same batch must commit"
        );
    }

    #[tokio::test]
    async fn durable_capture_publication_does_not_resurrect_capture_after_session_deletion() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate("session-durable".to_string(), None, 3000, None)
            .unwrap();

        let after_insert_hit = Arc::new(tokio::sync::Notify::new());
        let allow_publish = Arc::new(tokio::sync::Notify::new());

        let push_state = state.clone();
        let hit_tx = Arc::clone(&after_insert_hit);
        let pub_rx = Arc::clone(&allow_publish);
        let push_task = tokio::spawn(async move {
            push_state
                .push_durable_with_hook(Arc::new(webhook("cap-durable-1")), async move {
                    hit_tx.notify_one();
                    pub_rx.notified().await;
                })
                .await
        });

        after_insert_hit.notified().await;
        // Switch sessions so `session-durable` is ended, then run deletion TO
        // COMPLETION while the durable capture is still paused right before
        // publishing to the live buffer. Without the epoch/existence guard,
        // releasing `allow_publish` afterwards would resurrect `cap-durable-1`
        // into the live buffer and SSE stream.
        state
            .start_session_immediate("session-next".to_string(), None, 3000, None)
            .unwrap();
        let mut sse_rx = state.subscribe();
        let deletion = state.delete_session("session-durable").await.unwrap();
        assert!(matches!(deletion, crate::db::SessionDeletion::Deleted(_)));
        allow_publish.notify_one();

        push_task
            .await
            .unwrap()
            .expect("durable insert should succeed");
        assert!(
            state
                .get_by_id_persisted("cap-durable-1")
                .await
                .unwrap()
                .is_none(),
            "deleted durable capture must not reappear in live buffer or storage"
        );
        assert!(
            sse_rx.try_recv().is_err(),
            "deleted durable capture must not be broadcast to SSE subscribers after deletion"
        );
    }

    #[tokio::test]
    async fn push_shared_completes_while_delete_session_runs_fts_optimize_and_wal_checkpoint() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate("session-old".to_string(), None, 3000, None)
            .unwrap();
        state.push(webhook("cap-old-1")).await;
        state
            .start_session_immediate("session-live".to_string(), None, 3000, None)
            .unwrap();

        let in_purge = Arc::new(tokio::sync::Notify::new());
        let allow_purge = Arc::new(tokio::sync::Notify::new());
        let del_state = state.clone();
        let in_purge_tx = Arc::clone(&in_purge);
        let allow_purge_rx = Arc::clone(&allow_purge);
        let delete_task = tokio::spawn(async move {
            del_state
                .delete_session_with_before_purge_hook("session-old", async move {
                    in_purge_tx.notify_one();
                    allow_purge_rx.notified().await;
                })
                .await
        });

        in_purge.notified().await;
        // While FTS optimize / WAL checkpoint is stalled, pushing live captures must
        // not block behind `session_mutation_gate`.
        let push_start = std::time::Instant::now();
        for idx in 0..10 {
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                state.push_shared(Arc::new(webhook(&format!("cap-live-{idx}")))),
            )
            .await
            .expect("push_shared must not stall during FTS optimize / WAL checkpoint");
        }
        assert!(push_start.elapsed() < std::time::Duration::from_millis(200));

        allow_purge.notify_one();
        let deletion = delete_task.await.unwrap().unwrap();
        assert!(matches!(deletion, crate::db::SessionDeletion::Deleted(_)));
        assert!(state.get_by_id("cap-live-9").await.is_some());
    }

    #[tokio::test]
    async fn failed_fts_purge_remains_retryable_after_committed_session_deletion() {
        const SECRET: &[u8] = b"zqxfaultypurgesecretzqx";

        let project = tempfile::tempdir().unwrap();
        let db = InspectorDb::open(project.path()).unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate("session-secret".to_string(), None, 3000, None)
            .unwrap();
        let mut cap = webhook("cap-secret-1");
        cap.request_body = SECRET.to_vec();
        cap.summary = String::from_utf8(SECRET.to_vec()).unwrap();
        state
            .push_durable_with_hook(Arc::new(cap), async {})
            .await
            .unwrap();
        state
            .start_session_immediate("session-keep".to_string(), None, 3000, None)
            .unwrap();
        state
            .push_durable_with_hook(Arc::new(webhook("cap-keep-1")), async {})
            .await
            .unwrap();

        let blocker_path = db.db_path.clone();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let blocker_task = tokio::task::spawn_blocking(move || {
            let conn = rusqlite::Connection::open(&blocker_path).unwrap();
            let _ = hold_rx.blocking_recv();
            conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
            let _ = release_rx.blocking_recv();
            conn.execute_batch("ROLLBACK;").unwrap();
        });

        let first_err = state
            .delete_session_with_before_purge_hook("session-secret", async move {
                let _ = hold_tx.send(());
                // Wait briefly so the external connection acquires SQLite's write lock
                // before `purge_deleted_fts_and_checkpoint` runs (exceeding 5s busy timeout).
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            })
            .await;
        let _ = release_tx.send(());
        blocker_task.await.unwrap();
        assert!(
            first_err.is_err(),
            "first delete must report error when post-commit purge hits SQLITE_BUSY"
        );

        // Retry after releasing the blocker: the session rows are already gone
        // (`NotFound`), but the retry must still complete the pending FTS purge
        // and WAL truncation so no deleted terms remain on disk.
        let retry = state.delete_session("session-secret").await.unwrap();
        assert!(matches!(retry, crate::db::SessionDeletion::NotFound));
        for name in ["inspector.db", "inspector.db-wal"] {
            let bytes = std::fs::read(project.path().join(".lpm").join(name)).unwrap_or_default();
            assert!(
                !bytes.windows(SECRET.len()).any(|window| window == SECRET),
                "{name} still contains deleted capture bytes after retry"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_delete_and_durable_push_during_fts_purge_do_not_stall_push_shared() {
        let db = InspectorDb::open_temp().unwrap();
        let state = InspectorState::with_db(3000, db.clone());
        state
            .start_session_immediate("session-a".to_string(), None, 3000, None)
            .unwrap();
        state.push(webhook("cap-a-1")).await;
        state
            .start_session_immediate("session-b".to_string(), None, 3000, None)
            .unwrap();
        state.push(webhook("cap-b-1")).await;
        state
            .start_session_immediate("session-live".to_string(), None, 3000, None)
            .unwrap();
        db.flush_pending_writes().await.unwrap();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();

        let del_a_state = state.clone();
        let del_a = tokio::spawn(async move {
            del_a_state
                .delete_session_with_hooks("session-a", async {}, move || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv();
                })
                .await
        });

        // Wait until Delete A is inside purge holding `control_conn`.
        entered_rx.await.unwrap();

        // Spawn BOTH a durable push D and a second deletion B while A holds `control_conn`.
        let durable_state = state.clone();
        let durable_task = tokio::spawn(async move {
            durable_state
                .push_durable_with_hook(Arc::new(webhook("cap-durable-concurrent")), async {})
                .await
        });
        let del_b_state = state.clone();
        let del_b = tokio::spawn(async move { del_b_state.delete_session("session-b").await });

        // Give both queued tasks time to reach their lock/control wait points.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // Live `push_shared` captures must complete promptly without stalling behind
        // Delete A's purge, Durable Push D, or queued Delete B.
        for idx in 0..10 {
            tokio::time::timeout(
                std::time::Duration::from_millis(100),
                state.push_shared(Arc::new(webhook(&format!("cap-unblocked-{idx}")))),
            )
            .await
            .expect("push_shared must not stall while another delete holds control_conn in purge");
        }

        let _ = release_tx.send(());
        assert!(matches!(
            del_a.await.unwrap().unwrap(),
            crate::db::SessionDeletion::Deleted(_)
        ));
        assert!(matches!(
            del_b.await.unwrap().unwrap(),
            crate::db::SessionDeletion::Deleted(_)
        ));
        durable_task.await.unwrap().unwrap();
        assert!(state.get_by_id("cap-unblocked-9").await.is_some());
        assert!(state.get_by_id("cap-durable-concurrent").await.is_some());
    }

    #[tokio::test]
    async fn pending_fts_purge_recovers_via_bulk_delete_retry_and_database_reopen() {
        const SECRET_BULK: &[u8] = b"zqxbulkretrysecretzqx";
        const SECRET_REOPEN: &[u8] = b"zqxreopenrecoverysecretzqx";

        // Case 1: bulk `delete_ended_sessions()` retry clears terms left behind by an
        // earlier committed row deletion whose purge never ran.
        {
            let project = tempfile::tempdir().unwrap();
            let db = InspectorDb::open(project.path()).unwrap();
            let state = InspectorState::with_db(3000, db.clone());
            state
                .start_session_immediate("s-bulk".to_string(), None, 3000, None)
                .unwrap();
            let mut cap = webhook("cap-bulk-1");
            cap.request_body = SECRET_BULK.to_vec();
            cap.summary = String::from_utf8(SECRET_BULK.to_vec()).unwrap();
            state
                .push_durable_with_hook(Arc::new(cap), async {})
                .await
                .unwrap();
            state
                .start_session_immediate("s-live".to_string(), None, 3000, None)
                .unwrap();

            // Commit row deletion only (skipping purge to simulate mid-purge failure).
            let deleted = db
                .delete_ended_sessions_rows_committed(std::time::Duration::from_secs(5))
                .await
                .unwrap();
            assert_eq!(deleted.sessions, 1);

            // Retry `delete_ended_sessions`: 0 ended sessions remain, yet pending
            // FTS merge + WAL truncation must still execute and erase `SECRET_BULK`.
            let retry = state.delete_ended_sessions().await.unwrap();
            assert_eq!(retry.sessions, 0);
            for name in ["inspector.db", "inspector.db-wal"] {
                let bytes =
                    std::fs::read(project.path().join(".lpm").join(name)).unwrap_or_default();
                assert!(
                    !bytes
                        .windows(SECRET_BULK.len())
                        .any(|window| window == SECRET_BULK),
                    "{name} still contains deleted capture bytes after bulk delete retry"
                );
            }
        }

        // Case 2: reopening the project database after a crash between row commit
        // and purge automatically finishes the pending FTS purge and WAL truncation.
        {
            let project = tempfile::tempdir().unwrap();
            {
                let db = InspectorDb::open(project.path()).unwrap();
                let state = InspectorState::with_db(3000, db.clone());
                state
                    .start_session_immediate("s-crash".to_string(), None, 3000, None)
                    .unwrap();
                let mut cap = webhook("cap-crash-1");
                cap.request_body = SECRET_REOPEN.to_vec();
                cap.summary = String::from_utf8(SECRET_REOPEN.to_vec()).unwrap();
                state
                    .push_durable_with_hook(Arc::new(cap), async {})
                    .await
                    .unwrap();
                state
                    .start_session_immediate("s-after".to_string(), None, 3000, None)
                    .unwrap();
                let _ = db
                    .delete_session_rows_committed("s-crash", std::time::Duration::from_secs(5))
                    .await
                    .unwrap();
            }

            let reopened = InspectorDb::open(project.path()).unwrap();
            drop(reopened);
            for name in ["inspector.db", "inspector.db-wal"] {
                let bytes =
                    std::fs::read(project.path().join(".lpm").join(name)).unwrap_or_default();
                assert!(
                    !bytes
                        .windows(SECRET_REOPEN.len())
                        .any(|window| window == SECRET_REOPEN),
                    "{name} still contains deleted capture bytes after database reopen"
                );
            }
        }
    }

    #[tokio::test]
    async fn attached_mask_patterns_mask_captures_after_global_guard_drops() {
        let secret = "inspector-attached-secret-445566";
        let patterns = lpm_common::secret_mask::PatternSet::build(&[
            lpm_common::secret_mask::SecretInput::value("INSPECT_SECRET", secret),
        ]);
        let project = tempfile::tempdir().unwrap();
        let db = InspectorDb::open(project.path()).unwrap();
        let state = InspectorState::with_db(3000, db);
        state
            .start_session_immediate("s-mask".to_string(), None, 3000, None)
            .unwrap();

        state.set_mask_patterns(Some(patterns));

        // Push a capture with NO global ActiveMaskGuard active (simulating
        // early startup or post-orchestrator shutdown drain).
        let mut cap = webhook("cap-after-drop");
        cap.path = format!("/hook?token={secret}");
        cap.request_body = format!("payload={secret}").into_bytes();
        let masked = state.push_shared(Arc::new(cap)).await;
        assert_eq!(masked.path, "/hook?token=[hidden:INSPECT_SECRET]");
        assert_eq!(masked.request_body, b"payload=[hidden:INSPECT_SECRET]");

        let stored = state
            .get_by_id_persisted("cap-after-drop")
            .await
            .unwrap()
            .expect("persisted capture");
        assert_eq!(stored.path, "/hook?token=[hidden:INSPECT_SECRET]");
        assert_eq!(stored.request_body, b"payload=[hidden:INSPECT_SECRET]");
    }
}
