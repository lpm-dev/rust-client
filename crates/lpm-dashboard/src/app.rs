//! Dashboard application state.

use crate::log_buffer::LogBuffer;
use lpm_tunnel::webhook::CapturedWebhook;
use lpm_tunnel::webhook_buffer::WebhookBuffer;
use std::cell::{Cell, RefCell};
use std::sync::Arc;

pub(crate) const WEBHOOK_BODY_PREVIEW_MAX_LINES: usize = 20;

#[derive(Debug, Clone)]
pub(crate) struct CachedWebhookBodyPreview {
    pub(crate) webhook_id: String,
    pub(crate) lines: Vec<String>,
    pub(crate) truncated: bool,
}

impl CachedWebhookBodyPreview {
    pub(crate) fn build(wh: &CapturedWebhook) -> Self {
        let mut lines = Vec::with_capacity(WEBHOOK_BODY_PREVIEW_MAX_LINES);
        let mut truncated = false;
        let pretty = serde_json::from_slice::<serde_json::Value>(&wh.request_body)
            .ok()
            .and_then(|json| serde_json::to_string_pretty(&json).ok());
        let body_cow = if pretty.is_none() {
            Some(String::from_utf8_lossy(&wh.request_body))
        } else {
            None
        };
        let display = pretty
            .as_deref()
            .or(body_cow.as_deref())
            .unwrap_or_default();
        for (idx, line) in display.lines().enumerate() {
            if idx < WEBHOOK_BODY_PREVIEW_MAX_LINES {
                lines.push(format!("  {line}"));
            } else {
                truncated = true;
                break;
            }
        }
        Self {
            webhook_id: wh.id.clone(),
            lines,
            truncated,
        }
    }
}

/// Status of a service in the dashboard.
#[derive(Debug, Clone, PartialEq)]
pub enum ServiceStatus {
    Starting,
    WaitingForDep(String),
    Ready,
    ReadinessFailed(String),
    Crashed(String),
    Stopped,
}

impl ServiceStatus {
    pub fn icon(&self) -> &str {
        match self {
            ServiceStatus::Starting => "○",
            ServiceStatus::WaitingForDep(_) => "⟳",
            ServiceStatus::Ready => "●",
            ServiceStatus::ReadinessFailed(_) => "✖",
            ServiceStatus::Crashed(_) => "✖",
            ServiceStatus::Stopped => "■",
        }
    }

    pub fn label(&self) -> String {
        match self {
            ServiceStatus::Starting => "starting".into(),
            ServiceStatus::WaitingForDep(dep) => format!("waiting for {dep}"),
            ServiceStatus::Ready => "ready".into(),
            ServiceStatus::ReadinessFailed(error) => format!("readiness failed: {error}"),
            ServiceStatus::Crashed(msg) => format!("crashed: {msg}"),
            ServiceStatus::Stopped => "stopped".into(),
        }
    }
}

/// State for a single service in the dashboard.
pub struct ServiceState {
    pub name: String,
    pub port: Option<u16>,
    pub hosts: Vec<String>,
    pub proxy_port: Option<u16>,
    pub status: ServiceStatus,
    pub logs: LogBuffer,
}

/// Active tab in the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    /// Service logs view (default).
    Services,
    /// Webhook inspector view.
    Webhooks,
}

/// The main dashboard application state.
pub struct DashboardApp {
    pub services: Vec<ServiceState>,
    pub selected_service: usize,
    pub scroll_offset: usize,
    pub tunnel_url: Option<String>,
    pub network_ip: Option<String>,
    pub https: bool,
    /// Active tab.
    pub active_tab: Tab,
    /// In-memory ring buffer of recent webhooks (last 100).
    pub webhooks: WebhookBuffer,
    /// Scroll offset for webhook list (0 = latest).
    pub webhook_scroll: usize,
    /// Selected webhook index for detail view (None = list mode).
    pub webhook_detail: Option<usize>,
    /// URL of the live browser inspector (e.g. `http://127.0.0.1:53412`),
    /// when `lpm dev --tunnel` started one. Used by the `o` keybinding to
    /// open the inspector in the user's default browser without leaving
    /// the TUI.
    pub inspector_url: Option<String>,
    /// Effective visual-row scroll offset rendered on the last frame for the
    /// active service log panel.
    rendered_scroll: Cell<Option<usize>>,
    /// Exact maximum visual-row scroll offset when the last frame reached the
    /// top of the active service's log buffer.
    rendered_max_scroll: Cell<Option<usize>>,
    webhook_body_preview_cache: RefCell<Option<CachedWebhookBodyPreview>>,
}

impl DashboardApp {
    pub fn new(services: Vec<ServiceState>) -> Self {
        Self {
            services,
            selected_service: 0,
            scroll_offset: 0,
            tunnel_url: None,
            network_ip: None,
            https: false,
            active_tab: Tab::Services,
            webhooks: WebhookBuffer::with_limits(100, 8 * 1024 * 1024),
            webhook_scroll: 0,
            webhook_detail: None,
            inspector_url: None,
            rendered_scroll: Cell::new(None),
            rendered_max_scroll: Cell::new(None),
            webhook_body_preview_cache: RefCell::new(None),
        }
    }

    /// Record the effective visual-row scroll offset and optional top bound
    /// observed during rendering so subsequent `scroll_up` / `scroll_down`
    /// keypresses clamp cleanly and respond on the first keypress.
    pub(crate) fn record_log_viewport_scroll(
        &self,
        effective_scroll: usize,
        max_scroll: Option<usize>,
    ) {
        self.rendered_scroll.set(Some(effective_scroll));
        self.rendered_max_scroll.set(max_scroll);
    }

    pub(crate) fn reset_scroll_bounds(&self) {
        self.rendered_scroll.set(None);
        self.rendered_max_scroll.set(None);
    }

    pub(crate) fn with_webhook_body_preview<R>(
        &self,
        wh: &CapturedWebhook,
        f: impl FnOnce(&CachedWebhookBodyPreview) -> R,
    ) -> R {
        let mut cache = self.webhook_body_preview_cache.borrow_mut();
        let needs_rebuild = cache
            .as_ref()
            .is_none_or(|cached| cached.webhook_id != wh.id);
        if needs_rebuild {
            *cache = Some(CachedWebhookBodyPreview::build(wh));
        }
        f(cache.as_ref().expect("preview cache populated"))
    }

    pub fn select_next(&mut self) {
        if !self.services.is_empty() {
            self.selected_service = (self.selected_service + 1) % self.services.len();
            self.scroll_offset = 0;
            self.reset_scroll_bounds();
        }
    }

    pub fn select_prev(&mut self) {
        if !self.services.is_empty() {
            self.selected_service = if self.selected_service == 0 {
                self.services.len() - 1
            } else {
                self.selected_service - 1
            };
            self.scroll_offset = 0;
            self.reset_scroll_bounds();
        }
    }

    /// Replace the displayed port after the service owns its assigned listener.
    pub fn set_service_port(&mut self, service: &str, port: u16) {
        if let Some(state) = self.services.iter_mut().find(|state| state.name == service) {
            state.port = Some(port);
        }
    }

    /// Scroll up = further back in history = increase offset from bottom.
    pub fn scroll_up(&mut self) {
        match self.active_tab {
            Tab::Services => {
                if let Some(rendered) = self.rendered_scroll.get() {
                    self.scroll_offset = self.scroll_offset.min(rendered);
                }
                if let Some(max) = self.rendered_max_scroll.get() {
                    self.scroll_offset = (self.scroll_offset + 1).min(max);
                } else if self.rendered_scroll.get().is_some() {
                    self.scroll_offset = self.scroll_offset.saturating_add(1);
                } else if let Some(svc) = self.services.get(self.selected_service) {
                    let max = svc.logs.len().saturating_sub(1);
                    self.scroll_offset = (self.scroll_offset + 1).min(max);
                }
            }
            Tab::Webhooks => {
                let max = self.webhooks.len().saturating_sub(1);
                self.webhook_scroll = (self.webhook_scroll + 1).min(max);
            }
        }
    }

    /// Scroll down = toward present = decrease offset (0 = latest).
    pub fn scroll_down(&mut self) {
        match self.active_tab {
            Tab::Services => {
                if let Some(rendered) = self.rendered_scroll.get() {
                    self.scroll_offset = self.scroll_offset.min(rendered);
                }
                self.scroll_offset = self.scroll_offset.saturating_sub(1);
            }
            Tab::Webhooks => {
                self.webhook_scroll = self.webhook_scroll.saturating_sub(1);
            }
        }
    }

    pub fn push_log(&mut self, service_index: usize, line: &str) {
        self.push_log_owned(service_index, line.to_string());
    }

    pub fn push_log_owned(&mut self, service_index: usize, line: String) {
        if let Some(svc) = self.services.get_mut(service_index) {
            let was_at_bottom = self.scroll_offset == 0;
            svc.logs.push(line);
            if service_index == self.selected_service {
                // New or evicted lines can change total wrapped visual rows.
                self.rendered_max_scroll.set(None);
                // If buffer overflowed and we were scrolled up without a rendered
                // visual bound, keep the offset bounded by line count.
                if !was_at_bottom && self.rendered_scroll.get().is_none() {
                    let max = svc.logs.len().saturating_sub(1);
                    self.scroll_offset = self.scroll_offset.min(max);
                }
            }
        }
    }

    /// Push a captured webhook into the in-memory buffer.
    pub fn push_webhook(&mut self, webhook: CapturedWebhook) {
        self.push_shared_webhook(Arc::new(webhook));
    }

    pub fn push_shared_webhook(&mut self, webhook: Arc<CapturedWebhook>) {
        let was_at_bottom = self.webhook_scroll == 0;
        self.webhooks.push_shared(webhook);
        if !was_at_bottom {
            let max = self.webhooks.len().saturating_sub(1);
            self.webhook_scroll = self.webhook_scroll.min(max);
        }
    }

    /// Toggle webhook detail view for the given index (0-based, newest first).
    pub fn toggle_webhook_detail(&mut self, index: usize) {
        if self.webhook_detail == Some(index) {
            self.webhook_detail = None;
        } else if index < self.webhooks.len() {
            self.webhook_detail = Some(index);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_buffer::LogBuffer;

    fn make_app(log_capacity: usize, num_lines: usize) -> DashboardApp {
        let mut logs = LogBuffer::new(log_capacity);
        for i in 0..num_lines {
            logs.push(format!("line {i}"));
        }
        DashboardApp::new(vec![ServiceState {
            proxy_port: None,
            name: "test".into(),
            port: Some(3000),
            hosts: Vec::new(),
            status: ServiceStatus::Ready,
            logs,
        }])
    }

    #[test]
    fn scroll_up_increases_offset() {
        let mut app = make_app(100, 20);
        assert_eq!(app.scroll_offset, 0);
        app.scroll_up();
        assert_eq!(app.scroll_offset, 1);
        app.scroll_up();
        assert_eq!(app.scroll_offset, 2);
    }

    #[test]
    fn assigned_port_replaces_the_dashboard_config_port_by_service_name() {
        let mut app = make_app(100, 0);

        app.set_service_port("test", 5174);

        assert_eq!(app.services[0].port, Some(5174));
    }

    #[test]
    fn readiness_failure_has_a_distinct_dashboard_label() {
        let status = ServiceStatus::ReadinessFailed("timed out".to_string());

        assert_eq!(status.label(), "readiness failed: timed out");
    }

    #[test]
    fn scroll_down_decreases_offset() {
        let mut app = make_app(100, 20);
        app.scroll_offset = 5;
        app.scroll_down();
        assert_eq!(app.scroll_offset, 4);
        app.scroll_down();
        assert_eq!(app.scroll_offset, 3);
    }

    #[test]
    fn scroll_down_at_zero_stays_at_zero() {
        let mut app = make_app(100, 20);
        assert_eq!(app.scroll_offset, 0);
        app.scroll_down();
        assert_eq!(app.scroll_offset, 0);
    }

    #[test]
    fn scroll_up_clamped_to_max() {
        let mut app = make_app(100, 5);
        // Max should be 4 (len - 1)
        for _ in 0..20 {
            app.scroll_up();
        }
        assert_eq!(app.scroll_offset, 4);
    }

    #[test]
    fn push_log_clamps_stale_scroll_offset() {
        let mut app = make_app(5, 5);
        // Scroll up to offset 4
        app.scroll_offset = 4;
        // Push 3 more lines — buffer overflows, old lines dropped
        app.push_log(0, "new1");
        app.push_log(0, "new2");
        app.push_log(0, "new3");
        // scroll_offset should be clamped to valid range (max = len-1 = 4)
        assert!(app.scroll_offset <= app.services[0].logs.len().saturating_sub(1));
    }

    #[test]
    fn push_log_at_bottom_stays_at_bottom() {
        let mut app = make_app(5, 5);
        assert_eq!(app.scroll_offset, 0);
        app.push_log(0, "new line");
        assert_eq!(app.scroll_offset, 0);
    }

    // ── Webhook state management tests ──

    fn make_test_webhook(id: &str) -> CapturedWebhook {
        CapturedWebhook {
            id: id.to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            method: "POST".to_string(),
            path: "/webhook".to_string(),
            request_headers: std::collections::HashMap::new(),
            request_body: Vec::new(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 10,
            provider: None,
            summary: String::new(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        }
    }

    #[test]
    fn push_webhook_adds_to_buffer() {
        let mut app = make_app(10, 0);
        assert!(app.webhooks.is_empty());

        app.push_webhook(make_test_webhook("wh-1"));
        app.push_webhook(make_test_webhook("wh-2"));
        assert_eq!(app.webhooks.len(), 2);
    }

    #[test]
    fn push_webhook_at_bottom_stays_at_bottom() {
        let mut app = make_app(10, 0);
        app.push_webhook(make_test_webhook("wh-1"));
        assert_eq!(app.webhook_scroll, 0);
        app.push_webhook(make_test_webhook("wh-2"));
        assert_eq!(app.webhook_scroll, 0);
    }

    #[test]
    fn webhook_scroll_up_down() {
        let mut app = make_app(10, 0);
        for i in 0..10 {
            app.push_webhook(make_test_webhook(&format!("wh-{i}")));
        }
        app.active_tab = Tab::Webhooks;

        app.scroll_up();
        assert_eq!(app.webhook_scroll, 1);
        app.scroll_up();
        assert_eq!(app.webhook_scroll, 2);
        app.scroll_down();
        assert_eq!(app.webhook_scroll, 1);
    }

    #[test]
    fn toggle_webhook_detail() {
        let mut app = make_app(10, 0);
        app.push_webhook(make_test_webhook("wh-1"));
        app.push_webhook(make_test_webhook("wh-2"));

        // Open detail
        app.toggle_webhook_detail(0);
        assert_eq!(app.webhook_detail, Some(0));

        // Toggle same index closes it
        app.toggle_webhook_detail(0);
        assert_eq!(app.webhook_detail, None);

        // Open different index
        app.toggle_webhook_detail(1);
        assert_eq!(app.webhook_detail, Some(1));
    }

    #[test]
    fn toggle_webhook_detail_out_of_range_ignored() {
        let mut app = make_app(10, 0);
        app.push_webhook(make_test_webhook("wh-1"));

        // Index 5 doesn't exist (only 1 webhook)
        app.toggle_webhook_detail(5);
        assert_eq!(app.webhook_detail, None);
    }

    #[test]
    fn tab_switching() {
        let mut app = make_app(10, 0);
        assert_eq!(app.active_tab, Tab::Services);

        app.active_tab = Tab::Webhooks;
        assert_eq!(app.active_tab, Tab::Webhooks);

        app.active_tab = Tab::Services;
        assert_eq!(app.active_tab, Tab::Services);
    }

    #[test]
    fn webhook_body_preview_cache_reuses_entry_and_rebuilds_on_id_change() {
        let app = make_app(10, 0);
        let mut wh1 = make_test_webhook("wh-1");
        wh1.request_body =
            br#"{"a":1,"b":2,"c":3,"d":4,"e":5,"f":6,"g":7,"h":8,"i":9,"j":10,"k":11,"l":12,"m":13,"n":14,"o":15,"p":16,"q":17,"r":18,"s":19,"t":20}"#
                .to_vec();

        let (len1, truncated1) =
            app.with_webhook_body_preview(&wh1, |p| (p.lines.len(), p.truncated));
        assert_eq!(len1, WEBHOOK_BODY_PREVIEW_MAX_LINES);
        assert!(truncated1);

        // Mutating body while keeping the same ID proves the cache entry is reused.
        wh1.request_body = b"different".to_vec();
        let cached_len = app.with_webhook_body_preview(&wh1, |p| p.lines.len());
        assert_eq!(cached_len, WEBHOOK_BODY_PREVIEW_MAX_LINES);

        let mut wh2 = make_test_webhook("wh-2");
        wh2.request_body = b"plain line".to_vec();
        let (lines2, truncated2) =
            app.with_webhook_body_preview(&wh2, |p| (p.lines.clone(), p.truncated));
        assert_eq!(lines2, vec!["  plain line".to_string()]);
        assert!(!truncated2);
    }
}
