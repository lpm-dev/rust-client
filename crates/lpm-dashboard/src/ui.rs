//! TUI rendering with ratatui.

use crate::app::{DashboardApp, ServiceStatus, Tab};
use ratatui::prelude::*;
use ratatui::widgets::*;

/// Render the dashboard UI.
pub fn render(frame: &mut Frame, app: &DashboardApp) {
    let area = frame.area();

    // Empty services: show helpful message
    if app.services.is_empty() && app.active_tab == Tab::Services {
        let msg = Paragraph::new("No services configured. Add services to lpm.json.")
            .alignment(Alignment::Center)
            .block(
                Block::default()
                    .title(" LPM Dashboard ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::DarkGray)),
            );
        frame.render_widget(msg, area);
        return;
    }

    // Tab bar at top (1 line) + content in middle + full-width key hints bar at bottom (1 line)
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    render_tab_bar(frame, app, outer[0]);
    let content_area = outer[1];

    match app.active_tab {
        Tab::Services => {
            // Responsive: hide sidebar if terminal too narrow
            if content_area.width < 80 {
                render_compact(frame, app, content_area);
            } else {
                let chunks = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Length(30), Constraint::Min(40)])
                    .split(content_area);
                render_sidebar(frame, app, chunks[0]);
                render_logs(frame, app, chunks[1]);
            }
        }
        Tab::Webhooks => {
            render_webhooks(frame, app, content_area);
        }
    }

    render_key_hints(frame, app, outer[2]);
}

/// Bottom full-width key-hints bar, visible in both full and compact layouts.
fn render_key_hints(frame: &mut Frame, app: &DashboardApp, area: Rect) {
    let mut hint_spans = match app.active_tab {
        Tab::Services => {
            let mut spans = vec![
                Span::styled(" [1-9]", Style::default().fg(Color::Cyan)),
                Span::raw(" switch "),
                Span::styled("[r]", Style::default().fg(Color::Cyan)),
                Span::raw("estart "),
                Span::styled("[x]", Style::default().fg(Color::Cyan)),
                Span::raw(" stop "),
            ];
            if area.width >= 76 {
                spans.push(Span::styled("[Up/Down]", Style::default().fg(Color::Cyan)));
                spans.push(Span::raw(" scroll "));
            }
            if app.inspector_url.is_some() {
                spans.push(Span::styled("[o]", Style::default().fg(Color::Cyan)));
                if area.width >= 76 {
                    spans.push(Span::raw("pen inspector "));
                } else {
                    spans.push(Span::raw("pen "));
                }
            }
            spans
        }
        Tab::Webhooks if app.webhook_detail.is_some() => {
            let mut spans = vec![
                Span::styled(" [Esc]", Style::default().fg(Color::Cyan)),
                Span::raw(" back to list "),
                Span::styled("[s]", Style::default().fg(Color::Cyan)),
                Span::raw("ervices "),
            ];
            if app.inspector_url.is_some() {
                spans.push(Span::styled("[o]", Style::default().fg(Color::Cyan)));
                spans.push(Span::raw("pen browser "));
            }
            spans
        }
        Tab::Webhooks => {
            let mut spans = vec![
                Span::styled(" [Enter]", Style::default().fg(Color::Cyan)),
                Span::raw(" detail "),
                Span::styled("[s]", Style::default().fg(Color::Cyan)),
                Span::raw("ervices "),
                Span::styled("[Up/Down]", Style::default().fg(Color::Cyan)),
                Span::raw(" scroll "),
            ];
            if app.inspector_url.is_some() {
                spans.push(Span::styled("[o]", Style::default().fg(Color::Cyan)));
                spans.push(Span::raw("pen browser "));
            }
            spans
        }
    };
    hint_spans.push(Span::styled("[q]", Style::default().fg(Color::Cyan)));
    hint_spans.push(Span::raw("uit"));
    frame.render_widget(Paragraph::new(Line::from(hint_spans)), area);
}

/// Tab bar showing [s]ervices and [w]ebhooks.
fn render_tab_bar(frame: &mut Frame, app: &DashboardApp, area: Rect) {
    let svc_style = if app.active_tab == Tab::Services {
        Style::default().fg(Color::Cyan).bold()
    } else {
        Style::default().fg(Color::DarkGray)
    };
    let wh_style = if app.active_tab == Tab::Webhooks {
        Style::default().fg(Color::Cyan).bold()
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let webhook_count = app.webhooks.len();
    let wh_label = if webhook_count > 0 {
        format!(" [w] Webhooks ({webhook_count}) ")
    } else {
        " [w] Webhooks ".to_string()
    };

    let line = Line::from(vec![
        Span::styled(" [s] Services ", svc_style),
        Span::raw(" "),
        Span::styled(wh_label, wh_style),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

/// Sidebar: service list + network info.
fn render_sidebar(frame: &mut Frame, app: &DashboardApp, area: Rect) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(6)])
        .split(area);

    // Service list
    let port_label =
        |port: Option<u16>| port.map_or_else(|| "  —".to_string(), |port| format!(":{port}"));
    let port_width = app
        .services
        .iter()
        .map(|svc| Span::raw(port_label(svc.port)).width())
        .max()
        .unwrap_or(0);
    let longest_name = app
        .services
        .iter()
        .map(|svc| Span::raw(svc.name.as_str()).width())
        .max()
        .unwrap_or(0);
    let name_columns = service_name_columns(
        longest_name,
        port_width,
        usize::from(chunks[0].width.saturating_sub(2)),
    );
    let items: Vec<ListItem> = app
        .services
        .iter()
        .enumerate()
        .map(|(i, svc)| {
            let icon = svc.status.icon();
            let port_str = port_label(svc.port);

            let style = if i == app.selected_service {
                Style::default().bold().fg(Color::Cyan)
            } else {
                Style::default()
            };

            let status_color = match &svc.status {
                ServiceStatus::Ready => Color::Green,
                ServiceStatus::ReadinessFailed(_) | ServiceStatus::Crashed(_) => Color::Red,
                ServiceStatus::Starting | ServiceStatus::WaitingForDep(_) => Color::Yellow,
                ServiceStatus::Stopped => Color::DarkGray,
            };

            let mut spans = vec![
                Span::styled(format!(" {icon} "), Style::default().fg(status_color)),
                Span::styled(fit_to_column(&svc.name, name_columns), style),
                Span::styled(
                    pad_to_column(&port_str, port_width + 1),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(svc.status.label(), Style::default().fg(status_color)),
            ];
            if let Some(hosts) = service_hosts_label(&svc.hosts, svc.proxy_port) {
                spans.push(Span::raw(" "));
                spans.push(Span::styled(hosts, Style::default().fg(Color::Cyan)));
            }
            let line = Line::from(spans);

            ListItem::new(line)
        })
        .collect();

    let services_block = Block::default()
        .title(" Services ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let list = List::new(items).block(services_block);
    frame.render_widget(list, chunks[0]);

    // Network info
    let mut info_lines = Vec::new();
    if app.https {
        info_lines.push(Line::from(vec![
            Span::styled(" HTTPS ", Style::default().fg(Color::Green)),
            Span::raw("enabled"),
        ]));
    }
    if let Some(ref url) = app.tunnel_url {
        info_lines.push(Line::from(vec![
            Span::styled(" Tunnel ", Style::default().fg(Color::Green)),
            Span::raw(url.as_str()),
        ]));
    }
    if let Some(ref ip) = app.network_ip {
        info_lines.push(Line::from(vec![
            Span::styled(" Network ", Style::default().fg(Color::Green)),
            Span::raw(ip.as_str()),
        ]));
    }

    let info_block = Block::default()
        .title(" Network ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let info = Paragraph::new(info_lines).block(info_block);
    frame.render_widget(info, chunks[1]);
}

/// Exact number of visual rows Ratatui renders for a single logical log line
/// at `width` columns under `Wrap { trim: false }`.
fn wrapped_line_rows(line: &str, width: u16) -> usize {
    Paragraph::new(Line::raw(line))
        .wrap(Wrap { trim: false })
        .line_count(width.max(1))
        .max(1)
}

/// Collect the slice of log lines visible in a wrapped viewport of size
/// `(inner_width, visible_height)` at `scroll_offset` visual rows from the
/// bottom, walking backward from the tail without scanning the full buffer at
/// the bottom.
///
/// Returns `(lines, vertical_scroll_rows, effective_scroll, known_max_scroll)`.
fn wrapped_log_viewport<'a>(
    logs: &'a crate::log_buffer::LogBuffer,
    scroll_offset: usize,
    inner_width: u16,
    visible_height: usize,
) -> (Vec<Line<'a>>, u16, usize, Option<usize>) {
    let total_lines = logs.len();
    if total_lines == 0 || visible_height == 0 {
        return (Vec::new(), 0, 0, Some(0));
    }

    let width = inner_width.max(1);
    let target_rows_from_bottom = scroll_offset.saturating_add(visible_height);
    // Every logical line takes at least 1 visual row, so we never need more
    // than `scroll_offset + visible_height` logical lines from the tail.
    let window_start = total_lines.saturating_sub(target_rows_from_bottom);
    let window: Vec<&'a str> = logs.lines_from(window_start).collect();

    // Walk backward from the bottom accumulating exact Ratatui visual row counts
    // until we cover `scroll_offset + visible_height` visual rows or reach the
    // start of the buffer.
    let mut tail_rev: Vec<(&'a str, usize)> = Vec::new();
    let mut accumulated_rows = 0usize;
    let mut reached_buffer_start = false;
    for (idx_from_end, &line) in window.iter().rev().enumerate() {
        let rows = wrapped_line_rows(line, width);
        accumulated_rows = accumulated_rows.saturating_add(rows);
        tail_rev.push((line, rows));
        if window_start == 0 && idx_from_end + 1 == window.len() {
            reached_buffer_start = true;
        }
        if accumulated_rows >= target_rows_from_bottom {
            break;
        }
    }

    let (effective_scroll, known_max_scroll) = if reached_buffer_start {
        let max_scroll = accumulated_rows.saturating_sub(visible_height);
        (scroll_offset.min(max_scroll), Some(max_scroll))
    } else {
        (scroll_offset, None)
    };

    // Keep only the lines overlapping the visual window
    // `[effective_scroll, effective_scroll + visible_height)` measured upward
    // from the bottom, and compute the exact vertical row skip at the top.
    let view_bottom = effective_scroll;
    let view_top = effective_scroll.saturating_add(visible_height);
    let mut rows_from_bottom = 0usize;
    let mut visible_rev: Vec<&'a str> = Vec::with_capacity(visible_height.min(tail_rev.len()));
    let mut top_of_visible_from_bottom = 0usize;
    for &(line, rows) in &tail_rev {
        let line_bottom = rows_from_bottom;
        let line_top = rows_from_bottom.saturating_add(rows);
        rows_from_bottom = line_top;
        if line_top > view_bottom && line_bottom < view_top {
            visible_rev.push(line);
            top_of_visible_from_bottom = line_top;
        }
    }
    visible_rev.reverse();

    let scroll_y = top_of_visible_from_bottom.saturating_sub(view_top);
    let lines: Vec<Line<'a>> = visible_rev.into_iter().map(Line::raw).collect();
    (
        lines,
        scroll_y.min(usize::from(u16::MAX)) as u16,
        effective_scroll,
        known_max_scroll,
    )
}

/// Log panel: shows output from selected service.
fn render_logs(frame: &mut Frame, app: &DashboardApp, area: Rect) {
    let svc = match app.services.get(app.selected_service) {
        Some(s) => s,
        None => return,
    };

    let title = format!(" Logs ({}) ", svc.name);
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let inner = block.inner(area);
    let (log_lines, scroll_y, effective_scroll, known_max_scroll) = wrapped_log_viewport(
        &svc.logs,
        app.scroll_offset,
        inner.width,
        usize::from(inner.height),
    );
    app.record_log_viewport_scroll(effective_scroll, known_max_scroll);

    let logs = Paragraph::new(log_lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0));

    frame.render_widget(logs, area);
}

/// Compact mode: no sidebar, just logs with service prefix.
fn render_compact(frame: &mut Frame, app: &DashboardApp, area: Rect) {
    let svc = match app.services.get(app.selected_service) {
        Some(s) => s,
        None => return,
    };

    let title = format!(" {} (Tab to switch) ", svc.name);
    let block = Block::default().title(title).borders(Borders::ALL);

    let inner = block.inner(area);
    let (log_lines, scroll_y, effective_scroll, known_max_scroll) = wrapped_log_viewport(
        &svc.logs,
        app.scroll_offset,
        inner.width,
        usize::from(inner.height),
    );
    app.record_log_viewport_scroll(effective_scroll, known_max_scroll);

    let logs = Paragraph::new(log_lines)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((scroll_y, 0));

    frame.render_widget(logs, area);
}

// ── Webhook panel ─────────────────────────────────────────────────

/// Render the webhook inspector view.
fn render_webhooks(frame: &mut Frame, app: &DashboardApp, area: Rect) {
    if app.webhooks.is_empty() {
        let msg = Paragraph::new(
            "No webhooks captured yet.\nStart a tunnel with `lpm dev --tunnel` to capture webhooks.",
        )
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .title(" Webhooks ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::DarkGray)),
        );
        frame.render_widget(msg, area);
        return;
    }

    // If detail mode, show detail for selected webhook
    if let Some(detail_idx) = app.webhook_detail {
        render_webhook_detail(frame, app, area, detail_idx);
        return;
    }

    let block = Block::default()
        .title(format!(" Webhooks ({}) ", app.webhooks.len()))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let inner = block.inner(area);
    let visible_height = inner.height as usize;

    let total = app.webhooks.len();
    let max_scroll = total.saturating_sub(visible_height);
    let effective_scroll = app.webhook_scroll.min(max_scroll);

    // Newest first without allocating an intermediate Vec of all webhooks.
    let start_from_end = effective_scroll;
    let webhook_lines: Vec<Line> = app
        .webhooks
        .iter_rev()
        .skip(start_from_end)
        .take(visible_height)
        .map(|wh| {
            let status_color = if wh.response_status >= 500 {
                Color::Red
            } else if wh.response_status >= 400 {
                Color::Yellow
            } else {
                Color::Green
            };

            let provider = wh
                .provider
                .map(|p: lpm_tunnel::webhook::WebhookProvider| p.to_string())
                .unwrap_or_default();

            let time = if wh.timestamp.len() >= 19 {
                &wh.timestamp[11..19]
            } else {
                &wh.timestamp
            };

            Line::from(vec![
                Span::styled(format!(" {time} "), Style::default().fg(Color::DarkGray)),
                Span::styled(
                    pad_to_column(&wh.method, WEBHOOK_METHOD_COLUMNS),
                    Style::default(),
                ),
                Span::styled(
                    format!("{:<30} ", truncate_path(&wh.path, 30)),
                    Style::default(),
                ),
                Span::styled(
                    format!("{:<4}", wh.response_status),
                    Style::default().fg(status_color),
                ),
                Span::styled(
                    format!("{:>5}ms  ", wh.duration_ms),
                    Style::default().fg(Color::DarkGray),
                ),
                Span::styled(
                    if provider.is_empty() {
                        String::new()
                    } else {
                        format!("{provider}: ")
                    },
                    Style::default().fg(Color::Cyan),
                ),
                Span::raw(&wh.summary),
            ])
        })
        .collect();

    let list = Paragraph::new(webhook_lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(list, area);
}

/// Render detail view for a single webhook.
fn render_webhook_detail(frame: &mut Frame, app: &DashboardApp, area: Rect, index: usize) {
    let wh = match app.webhooks.get_newest(index) {
        Some(w) => w,
        None => return,
    };

    let status_color = if wh.response_status >= 500 {
        Color::Red
    } else if wh.response_status >= 400 {
        Color::Yellow
    } else {
        Color::Green
    };

    let provider = wh
        .provider
        .map_or_else(|| "unknown".to_string(), |p| p.to_string());
    let title = format!(
        " #{} — {} {} -> {} ",
        index + 1,
        wh.method,
        truncate_path(&wh.path, 40),
        wh.response_status
    );

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(status_color));

    let mut lines = vec![
        Line::from(vec![
            Span::styled("Provider: ", Style::default().bold()),
            Span::raw(&provider),
            Span::raw("  "),
            Span::styled("Duration: ", Style::default().bold()),
            Span::raw(format!("{}ms", wh.duration_ms)),
            Span::raw("  "),
            Span::styled("Time: ", Style::default().bold()),
            Span::raw(&wh.timestamp),
        ]),
        Line::raw(""),
    ];

    // Request headers (first 10)
    if !wh.request_headers.is_empty() {
        lines.push(Line::styled("Request Headers:", Style::default().bold()));
        for (i, (key, value)) in wh.request_headers.iter().enumerate() {
            if i >= 10 {
                lines.push(Line::styled(
                    format!("  ... and {} more", wh.request_headers.len() - 10),
                    Style::default().fg(Color::DarkGray),
                ));
                break;
            }
            let k: &String = key;
            let v: &String = value;
            let display_val = if contains_ascii_case_insensitive(k, b"authorization")
                || contains_ascii_case_insensitive(k, b"secret")
            {
                format!("{}...", &v[..v.floor_char_boundary(12)])
            } else {
                v.clone()
            };
            lines.push(Line::from(vec![
                Span::styled(format!("  {k}: "), Style::default().fg(Color::DarkGray)),
                Span::raw(display_val),
            ]));
        }
        lines.push(Line::raw(""));
    }

    // Request body preview (cached per webhook id to avoid re-parsing JSON on every draw)
    if !wh.request_body.is_empty() {
        lines.push(Line::styled(
            format!("Request Body ({} bytes):", wh.request_body.len()),
            Style::default().bold(),
        ));
        app.with_webhook_body_preview(wh, |preview| {
            for line in &preview.lines {
                lines.push(Line::raw(line.clone()));
            }
            if preview.truncated {
                lines.push(Line::styled("  ...", Style::default().fg(Color::DarkGray)));
            }
        });
        lines.push(Line::raw(""));
    }

    // Signature diagnostic
    if let Some(ref diag) = wh.signature_diagnostic {
        lines.push(Line::styled(
            format!("Signature Issue: {diag}"),
            Style::default().fg(Color::Yellow).bold(),
        ));
        lines.push(Line::raw(""));
    }

    // Response status
    lines.push(Line::from(vec![
        Span::styled("Response: ", Style::default().bold()),
        Span::styled(
            format!("{}", wh.response_status),
            Style::default().fg(status_color),
        ),
    ]));

    let detail = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    frame.render_widget(detail, area);
}

/// Columns a service row keeps for its status after the name and port, as
/// wide as `starting`; longer statuses run to the sidebar's edge.
const SERVICE_STATUS_COLUMNS: usize = 8;

/// Columns before a service name: the status icon between two spaces.
const SERVICE_ICON_COLUMNS: usize = 3;

/// The narrowest a service name column gets on a cramped sidebar.
const MIN_SERVICE_NAME_COLUMNS: usize = 6;

/// The columns a service name gets: the longest name and a space, but never
/// so many that a row's port and status fall outside the sidebar.
fn service_name_columns(longest_name: usize, port_width: usize, inner_width: usize) -> usize {
    let budget =
        inner_width.saturating_sub(SERVICE_ICON_COLUMNS + port_width + 1 + SERVICE_STATUS_COLUMNS);
    (longest_name + 1).min(budget.max(MIN_SERVICE_NAME_COLUMNS))
}

/// `text` padded to `columns`, or cut with `…` when it doesn't fit with a
/// space after it.
fn fit_to_column(text: &str, columns: usize) -> String {
    if Span::raw(text).width() < columns {
        return pad_to_column(text, columns);
    }
    let room = columns.saturating_sub(2);
    let mut cut = 0;
    let mut used = 0;
    for (index, character) in text.char_indices() {
        let end = index + character.len_utf8();
        let width = Span::raw(&text[index..end]).width();
        if used + width > room {
            break;
        }
        used += width;
        cut = end;
    }
    let mut fitted = String::with_capacity(cut + 4);
    fitted.push_str(&text[..cut]);
    fitted.push('…');
    pad_to_column(&fitted, columns)
}

/// The longest standard HTTP method, `OPTIONS`, and a space after it.
const WEBHOOK_METHOD_COLUMNS: usize = 8;

/// `text` followed by spaces up to `columns` screen columns, counting wide
/// characters as two, with at least one space so the next span never touches
/// it.
fn pad_to_column(text: &str, columns: usize) -> String {
    let width = Span::raw(text).width();
    let padding = columns.saturating_sub(width).max(1);
    let mut padded = String::with_capacity(text.len() + padding);
    padded.push_str(text);
    padded.extend(std::iter::repeat_n(' ', padding));
    padded
}

/// Truncate a path string with ellipsis if too long.
///
/// Uses `char_indices()` instead of byte-indexing to prevent panics
/// on paths containing multi-byte UTF-8 characters (emoji, CJK, etc.).
fn contains_ascii_case_insensitive(haystack: &str, needle_lowercase: &[u8]) -> bool {
    if needle_lowercase.is_empty() {
        return true;
    }
    haystack
        .as_bytes()
        .windows(needle_lowercase.len())
        .any(|window| window.eq_ignore_ascii_case(needle_lowercase))
}

fn truncate_path(path: &str, max: usize) -> String {
    if path.chars().count() <= max {
        path.to_string()
    } else {
        let truncate_at = max.saturating_sub(3);
        let end = path
            .char_indices()
            .nth(truncate_at)
            .map_or(path.len(), |(i, _)| i);
        format!("{}...", &path[..end])
    }
}

fn service_hosts_label(hosts: &[String], port: Option<u16>) -> Option<String> {
    if hosts.is_empty() {
        return None;
    }

    let total_host_len: usize = hosts.iter().map(String::len).sum();
    let mut label = String::with_capacity(total_host_len + hosts.len().saturating_mul(11));
    for host in hosts {
        if !label.is_empty() {
            label.push_str(", ");
        }
        label.push_str("https://");
        label.push_str(host);
        if let Some(port) = port.filter(|port| *port != 443) {
            use std::fmt::Write as _;
            let _ = write!(label, ":{port}");
        }
    }
    Some(label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_short_path_unchanged() {
        assert_eq!(truncate_path("/api/health", 20), "/api/health");
    }

    #[test]
    fn truncate_long_path_adds_ellipsis() {
        let result = truncate_path("/very/long/path/to/some/endpoint", 15);
        assert!(
            result.ends_with("..."),
            "should end with ellipsis: {result}"
        );
        assert!(
            result.chars().count() <= 15,
            "should not exceed max: {result}"
        );
    }

    fn sidebar_rows(services: Vec<crate::app::ServiceState>) -> Vec<String> {
        let app = DashboardApp::new(services);
        let mut terminal = ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 20))
            .expect("test terminal");
        terminal.draw(|frame| render(frame, &app)).expect("draw");
        let buffer = terminal.backend().buffer();
        (0..buffer.area.height)
            .map(|y| (0..30).map(|x| buffer[(x, y)].symbol()).collect::<String>())
            .collect()
    }

    fn ready_service(name: &str, port: u16) -> crate::app::ServiceState {
        crate::app::ServiceState {
            name: name.to_string(),
            port: Some(port),
            hosts: Vec::new(),
            proxy_port: None,
            status: ServiceStatus::Ready,
            logs: crate::log_buffer::LogBuffer::new(10),
        }
    }

    #[test]
    fn a_long_service_name_leaves_every_row_its_port_and_status_in_the_sidebar() {
        let rows = sidebar_rows(vec![
            ready_service("web", 3000),
            ready_service("an-unusually-long-service-name", 8080),
        ]);

        let row = |needle: &str| {
            rows.iter()
                .find(|row| row.contains(needle))
                .unwrap_or_else(|| panic!("no sidebar row contains {needle:?}: {rows:#?}"))
                .clone()
        };
        let short = row("web");
        let long = row("an-unusua…");
        assert!(
            short.contains(":3000") && short.contains("ready"),
            "the short row must keep its port and status: {short:?}"
        );
        assert!(
            long.contains(":8080") && long.contains("ready"),
            "the long row must keep its port and status: {long:?}"
        );
        assert_eq!(
            short
                .find(":3000")
                .map(|byte| short[..byte].chars().count()),
            long.find(":8080").map(|byte| long[..byte].chars().count()),
            "ports must share a column: {short:?} / {long:?}"
        );
    }

    #[test]
    fn fit_to_column_cuts_a_long_name_with_an_ellipsis_and_a_space() {
        assert_eq!(fit_to_column("an-unusually-long-name", 8), "an-unu… ");
        assert_eq!(fit_to_column("web", 8), "web     ");
    }

    #[test]
    fn fit_to_column_cuts_wide_characters_by_their_columns() {
        assert_eq!(fit_to_column("日本語サービス", 8), "日本語… ");
    }

    #[test]
    fn service_name_columns_shrink_to_leave_room_for_port_and_status() {
        assert_eq!(service_name_columns(3, 5, 28), 4);
        assert_eq!(service_name_columns(30, 5, 28), 11);
        assert_eq!(service_name_columns(30, 5, 12), MIN_SERVICE_NAME_COLUMNS);
    }

    #[test]
    fn pad_to_column_fills_to_the_column() {
        assert_eq!(pad_to_column("web", 6), "web   ");
    }

    #[test]
    fn pad_to_column_keeps_a_space_after_text_as_wide_as_the_column() {
        assert_eq!(pad_to_column("OPTIONS", 7), "OPTIONS ");
        assert_eq!(pad_to_column(":65535", 6), ":65535 ");
    }

    #[test]
    fn pad_to_column_counts_wide_characters_as_two_columns() {
        assert_eq!(pad_to_column("日本", 6), "日本  ");
    }

    #[test]
    fn truncate_path_exact_length_unchanged() {
        let path = "exactly10!";
        assert_eq!(truncate_path(path, 10), path);
    }

    #[test]
    fn truncate_path_utf8_multibyte_no_panic() {
        // This would panic with byte-indexing if truncation landed mid-character
        let path = "/api/日本語/endpoint/データ";
        let result = truncate_path(path, 10);
        assert!(
            result.ends_with("..."),
            "should end with ellipsis: {result}"
        );
        // Should not panic — that's the main assertion
    }

    #[test]
    fn truncate_path_emoji_no_panic() {
        let path = "/🎉/🚀/📦/webhook/test";
        let result = truncate_path(path, 8);
        assert!(
            result.ends_with("..."),
            "should end with ellipsis: {result}"
        );
    }

    #[test]
    fn truncate_path_max_3_or_less() {
        // Edge case: max is 3 or less, truncate_at would be 0
        let result = truncate_path("/api/test", 3);
        assert_eq!(result, "...");
    }

    #[test]
    fn service_hosts_label_prefixes_hosts_with_https() {
        let hosts = vec!["web.localhost".to_string(), "app.localhost".to_string()];

        assert_eq!(
            service_hosts_label(&hosts, None),
            Some("https://web.localhost, https://app.localhost".to_string())
        );
    }

    #[test]
    fn service_hosts_label_includes_nonstandard_https_ports() {
        let hosts = vec!["app.localhost".into()];
        assert_eq!(
            service_hosts_label(&hosts, Some(9443)).as_deref(),
            Some("https://app.localhost:9443")
        );
        assert_eq!(
            service_hosts_label(&hosts, Some(443)).as_deref(),
            Some("https://app.localhost")
        );
    }

    #[test]
    fn service_hosts_label_returns_none_for_service_without_hosts() {
        assert_eq!(service_hosts_label(&[], None), None);
    }

    fn render_screen_rows(app: &DashboardApp, width: u16, height: u16) -> Vec<String> {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height))
                .expect("test terminal");
        terminal.draw(|frame| render(frame, app)).expect("draw");
        let buffer = terminal.backend().buffer();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect()
    }

    #[test]
    fn wrapped_logs_keep_newest_line_visible_in_full_and_compact_views() {
        let mut svc = ready_service("api", 3000);
        // Push several long lines that each wrap into multiple visual rows,
        // followed by a distinct sentinel line at the bottom.
        for i in 0..8 {
            svc.logs
                .push(format!("long-line-{i}-{}", "abcdefghij".repeat(6)));
        }
        svc.logs.push("NEWEST-SENTINEL-LINE".to_string());
        let app = DashboardApp::new(vec![svc]);

        // Full layout (width >= 80)
        let full_rows = render_screen_rows(&app, 90, 12);
        assert!(
            full_rows
                .iter()
                .any(|row| row.contains("NEWEST-SENTINEL-LINE")),
            "newest wrapped log line must stay visible in full layout: {full_rows:#?}"
        );

        // Compact layout (width < 80)
        let compact_rows = render_screen_rows(&app, 50, 10);
        assert!(
            compact_rows
                .iter()
                .any(|row| row.contains("NEWEST-SENTINEL-LINE")),
            "newest wrapped log line must stay visible in compact layout: {compact_rows:#?}"
        );
    }

    #[test]
    fn full_width_key_hints_bar_renders_without_truncation_in_full_and_compact_modes() {
        let mut app = DashboardApp::new(vec![ready_service("web", 3000)]);
        app.inspector_url = Some("http://127.0.0.1:4100".into());

        // Full mode: bottom row spans full terminal width and includes all hints
        // without being clipped at the 30-column sidebar boundary.
        let full_rows = render_screen_rows(&app, 100, 15);
        let bottom_full = full_rows.last().expect("bottom row");
        assert!(
            bottom_full.contains("[1-9]")
                && bottom_full.contains("[r]estart")
                && bottom_full.contains("[x] stop")
                && bottom_full.contains("[o]pen inspector")
                && bottom_full.contains("[q]uit"),
            "full-width key hints bar must not truncate hints: {bottom_full:?}"
        );

        // Compact mode (< 80 cols): bottom row still shows key hints.
        let compact_rows = render_screen_rows(&app, 70, 12);
        let bottom_compact = compact_rows.last().expect("bottom row");
        assert!(
            bottom_compact.contains("[1-9]")
                && bottom_compact.contains("[r]estart")
                && bottom_compact.contains("[q]uit"),
            "compact layout must keep bottom key hints bar visible: {bottom_compact:?}"
        );
    }

    #[test]
    fn single_oversized_wrapped_entry_scrolls_from_bottom_to_top_and_back_on_first_down_press() {
        let mut svc = ready_service("api", 3000);
        // Single log entry spanning many wrapped rows (ASCII + CJK + trailing spaces).
        svc.logs.push(format!(
            "HEAD-MARKER {} 日本語テスト {} TAIL-MARKER",
            "alpha beta ".repeat(10),
            "gamma delta ".repeat(10),
        ));
        let mut app = DashboardApp::new(vec![svc]);

        // Initial render at bottom shows TAIL-MARKER, not HEAD-MARKER.
        let initial = render_screen_rows(&app, 40, 8);
        assert!(
            initial.iter().any(|row| row.contains("TAIL-MARKER")),
            "bottom of oversized wrapped entry must be visible initially: {initial:#?}"
        );
        assert!(
            !initial.iter().any(|row| row.contains("HEAD-MARKER")),
            "head of oversized entry must be scrolled above viewport initially: {initial:#?}"
        );

        // Scroll up past the top to verify single-entry visual scrolling and clamping.
        for _ in 0..40 {
            app.scroll_up();
            let _ = render_screen_rows(&app, 40, 8);
        }
        let at_top = render_screen_rows(&app, 40, 8);
        assert!(
            at_top.iter().any(|row| row.contains("HEAD-MARKER")),
            "scrolling up must reveal the top of a single oversized entry: {at_top:#?}"
        );

        // Scrolling down once from the top must move immediately on the first keypress.
        let offset_at_top = app.scroll_offset;
        app.scroll_down();
        assert_eq!(
            app.scroll_offset,
            offset_at_top - 1,
            "first scroll_down from top must decrement immediately"
        );
        let after_one_down = render_screen_rows(&app, 40, 8);
        assert_ne!(
            after_one_down, at_top,
            "viewport must move on the very first scroll_down keypress from the top"
        );
    }

    #[test]
    fn webhook_detail_view_shows_escape_hint_only_in_bottom_bar() {
        let mut app = DashboardApp::new(vec![ready_service("web", 3000)]);
        app.push_webhook(lpm_tunnel::webhook::CapturedWebhook {
            id: "wh-1".into(),
            timestamp: "2026-01-01T00:00:00Z".into(),
            method: "POST".into(),
            path: "/hook".into(),
            request_headers: std::collections::HashMap::new(),
            request_body: b"{}".to_vec(),
            response_status: 200,
            response_headers: std::collections::HashMap::new(),
            response_body: Vec::new(),
            duration_ms: 5,
            provider: None,
            summary: "ok".into(),
            signature_diagnostic: None,
            auto_acked: false,
            response_body_incomplete: false,
        });
        app.active_tab = Tab::Webhooks;
        app.toggle_webhook_detail(0);

        let rows = render_screen_rows(&app, 90, 16);
        let esc_rows: Vec<usize> = rows
            .iter()
            .enumerate()
            .filter_map(|(idx, row)| row.contains("[Esc] back to list").then_some(idx))
            .collect();
        assert_eq!(
            esc_rows,
            vec![rows.len() - 1],
            "[Esc] back to list should appear once, in the bottom hints bar: {rows:#?}"
        );
    }
}
