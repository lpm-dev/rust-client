//! Panic-free fuzzy-searchable multi-select picker for large `multiSelect`
//! configuration fields.
//!
//! Uses `console::Term` directly so pressing Space or arrows when the filter
//! matches zero options is safely ignored (avoiding upstream `cliclack 0.5.8`
//! empty-slice indexing panics in `filter_mode`), non-TTY stderr fails cleanly
//! instead of spinning, and cursor visibility is always restored via RAII.

use console::{Key, Term, truncate_str};
use std::collections::HashSet;
use std::io;

pub(super) struct PickerItem {
    pub value: String,
    pub label: String,
    pub hint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Continue,
    Submit,
    Cancel,
}

struct CursorGuard<'a>(&'a Term);

impl Drop for CursorGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.show_cursor();
    }
}

struct PickerState {
    items: Vec<PickerItem>,
    selected: Vec<bool>,
    query: String,
    filtered: Vec<usize>,
    cursor: usize,
    scroll: usize,
    max_rows: usize,
    required: bool,
    validation_error: Option<&'static str>,
}

impl PickerState {
    fn new(
        items: Vec<PickerItem>,
        initial_selected: &HashSet<&str>,
        required: bool,
        max_rows: usize,
    ) -> Self {
        let items: Vec<PickerItem> = items
            .into_iter()
            .map(|item| PickerItem {
                value: item.value,
                label: lpm_common::sanitize_terminal_inline(&item.label).into_owned(),
                hint: lpm_common::sanitize_terminal_inline(&item.hint).into_owned(),
            })
            .collect();
        let selected: Vec<bool> = items
            .iter()
            .map(|item| initial_selected.contains(item.value.as_str()))
            .collect();
        let filtered: Vec<usize> = (0..items.len()).collect();
        let cursor = selected.iter().position(|&s| s).unwrap_or(0);
        let max_rows = max_rows.max(1);
        let scroll = (cursor + 1).saturating_sub(max_rows);
        Self {
            items,
            selected,
            query: String::new(),
            filtered,
            cursor,
            scroll,
            max_rows,
            required,
            validation_error: None,
        }
    }

    fn refilter(&mut self) {
        self.filtered = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                fuzzy_matches(&self.query, &item.label) || fuzzy_matches(&self.query, &item.value)
            })
            .map(|(idx, _)| idx)
            .collect();
        self.cursor = 0;
        self.scroll = 0;
    }

    fn handle_key(&mut self, key: Key) -> Action {
        self.validation_error = None;
        match key {
            Key::Escape | Key::CtrlC => return Action::Cancel,
            Key::Enter => {
                if self.required && !self.selected.iter().any(|&s| s) {
                    self.validation_error = Some("Select at least one option");
                    return Action::Continue;
                }
                return Action::Submit;
            }
            Key::ArrowUp => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    if self.cursor < self.scroll {
                        self.scroll = self.cursor;
                    }
                }
            }
            Key::ArrowDown => {
                if !self.filtered.is_empty() && self.cursor + 1 < self.filtered.len() {
                    self.cursor += 1;
                    if self.cursor >= self.scroll + self.max_rows {
                        self.scroll = self.cursor + 1 - self.max_rows;
                    }
                }
            }
            Key::Char(' ') => {
                if let Some(&item_idx) = self.filtered.get(self.cursor) {
                    self.selected[item_idx] = !self.selected[item_idx];
                }
            }
            Key::Backspace => {
                if self.query.pop().is_some() {
                    self.refilter();
                }
            }
            Key::Char(ch) if !ch.is_control() => {
                self.query.push(ch);
                self.refilter();
            }
            _ => {}
        }
        Action::Continue
    }

    fn selected_values(&self) -> Vec<String> {
        self.items
            .iter()
            .enumerate()
            .filter(|(idx, _)| self.selected[*idx])
            .map(|(_, item)| item.value.clone())
            .collect()
    }

    fn selected_sanitized_labels(&self) -> Vec<String> {
        self.items
            .iter()
            .enumerate()
            .filter(|(idx, _)| self.selected[*idx])
            .map(|(_, item)| lpm_common::sanitize_terminal_inline(&item.label).into_owned())
            .collect()
    }
}

/// Case-insensitive subsequence fuzzy match (empty query matches everything).
fn fuzzy_matches(query: &str, candidate: &str) -> bool {
    if query.is_empty() {
        return true;
    }
    let mut query_chars = query.chars().flat_map(char::to_lowercase);
    let Some(mut target) = query_chars.next() else {
        return true;
    };
    for ch in candidate.chars().flat_map(char::to_lowercase) {
        if ch == target {
            let Some(next) = query_chars.next() else {
                return true;
            };
            target = next;
        }
    }
    false
}

pub(super) fn fuzzy_multiselect(
    label: &str,
    items: Vec<PickerItem>,
    initial_values: &[String],
    required: bool,
    max_rows: usize,
) -> io::Result<Vec<String>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let term = Term::stderr();
    if !term.is_term() {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "not connected to a terminal",
        ));
    }

    let initial_set: HashSet<&str> = initial_values.iter().map(String::as_str).collect();
    let mut state = PickerState::new(items, &initial_set, required, max_rows);
    let _ = term.hide_cursor();
    let _cursor_guard = CursorGuard(&term);
    let mut key_reader = super::conflict::InterruptibleKeyReader::enter()?;

    let mut rendered_lines = 0usize;
    let result = loop {
        let (term_rows, _) = term.size();
        let effective_max_rows = if term_rows == 0 {
            max_rows.max(1)
        } else {
            max_rows
                .max(1)
                .min(usize::from(term_rows).saturating_sub(6).max(1))
        };
        if state.max_rows != effective_max_rows {
            state.max_rows = effective_max_rows;
            if state.cursor < state.scroll {
                state.scroll = state.cursor;
            } else if state.cursor >= state.scroll + state.max_rows {
                state.scroll = state.cursor + 1 - state.max_rows;
            }
        }
        if rendered_lines > 0
            && let Err(error) = term.clear_last_lines(rendered_lines)
        {
            break Err(error);
        }
        rendered_lines = match render(&term, label, &state) {
            Ok(lines) => lines,
            Err(error) => break Err(error),
        };

        // Observe cancellation signals (SIGINT/SIGTERM/SIGHUP) while waiting for
        // terminal input so dropping/terminating the session unwinds cleanly.
        let key = match key_reader.read_key(&term) {
            Ok(key) => key,
            Err(error) => break Err(error),
        };
        match state.handle_key(key) {
            Action::Continue => {}
            Action::Submit => break Ok(state.selected_values()),
            Action::Cancel => {
                break Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "operation cancelled",
                ));
            }
        }
    };

    if rendered_lines > 0 {
        let _ = term.clear_last_lines(rendered_lines);
    }
    drop(key_reader);
    drop(_cursor_guard);

    if result.is_ok() {
        let labels = state.selected_sanitized_labels();
        let summary = if labels.is_empty() {
            "none".to_string()
        } else {
            labels.join(", ")
        };
        let safe_label = lpm_common::sanitize_terminal_inline(label);
        let width = terminal_line_width(&term);
        let line = format!("◇  {safe_label}: {summary}");
        let _ = term.write_line(&truncate_str(&line, width, "…"));
    }
    result
}

fn terminal_line_width(term: &Term) -> usize {
    let cols = usize::from(term.size().1);
    if cols == 0 {
        79
    } else {
        cols.saturating_sub(1).max(1)
    }
}

fn write_clamped_line(term: &Term, line: &str, max_width: usize) -> io::Result<()> {
    term.write_line(&truncate_str(line, max_width, "…"))
}

fn render(term: &Term, label: &str, state: &PickerState) -> io::Result<usize> {
    let max_width = terminal_line_width(term);
    let mut lines = 0usize;
    let selected_count = state.selected.iter().filter(|&&s| s).count();
    let safe_label = lpm_common::sanitize_terminal_inline(label);
    write_clamped_line(
        term,
        &format!("◆  {safe_label} ({selected_count} selected — type, Space, Enter)"),
        max_width,
    )?;
    lines += 1;

    write_clamped_line(
        term,
        &format!(
            "│  Filter: {}",
            lpm_common::sanitize_terminal_inline(&state.query)
        ),
        max_width,
    )?;
    lines += 1;

    if state.filtered.is_empty() {
        write_clamped_line(term, "│  (no matching options)", max_width)?;
        lines += 1;
    } else {
        let end = (state.scroll + state.max_rows).min(state.filtered.len());
        if state.scroll > 0 {
            write_clamped_line(term, "│  ↑ more", max_width)?;
            lines += 1;
        }
        for (pos, &item_idx) in state.filtered[state.scroll..end].iter().enumerate() {
            let visible_idx = state.scroll + pos;
            let item = &state.items[item_idx];
            let pointer = if visible_idx == state.cursor {
                ">"
            } else {
                " "
            };
            let mark = if state.selected[item_idx] {
                "◼"
            } else {
                "◻"
            };
            let row = if item.hint.is_empty() {
                format!("│  {pointer} {mark} {}", item.label)
            } else {
                format!("│  {pointer} {mark} {}  ({})", item.label, item.hint)
            };
            write_clamped_line(term, &row, max_width)?;
            lines += 1;
        }
        if end < state.filtered.len() {
            write_clamped_line(term, "│  ↓ more", max_width)?;
            lines += 1;
        }
    }

    if let Some(err) = state.validation_error {
        write_clamped_line(term, &format!("└  {err}"), max_width)?;
        lines += 1;
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_items() -> Vec<PickerItem> {
        vec![
            PickerItem {
                value: "button\x1b]0;injected\x07".into(),
                label: "Button\x1b[31m\nspoof".into(),
                hint: "[installed]\x1b[2J".into(),
            },
            PickerItem {
                value: "data-table".into(),
                label: "Data Table".into(),
                hint: "requires: table".into(),
            },
            PickerItem {
                value: "chart".into(),
                label: "Chart".into(),
                hint: String::new(),
            },
        ]
    }

    #[test]
    fn space_and_arrows_with_zero_filter_matches_do_not_panic() {
        let mut state = PickerState::new(sample_items(), &HashSet::new(), false, 10);
        for ch in ['z', 'z', 'z'] {
            assert_eq!(state.handle_key(Key::Char(ch)), Action::Continue);
        }
        assert!(state.filtered.is_empty());
        assert_eq!(state.handle_key(Key::Char(' ')), Action::Continue);
        assert_eq!(state.handle_key(Key::ArrowDown), Action::Continue);
        assert_eq!(state.handle_key(Key::ArrowUp), Action::Continue);
        assert!(state.selected_values().is_empty());
    }

    #[test]
    fn picker_sanitizes_item_labels_and_hints_and_handles_ctrl_c() {
        let mut state = PickerState::new(sample_items(), &HashSet::new(), false, 10);
        assert!(!state.items[0].label.contains('\x1b'));
        assert!(!state.items[0].label.contains('\n'));
        assert!(!state.items[0].hint.contains('\x1b'));
        state.handle_key(Key::Char(' '));
        assert!(
            !state
                .selected_sanitized_labels()
                .iter()
                .any(|s| s.contains('\x1b') || s.contains('\n'))
        );
        assert_eq!(state.handle_key(Key::CtrlC), Action::Cancel);
    }

    #[test]
    fn fuzzy_filter_toggles_matching_option_and_enforces_required() {
        let mut state = PickerState::new(sample_items(), &HashSet::new(), true, 10);
        assert_eq!(state.handle_key(Key::Enter), Action::Continue);
        assert!(state.validation_error.is_some());

        for ch in ['d', 't', 'b'] {
            state.handle_key(Key::Char(ch));
        }
        assert_eq!(state.filtered, [1]);
        state.handle_key(Key::Char(' '));
        assert_eq!(state.handle_key(Key::Enter), Action::Submit);
        assert_eq!(state.selected_values(), ["data-table"]);
    }
}
