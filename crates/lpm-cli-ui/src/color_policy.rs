//! CLI-layer color-policy init.
//!
//! The policy state and [`Painted`] trait live in [`lpm_common::color`] so
//! every crate can shadow `OwoColorize` through one shared trait. This
//! module owns the CLI-only pieces:
//!
//! - [`ColorChoice`] clap [`ValueEnum`].
//! - [`init`] — parses `(--color, FORCE_COLOR, NO_COLOR, is_terminal)`,
//!   sets the global state in [`lpm_common::color`], also calls
//!   [`owo_colors::set_override`] so any future `if_supports_color` call
//!   sites obey the same policy, and installs a no-color [`cliclack`] theme
//!   when disabled.
//! - [`NoColorTheme`] — cliclack [`Theme`] override that returns
//!   [`console::Style::new`] (unstyled) for every color hook and emits the
//!   layout symbols without any ANSI wrapping.

use clap::ValueEnum;
use cliclack::{Theme, ThemeState};
use console::{Emoji, Style};
use lpm_common::color::{self, ColorChoice as ResolvedChoice};
use std::ffi::OsStr;
use std::io::IsTerminal;

/// Color-output mode requested on the CLI. Mirrors cargo's `--color` enum.
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
#[clap(rename_all = "lower")]
pub enum ColorChoice {
    /// Always emit ANSI, even when stdout isn't a TTY.
    Always,
    /// Respect `FORCE_COLOR` / `NO_COLOR`, then fall back to stdout TTY
    /// detection. Default.
    Auto,
    /// Never emit ANSI.
    Never,
}

impl From<ColorChoice> for ResolvedChoice {
    fn from(c: ColorChoice) -> Self {
        match c {
            ColorChoice::Always => Self::Always,
            ColorChoice::Auto => Self::Auto,
            ColorChoice::Never => Self::Never,
        }
    }
}

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

const INIT_UNSET: u8 = 0;
const INIT_AUTO: u8 = 1;
const INIT_ALWAYS: u8 = 2;
const INIT_NEVER: u8 = 3;

static FAST_CHOICE: AtomicU8 = AtomicU8::new(INIT_UNSET);
static NO_COLOR_THEME_SET: AtomicBool = AtomicBool::new(false);

fn choice_tag(choice: Option<ColorChoice>) -> u8 {
    match choice.unwrap_or(ColorChoice::Auto) {
        ColorChoice::Auto => INIT_AUTO,
        ColorChoice::Always => INIT_ALWAYS,
        ColorChoice::Never => INIT_NEVER,
    }
}

pub fn current_choice() -> Option<ColorChoice> {
    match FAST_CHOICE.load(Ordering::Relaxed) {
        INIT_AUTO => Some(ColorChoice::Auto),
        INIT_ALWAYS => Some(ColorChoice::Always),
        INIT_NEVER => Some(ColorChoice::Never),
        _ => None,
    }
}

/// Whether ANSI escapes should be emitted to stderr, honoring the same
/// precedence (`--color` > `FORCE_COLOR` > `NO_COLOR` > `stderr().is_terminal()`).
pub fn stderr_color_enabled() -> bool {
    let cli = current_choice();
    let force = env_force_color();
    let no_color = env_no_color();
    let is_tty = std::io::stderr().is_terminal();
    color::resolve(cli.map(Into::into), force, no_color, is_tty)
}

/// Resolve the color policy and apply it process-wide.
///
/// Must run BEFORE any styled output is emitted — the call site is at the
/// **top of `fn main()`**, before the `--version` fast path and the
/// bare-`lpm install` fast lane both emit. The policy is single-write: a
/// re-call overwrites, but skips redundant env/TTY probes when `init_fast`
/// already applied the same effective choice.
///
/// The `cli` arg comes from [`peek_color_choice_from_argv`] when invoked
/// pre-`Cli::parse` — the pre-scan is the only way to honor `--color`
/// before clap runs.
pub fn init(cli: Option<ColorChoice>) {
    let tag = choice_tag(cli);
    let enabled = if !cfg!(test) && FAST_CHOICE.load(Ordering::Relaxed) == tag {
        color::enabled()
    } else {
        let enabled = apply_core_policy(cli);
        FAST_CHOICE.store(tag, Ordering::Relaxed);
        enabled
    };
    if !enabled && !NO_COLOR_THEME_SET.swap(true, Ordering::Relaxed) {
        cliclack::set_theme(NoColorTheme);
    }
}

/// Initialize color policy for pre-clap fast paths (`--version`, sync
/// up-to-date installs) that never invoke interactive `cliclack` prompts.
pub fn init_fast(cli: Option<ColorChoice>) {
    let _ = apply_core_policy(cli);
    FAST_CHOICE.store(choice_tag(cli), Ordering::Relaxed);
}

fn apply_core_policy(cli: Option<ColorChoice>) -> bool {
    let force = env_force_color();
    let no_color = env_no_color();
    let is_tty = std::io::stdout().is_terminal();
    let enabled = color::resolve(cli.map(Into::into), force, no_color, is_tty);
    color::set_enabled(enabled);
    owo_colors::set_override(enabled);
    enabled
}

/// Argv pre-scan for `--color=<value>` or `--color <value>`.
///
/// Honors the flag before [`clap::Parser::parse`] runs, so the version /
/// bare-install fast paths in `main()` (which both emit styled output
/// before reaching `async_main` where clap parses) can resolve the policy
/// correctly. Returns `None` when the flag isn't present or carries an
/// unknown value — `init` then falls back to env + TTY detection, and
/// clap will surface the typo via its own value-enum validation later.
pub fn peek_color_choice_from_argv<I, S>(args: I) -> Option<ColorChoice>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref().to_str()?;
        if let Some(value) = s.strip_prefix("--color=") {
            return parse_choice(value);
        }
        if s == "--color"
            && let Some(next) = iter.next()
        {
            return parse_choice(next.as_ref().to_str()?);
        }
    }
    None
}

fn parse_choice(value: &str) -> Option<ColorChoice> {
    match value {
        "always" => Some(ColorChoice::Always),
        "auto" => Some(ColorChoice::Auto),
        "never" => Some(ColorChoice::Never),
        _ => None,
    }
}

/// `FORCE_COLOR` honored per Node / npm / cargo convention:
///
/// - `0` or `false` → forced off (overrides `NO_COLOR` agreement and
///   stdout TTY detection).
/// - Any other non-empty value (`1`, `2`, `3`, `true`, …) → forced on.
/// - Unset or empty → no opinion (fall through to `NO_COLOR` / TTY).
///
/// Returning [`Option<bool>`] keeps "no opinion" distinct from
/// "forced off" so the resolver can apply `FORCE_COLOR=0` as a hard
/// override of `NO_COLOR=unset`.
fn env_force_color() -> Option<bool> {
    let raw = std::env::var_os("FORCE_COLOR")?;
    if raw.is_empty() {
        return None;
    }
    let s = raw.to_str()?;
    Some(!matches!(s, "0" | "false"))
}

/// `NO_COLOR` honored when set to any non-empty value, per
/// <https://no-color.org>.
fn env_no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
}

/// cliclack [`Theme`] that strips every color hook to [`Style::new()`].
///
/// Symbols (`◇`, `│`, `✓`, `▲`, etc.) are plain UTF-8 — they pass through
/// unchanged. Only the surrounding ANSI wrappers are suppressed. Override
/// every method on the trait that wraps a symbol in a color so the
/// `info_symbol` / `warning_symbol` / `error_symbol` / `active_symbol` /
/// `submit_symbol` defaults don't sneak ANSI back in.
pub struct NoColorTheme;

impl Theme for NoColorTheme {
    fn bar_color(&self, _state: &ThemeState) -> Style {
        Style::new()
    }
    fn state_symbol_color(&self, _state: &ThemeState) -> Style {
        Style::new()
    }
    fn info_symbol(&self) -> String {
        Emoji("●", "•").to_string()
    }
    fn warning_symbol(&self) -> String {
        Emoji("▲", "!").to_string()
    }
    fn error_symbol(&self) -> String {
        Emoji("■", "x").to_string()
    }
    fn active_symbol(&self) -> String {
        Emoji("◆", "*").to_string()
    }
    fn submit_symbol(&self) -> String {
        Emoji("◇", "o").to_string()
    }
    fn radio_symbol(&self, state: &ThemeState, selected: bool) -> String {
        match state {
            ThemeState::Active if selected => Emoji("●", ">").to_string(),
            ThemeState::Active => Emoji("○", " ").to_string(),
            _ => String::new(),
        }
    }
    fn checkbox_symbol(&self, state: &ThemeState, selected: bool, active: bool) -> String {
        // Without color, distinguish the focused row with a leading `>` marker
        // and keep inactive rows aligned with two leading spaces.
        match state {
            ThemeState::Active | ThemeState::Error(_) => {
                let prefix = if active { "> " } else { "  " };
                let glyph = if selected {
                    Emoji("◼", "[+]")
                } else {
                    Emoji("◻", "[ ]")
                };
                format!("{prefix}{glyph}")
            }
            _ => String::new(),
        }
    }
    fn checkbox_style(&self, _state: &ThemeState, _selected: bool, _active: bool) -> Style {
        Style::new()
    }
    fn input_style(&self, _state: &ThemeState) -> Style {
        Style::new()
    }
    fn placeholder_style(&self, _state: &ThemeState) -> Style {
        Style::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ─── peek_color_choice_from_argv ───────────────────────────────────

    #[test]
    fn peek_handles_equals_form() {
        let argv = ["lpm", "install", "--color=never"];
        assert_eq!(peek_color_choice_from_argv(argv), Some(ColorChoice::Never));
    }

    #[test]
    fn peek_handles_space_separated_form() {
        let argv = ["lpm", "--color", "always", "install"];
        assert_eq!(peek_color_choice_from_argv(argv), Some(ColorChoice::Always));
    }

    #[test]
    fn peek_accepts_auto() {
        let argv = ["lpm", "--color=auto"];
        assert_eq!(peek_color_choice_from_argv(argv), Some(ColorChoice::Auto));
    }

    #[test]
    fn peek_returns_none_when_flag_absent() {
        let argv = ["lpm", "install", "--json"];
        assert_eq!(peek_color_choice_from_argv(argv), None);
    }

    #[test]
    fn peek_returns_none_for_unknown_value() {
        // Defer to clap's value-enum validation for typo reporting; the
        // pre-scan must not panic or guess.
        let argv = ["lpm", "--color=rainbow"];
        assert_eq!(peek_color_choice_from_argv(argv), None);
    }

    #[test]
    fn peek_returns_none_when_space_value_missing() {
        let argv = ["lpm", "--color"];
        assert_eq!(peek_color_choice_from_argv(argv), None);
    }

    #[test]
    fn peek_finds_first_occurrence() {
        let argv = ["lpm", "--color=never", "--color=always", "install"];
        assert_eq!(peek_color_choice_from_argv(argv), Some(ColorChoice::Never));
    }

    // ─── env_force_color parser ────────────────────────────────────────

    fn run_with_force_color<F: FnOnce()>(value: Option<&str>, body: F) {
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([(
            "FORCE_COLOR",
            value.map(Into::into),
        )]);
        body();
    }

    #[test]
    fn force_color_unset_returns_none() {
        run_with_force_color(None, || {
            assert_eq!(env_force_color(), None);
        });
    }

    #[test]
    fn force_color_empty_returns_none() {
        run_with_force_color(Some(""), || {
            assert_eq!(env_force_color(), None);
        });
    }

    #[test]
    fn force_color_zero_returns_some_false() {
        run_with_force_color(Some("0"), || {
            assert_eq!(env_force_color(), Some(false));
        });
    }

    #[test]
    fn force_color_false_returns_some_false() {
        run_with_force_color(Some("false"), || {
            assert_eq!(env_force_color(), Some(false));
        });
    }

    #[test]
    fn force_color_one_returns_some_true() {
        run_with_force_color(Some("1"), || {
            assert_eq!(env_force_color(), Some(true));
        });
    }

    #[test]
    fn force_color_truthy_levels_return_some_true() {
        for v in ["2", "3", "true", "yes"] {
            run_with_force_color(Some(v), || {
                assert_eq!(
                    env_force_color(),
                    Some(true),
                    "FORCE_COLOR={v} should be truthy"
                );
            });
        }
    }

    #[test]
    fn no_color_checkbox_symbol_distinguishes_focused_and_unfocused_rows_without_ansi() {
        let theme = NoColorTheme;
        let state = ThemeState::Active;

        let active_checked = theme.checkbox_symbol(&state, true, true);
        let inactive_checked = theme.checkbox_symbol(&state, true, false);
        let active_unchecked = theme.checkbox_symbol(&state, false, true);
        let inactive_unchecked = theme.checkbox_symbol(&state, false, false);

        assert!(active_checked.starts_with("> "), "{active_checked:?}");
        assert!(inactive_checked.starts_with("  "), "{inactive_checked:?}");
        assert!(active_unchecked.starts_with("> "), "{active_unchecked:?}");
        assert!(
            inactive_unchecked.starts_with("  "),
            "{inactive_unchecked:?}"
        );
        assert_ne!(active_checked, inactive_checked);
        assert_ne!(active_unchecked, inactive_unchecked);
        assert_ne!(active_checked, active_unchecked);
        assert_ne!(inactive_checked, inactive_unchecked);

        for sym in [
            &active_checked,
            &inactive_checked,
            &active_unchecked,
            &inactive_unchecked,
        ] {
            assert!(
                !sym.contains('\x1b'),
                "no-color checkbox symbol must not contain ANSI escapes: {sym:?}"
            );
        }
        assert_eq!(theme.checkbox_symbol(&ThemeState::Submit, true, true), "");
    }
}
