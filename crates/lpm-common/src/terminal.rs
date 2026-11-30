use std::borrow::Cow;

#[derive(Clone, Copy)]
enum WhitespacePolicy {
    Inline,
    Multiline,
}

#[derive(Clone, Copy, Debug)]
enum StringControl {
    Osc,
    Other,
}

#[derive(Clone, Copy, Debug, Default)]
enum State {
    #[default]
    Ground,
    Escape,
    EscapeIntermediate,
    Csi,
    String(StringControl),
    StringEscape(StringControl),
}

/// Sanitizes an externally controlled value for one LPM-owned terminal row.
///
/// Printable Unicode is preserved. Newlines, carriage returns, tabs, raw C0/C1
/// controls, BEL, backspace, and DEL become `?`. Complete terminal escape
/// sequences are removed as units, including their parameters or payloads.
/// Unterminated terminal string controls consume the rest of the input so their
/// payload cannot become terminal syntax. Inputs that need no changes are
/// returned without allocation.
pub fn sanitize_terminal_inline(input: &str) -> Cow<'_, str> {
    sanitize_terminal(input, WhitespacePolicy::Inline)
}

/// Sanitizes an intentionally multiline, externally controlled terminal block.
///
/// This has the same escape-sequence policy as [`sanitize_terminal_inline`],
/// but preserves newline and tab structure. CRLF is normalized to LF and lone
/// carriage returns become `?`, preventing terminal line rewriting. Callers
/// that add LPM-owned prefixes or styling should sanitize individual lines
/// before formatting them.
pub fn sanitize_terminal_multiline(input: &str) -> Cow<'_, str> {
    sanitize_terminal(input, WhitespacePolicy::Multiline)
}

/// Sanitizes an untrusted inline terminal field.
///
/// Prefer [`sanitize_terminal_inline`] in new code; this name remains as a
/// compatibility wrapper for callers that adopted the original owned return
/// type.
pub fn sanitize_for_terminal(input: &str) -> String {
    sanitize_terminal_inline(input).into_owned()
}

/// Text a server sent, fit for one LPM-owned terminal row and for `--json`:
/// sanitized as [`sanitize_terminal_inline`] does, with each run of
/// whitespace, line breaks included, collapsed to one space, and cut to at
/// most `max_chars` characters with an ellipsis. A remote registry controls
/// this text, so it can't add rows, move the cursor, or reorder what's shown.
pub fn sanitize_server_text(input: &str, max_chars: usize) -> String {
    let flattened: String = input
        .chars()
        .map(|ch| {
            if matches!(ch, '\n' | '\r' | '\t') {
                ' '
            } else {
                ch
            }
        })
        .collect();
    let sanitized = sanitize_terminal_inline(&flattened);
    let mut collapsed = String::with_capacity(sanitized.len());
    for word in sanitized.split(' ').filter(|word| !word.is_empty()) {
        if !collapsed.is_empty() {
            collapsed.push(' ');
        }
        collapsed.push_str(word);
    }
    if collapsed.chars().count() <= max_chars {
        return collapsed;
    }
    let mut cut: String = collapsed
        .chars()
        .take(max_chars.saturating_sub(1))
        .collect();
    cut.truncate(cut.trim_end().len());
    cut.push('…');
    cut
}

fn sanitize_terminal(input: &str, whitespace: WhitespacePolicy) -> Cow<'_, str> {
    let mut output = None;
    let mut escapes = EscapeMachine::default();
    let mut chars = input.char_indices().peekable();

    while let Some((index, ch)) = chars.next() {
        match escapes.step(ch) {
            Step::Text(ch) => match ch {
                '\n' | '\t' if matches!(whitespace, WhitespacePolicy::Multiline) => {
                    push_if_owned(&mut output, ch);
                }
                _ if is_terminal_control(ch) => {
                    let out = mark_changed(&mut output, input, index);
                    push_neutralized_control(out, ch, whitespace, chars.peek().map(|(_, c)| *c));
                }
                _ => push_if_owned(&mut output, ch),
            },
            Step::Recovered(ch) => push_recovered_char(
                output
                    .as_mut()
                    .expect("an escape sequence initializes output"),
                ch,
                whitespace,
                chars.peek().map(|(_, c)| *c),
            ),
            Step::Sequence => {
                mark_changed(&mut output, input, index);
            }
        }
    }

    match output {
        Some(output) => Cow::Owned(output),
        None => Cow::Borrowed(input),
    }
}

/// `input` without its terminal escape sequences, removed as units with
/// their parameters or payloads as [`sanitize_terminal_inline`] removes
/// them, and with every other character kept, controls and invisible
/// characters included. Removing a sequence can join the text on either
/// side, so redact secrets after this and sanitize for display last.
pub fn strip_terminal_escapes(input: &str) -> Cow<'_, str> {
    TerminalEscapeStripper::default().strip(input)
}

/// Removes terminal escape sequences from text that arrives in pieces, such
/// as a child process's output read line by line: a sequence that starts in
/// one piece and ends in a later one is still removed whole.
#[derive(Debug, Default)]
pub struct TerminalEscapeStripper {
    escapes: EscapeMachine,
}

impl TerminalEscapeStripper {
    /// `chunk` without the escape sequences in it, or in progress when it
    /// starts. Text that is neither is returned borrowed.
    pub fn strip<'a>(&mut self, chunk: &'a str) -> Cow<'a, str> {
        let mut output: Option<String> = None;
        for (index, ch) in chunk.char_indices() {
            match self.escapes.step(ch) {
                Step::Text(ch) | Step::Recovered(ch) => push_if_owned(&mut output, ch),
                Step::Sequence => {
                    mark_changed(&mut output, chunk, index);
                }
            }
        }
        match output {
            Some(output) => Cow::Owned(output),
            None => Cow::Borrowed(chunk),
        }
    }
}

/// Untrusted text made ready for secret redaction: escape sequences
/// removed, line breaks and tabs turned into spaces, and every other
/// control and invisible format character dropped, so a secret split by
/// any of them is whole again where a redactor looks for it. Sanitize the
/// redacted result for display as usual.
pub fn untrusted_text_for_redaction(input: &str) -> Cow<'_, str> {
    let stripped = strip_terminal_escapes(input);
    if !stripped.chars().any(is_terminal_control) {
        return stripped;
    }
    Cow::Owned(
        stripped
            .chars()
            .filter_map(|ch| match ch {
                '\n' | '\r' | '\t' => Some(' '),
                _ if is_terminal_control(ch) => None,
                _ => Some(ch),
            })
            .collect(),
    )
}

/// What one character is, read through the terminal escape grammar.
enum Step {
    /// Ordinary text outside any sequence.
    Text(char),
    /// A character that broke off an unfinished sequence and is shown.
    Recovered(char),
    /// Part of an escape sequence, removed with it.
    Sequence,
}

#[derive(Debug, Default)]
struct EscapeMachine {
    state: State,
}

impl EscapeMachine {
    #[inline]
    fn step(&mut self, ch: char) -> Step {
        let (next, step) = match self.state {
            State::Ground => match ch {
                '\u{001b}' => (State::Escape, Step::Sequence),
                '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                    (State::String(StringControl::Other), Step::Sequence)
                }
                '\u{009b}' => (State::Csi, Step::Sequence),
                '\u{009d}' => (State::String(StringControl::Osc), Step::Sequence),
                _ => (State::Ground, Step::Text(ch)),
            },
            State::Escape => match ch {
                '[' | '\u{009b}' => (State::Csi, Step::Sequence),
                ']' | '\u{009d}' => (State::String(StringControl::Osc), Step::Sequence),
                'P' | 'X' | '^' | '_' | '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                    (State::String(StringControl::Other), Step::Sequence)
                }
                '\u{001b}' => (State::Escape, Step::Sequence),
                '\u{0020}'..='\u{002f}' => (State::EscapeIntermediate, Step::Sequence),
                '\u{0030}'..='\u{007e}' => (State::Ground, Step::Sequence),
                _ => (State::Ground, Step::Recovered(ch)),
            },
            State::EscapeIntermediate => match ch {
                '\u{001b}' => (State::Escape, Step::Sequence),
                '\u{0020}'..='\u{002f}' => (State::EscapeIntermediate, Step::Sequence),
                '\u{0030}'..='\u{007e}' => (State::Ground, Step::Sequence),
                _ => (State::Ground, Step::Recovered(ch)),
            },
            State::Csi => match ch {
                '\u{0040}'..='\u{007e}' => (State::Ground, Step::Sequence),
                '\u{001b}' => (State::Escape, Step::Sequence),
                '\u{009b}' => (State::Csi, Step::Sequence),
                '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                    (State::String(StringControl::Other), Step::Sequence)
                }
                '\u{009d}' => (State::String(StringControl::Osc), Step::Sequence),
                _ => (State::Csi, Step::Sequence),
            },
            State::String(kind) => match ch {
                '\u{009c}' => (State::Ground, Step::Sequence),
                '\u{001b}' => (State::StringEscape(kind), Step::Sequence),
                '\u{0007}' if matches!(kind, StringControl::Osc) => (State::Ground, Step::Sequence),
                _ => (State::String(kind), Step::Sequence),
            },
            State::StringEscape(kind) => match ch {
                '\\' | '\u{009c}' => (State::Ground, Step::Sequence),
                '\u{001b}' => (State::StringEscape(kind), Step::Sequence),
                '\u{0007}' if matches!(kind, StringControl::Osc) => (State::Ground, Step::Sequence),
                _ => (State::String(kind), Step::Sequence),
            },
        };
        self.state = next;
        step
    }
}

#[inline]
fn mark_changed<'a>(output: &'a mut Option<String>, input: &str, index: usize) -> &'a mut String {
    output.get_or_insert_with(|| {
        let mut changed = String::with_capacity(input.len());
        changed.push_str(&input[..index]);
        changed
    })
}

#[inline]
fn push_if_owned(output: &mut Option<String>, ch: char) {
    if let Some(output) = output {
        output.push(ch);
    }
}

#[inline]
fn push_recovered_char(
    output: &mut String,
    ch: char,
    whitespace: WhitespacePolicy,
    next: Option<char>,
) {
    if is_terminal_control(ch) {
        push_neutralized_control(output, ch, whitespace, next);
    } else {
        output.push(ch);
    }
}

#[inline]
fn push_neutralized_control(
    output: &mut String,
    ch: char,
    whitespace: WhitespacePolicy,
    next: Option<char>,
) {
    match (whitespace, ch) {
        (WhitespacePolicy::Multiline, '\n' | '\t') => output.push(ch),
        (WhitespacePolicy::Multiline, '\r') if next == Some('\n') => {}
        _ => output.push('?'),
    }
}

/// C0/C1 controls and DEL, and the Unicode format characters that reorder or
/// hide what a terminal shows (bidi embeddings, overrides, isolates and marks,
/// zero-width space, word joiner, invisible operators, the Mongolian vowel
/// separator, interlinear annotations, BOM, and the tag characters, which can
/// carry a whole hidden ASCII message) or break the row (line and paragraph
/// separators). Joiners U+200C/U+200D stay: scripts and emoji need them, and
/// they can't reorder text.
#[inline]
pub fn is_terminal_control(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00..=0x1f
            | 0x7f..=0x9f
            | 0x061c
            | 0x180e
            | 0x200b
            | 0x200e
            | 0x200f
            | 0x2028..=0x202e
            | 0x2060..=0x2064
            | 0x2066..=0x2069
            | 0xfeff
            | 0xfff9..=0xfffb
            | 0xe0000..=0xe007f
    )
}

#[cfg(test)]
mod server_text_tests {
    use super::*;

    #[test]
    fn stripping_escapes_keeps_every_other_character() {
        let input = "a\x1b[31mb\x1b]8;;https://x\x07c\u{200b}d\x07e\n\tf";
        assert_eq!(strip_terminal_escapes(input), "abc\u{200b}d\x07e\n\tf");
        assert!(matches!(
            strip_terminal_escapes("plain \u{200b} text\x07"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn a_sequence_split_across_pieces_is_removed_whole() {
        let mut stripper = TerminalEscapeStripper::default();
        let first = stripper.strip("https://user:pass\x1b]8;;");
        let second = stripper.strip("evil\nmore\x07word@host/x");
        assert_eq!(format!("{first}{second}"), "https://user:password@host/x");
    }

    #[test]
    fn text_for_redaction_joins_a_secret_split_by_controls_or_invisible_characters() {
        assert_eq!(
            untrusted_text_for_redaction("npm_se\x07cr\u{200b}e\x1b[0mt\nnext\tcol"),
            "npm_secret next col"
        );
        assert!(matches!(
            untrusted_text_for_redaction("nothing to change"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn sanitizing_after_stripping_matches_sanitizing_alone() {
        for input in [
            "a\x1b[31mred\x1b[0m \x1b]52;c;clip\x07 \u{202e}x\ry",
            "\x1b]52;c;clipboard\x1b[2Jstill-terminal-payload",
            "\x1b\u{0080}recovered",
        ] {
            assert_eq!(
                sanitize_terminal_inline(&strip_terminal_escapes(input)),
                sanitize_terminal_inline(input),
                "{input:?}"
            );
        }
    }

    #[test]
    fn neutralizes_reordering_and_invisible_format_characters() {
        for ch in [
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{200e}',
            '\u{200f}',
            '\u{061c}',
            '\u{200b}',
            '\u{2060}',
            '\u{feff}',
            '\u{2028}',
            '\u{2029}',
            '\u{180e}',
            '\u{2061}',
            '\u{2064}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{e0001}',
            '\u{e0041}',
            '\u{e007f}',
        ] {
            let text = format!("evil{ch}gpj.exe");
            assert_eq!(sanitize_terminal_inline(&text), "evil?gpj.exe", "{ch:?}");
        }
    }

    #[test]
    fn neutralizes_a_message_hidden_in_tag_characters() {
        let hidden: String = "run evil"
            .chars()
            .map(|ch| char::from_u32(0xe0000 + ch as u32).unwrap())
            .collect();
        let shown = sanitize_server_text(&format!("denied{hidden}"), 100);
        assert_eq!(shown, "denied????????");
    }

    #[test]
    fn keeps_joiners_scripts_and_emoji_need() {
        let family = "\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
        assert_eq!(sanitize_terminal_inline(family), family);
        assert_eq!(
            sanitize_terminal_inline("می\u{200c}خواهم"),
            "می\u{200c}خواهم"
        );
    }

    #[test]
    fn server_text_is_one_row_without_escapes() {
        let text = "denied\n\u{1b}[31m  fake hint\r\n\u{1b}]8;;https://x\u{7}link\u{1b}]8;;\u{7}";
        assert_eq!(sanitize_server_text(text, 200), "denied fake hint link");
    }

    #[test]
    fn server_text_is_cut_to_its_limit_with_an_ellipsis() {
        let text = "a".repeat(50);
        let cut = sanitize_server_text(&text, 10);
        assert_eq!(cut.chars().count(), 10);
        assert!(cut.ends_with('…'));
        assert_eq!(sanitize_server_text("short", 10), "short");
        assert_eq!(sanitize_server_text("exactly-10", 10), "exactly-10");
    }

    #[test]
    fn server_text_trims_and_collapses_whitespace() {
        assert_eq!(sanitize_server_text("  a \t\t b  ", 50), "a b");
        assert_eq!(sanitize_server_text("", 50), "");
    }
}
