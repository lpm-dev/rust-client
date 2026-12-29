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

#[derive(Clone, Copy)]
enum TaskOutputMode {
    LiveLine,
    PrefixedLine,
    MultilineBlock,
}

const MAX_SGR_PARAM_BYTES: usize = 64;

fn try_parse_safe_sgr(rest: &str) -> Option<&str> {
    let bytes = rest.as_bytes();
    if bytes.len() < 3 || bytes[0] != 0x1b || bytes[1] != b'[' {
        return None;
    }
    let mut i = 2;
    let limit = bytes.len().min(2 + MAX_SGR_PARAM_BYTES);
    while i < limit && matches!(bytes[i], b'0'..=b'9' | b';' | b':') {
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'm' {
        Some(&rest[..=i])
    } else {
        None
    }
}

fn is_sgr_reset(seq: &str) -> bool {
    seq == "\x1b[0m" || seq == "\x1b[m"
}

fn sanitize_task_output(input: &str, mode: TaskOutputMode, preserve_sgr: bool) -> Cow<'_, str> {
    let trimmed = match mode {
        TaskOutputMode::LiveLine | TaskOutputMode::PrefixedLine => {
            input.strip_suffix('\r').unwrap_or(input)
        }
        TaskOutputMode::MultilineBlock => input,
    };
    let mut output: Option<String> = None;
    let mut escapes = EscapeMachine::default();
    let mut emitted_sgr = false;
    let mut last_sgr_was_reset = true;
    let mut chars = trimmed.char_indices().peekable();

    while let Some((index, ch)) = chars.next() {
        if preserve_sgr
            && matches!(escapes.state, State::Ground)
            && ch == '\u{001b}'
            && let Some(sgr) = try_parse_safe_sgr(&trimmed[index..])
        {
            emitted_sgr = true;
            last_sgr_was_reset = is_sgr_reset(sgr);
            if let Some(out) = output.as_mut() {
                out.push_str(sgr);
            }
            let end = index + sgr.len();
            while chars.peek().is_some_and(|&(next_idx, _)| next_idx < end) {
                chars.next();
            }
            continue;
        }

        match escapes.step(ch) {
            Step::Text(ch) => {
                let next = chars.peek().map(|(_, c)| *c);
                match (mode, ch) {
                    (_, '\t') => push_if_owned(&mut output, ch),
                    (TaskOutputMode::MultilineBlock, '\n') => push_if_owned(&mut output, ch),
                    (TaskOutputMode::MultilineBlock, '\r') if next == Some('\n') => {
                        mark_changed(&mut output, trimmed, index);
                    }
                    _ if is_terminal_control(ch) => {
                        let out = mark_changed(&mut output, trimmed, index);
                        out.push('?');
                    }
                    _ => push_if_owned(&mut output, ch),
                }
            }
            Step::Recovered(ch) => {
                let out = output
                    .as_mut()
                    .expect("an escape sequence initializes output");
                let next = chars.peek().map(|(_, c)| *c);
                match (mode, ch) {
                    (_, '\t') => out.push(ch),
                    (TaskOutputMode::MultilineBlock, '\n') => out.push(ch),
                    (TaskOutputMode::MultilineBlock, '\r') if next == Some('\n') => {}
                    _ if is_terminal_control(ch) => out.push('?'),
                    _ => out.push(ch),
                }
            }
            Step::Sequence => {
                mark_changed(&mut output, trimmed, index);
            }
        }
    }

    let needs_reset = preserve_sgr && emitted_sgr && !last_sgr_was_reset;
    if needs_reset {
        let out = output.get_or_insert_with(|| trimmed.to_owned());
        out.push_str("\x1b[0m");
    }

    match output {
        Some(output) => Cow::Owned(output),
        None => Cow::Borrowed(trimmed),
    }
}

pub fn sanitize_task_output_line(input: &str, preserve_sgr: bool) -> Cow<'_, str> {
    sanitize_task_output(input, TaskOutputMode::LiveLine, preserve_sgr)
}

pub fn sanitize_prefixed_task_output_line(input: &str, preserve_sgr: bool) -> Cow<'_, str> {
    sanitize_task_output(input, TaskOutputMode::PrefixedLine, preserve_sgr)
}

pub fn sanitize_task_output_block(input: &str, preserve_sgr: bool) -> Cow<'_, str> {
    sanitize_task_output(input, TaskOutputMode::MultilineBlock, preserve_sgr)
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
    strip_with(&mut EscapeMachine::default(), input)
}

/// Removes terminal escape sequences from text that arrives in pieces, such
/// as a child process's output read line by line: a sequence that starts in
/// one piece and ends in a later one is still removed whole, line breaks
/// inside it included, since text on either side of it can be one value,
/// such as a URL whose password and host a sequence splits. An unterminated
/// sequence would swallow everything after it, so a caller bounds it with
/// [`Self::open_sequence_bytes`] and [`Self::reset`].
#[derive(Debug, Default)]
pub struct TerminalEscapeStripper {
    escapes: EscapeMachine,
    open_sequence_bytes: usize,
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
            self.open_sequence_bytes = if self.in_sequence() {
                self.open_sequence_bytes.saturating_add(ch.len_utf8())
            } else {
                0
            };
        }
        match output {
            Some(output) => Cow::Owned(output),
            None => Cow::Borrowed(chunk),
        }
    }

    /// Whether a sequence is still open after the last piece, so text after
    /// it isn't known to be text yet.
    #[inline]
    pub fn in_sequence(&self) -> bool {
        !matches!(self.escapes.state, State::Ground)
    }

    /// How many bytes the sequence still open has swallowed so far, or 0
    /// when none is open.
    #[inline]
    pub fn open_sequence_bytes(&self) -> usize {
        self.open_sequence_bytes
    }

    /// Gives up on an open sequence: what follows is read as text again.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

fn strip_with<'a>(escapes: &mut EscapeMachine, input: &'a str) -> Cow<'a, str> {
    let mut output: Option<String> = None;
    for (index, ch) in input.char_indices() {
        match escapes.step(ch) {
            Step::Text(ch) | Step::Recovered(ch) => push_if_owned(&mut output, ch),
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

/// Untrusted text made ready for secret redaction: escape sequences
/// removed, and every control but tab, line feed and carriage return
/// dropped with every Unicode default-ignorable code point, so a secret
/// split by any of them is whole again where a redactor looks for it. Tabs
/// and line breaks stay, since they may be the text's structure: a
/// redactor matches across them, and URL redaction reads them as part of a
/// URL, as URL parsers skip them. Sanitize the redacted result for display
/// as usual, which flattens the line breaks.
pub fn untrusted_text_for_redaction(input: &str) -> Cow<'_, str> {
    let stripped = strip_terminal_escapes(input);
    let invisible = |ch: char| {
        (is_terminal_control(ch) && !matches!(ch, '\t' | '\n' | '\r')) || is_default_ignorable(ch)
    };
    if !stripped.chars().any(invisible) {
        return stripped;
    }
    Cow::Owned(stripped.chars().filter(|&ch| !invisible(ch)).collect())
}

/// Unicode's default-ignorable code points: characters a renderer shows
/// as nothing, such as the soft hyphen, zero-width characters, bidi
/// controls, Hangul fillers, variation selectors and tags.
#[inline]
fn is_default_ignorable(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00ad
            | 0x034f
            | 0x061c
            | 0x115f..=0x1160
            | 0x17b4..=0x17b5
            | 0x180b..=0x180f
            | 0x200b..=0x200f
            | 0x202a..=0x202e
            | 0x2060..=0x206f
            | 0x3164
            | 0xfe00..=0xfe0f
            | 0xfeff
            | 0xffa0
            | 0x1bca0..=0x1bca3
            | 0x1d173..=0x1d17a
            | 0xe0000..=0xe0fff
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
                '\u{009b}' => (State::Csi, Step::Sequence),
                '\u{009d}' => (State::String(StringControl::Osc), Step::Sequence),
                '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}' => {
                    (State::String(StringControl::Other), Step::Sequence)
                }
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
        let second = stripper.strip("evil\x07word@host/x");
        assert_eq!(format!("{first}{second}"), "https://user:password@host/x");
    }

    #[test]
    fn a_stream_sequence_stays_open_across_lines_and_says_how_much_it_swallowed() {
        let mut stripper = TerminalEscapeStripper::default();
        let first = stripper.strip("https://user:pass\x1b]8;;\n");
        assert!(stripper.in_sequence());
        assert_eq!(stripper.open_sequence_bytes(), "\x1b]8;;\n".len());
        let second = stripper.strip("evil\x07word@host/x\n");
        assert!(!stripper.in_sequence());
        assert_eq!(stripper.open_sequence_bytes(), 0);
        assert_eq!(format!("{first}{second}"), "https://user:password@host/x\n");
    }

    #[test]
    fn a_reset_stream_reads_what_follows_an_unterminated_sequence_as_text() {
        let mut stripper = TerminalEscapeStripper::default();
        assert_eq!(
            stripper.strip("building \x1b]8;;stray payload\n"),
            "building "
        );
        assert!(stripper.in_sequence());
        stripper.reset();
        assert!(!stripper.in_sequence());
        assert_eq!(stripper.strip("compiled 3 files\n"), "compiled 3 files\n");
    }

    #[test]
    fn an_introducer_after_an_escape_intermediate_starts_its_sequence() {
        for (input, expected) in [
            ("npm_01234\x1b \u{9b}0m56789abcdef", "npm_0123456789abcdef"),
            (
                "npm_01234\x1b(\u{9d}0;title\x0756789abcdef",
                "npm_0123456789abcdef",
            ),
            (
                "npm_01234\x1b#\u{90}payload\u{9c}56789abcdef",
                "npm_0123456789abcdef",
            ),
            (
                "npm_01234\x1b \u{98}payload\x1b\\56789abcdef",
                "npm_0123456789abcdef",
            ),
            (
                "npm_01234\x1b \u{9e}payload\u{9c}56789abcdef",
                "npm_0123456789abcdef",
            ),
            (
                "npm_01234\x1b \u{9f}payload\u{9c}56789abcdef",
                "npm_0123456789abcdef",
            ),
        ] {
            assert_eq!(sanitize_terminal_inline(input), expected, "{input:?}");
            assert_eq!(strip_terminal_escapes(input), expected, "{input:?}");
            assert_eq!(
                TerminalEscapeStripper::default().strip(input),
                expected,
                "{input:?}"
            );
            assert_eq!(untrusted_text_for_redaction(input), expected, "{input:?}");
        }
    }

    /// Inputs that reach every state of the escape grammar, and leave it
    /// through each kind of character.
    fn escape_grammar_corpus() -> Vec<String> {
        let states = [
            "",
            "\x1b",
            "\x1b ",
            "\x1b \x21",
            "\x1b[",
            "\x1b[31",
            "\u{9b}",
            "\x1b]",
            "\x1b]8;;",
            "\u{9d}",
            "\x1bP",
            "\u{90}",
            "\x1b]\x1b",
            "\x1bP\x1b",
        ];
        let next = [
            "", "\x1b", "\u{9b}", "\u{9d}", "\u{90}", "\u{98}", "\u{9e}", "\u{9f}", "\u{9c}",
            "\x07", "\\", "[", "]", "P", " ", "!", "0", "m", "@", "~", "\x7f", "\u{80}", "\n",
            "\r\n", "\t", "\u{200b}", "\u{202e}", "é", "x",
        ];
        let mut corpus = Vec::with_capacity(states.len() * next.len() * next.len());
        for state in states {
            for first in next {
                for second in next {
                    corpus.push(format!("a{state}{first}b{second}c"));
                }
            }
        }
        corpus
    }

    #[test]
    fn stripping_is_idempotent_over_every_state() {
        for input in escape_grammar_corpus() {
            let stripped = strip_terminal_escapes(&input);
            assert_eq!(strip_terminal_escapes(&stripped), stripped, "{input:?}");
        }
    }

    #[test]
    fn sanitizing_after_stripping_matches_sanitizing_alone() {
        let mut corpus = escape_grammar_corpus();
        corpus.extend(
            [
                "a\x1b[31mred\x1b[0m \x1b]52;c;clip\x07 \u{202e}x\ry",
                "\x1b]52;c;clipboard\x1b[2Jstill-terminal-payload",
                "\x1b\u{0080}recovered",
            ]
            .map(str::to_owned),
        );
        for input in corpus {
            assert_eq!(
                sanitize_terminal_inline(&strip_terminal_escapes(&input)),
                sanitize_terminal_inline(&input),
                "{input:?}"
            );
        }
    }

    #[test]
    fn text_for_redaction_joins_a_secret_split_by_controls_or_invisible_characters() {
        assert_eq!(
            untrusted_text_for_redaction("npm_se\x07cr\u{200b}e\x1b[0mt\nnext\tcol\r\n"),
            "npm_secret\nnext\tcol\r\n"
        );
        assert!(matches!(
            untrusted_text_for_redaction("nothing to change\n\tat all"),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn text_for_redaction_drops_every_control_but_line_breaks_and_tabs() {
        for ch in (0u32..0x20)
            .chain(0x7f..0xa0)
            .filter_map(char::from_u32)
            .filter(|ch| !matches!(ch, '\t' | '\n' | '\r' | '\u{1b}' | '\u{90}' | '\u{98}'))
            .filter(|ch| !matches!(ch, '\u{9b}' | '\u{9d}' | '\u{9e}' | '\u{9f}'))
        {
            assert_eq!(
                untrusted_text_for_redaction(&format!("npm_se{ch}cret")),
                "npm_secret",
                "{ch:?}"
            );
        }
    }

    #[test]
    fn text_for_redaction_drops_every_default_ignorable_code_point() {
        for (first, last) in [
            (0x00ad, 0x00ad),
            (0x034f, 0x034f),
            (0x061c, 0x061c),
            (0x115f, 0x1160),
            (0x17b4, 0x17b5),
            (0x180b, 0x180f),
            (0x200b, 0x200f),
            (0x202a, 0x202e),
            (0x2060, 0x206f),
            (0x3164, 0x3164),
            (0xfe00, 0xfe0f),
            (0xfeff, 0xfeff),
            (0xffa0, 0xffa0),
            (0x1bca0, 0x1bca3),
            (0x1d173, 0x1d17a),
            (0xe0000, 0xe0fff),
        ] {
            for code in first..=last {
                let ch = char::from_u32(code).unwrap();
                assert_eq!(
                    untrusted_text_for_redaction(&format!("npm_se{ch}cret")),
                    "npm_secret",
                    "U+{code:04X}"
                );
            }
        }
        for kept in ["e\u{301}", "\u{1f468}", "ü", "\u{3000}", "\u{a0}"] {
            assert_eq!(
                untrusted_text_for_redaction(&format!("npm_{kept}")),
                format!("npm_{kept}"),
                "{kept:?}"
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

    #[test]
    fn task_output_sanitizers_preserve_tabs_and_safe_sgr_while_blocking_unsafe_escapes() {
        let sgr_and_tabs = "\x1b[1;38;5;208mwarn\x1b[0m\tcol2";
        assert_eq!(sanitize_task_output_line(sgr_and_tabs, true), sgr_and_tabs);
        assert_eq!(sanitize_task_output_line(sgr_and_tabs, false), "warn\tcol2");

        let block = "\x1b[31merr\x1b[0m\r\n\tline2\rprogress\x1b]0;pwn\x07\x1b[2J\x1b[?25l\u{202e}";
        assert_eq!(
            sanitize_task_output_block(block, true),
            "\x1b[31merr\x1b[0m\n\tline2?progress?"
        );
        assert_eq!(
            sanitize_task_output_block(block, false),
            "err\n\tline2?progress?"
        );

        assert_eq!(
            sanitize_task_output_line("\x1b[31munclosed", true),
            "\x1b[31munclosed\x1b[0m"
        );
        assert_eq!(sanitize_task_output_line("a\rb", true), "a?b");

        let oversized_sgr = format!("\x1b[{}mhi", "1;".repeat(40));
        assert_eq!(sanitize_task_output_line(&oversized_sgr, true), "hi");

        assert_eq!(
            sanitize_prefixed_task_output_line("\x1b[33myellow\ttext\r", true),
            "\x1b[33myellow\ttext\x1b[0m"
        );
        assert_eq!(sanitize_prefixed_task_output_line("a\rb", true), "a?b");
    }
}
