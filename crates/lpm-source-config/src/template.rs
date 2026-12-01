//! Template tokens: the answer to a string question, which `lpm add` writes
//! into the paths and text of the files a rule marked `template` delivers.
//!
//! A token is `__lpm_<field>__`, or `__lpm_<field>_<case>__` for the answer
//! in another case. It is a valid identifier and file name, so a package's
//! own sources still parse, type-check and run their tests before they are
//! published. The answer it takes is a name (see [`is_template_value`]):
//! letters and digits with single `_` or `-` between them, which can't end
//! a string, start a comment (`//`, `/*`, `#`, `--`) or leave a folder, so
//! `lpm add` writes it without escaping.

use crate::answers::Answers;
use crate::config::{FieldKind, SourceConfig};
use heck::{ToKebabCase, ToLowerCamelCase, ToShoutySnakeCase, ToSnakeCase, ToUpperCamelCase};
use lpm_common::names::is_windows_device_name;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

const OPEN: &str = "__lpm_";
const CLOSE: &str = "__";
/// The longest answer a token takes.
pub const MAX_TEMPLATE_VALUE: usize = 64;
/// The largest template file whose tokens `lpm add` fills; a larger one is
/// copied as it is.
pub const MAX_TEMPLATE_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// What [`is_template_value`] accepts, as errors describe it.
pub(crate) const TEMPLATE_VALUE_RULE: &str = "a name of up to 64 characters: a letter, then \
     letters and digits with single '_' or '-' between them, and not one Windows keeps for a \
     device, such as 'con' or 'com1'";

/// Whether `value` can fill a token: at most 64 characters, starting with
/// a letter, of letters and digits with single `_` or `-` between them, and
/// in no case a name Windows reads as a device, such as `con` or `Com1`
/// (which `com-1` becomes in PascalCase).
pub fn is_template_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    let is_name = bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.len() <= MAX_TEMPLATE_VALUE
        && bytes.windows(2).all(|pair| {
            pair[0].is_ascii_alphanumeric()
                || (matches!(pair[0], b'_' | b'-') && pair[1].is_ascii_alphanumeric())
        })
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    is_name
        && !Case::ALL
            .iter()
            .any(|case| is_windows_device_name(&case.apply(value)))
}

/// The case a token writes its answer in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    /// As answered: `invoice-item`.
    Answer,
    /// `InvoiceItem`
    Pascal,
    /// `invoiceItem`
    Camel,
    /// `invoice-item`
    Kebab,
    /// `invoice_item`
    Snake,
    /// `INVOICE_ITEM`
    Constant,
}

impl Case {
    const ALL: [Self; 6] = [
        Self::Answer,
        Self::Pascal,
        Self::Camel,
        Self::Kebab,
        Self::Snake,
        Self::Constant,
    ];

    const SUFFIXED: [(&'static str, Self); 5] = [
        ("_pascal", Self::Pascal),
        ("_camel", Self::Camel),
        ("_kebab", Self::Kebab),
        ("_snake", Self::Snake),
        ("_constant", Self::Constant),
    ];

    fn apply(self, value: &str) -> Cow<'_, str> {
        match self {
            Self::Answer => Cow::Borrowed(value),
            Self::Pascal => Cow::Owned(value.to_upper_camel_case()),
            Self::Camel => Cow::Owned(value.to_lower_camel_case()),
            Self::Kebab => Cow::Owned(value.to_kebab_case()),
            Self::Snake => Cow::Owned(value.to_snake_case()),
            Self::Constant => Cow::Owned(value.to_shouty_snake_case()),
        }
    }
}

/// A token in a text: where it is, and what it names, which may be no
/// question the package declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token<'t> {
    pub range: Range<usize>,
    /// What comes between `__lpm_` and `__`.
    pub body: &'t str,
}

/// Every token in `text`, in order: `__lpm_`, then letters, digits and
/// `_` up to the first `__`.
pub fn tokens(text: &str) -> Tokens<'_> {
    Tokens { text, from: 0 }
}

/// The tokens of a text, found in one pass: a body that ends without `__`
/// holds no `__lpm_` either, so the search goes on after it.
pub struct Tokens<'t> {
    text: &'t str,
    from: usize,
}

impl<'t> Iterator for Tokens<'t> {
    type Item = Token<'t>;

    fn next(&mut self) -> Option<Token<'t>> {
        let text = self.text;
        let bytes = text.as_bytes();
        while let Some(offset) = text[self.from..].find(OPEN) {
            let start = self.from + offset;
            let body_start = start + OPEN.len();
            let mut at = body_start;
            let close = loop {
                match bytes.get(at) {
                    Some(b'_') if bytes.get(at + 1) == Some(&b'_') => break Some(at),
                    Some(byte) if byte.is_ascii_alphanumeric() || *byte == b'_' => at += 1,
                    _ => break None,
                }
            };
            match close {
                Some(close) if close > body_start => {
                    let end = close + CLOSE.len();
                    self.from = end;
                    return Some(Token {
                        range: start..end,
                        body: &text[body_start..close],
                    });
                }
                _ => self.from = at,
            }
        }
        self.from = text.len();
        None
    }
}

impl SourceConfig {
    /// The question a token names and the case it writes, when it names a
    /// declared question: its whole body, else its body without a case
    /// suffix.
    pub fn token_field<'c>(&'c self, body: &str) -> Option<(&'c str, Case)> {
        let fields = self.fields.as_ref()?;
        let declared = |name: &str| fields.get_key_value(name).map(|(key, _)| key.as_str());
        if let Some(key) = declared(body) {
            return Some((key, Case::Answer));
        }
        Case::SUFFIXED.iter().find_map(|(suffix, case)| {
            body.strip_suffix(suffix)
                .and_then(declared)
                .map(|key| (key, *case))
        })
    }

    /// The string questions `text`'s tokens name.
    pub fn template_fields<'c>(&'c self, text: &str) -> BTreeSet<&'c str> {
        tokens(text)
            .filter_map(|token| self.token_field(token.body))
            .filter(|(key, _)| {
                self.field(key)
                    .is_some_and(|field| field.kind == FieldKind::String)
            })
            .map(|(key, _)| key)
            .collect()
    }

    /// `text` with each token that names an answered string question
    /// replaced by its answer, in one pass: a written answer is never read
    /// for tokens again. Any other token stays as it is.
    pub fn fill_template<'t>(&self, text: &'t str, answers: &Answers) -> Cow<'t, str> {
        let mut filled: Option<String> = None;
        let mut copied = 0;
        // Each question's answer is checked and written in each case once,
        // however many tokens name it.
        let mut written: Vec<((&str, Case), Option<String>)> = Vec::new();
        for token in tokens(text) {
            let Some(named) = self.token_field(token.body) else {
                continue;
            };
            let index = match written.iter().position(|(seen, _)| *seen == named) {
                Some(index) => index,
                None => {
                    let (key, case) = named;
                    let value = self
                        .field(key)
                        .filter(|field| field.kind == FieldKind::String)
                        .and_then(|_| answers.get(key))
                        .filter(|answer| is_template_value(answer))
                        .map(|answer| case.apply(answer).into_owned());
                    written.push((named, value));
                    written.len() - 1
                }
            };
            let Some(value) = &written[index].1 else {
                continue;
            };
            let out = filled.get_or_insert_with(|| String::with_capacity(text.len()));
            out.push_str(&text[copied..token.range.start]);
            out.push_str(value);
            copied = token.range.end;
        }
        match filled {
            Some(mut out) => {
                out.push_str(&text[copied..]);
                Cow::Owned(out)
            }
            None => Cow::Borrowed(text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config() -> SourceConfig {
        SourceConfig::from_validated(json!({
            "configSchema": {
                "name": {"type": "string"},
                "name_pascal": {"type": "string"},
                "flag": {"type": "boolean"}
            }
        }))
        .unwrap()
    }

    fn answers(pairs: &[(&str, &str)]) -> Answers {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn a_template_value_is_a_short_name() {
        for value in [
            "invoice",
            "invoice-item",
            "Invoice_Item2",
            "a1-b2_c3",
            "console",
            "com10",
            &"a".repeat(64),
        ] {
            assert!(is_template_value(value), "{value}");
        }
        for value in [
            "",
            "2fa",
            "-x",
            "_x",
            "x-",
            "x_",
            "a--b",
            "a__b",
            "a_-b",
            "x__lpm_name__",
            "a.b",
            "a/b",
            "../x",
            "a b",
            "a\"b",
            "a'b",
            "a`b",
            "a$b",
            "a\u{2028}b",
            "café",
            &"a".repeat(65),
        ] {
            assert!(!is_template_value(value), "{value:?}");
        }
    }

    #[test]
    fn the_rule_errors_describe_names_the_longest_value() {
        assert!(TEMPLATE_VALUE_RULE.contains(&format!("up to {MAX_TEMPLATE_VALUE} characters")));
    }

    #[test]
    fn no_case_of_a_template_value_is_a_windows_device_name() {
        for value in [
            "con", "NUL", "Aux", "prn", "com1", "LPT9", "com-1", "lpt_3", "c-on",
        ] {
            assert!(!is_template_value(value), "{value}");
        }
    }

    #[test]
    fn filling_checks_and_converts_each_answer_once() {
        let config = config();
        let text = "__lpm_name_pascal_case__ __lpm_name_snake__ ".repeat(150_000);
        let start = std::time::Instant::now();

        let filled = config.fill_template(&text, &answers(&[("name", "invoice-item")]));

        assert!(filled.starts_with("__lpm_name_pascal_case__ invoice_item "));
        // Checking the answer at every token took seconds on this; once per
        // question and case takes milliseconds.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn finding_tokens_stays_linear_on_openers_that_never_close() {
        let openers = "__lpm_".repeat(200_000);
        let start = std::time::Instant::now();

        assert_eq!(tokens(&openers).count(), 0);

        // A rescan per opener took minutes on these; one pass takes
        // milliseconds. The ceiling leaves room for a loaded debug runner.
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn tokens_are_found_where_they_close() {
        let text = "x __lpm_name__Table __lpm_name_snake__ __lpm_ __lpm_x _lpm_y__ __lpm_a___b \
                    __lpm___lpm_c__ __lpm_é__ __lpm_d-e__ __lpm_f__";
        let bodies: Vec<_> = tokens(text).map(|token| token.body).collect();

        assert_eq!(bodies, ["name", "name_snake", "a", "c", "f"]);
    }

    #[test]
    fn each_case_writes_the_answer_its_way() {
        let config =
            SourceConfig::from_validated(json!({"configSchema": {"name": {"type": "string"}}}))
                .unwrap();
        let text = "__lpm_name__ __lpm_name_pascal__ __lpm_name_camel__ __lpm_name_kebab__ __lpm_name_snake__ __lpm_name_constant__";

        let filled = config.fill_template(text, &answers(&[("name", "invoice-item")]));

        assert_eq!(
            filled,
            "invoice-item InvoiceItem invoiceItem invoice-item invoice_item INVOICE_ITEM"
        );
    }

    /// The same table runs against LPM.dev's port of the case conversion,
    /// in its `source-templates` tests.
    #[test]
    fn each_case_splits_words_as_lpm_dev_expects() {
        let config =
            SourceConfig::from_validated(json!({"configSchema": {"name": {"type": "string"}}}))
                .unwrap();
        for [value, pascal, camel, kebab, snake, constant] in [
            [
                "invoice-item",
                "InvoiceItem",
                "invoiceItem",
                "invoice-item",
                "invoice_item",
                "INVOICE_ITEM",
            ],
            [
                "invoiceItem",
                "InvoiceItem",
                "invoiceItem",
                "invoice-item",
                "invoice_item",
                "INVOICE_ITEM",
            ],
            [
                "HTTPServer",
                "HttpServer",
                "httpServer",
                "http-server",
                "http_server",
                "HTTP_SERVER",
            ],
            [
                "user_2fa-code",
                "User2faCode",
                "user2faCode",
                "user-2fa-code",
                "user_2fa_code",
                "USER_2FA_CODE",
            ],
            ["ABc", "ABc", "aBc", "a-bc", "a_bc", "A_BC"],
        ] {
            let filled = config.fill_template(
                "__lpm_name_pascal__ __lpm_name_camel__ __lpm_name_kebab__ __lpm_name_snake__ __lpm_name_constant__",
                &answers(&[("name", value)]),
            );
            assert_eq!(
                filled,
                format!("{pascal} {camel} {kebab} {snake} {constant}"),
                "{value}"
            );
        }
    }

    #[test]
    fn a_question_named_like_a_case_wins_over_the_suffix() {
        let config = config();

        assert_eq!(
            config.token_field("name_pascal"),
            Some(("name_pascal", Case::Answer))
        );
        assert_eq!(
            config.token_field("name_snake"),
            Some(("name", Case::Snake))
        );
        assert_eq!(config.token_field("missing"), None);
    }

    #[test]
    fn only_answered_string_questions_fill_and_written_answers_are_not_read_again() {
        let config = config();
        let text = "a=__lpm_name__ b=__lpm_flag__ c=__lpm_missing__ d=__lpm_name_pascal__ \
                    e=__lpm_name_snake__";

        let filled = config.fill_template(
            text,
            &answers(&[
                ("name", "x_lpm_name"),
                ("flag", "true"),
                ("name_pascal", "Ok"),
            ]),
        );

        assert_eq!(
            filled,
            "a=x_lpm_name b=__lpm_flag__ c=__lpm_missing__ d=Ok e=x_lpm_name"
        );
        assert_eq!(
            config.fill_template("__lpm_name__", &answers(&[("name", "x__lpm_name__")])),
            "__lpm_name__"
        );
    }

    #[test]
    fn a_text_without_tokens_is_borrowed() {
        assert!(matches!(
            config().fill_template("plain text", &answers(&[("name", "x")])),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn template_fields_are_the_string_questions_a_text_names() {
        let config = config();

        let fields = config.template_fields("__lpm_name_kebab__ __lpm_flag__ __lpm_other__");

        assert_eq!(fields, BTreeSet::from(["name"]));
    }
}
