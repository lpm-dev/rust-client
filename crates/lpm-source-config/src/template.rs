//! Template tokens: the answer to a string question, which `lpm add` writes
//! into the paths and text of the files a rule marked `template` delivers.
//!
//! A token is `__lpm_<field>__`, or `__lpm_<field>_<case>__` for the answer
//! in another case. It is a valid identifier and file name, so a package's
//! own sources still parse, type-check and run their tests before they are
//! published. The answer it takes is a name (see [`is_template_value`]),
//! which can't close a string, open a comment or leave a folder in any
//! language a token sits in, so `lpm add` writes it without escaping.

use crate::answers::Answers;
use crate::config::{FieldKind, SourceConfig};
use heck::{ToKebabCase, ToLowerCamelCase, ToShoutySnakeCase, ToSnakeCase, ToUpperCamelCase};
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::ops::Range;

const OPEN: &str = "__lpm_";
const CLOSE: &str = "__";
/// The longest answer a token takes.
pub const MAX_TEMPLATE_VALUE: usize = 64;

/// Whether `value` can fill a token: a letter, then up to 63 letters,
/// digits, `_` or `-`.
pub fn is_template_value(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && value.len() <= MAX_TEMPLATE_VALUE
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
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

/// Every token in `text`, in order.
pub fn tokens(text: &str) -> Vec<Token<'_>> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(offset) = text[from..].find(OPEN) {
        let start = from + offset;
        let body_start = start + OPEN.len();
        let run_end = text[body_start..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .map_or(text.len(), |end| body_start + end);
        let run = &text[body_start..run_end];
        match run.find(CLOSE) {
            Some(length) if length > 0 => {
                let end = body_start + length + CLOSE.len();
                found.push(Token {
                    range: start..end,
                    body: &text[body_start..body_start + length],
                });
                from = end;
            }
            _ => from = body_start,
        }
    }
    found
}

impl SourceConfig {
    /// The question a token names and the case it writes, when it names a
    /// declared question: its whole body, else its body without a case
    /// suffix.
    pub fn token_field<'c>(&'c self, body: &str) -> Option<(&'c str, Case)> {
        let declared = |name: &str| {
            self.fields()
                .find(|(key, _)| *key == name)
                .map(|(key, _)| key)
        };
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
            .into_iter()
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
        for token in tokens(text) {
            let Some((key, case)) = self.token_field(token.body) else {
                continue;
            };
            if self
                .field(key)
                .is_none_or(|field| field.kind != FieldKind::String)
            {
                continue;
            }
            let Some(answer) = answers.get(key).filter(|answer| is_template_value(answer)) else {
                continue;
            };
            let out = filled.get_or_insert_with(|| String::with_capacity(text.len()));
            out.push_str(&text[copied..token.range.start]);
            out.push_str(&case.apply(answer));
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
        for value in ["invoice", "invoice-item", "Invoice_Item2", &"a".repeat(64)] {
            assert!(is_template_value(value), "{value}");
        }
        for value in [
            "",
            "2fa",
            "-x",
            "_x",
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
    fn tokens_are_found_where_they_close() {
        let text = "x __lpm_name__Table __lpm_name_snake__ __lpm_ __lpm_x _lpm_y__ __lpm_a___b";
        let bodies: Vec<_> = tokens(text).into_iter().map(|token| token.body).collect();

        assert_eq!(bodies, ["name", "name_snake", "a"]);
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
        let text = "a=__lpm_name__ b=__lpm_flag__ c=__lpm_missing__ d=__lpm_name_pascal__";

        let filled = config.fill_template(
            text,
            &answers(&[
                ("name", "x__lpm_name__"),
                ("flag", "true"),
                ("name_pascal", "Ok"),
            ]),
        );

        assert_eq!(
            filled,
            "a=x__lpm_name__ b=__lpm_flag__ c=__lpm_missing__ d=Ok"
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
