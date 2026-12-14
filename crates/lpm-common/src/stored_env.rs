//! The names the CLI and the LPM Vault app accept for the env projects they
//! keep in the credential store.

pub mod json;

/// The longest vault ID.
pub const MAX_VAULT_ID_BYTES: usize = 128;
/// The longest environment name.
pub const MAX_ENVIRONMENT_NAME_BYTES: usize = 64;
/// The longest organization slug.
pub const MAX_ORG_SLUG_BYTES: usize = 120;

/// Whether `id` can name a vault in protected storage and in fallback stores
/// that normalize paths their own way: 1 to 128 bytes, without a path
/// separator, colon, control character or `..`, not `.`, and not starting
/// with `~` or with `__`, which the store's own records use.
pub fn is_safe_vault_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_VAULT_ID_BYTES
        && !id.starts_with("__")
        && !id.starts_with('~')
        && id != "."
        && !id.contains("..")
        && !id
            .chars()
            .any(|character| character.is_control() || matches!(character, '/' | '\\' | ':'))
}

/// Whether `name` can name a stored environment: 1 to 64 ASCII letters,
/// digits, `-`, `_` or `.`, without `..`, and not `__index__`.
pub fn is_valid_environment_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_ENVIRONMENT_NAME_BYTES
        && name != "__index__"
        && !name.contains("..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Whether `name` can name a stored variable: an ASCII letter or `_`, then
/// ASCII letters, digits or `_`.
pub fn is_valid_variable_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| is_variable_name_byte(first, true))
        && bytes.all(|byte| is_variable_name_byte(byte, false))
}

/// Whether `byte` can be in a stored variable's name, and start it when
/// `first`, for readers that judge a name without holding all of it.
pub fn is_variable_name_byte(byte: u8, first: bool) -> bool {
    byte == b'_'
        || if first {
            byte.is_ascii_alphabetic()
        } else {
            byte.is_ascii_alphanumeric()
        }
}

/// Whether `slug` can name an organization in stored associations: 1 to 120
/// ASCII letters, digits, `-` or `_`, starting with a letter or digit.
pub fn is_valid_org_slug(slug: &str) -> bool {
    let mut bytes = slug.bytes();
    slug.len() <= MAX_ORG_SLUG_BYTES
        && bytes
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Whether `value` is a registry URL as stored sync bindings hold it: an
/// `http` or `https` URL with a host and no credentials, query or fragment,
/// written as its origin and its path without trailing slashes.
pub fn is_canonical_registry_url(value: &str) -> bool {
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return false;
    }
    let canonical_path = url.path().trim_end_matches('/');
    format!("{}{canonical_path}", url.origin().ascii_serialization()) == value
}

/// Whether `ch` is a control, non-ASCII whitespace, Unicode Format (`Cf`),
/// reserved default-ignorable, variation selector, or invisible filler
/// character that can spoof visually identical metadata labels (approved
/// destinations, principals).
pub fn is_disallowed_metadata_char(ch: char) -> bool {
    ch.is_control()
        || (ch != ' ' && ch.is_whitespace())
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// Multi-token matcher shared with override purging, using the exact same
/// minimum length ([`crate::secret_mask::MIN_PATTERN_BYTES`]) and
/// character-counted word-boundary threshold
/// ([`crate::secret_mask::WORD_BOUNDARY_MAX_CHARS`]) as streaming
/// secret masking.
///
/// Uses direct Two-Way matching for small token sets (`<= 16` unique tokens)
/// to avoid copying secrets into an automaton, and switches to Aho-Corasick
/// for larger sets so worst-case matching stays `O(|haystack| + sum(|tokens|))`.
pub struct PurgeTokenMatcher<'a> {
    inner: PurgeTokenMatcherInner<'a>,
}

enum PurgeTokenMatcherInner<'a> {
    Direct {
        short: Vec<&'a str>,
        long: Vec<&'a str>,
    },
    Automaton {
        ac: aho_corasick::AhoCorasick,
        meta: Vec<TokenMeta>,
    },
}

#[derive(Clone, Copy)]
struct TokenMeta {
    needs_boundary: bool,
    first_word: bool,
    last_word: bool,
}

#[inline]
fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

impl<'a> PurgeTokenMatcher<'a> {
    /// Builds a matcher over `tokens`, deduplicating entries and ignoring
    /// tokens shorter than `MIN_PATTERN_BYTES`. Returns `None` when no valid
    /// tokens remain.
    pub fn new(tokens: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        use crate::secret_mask::{MIN_PATTERN_BYTES, WORD_BOUNDARY_MAX_CHARS};

        const DIRECT_THRESHOLD: usize = 16;

        let mut seen = std::collections::HashSet::new();
        let mut unique: Vec<&'a str> = Vec::new();
        for token in tokens {
            if token.len() >= MIN_PATTERN_BYTES && seen.insert(token) {
                unique.push(token);
            }
        }
        if unique.is_empty() {
            return None;
        }
        if unique.len() <= DIRECT_THRESHOLD {
            let mut short = Vec::new();
            let mut long = Vec::new();
            for token in unique {
                if token.chars().count() <= WORD_BOUNDARY_MAX_CHARS {
                    short.push(token);
                } else {
                    long.push(token);
                }
            }
            return Some(Self {
                inner: PurgeTokenMatcherInner::Direct { short, long },
            });
        }
        let meta: Vec<TokenMeta> = unique
            .iter()
            .map(|token| TokenMeta {
                needs_boundary: token.chars().count() <= WORD_BOUNDARY_MAX_CHARS,
                first_word: token.chars().next().is_none_or(is_word_char),
                last_word: token.chars().next_back().is_none_or(is_word_char),
            })
            .collect();
        // Pin ContiguousNFA (never auto-selected dense DFA, which can expand
        // 17..=100 large tokens by 512x–1024x RAM), falling back to
        // NoncontiguousNFA if a huge direct Rust batch exceeds ContiguousNFA's
        // compact state table limits.
        let ac = aho_corasick::AhoCorasick::builder()
            .kind(Some(aho_corasick::AhoCorasickKind::ContiguousNFA))
            .match_kind(aho_corasick::MatchKind::Standard)
            .build(&unique)
            .or_else(|_| {
                aho_corasick::AhoCorasick::builder()
                    .kind(Some(aho_corasick::AhoCorasickKind::NoncontiguousNFA))
                    .match_kind(aho_corasick::MatchKind::Standard)
                    .build(&unique)
            })
            .expect("non-empty token list builds standard Aho-Corasick NFA");
        Some(Self {
            inner: PurgeTokenMatcherInner::Automaton { ac, meta },
        })
    }

    #[cfg(test)]
    fn automaton_kind(&self) -> Option<aho_corasick::AhoCorasickKind> {
        match &self.inner {
            PurgeTokenMatcherInner::Direct { .. } => None,
            PurgeTokenMatcherInner::Automaton { ac, .. } => Some(ac.kind()),
        }
    }

    #[cfg(test)]
    fn automaton_memory_usage(&self) -> usize {
        match &self.inner {
            PurgeTokenMatcherInner::Direct { .. } => 0,
            PurgeTokenMatcherInner::Automaton { ac, .. } => ac.memory_usage(),
        }
    }

    /// Whether `haystack` matches any token in this matcher.
    pub fn matches(&self, haystack: &str) -> bool {
        match &self.inner {
            PurgeTokenMatcherInner::Direct { short, long } => {
                long.iter().any(|token| haystack.contains(token))
                    || short
                        .iter()
                        .any(|token| contains_with_word_boundary(haystack, token))
            }
            PurgeTokenMatcherInner::Automaton { ac, meta } => {
                for hit in ac.find_overlapping_iter(haystack) {
                    let m = meta[hit.pattern().as_usize()];
                    if !m.needs_boundary {
                        return true;
                    }
                    let start = hit.start();
                    let end = hit.end();
                    let left_ok = !m.first_word
                        || haystack[..start]
                            .chars()
                            .next_back()
                            .is_none_or(|ch| !is_word_char(ch));
                    let right_ok = !m.last_word
                        || haystack[end..]
                            .chars()
                            .next()
                            .is_none_or(|ch| !is_word_char(ch));
                    if left_ok && right_ok {
                        return true;
                    }
                }
                false
            }
        }
    }
}

fn contains_with_word_boundary(haystack: &str, token: &str) -> bool {
    let pat_first_word = token.chars().next().is_none_or(is_word_char);
    let pat_last_word = token.chars().next_back().is_none_or(is_word_char);
    let mut offset = 0;
    while let Some(rel) = haystack[offset..].find(token) {
        let start = offset + rel;
        let end = start + token.len();
        let left_ok = !pat_first_word
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !is_word_char(ch));
        let right_ok = !pat_last_word
            || haystack[end..]
                .chars()
                .next()
                .is_none_or(|ch| !is_word_char(ch));
        if left_ok && right_ok {
            return true;
        }
        offset = start + haystack[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_ids_accept_uuids_and_slugs_and_refuse_reserved_and_path_forms() {
        for id in [
            "550e8400-e29b-41d4-a716-446655440000",
            "my-vault",
            "a.b",
            "x_1",
        ] {
            assert!(is_safe_vault_id(id), "{id}");
        }
        let long = "a".repeat(129);
        for id in [
            "",
            ".",
            "..",
            "a..b",
            "__index__",
            "~home",
            "a/b",
            "a\\b",
            "a:b",
            "a\0b",
            "a\nb",
            "a\u{85}b",
            &long,
        ] {
            assert!(!is_safe_vault_id(id), "{id:?}");
        }
        assert!(is_safe_vault_id(&"a".repeat(128)));
    }

    #[test]
    fn environment_names_accept_the_portable_set_and_refuse_the_index_and_dot_dot() {
        for name in ["default", "staging", "preview.eu-1", "a_b", &"e".repeat(64)] {
            assert!(is_valid_environment_name(name), "{name}");
        }
        for name in ["", "__index__", "a..b", "a b", "a/b", "é", &"e".repeat(65)] {
            assert!(!is_valid_environment_name(name), "{name:?}");
        }
    }

    #[test]
    fn registry_urls_must_be_written_canonically() {
        for url in [
            "https://lpm.dev",
            "http://localhost:3000",
            "http://localhost:3000/registry",
            "https://[::1]:8443",
        ] {
            assert!(is_canonical_registry_url(url), "{url}");
        }
        for url in [
            "",
            "lpm.dev",
            "ftp://lpm.dev",
            "https://:",
            "https://[",
            "https://lpm.dev:bad",
            "https://LPM.dev",
            "https://lpm.dev:443",
            "https://lpm.dev/",
            "https://lpm.dev/a/",
            "https://user@lpm.dev",
            "https://lpm.dev?x",
            "https://lpm.dev#x",
            "https://lpm.dev/a b",
        ] {
            assert!(!is_canonical_registry_url(url), "{url:?}");
        }
    }

    #[test]
    fn variable_names_start_with_a_letter_or_underscore() {
        for name in ["A", "_", "DATABASE_URL", "_x9", "lower"] {
            assert!(is_valid_variable_name(name), "{name}");
        }
        for name in ["", "1A", "A-B", "A.B", "A B", "É"] {
            assert!(!is_valid_variable_name(name), "{name:?}");
        }
    }

    #[test]
    fn disallowed_metadata_chars_reject_controls_format_variation_and_fillers() {
        for ch in [
            '\0',
            '\u{0007}',
            '\u{007F}',
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{115F}',
            '\u{1160}',
            '\u{17B4}',
            '\u{17B5}',
            '\u{180B}',
            '\u{180E}',
            '\u{180F}',
            '\u{200B}',
            '\u{202E}',
            '\u{2060}',
            '\u{2800}',
            '\u{3164}',
            '\u{FE00}',
            '\u{FE0F}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{00A0}',
            '\u{2000}',
            '\u{202F}',
            '\u{3000}',
            '\u{FFF0}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{1D173}',
            '\u{1D17A}',
            '\u{E0001}',
            '\u{E0080}',
            '\u{E0100}',
            '\u{E0FFF}',
        ] {
            assert!(
                is_disallowed_metadata_char(ch),
                "expected U+{:04X} to be disallowed",
                ch as u32
            );
        }
        for ok in ['a', 'Z', '0', '-', '_', '.', ' ', 'é', '秘'] {
            assert!(!is_disallowed_metadata_char(ok), "expected {ok:?} allowed");
        }
    }

    #[test]
    fn purge_token_matcher_matches_direct_and_automaton_paths_identically() {
        let direct = PurgeTokenMatcher::new(["postgres", "秘密鍵", "long_secret_token"])
            .expect("direct matcher");
        let mut large_tokens: Vec<String> = (0..5_000).map(|i| format!("tok_{i:05}")).collect();
        large_tokens.push("postgres".to_owned());
        large_tokens.push("秘密鍵".to_owned());
        large_tokens.push("long_secret_token".to_owned());
        let automaton =
            PurgeTokenMatcher::new(large_tokens.iter().map(String::as_str)).expect("ac matcher");

        for (haystack, expected) in [
            ("https://postgresql.org", false),
            ("postgres_admin", false),
            ("user=postgres", true),
            ("あ秘密鍵い", false),
            ("k=秘密鍵!", true),
            ("prefix_long_secret_token_suffix", true),
            ("unrelated_value", false),
        ] {
            assert_eq!(direct.matches(haystack), expected, "direct: {haystack}");
            assert_eq!(
                automaton.matches(haystack),
                expected,
                "automaton: {haystack}"
            );
        }

        // 20 x 4 KiB tokens (17..=100 range where auto-select would build a dense DFA)
        // must use ContiguousNFA with bounded memory (< 2 MiB vs ~82 MiB for DFA).
        let medium_tokens: Vec<String> = (0..20)
            .map(|i| format!("tok_{i:02}_{}", "x".repeat(4_090)))
            .collect();
        let medium_matcher =
            PurgeTokenMatcher::new(medium_tokens.iter().map(String::as_str)).expect("matcher");
        assert_eq!(
            medium_matcher.automaton_kind(),
            Some(aho_corasick::AhoCorasickKind::ContiguousNFA)
        );
        assert!(
            medium_matcher.automaton_memory_usage() < 2 * 1024 * 1024,
            "ContiguousNFA memory must stay compact, got {} bytes",
            medium_matcher.automaton_memory_usage()
        );
    }
}
