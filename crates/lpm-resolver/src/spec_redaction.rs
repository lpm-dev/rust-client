//! Dependency specs and source locations as errors and warnings show them.
//!
//! A spec is one value, never prose: a URL in it runs from its scheme to the
//! end of the spec, so a quote, a space or any other character in its
//! userinfo or query can't end it early and leave the rest of a secret
//! behind.

use std::borrow::Cow;

use crate::specifier::{Specifier, SpecifierParseError};

/// `spec`, a dependency spec as a manifest or the command line holds it, as
/// an error or warning may show it.
///
/// - A spec holding `://` loses its URL's userinfo, query and fragment, the
///   URL running from the scheme before the first `://` to the end of the
///   spec. A Git spec keeps its `#ref`.
/// - A spec that holds no `://` and isn't a source, such as one that failed
///   to parse, loses everything up to its last `@` when a `:` comes before
///   it (`user:password@host/x.tgz`), and the query and fragment after it.
/// - Local paths, Git host shorthands, package aliases and ranges are shown
///   as written.
///
/// Borrowed when nothing is removed.
pub fn spec_without_url_secrets(spec: &str) -> Cow<'_, str> {
    match Specifier::parse(spec) {
        Ok(Specifier::Git { .. }) => git_without_url_secrets(spec),
        Ok(
            Specifier::Tarball { .. }
            | Specifier::File { .. }
            | Specifier::Link { .. }
            | Specifier::Workspace(_),
        )
        | Err(SpecifierParseError::WindowsDriveLetterPath(_)) => url_without_secrets(spec),
        Ok(Specifier::NpmAlias { .. }) => {
            let body_start = spec.len() - spec.trim_start().len();
            let body_start = ["npm:", "jsr:"]
                .iter()
                .find(|prefix| spec[body_start..].starts_with(*prefix))
                .map_or(body_start, |prefix| body_start + prefix.len());
            unparsed_without_url_secrets(spec, body_start)
        }
        Ok(Specifier::SemverRange(_)) | Err(_) => unparsed_without_url_secrets(spec, 0),
    }
}

/// `source`, where a resolved package came from as the lockfile records it
/// (`tarball+https://…`, `tarball+file:…`, `git+https://…#ref`), as an error
/// or warning may show it: only a source holding `://` changes, losing its
/// URL's userinfo, query and fragment, and a Git source keeps its `#ref`.
/// Borrowed when nothing is removed.
pub fn source_without_url_secrets(source: &str) -> Cow<'_, str> {
    if source.starts_with("git+") {
        keeping_git_ref(source, url_without_secrets)
    } else {
        url_without_secrets(source)
    }
}

fn git_without_url_secrets(spec: &str) -> Cow<'_, str> {
    keeping_git_ref(spec, |location| {
        if location.contains("://") {
            url_without_secrets(location)
        } else {
            unparsed_without_url_secrets(location, 0)
        }
    })
}

/// `value` with the part before its first `#` rewritten by `redact`, and
/// the `#ref` after it kept as written.
fn keeping_git_ref<'a>(value: &'a str, redact: impl FnOnce(&str) -> Cow<'_, str>) -> Cow<'a, str> {
    let (location, git_ref) = match value.split_once('#') {
        Some((location, git_ref)) => (location, Some(git_ref)),
        None => (value, None),
    };
    match redact(location) {
        Cow::Borrowed(_) => Cow::Borrowed(value),
        Cow::Owned(mut redacted) => {
            if let Some(git_ref) = git_ref {
                redacted.reserve(git_ref.len() + 1);
                redacted.push('#');
                redacted.push_str(git_ref);
            }
            Cow::Owned(redacted)
        }
    }
}

/// `value` with the URL that starts at the scheme before its first `://`
/// redacted to the end of `value` as one URL. A value without `://` is
/// returned as it is.
fn url_without_secrets(value: &str) -> Cow<'_, str> {
    let Some(separator) = value.find("://") else {
        return Cow::Borrowed(value);
    };
    let start = url_scheme_start(&value[..separator]);
    match lpm_http::redact_url_secrets(&value[start..]) {
        Cow::Borrowed(_) => Cow::Borrowed(value),
        Cow::Owned(url) => {
            let mut redacted = String::with_capacity(start + url.len());
            redacted.push_str(&value[..start]);
            redacted.push_str(&url);
            Cow::Owned(redacted)
        }
    }
}

/// `value`, a spec with no source shape, from `body_start` on redacted: a
/// URL holding `://` as [`url_without_secrets`] does, or else everything up
/// to the last `@` when a `:` comes before it, with the query and fragment
/// of what's left. A password can hold a `/`, so the userinfo runs to the
/// last `@`, not to the first `/`.
fn unparsed_without_url_secrets(value: &str, body_start: usize) -> Cow<'_, str> {
    let body = &value[body_start..];
    if body.contains("://") {
        return url_without_secrets(value);
    }
    let Some(at) = body.rfind('@').filter(|&at| body[..at].contains(':')) else {
        return Cow::Borrowed(value);
    };
    let host = lpm_http::redact_url_secrets(&body[at + 1..]);
    let mut redacted = String::with_capacity(body_start + host.len());
    redacted.push_str(&value[..body_start]);
    redacted.push_str(&host);
    Cow::Owned(redacted)
}

/// Where the URL scheme that ends `prefix` begins: the first letter of the
/// run of scheme characters before a `://`, or the `://` itself when the
/// run holds no letter.
fn url_scheme_start(prefix: &str) -> usize {
    let run_start = prefix
        .bytes()
        .rposition(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')))
        .map_or(0, |position| position + 1);
    prefix.as_bytes()[run_start..]
        .iter()
        .position(u8::is_ascii_alphabetic)
        .map_or(prefix.len(), |offset| run_start + offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRETS: [&str; 3] = ["lpm-test-user", "lpm-test-secret", "lpm-test-token"];

    fn assert_shown(redact: fn(&str) -> Cow<'_, str>, cases: &[(&str, &str)]) {
        for (value, shown) in cases {
            let redacted = redact(value);
            assert_eq!(redacted, *shown, "{value}");
            for secret in SECRETS {
                assert!(!redacted.contains(secret), "{value}: {redacted}");
            }
        }
    }

    #[test]
    fn a_spec_holding_a_url_loses_the_urls_secrets_to_the_end_of_the_spec() {
        assert_shown(
            spec_without_url_secrets,
            &[
                (
                    "https://lpm-test-user:lpm-test-secret@example.invalid/x.tgz?token=lpm-test-token",
                    "https://example.invalid/x.tgz",
                ),
                (
                    "htps://example.invalid/x.tgz?token=abc'lpm-test-token",
                    "htps://example.invalid/x.tgz",
                ),
                (
                    "htps://example.invalid/x.tgz?token=abc lpm-test-token",
                    "htps://example.invalid/x.tgz",
                ),
                (
                    "htps://lpm-test-user:lpm-test secret@example.invalid/x",
                    "htps://example.invalid/x",
                ),
                (
                    "github:https://example.invalid/x?sig=a'lpm-test-token",
                    "github:https://example.invalid/x",
                ),
                (
                    "npm:widget@https://lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
                    "npm:widget@https://example.invalid/x.tgz",
                ),
                (
                    "jsr:https://example.invalid/x?token=abc lpm-test-token",
                    "jsr:https://example.invalid/x",
                ),
                (
                    "HTTPS://lpm-test-user:lpm-test-secret@example.invalid/x",
                    "HTTPS://example.invalid/x",
                ),
            ],
        );
    }

    #[test]
    fn a_git_spec_loses_its_urls_secrets_and_keeps_its_ref() {
        assert_shown(
            spec_without_url_secrets,
            &[
                (
                    "git+https://lpm-test-user:lpm-test-secret@example.invalid/r.git?token=lpm-test-token#v1",
                    "git+https://example.invalid/r.git#v1",
                ),
                (
                    "git+ssh://lpm-test-user@example.invalid/r.git#semver:^1",
                    "git+ssh://example.invalid/r.git#semver:^1",
                ),
                (
                    "git+lpm-test-user:lpm-test-secret@example.invalid:r.git#main",
                    "example.invalid:r.git#main",
                ),
                ("github:owner/repo#v1.2.3", "github:owner/repo#v1.2.3"),
                ("owner/repo#semver:^1", "owner/repo#semver:^1"),
                (
                    "git+git@github.com:owner/repo.git#main",
                    "git+git@github.com:owner/repo.git#main",
                ),
            ],
        );
    }

    #[test]
    fn a_spec_that_failed_to_parse_loses_what_would_be_its_userinfo() {
        assert_shown(
            spec_without_url_secrets,
            &[
                (
                    "lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
                    "example.invalid/x.tgz",
                ),
                (
                    "lpm-test-user:lpm-test/secret@example.invalid/x.tgz?token=lpm-test-token",
                    "example.invalid/x.tgz",
                ),
                (
                    "github:lpm-test-user:lpm-test-secret@example.invalid/x",
                    "example.invalid/x",
                ),
                (
                    "https:lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
                    "example.invalid/x.tgz",
                ),
                (
                    "npm:lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
                    "npm:example.invalid/x.tgz",
                ),
            ],
        );
    }

    #[test]
    fn local_paths_aliases_and_ranges_are_shown_as_written() {
        for spec in [
            "file:./vendor/pkg?v=1#latest.tgz",
            "file:../@scope/pkg",
            "link:C:/Users/me/@scope/pkg",
            r"C:\Users\me\@scope\pkg",
            "workspace:^",
            "npm:@scope/pkg@^1.2.0",
            "jsr:@std/path@^1.1.0",
            "^1.2.3 || >=2.0.0-beta.1",
            "latest",
            "magic:bar",
        ] {
            assert!(
                matches!(spec_without_url_secrets(spec), Cow::Borrowed(shown) if shown == spec),
                "{spec}"
            );
        }
    }

    #[test]
    fn a_parse_error_reason_repeats_none_of_the_spec() {
        for spec in [
            "github:https://lpm-test-user:lpm-test-secret@example.invalid/x?token=lpm-test-token",
            "lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
            "jsr:https://example.invalid/x?token=lpm-test-token",
            "jsr:@lpm-test-user/lpm-test-secret token@1",
            "C://lpm-test-user:lpm-test-secret@example.invalid/x",
        ] {
            let reason = Specifier::parse(spec).unwrap_err().reason();
            for secret in SECRETS {
                assert!(!reason.contains(secret), "{spec}: {reason}");
            }
        }
    }

    #[test]
    fn a_source_changes_only_when_it_holds_a_url() {
        assert_shown(
            source_without_url_secrets,
            &[
                (
                    "tarball+https://lpm-test-user:lpm-test-secret@example.invalid/x.tgz?token=lpm-test-token",
                    "tarball+https://example.invalid/x.tgz",
                ),
                (
                    "git+https://lpm-test-user:lpm-test-secret@example.invalid/r.git?token=lpm-test-token#0123abc",
                    "git+https://example.invalid/r.git#0123abc",
                ),
                ("tarball+file:@scope/pkg.tgz", "tarball+file:@scope/pkg.tgz"),
                ("tarball+file:pkg@1.0.0.tgz", "tarball+file:pkg@1.0.0.tgz"),
                (
                    "tarball+file:./vendor/pkg?v=1#latest.tgz",
                    "tarball+file:./vendor/pkg?v=1#latest.tgz",
                ),
                (
                    "git+https://example.invalid/r.git#main",
                    "git+https://example.invalid/r.git#main",
                ),
            ],
        );
    }
}
