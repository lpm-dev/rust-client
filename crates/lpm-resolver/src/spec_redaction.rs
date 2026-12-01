//! Dependency specs and source locations as errors and warnings show them.
//!
//! A spec is one value, never prose: a URL in it runs from its scheme to the
//! end of the spec, so a quote, a space or any other character in its
//! userinfo or query can't end it early and leave the rest of a secret
//! behind. A URL shows its scheme and host only when where its userinfo ends
//! is certain; otherwise the spec is shown as `scheme://…`, or as `…` when it
//! has no scheme.

use std::borrow::Cow;

use crate::specifier::{Specifier, SpecifierParseError};

/// What a spec shows in place of everything an error may not show.
const ELIDED: &str = "…";

/// `spec`, a dependency spec as a manifest or the command line holds it, as
/// an error or warning may show it.
///
/// - A spec holding `://` shows its scheme, host and path when the part
///   after the scheme holds no `@`, or one `@` before the first `/`, `?` or
///   `#`: the userinfo, query and fragment are left out, and a Git spec keeps
///   its `#ref` unless a `?` comes before it. Any other URL is shown as
///   `scheme://…`, with what comes before its scheme (`github:`,
///   `npm:widget@`) as written.
/// - A spec without `://` that holds an `@` after a `:`, or a `?` or `#`
///   outside a Git ref, is shown as `…`.
/// - Local paths (`file:`, `link:`, `workspace:`, a drive-letter path) are
///   shown as written, even when the path holds `://`; so are Git host
///   shorthands, package aliases and ranges.
///
/// Borrowed when nothing is removed.
pub fn spec_without_url_secrets(spec: &str) -> Cow<'_, str> {
    let body_start = spec.len() - spec.trim_start().len();
    match Specifier::parse(spec) {
        Ok(Specifier::File { .. } | Specifier::Link { .. } | Specifier::Workspace(_))
        | Err(SpecifierParseError::WindowsDriveLetterPath(_)) => Cow::Borrowed(spec),
        Ok(Specifier::Git { .. }) => location_without_secrets(spec, body_start, Location::Git),
        Ok(Specifier::NpmAlias { .. } | Specifier::Tarball { .. } | Specifier::SemverRange(_))
        | Err(_) => {
            // An alias's target is shown after its `npm:` or `jsr:`, valid or
            // not, so the protocol's `:` isn't read as a password's.
            let body_start = ["npm:", "jsr:"]
                .iter()
                .find(|prefix| spec[body_start..].starts_with(*prefix))
                .map_or(body_start, |prefix| body_start + prefix.len());
            location_without_secrets(spec, body_start, Location::Other)
        }
    }
}

/// `source`, where a resolved package came from as the lockfile records it
/// (`tarball+https://…`, `tarball+file:…`, `git+https://…#ref`), as an error
/// or warning may show it, by the rules of [`spec_without_url_secrets`]: a
/// local source is shown as written. Borrowed when nothing is removed.
pub fn source_without_url_secrets(source: &str) -> Cow<'_, str> {
    if ["file:", "link:", "tarball+file:", "workspace:"]
        .iter()
        .any(|local| source.starts_with(local))
    {
        return Cow::Borrowed(source);
    }
    let kind = if source.starts_with("git+") {
        Location::Git
    } else {
        Location::Other
    };
    location_without_secrets(source, 0, kind)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Location {
    /// A Git location, whose `#ref` names a commit, branch or tag.
    Git,
    Other,
}

/// `value` with everything from `body_start` on shown as
/// [`spec_without_url_secrets`] describes.
fn location_without_secrets(value: &str, body_start: usize, kind: Location) -> Cow<'_, str> {
    let body = &value[body_start..];
    let shown = match body.find("://") {
        Some(separator) => url_shown(body, separator, kind),
        None => schemeless_shown(body, kind),
    };
    match shown {
        Shown::Whole => Cow::Borrowed(value),
        Shown::Parts(parts) => {
            let mut redacted = String::with_capacity(
                body_start + parts.iter().map(|part| part.len()).sum::<usize>(),
            );
            redacted.push_str(&value[..body_start]);
            for part in parts {
                redacted.push_str(part);
            }
            Cow::Owned(redacted)
        }
    }
}

/// What a location may show of itself.
enum Shown<'a> {
    Whole,
    Parts(Vec<&'a str>),
}

/// `body`, which holds `://` at `separator`, as it may be shown.
fn url_shown(body: &str, separator: usize, kind: Location) -> Shown<'_> {
    let scheme_start = url_scheme_start(&body[..separator]);
    let before_scheme = &body[..scheme_start];
    if holds_userinfo(before_scheme) || before_scheme.contains(['?', '#']) {
        return Shown::Parts(vec![ELIDED]);
    }
    let authority_start = separator + "://".len();
    let scheme = &body[..authority_start];
    let rest = &body[authority_start..];
    let elided = || Shown::Parts(vec![scheme, ELIDED]);
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut at_signs = rest.match_indices('@').map(|(index, _)| index);
    let host_start = match (at_signs.next(), at_signs.next()) {
        (None, _) => 0,
        (Some(at), None) if at < authority_end => at + 1,
        _ => return elided(),
    };
    let query = rest.find('?');
    let fragment = rest.find('#');
    let git_ref = match (kind, fragment) {
        (Location::Git, Some(fragment)) if query.is_some_and(|query| query < fragment) => {
            return elided();
        }
        (Location::Git, Some(fragment)) => &rest[fragment..],
        _ => "",
    };
    let location_end = match (query, fragment) {
        (Some(query), Some(fragment)) => query.min(fragment),
        (Some(end), None) | (None, Some(end)) => end,
        (None, None) => rest.len(),
    };
    if host_start == 0 && location_end + git_ref.len() == rest.len() {
        return Shown::Whole;
    }
    Shown::Parts(vec![scheme, &rest[host_start..location_end], git_ref])
}

/// `body`, which holds no `://`, as it may be shown.
fn schemeless_shown(body: &str, kind: Location) -> Shown<'_> {
    let location = match kind {
        Location::Git => body.split_once('#').map_or(body, |(location, _)| location),
        Location::Other => body,
    };
    if holds_userinfo(body) || location.contains(['?', '#']) {
        Shown::Parts(vec![ELIDED])
    } else {
        Shown::Whole
    }
}

/// Whether `value` holds an `@` after a `:`, as a `user:password@` does.
fn holds_userinfo(value: &str) -> bool {
    value
        .find(':')
        .is_some_and(|colon| value[colon..].contains('@'))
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
    fn a_url_whose_userinfo_may_end_at_more_than_one_place_shows_only_its_scheme() {
        assert_shown(
            spec_without_url_secrets,
            &[
                (
                    "https://lpm-test-user:lpm-test-secret@example.invalid/x?sig=a@lpm-test-token",
                    "https://…",
                ),
                (
                    "https://example.invalid/x.tgz?next=lpm-test-user@lpm-test-secret",
                    "https://…",
                ),
                (
                    "https://lpm-test-user:abc/lpm-test-secret@example.invalid/x.tgz",
                    "https://…",
                ),
                (
                    "https://lpm-test-user:abc?lpm-test-secret@example.invalid/x.tgz",
                    "https://…",
                ),
                (
                    "https://lpm-test-user:abc#lpm-test-secret@example.invalid/x.tgz",
                    "https://…",
                ),
                (
                    "htps://lpm-test-user:lpm-test-secret@example.invalid/x?sig=a@lpm-test-token",
                    "htps://…",
                ),
                (
                    "github:https://lpm-test-user:abc/lpm-test-secret@example.invalid/x",
                    "github:https://…",
                ),
                (
                    "npm:widget@https://lpm-test-user:abc/lpm-test-secret@example.invalid/x.tgz",
                    "npm:widget@https://…",
                ),
            ],
        );
    }

    #[test]
    fn a_git_spec_keeps_its_ref_only_when_its_url_is_certain() {
        assert_shown(
            spec_without_url_secrets,
            &[
                (
                    "git+https://lpm-test-user:lpm-test-secret@example.invalid/r.git#v1",
                    "git+https://example.invalid/r.git#v1",
                ),
                (
                    "git+ssh://lpm-test-user@example.invalid/r.git#semver:^1",
                    "git+ssh://example.invalid/r.git#semver:^1",
                ),
                (
                    "git+https://lpm-test-user:lpm-test-secret@example.invalid/r.git?token=lpm-test-token#v1",
                    "git+https://…",
                ),
                (
                    "git+https://lpm-test-user:pa#lpm-test-secret@example.invalid/r.git",
                    "git+https://…",
                ),
                (
                    "git+https://lpm-test-user:pa/lpm-test-secret@example.invalid/r.git#v1",
                    "git+https://…",
                ),
                (
                    "git+lpm-test-user:lpm-test-secret@example.invalid:r.git#main",
                    "…",
                ),
                (
                    "git+lpm-test-user:pa#lpm-test-secret@example.invalid:r.git",
                    "…",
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
    fn a_credentialed_spec_without_a_scheme_is_shown_as_an_ellipsis() {
        assert_shown(
            spec_without_url_secrets,
            &[
                ("lpm-test-user:lpm-test-secret@example.invalid/x.tgz", "…"),
                (
                    "lpm-test-user:lpm-test/secret@example.invalid/x.tgz?token=lpm-test-token",
                    "…",
                ),
                (
                    "lpm-test-user:lpm-test-secret@example.invalid/x.tgz?next=https://cdn.example.invalid/y",
                    "…",
                ),
                (
                    "example.invalid/x.tgz?next=https://lpm-test-user:lpm-test-secret@cdn.example.invalid/y",
                    "…",
                ),
                (
                    "github:lpm-test-user:lpm-test-secret@example.invalid/x",
                    "…",
                ),
                (
                    "https:lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
                    "…",
                ),
                ("example.invalid/x.tgz?token=lpm-test-token", "…"),
                (
                    "npm:lpm-test-user:lpm-test-secret@example.invalid/x.tgz",
                    "npm:…",
                ),
            ],
        );
    }

    #[test]
    fn local_paths_aliases_and_ranges_are_shown_as_written() {
        for spec in [
            "file:./vendor/pkg?v=1#latest.tgz",
            "file:./vendor/releases://pkg@1.0.0.tgz",
            "link:./vendor/releases://user:pkg@1.0.0",
            "file:../@scope/pkg",
            "link:C:/Users/me/@scope/pkg",
            r"C:\Users\me\@scope\pkg",
            "C:/vendor/releases://pkg@1.0.0.tgz",
            "workspace:^",
            "npm:@scope/pkg@^1.2.0",
            "jsr:@std/path@^1.1.0",
            "jsr:@std/path name@^1.1.0",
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
                    "git+https://lpm-test-user:lpm-test-secret@example.invalid/r.git#0123abc",
                    "git+https://example.invalid/r.git#0123abc",
                ),
                (
                    "git+https://lpm-test-user:lpm-test-secret@example.invalid/r.git?token=lpm-test-token#0123abc",
                    "git+https://…",
                ),
                (
                    "tarball+https://lpm-test-user:lpm-test-secret@example.invalid/x?sig=a@lpm-test-token",
                    "tarball+https://…",
                ),
                ("tarball+file:@scope/pkg.tgz", "tarball+file:@scope/pkg.tgz"),
                (
                    "tarball+file:./vendor/releases://pkg@1.0.0.tgz",
                    "tarball+file:./vendor/releases://pkg@1.0.0.tgz",
                ),
                (
                    "file:./vendor/releases://pkg@1.0.0",
                    "file:./vendor/releases://pkg@1.0.0",
                ),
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
