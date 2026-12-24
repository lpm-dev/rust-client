use std::num::NonZeroUsize;

use lpm_semver::VersionBump;

use crate::workspace_concurrency_config;

/// clap's error for a value `arg` refuses, giving `reason` without the
/// value itself, which clap's own value errors repeat on the first line:
/// a value holding a credential would reach the terminal, the JSON `value`
/// field and CI logs, and one spanning lines would cut the reason off.
/// `shown_value`, when given, is shown on its own row and as `value`; leave
/// it out for a value that may hold a credential.
pub(crate) fn value_validation_error(
    cmd: &clap::Command,
    arg: Option<&clap::Arg>,
    reason: &str,
    shown_value: Option<String>,
) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    let argument = arg.map_or_else(|| "the value".to_owned(), ToString::to_string);
    let mut error = clap::Error::raw(
        ErrorKind::ValueValidation,
        format!("invalid value for '{argument}': {reason}"),
    )
    .with_cmd(cmd);
    error.insert(ContextKind::InvalidArg, ContextValue::String(argument));
    if let Some(value) = shown_value {
        error.insert(ContextKind::InvalidValue, ContextValue::String(value));
    }
    error
}

pub(super) fn parse_version_bump(raw: &str) -> Result<VersionBump, String> {
    raw.parse::<VersionBump>()
        .map_err(|error| error.to_string())
}

/// clap `value_parser` for `--advisor`. Rejects unknown slugs at parse
/// time so a typo never produces a portable-only install while the
/// user thinks they configured an uplift.
///
/// Accepts `none` plus every slug `Provider::from_slug` knows.
/// `Provider::from_slug` is the source of truth for the live set; the
/// error message hard-codes the v1 slugs for legibility but a future
/// provider addition is a one-line touch (add the slug here).
pub(super) fn parse_advisor_slug(s: &str) -> Result<String, String> {
    if s == "none" || lpm_triage_advisor::Provider::from_slug(s).is_some() {
        Ok(s.to_string())
    } else {
        Err(format!(
            "invalid --advisor '{s}'; must be one of: none, claude-cli, codex, ollama"
        ))
    }
}

pub(super) fn parse_workspace_concurrency(s: &str) -> Result<NonZeroUsize, String> {
    workspace_concurrency_config::parse_workspace_concurrency(s)
}

/// clap `value_parser` for an exact release version. Only the canonical
/// form is accepted (`0.84.0`, not `v0.84.0`) because the version is
/// interpolated verbatim into signed Git refs such as `refs/tags/v0.84.0`.
pub(super) fn parse_canonical_release_version(raw: &str) -> Result<String, String> {
    let parsed = lpm_semver::Version::parse(raw).map_err(|error| error.to_string())?;
    let canonical = parsed.to_string();
    if canonical != raw {
        return Err(format!("expected the canonical version `{canonical}`"));
    }
    Ok(canonical)
}

/// clap `value_parser` for `lpm stage publish --tag`: a dist-tag npm takes.
pub(super) fn parse_npm_dist_tag(raw: &str) -> Result<String, String> {
    match crate::commands::publish_npm::npm_dist_tag_problem(raw) {
        Some(problem) => Err(problem.to_owned()),
        None => Ok(raw.to_owned()),
    }
}

/// clap `value_parser` for a staged package's id.
pub(super) fn parse_stage_id(raw: &str) -> Result<crate::commands::npm_stage::StageId, String> {
    crate::commands::npm_stage::StageId::parse(raw)
}

/// clap `value_parser` for the `lpm stage list` package filter.
pub(super) fn parse_stage_list_filter(raw: &str) -> Result<String, String> {
    crate::commands::npm_stage::parse_stage_list_filter(raw)
}

/// clap `value_parser` for a workspace filter expression (`--filter`,
/// `--filter-prod`, `lpm filter <expr>`).
pub(super) fn parse_workspace_filter(raw: &str) -> Result<String, String> {
    crate::workspace_select::parse_filter_expr(raw)?;
    Ok(raw.to_owned())
}

/// clap `value_parser` for `--policy`: a known lifecycle-script policy.
pub(super) fn parse_script_policy(raw: &str) -> Result<String, String> {
    crate::script_policy_config::ScriptPolicy::parse(raw)
        .map(|_| raw.to_owned())
        .map_err(|error| error.to_string())
}

/// clap `value_parser` for one `--alias` value on `lpm install -g`. Checks
/// its own mappings; whether they agree with the other `--alias` and
/// `--replace-bin` values is checked once all are parsed.
pub(super) fn parse_global_alias(raw: &str) -> Result<String, String> {
    let value = [raw.to_owned()];
    crate::commands::install_global::CollisionResolution::parse_from_flags(&[], &value)?;
    let [value] = value;
    Ok(value)
}

/// clap `value_parser` for `lpm create <initializer>`: the package the
/// initializer names, such as `create-vite` for `vite`.
pub(super) fn parse_initializer(raw: &str) -> Result<String, String> {
    crate::commands::run::initializer_package(raw)
}

/// clap `value_parser` for the `lpm exec` binary: a project-local binary
/// name, never a file path.
pub(super) fn parse_local_bin_name(raw: &str) -> Result<String, String> {
    lpm_runner::script::validate_local_bin_name(raw)?;
    Ok(raw.to_owned())
}

pub(super) fn parse_rfc3339_utc(raw: &str) -> Result<lpm_common::Timestamp, String> {
    lpm_common::Timestamp::parse_rfc3339(raw)
        .map_err(|error| format!("expected an RFC 3339 timestamp: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_release_version_accepts_stable_and_nightly_versions() {
        for version in ["0.84.0", "0.75.0-nightly.20260817.1.1e98fb8"] {
            assert_eq!(
                parse_canonical_release_version(version).as_deref(),
                Ok(version)
            );
        }
    }

    #[test]
    fn canonical_release_version_rejects_tag_prefix() {
        assert!(parse_canonical_release_version("v0.84.0").is_err());
    }

    #[test]
    fn canonical_release_version_names_the_canonical_form_for_leading_zeros_and_whitespace() {
        for raw in ["00.84.0", " 0.84.0"] {
            assert_eq!(
                parse_canonical_release_version(raw),
                Err("expected the canonical version `0.84.0`".to_owned()),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn canonical_release_version_rejects_incomplete_versions() {
        assert!(parse_canonical_release_version("0.84").is_err());
    }

    #[test]
    fn rfc3339_utc_normalizes_offsets_to_utc() {
        let parsed = parse_rfc3339_utc("2026-11-02T07:06:07+03:00").unwrap();
        assert_eq!(parsed.to_rfc3339(), "2026-11-02T04:06:07+00:00");
    }

    #[test]
    fn rfc3339_utc_rejects_dates_without_a_time() {
        let error = parse_rfc3339_utc("2026-11-02").unwrap_err();
        assert!(
            error.starts_with("expected an RFC 3339 timestamp"),
            "{error}"
        );
    }
}
