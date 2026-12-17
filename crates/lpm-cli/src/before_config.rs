use lpm_common::{LpmError, UsageKind};

pub(crate) const BEFORE_ENV: &str = "LPM_BEFORE";

/// Resolve the effective `--before` publish-time cutoff (UTC Unix nanoseconds).
///
/// Precedence:
/// 1. CLI `--before <ISO-8601>`
/// 2. `LPM_BEFORE` environment variable (empty/whitespace-only is treated as unset)
/// 3. `None`
///
/// Malformed values fail closed rather than silently disabling the cutoff.
pub(crate) fn resolve_before_cutoff_nanos(
    cli_before: Option<&str>,
) -> Result<Option<i128>, LpmError> {
    if let Some(raw) = cli_before {
        let cutoff =
            lpm_resolver::parse_before_cutoff_nanos(raw).map_err(|msg| LpmError::Usage {
                kind: UsageKind::InvalidValue,
                message: format!("invalid `--before` value `{raw}`: {msg}"),
            })?;
        return Ok(Some(cutoff));
    }
    read_before_env()
}

/// Resolve the effective `--before` cutoff when a caller already parsed any CLI
/// flag into `explicit` and wants `LPM_BEFORE` as fallback otherwise.
pub(crate) fn resolve_effective_before_cutoff_nanos(
    explicit: Option<i128>,
) -> Result<Option<i128>, LpmError> {
    if explicit.is_some() {
        return Ok(explicit);
    }
    read_before_env()
}

pub(crate) fn read_before_env() -> Result<Option<i128>, LpmError> {
    let raw = match std::env::var(BEFORE_ENV) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(LpmError::Config(format!(
                "invalid `{BEFORE_ENV}`: must be valid UTF-8 (ISO-8601 date or RFC 3339 timestamp)"
            )));
        }
    };
    parse_before_env_value(&raw)
}

fn parse_before_env_value(raw: &str) -> Result<Option<i128>, LpmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let cutoff = lpm_resolver::parse_before_cutoff_nanos(trimmed).map_err(|msg| {
        LpmError::Config(format!("invalid `{BEFORE_ENV}` value `{trimmed}`: {msg}"))
    })?;
    Ok(Some(cutoff))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_before_parses_dates_and_rfc3339_and_rejects_naive_timestamps() {
        let midnight = 1_767_225_600_i128 * 1_000_000_000;
        assert_eq!(
            resolve_before_cutoff_nanos(Some("2026-01-01")).unwrap(),
            Some(midnight)
        );
        assert_eq!(
            resolve_before_cutoff_nanos(Some("2026-01-01T02:00:00+02:00")).unwrap(),
            Some(midnight)
        );
        assert_eq!(
            resolve_before_cutoff_nanos(Some("2026-01-01T00:00:00.125Z")).unwrap(),
            Some(midnight + 125_000_000)
        );

        let err = resolve_before_cutoff_nanos(Some("2026-01-01T12:00:00")).unwrap_err();
        assert!(matches!(
            err,
            LpmError::Usage {
                kind: UsageKind::InvalidValue,
                ..
            }
        ));
    }

    #[test]
    fn env_before_treats_blank_as_unset_and_fails_closed_on_invalid_input() {
        let midnight = 1_767_225_600_i128 * 1_000_000_000;
        assert_eq!(parse_before_env_value("").unwrap(), None);
        assert_eq!(parse_before_env_value("   ").unwrap(), None);
        assert_eq!(
            parse_before_env_value(" 2026-01-01 ").unwrap(),
            Some(midnight)
        );
        let err = parse_before_env_value("not-a-date").unwrap_err();
        assert!(matches!(err, LpmError::Config(_)), "{err:?}");
        assert!(err.to_string().contains(BEFORE_ENV), "{err}");
    }
}
