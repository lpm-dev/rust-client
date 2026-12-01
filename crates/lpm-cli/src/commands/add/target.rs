use lpm_common::{LpmError, PackageName};
use std::collections::HashMap;

/// What `lpm add` resolved the user's input to.
///
/// The `Lpm` variant flows through the lpm.dev metadata API and
/// `PackageName`'s strict `owner.name` validation. The `Npm` variant
/// flows through the npm metadata API (or `.npmrc`-declared registry per
/// `RouteTable`) and carries the original input string verbatim: bare
/// names, scoped names, and anything else npm accepts.
///
/// Encoding identity as an enum (rather than `Option<PackageName>` or a
/// runtime `is_lpm` check) means anywhere we hand `&PackageName` off to
/// a lpm.dev-only API (skills extraction, rich-config flow), the type
/// system proves we have one — and anywhere we render output for a non-
/// LPM target, the lpm.dev-prefixed `PackageName::scoped()` is statically
/// out of reach.
#[derive(Debug, Clone)]
pub(super) enum AddTarget {
    /// `@lpm.dev/owner.name` — the only form that means lpm.dev.
    Lpm(PackageName),
    /// Anything else npm accepts: bare names (`react`, `lodash.merge`),
    /// scoped names (`@juggle/resize-observer`, `@private/internal-pkg`).
    /// Stored verbatim so output renders the user's spec, not a
    /// reconstruction.
    Npm { spec: String },
}

impl AddTarget {
    /// Human-readable identity for `output::info` / `println!`.
    pub(super) fn display(&self) -> String {
        match self {
            Self::Lpm(pkg) => pkg.scoped(),
            Self::Npm { spec } => spec.clone(),
        }
    }

    /// Identity for the `package.name` field in `--json` output.
    /// Same shape as `display()` today; kept as a separate method so
    /// JSON consumers can be evolved independently of human output.
    pub(super) fn json_name(&self) -> String {
        self.display()
    }

    /// Identity passed to routing helpers (`route_for_package`,
    /// `download_tarball_routed`). For `Lpm`, the scoped form is what
    /// `RouteTable` matches on (`@lpm.dev/*` → forces `LpmWorker`); for
    /// `Npm`, the original spec is what npm/`.npmrc` route on.
    pub(super) fn route_name(&self) -> String {
        self.display()
    }
}

/// Splits the `lpm add` argument at its first `?` into the package request
/// and the `key=value` configuration after it. An entry the error rejects is
/// left out of it, as text pasted after `?` can be a credential.
pub(super) fn split_inline_configuration(
    argument: &str,
) -> Result<(&str, HashMap<String, String>), LpmError> {
    let Some((requested, query)) = argument.split_once('?') else {
        return Ok((argument, HashMap::new()));
    };
    let mut inline_config = HashMap::new();
    for param in query.split('&') {
        let Some((key, value)) = param.split_once('=') else {
            return Err(invalid_inline_configuration(
                "invalid inline configuration; expected key=value entries joined by '&', as in \
                 pkg?theme=dark&size=sm"
                    .to_string(),
            ));
        };
        let key = decode_config_component(key)?;
        let value = decode_config_component(value)?;
        if key.is_empty() {
            return Err(invalid_inline_configuration(
                "inline configuration keys cannot be empty".to_string(),
            ));
        }
        if inline_config.insert(key.clone(), value).is_some() {
            return Err(invalid_inline_configuration(format!(
                "inline configuration '{key}' was provided more than once"
            )));
        }
    }
    Ok((requested, inline_config))
}

/// The package an `lpm add` request names, and the version selector after
/// its trailing `@`, if any.
///
/// Bare, dotted, and non-`@lpm.dev/` inputs flow to `AddTarget::Npm`
/// verbatim. Dotted-name auto-prepending would silently rewrite real npm
/// packages like `lodash.merge`, `lodash.debounce`, and
/// `lodash.throttle` into the `@lpm.dev/` namespace where they do not
/// exist. Only `@lpm.dev/owner.name` identifies an lpm.dev-hosted
/// package, so the resolver does no rewriting outside that scope.
pub(super) fn parse_add_target(requested: &str) -> Result<(AddTarget, Option<String>), LpmError> {
    // Split on `@` for version, handling scoped packages whose first
    // char is also `@`.
    let (name, version) = if let Some(stripped) = requested.strip_prefix('@') {
        // `@scope/name@version` — find the `@` that follows the scope.
        if let Some(at_pos) = stripped.find('@') {
            let at_pos = at_pos + 1; // +1 to account for the stripped '@'
            (
                requested[..at_pos].to_string(),
                Some(requested[at_pos + 1..].to_string()),
            )
        } else {
            (requested.to_string(), None)
        }
    } else if let Some(at_pos) = requested.find('@') {
        (
            requested[..at_pos].to_string(),
            Some(requested[at_pos + 1..].to_string()),
        )
    } else {
        (requested.to_string(), None)
    };

    if name.is_empty() {
        return Err(LpmError::InvalidPackageName(format!(
            "could not parse package name from '{requested}'"
        )));
    }

    Ok((add_target_for_name(name)?, version))
}

/// The target `name` identifies: only `@lpm.dev/` names route through
/// `PackageName`; everything else stays verbatim and flows through npm or
/// `.npmrc`.
pub(super) fn add_target_for_name(name: String) -> Result<AddTarget, LpmError> {
    if name.starts_with("@lpm.dev/") {
        Ok(AddTarget::Lpm(PackageName::parse(&name)?))
    } else {
        Ok(AddTarget::Npm { spec: name })
    }
}

fn decode_config_component(value: &str) -> Result<String, LpmError> {
    let bytes = value.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'%'
            && !bytes
                .get(index + 1..index + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        {
            return Err(invalid_inline_configuration(
                "inline configuration contains invalid percent encoding".into(),
            ));
        }
    }
    let form_value = value.replace('+', " ");
    urlencoding::decode(&form_value)
        .map(|decoded| decoded.into_owned())
        .map_err(|_| {
            invalid_inline_configuration("inline configuration must contain valid UTF-8".into())
        })
}

/// The `?key=value` part of the `lpm add` argument can't be read.
fn invalid_inline_configuration(message: String) -> LpmError {
    LpmError::Usage {
        kind: lpm_common::UsageKind::InvalidValue,
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parsed target, version selector and inline configuration.
    type ResolvedAddInput = (AddTarget, Option<String>, HashMap<String, String>);

    fn resolve_add_target(argument: &str) -> Result<ResolvedAddInput, LpmError> {
        let (requested, config) = split_inline_configuration(argument)?;
        let (target, version) = parse_add_target(requested)?;
        Ok((target, version, config))
    }

    #[test]
    fn inline_configuration_errors_leave_the_rejected_text_out() {
        for argument in ["pkg?ghp_secretValue", "pkg?theme=dark&ghp_secretValue"] {
            let error = resolve_add_target(argument).unwrap_err();
            assert!(!error.to_string().contains("ghp_secretValue"), "{error}");
            assert!(error.to_string().contains("expected key=value"), "{error}");
        }
        let error = resolve_add_target("?token=ghp_secretValue").unwrap_err();
        assert!(
            matches!(error, LpmError::InvalidPackageName(_)),
            "{error:?}"
        );
        assert!(!error.to_string().contains("ghp_secretValue"), "{error}");
    }

    #[test]
    fn inline_configuration_decodes_reserved_characters_and_unicode() {
        let (_, _, config) = resolve_add_target(
            "@lpm.dev/owner.source?theme=a%26b%27%24%28value%29&name=caf%C3%A9+space&literal=%2526",
        )
        .unwrap();
        assert_eq!(config["theme"], "a&b'$(value)");
        assert_eq!(config["name"], "café space");
        assert_eq!(config["literal"], "%26");
    }

    #[test]
    fn inline_configuration_rejects_malformed_encoding_and_duplicate_decoded_keys() {
        for query in ["x=%", "x=%2", "x=%GG", "x=%FF", "x=one&%78=two"] {
            assert!(
                resolve_add_target(&format!("pkg?{query}")).is_err(),
                "accepted {query}"
            );
        }
    }

    #[test]
    fn resolve_add_target_lpm_full_scoped() {
        let (target, version, _config) =
            resolve_add_target("@lpm.dev/tolga.sample-source-code1").unwrap();
        match target {
            AddTarget::Lpm(pkg) => {
                assert_eq!(pkg.scoped(), "@lpm.dev/tolga.sample-source-code1");
            }
            AddTarget::Npm { spec } => panic!("expected Lpm variant, got Npm({spec})"),
        }
        assert!(version.is_none());
    }

    #[test]
    fn resolve_add_target_lpm_with_version_and_inline_config() {
        let (target, version, config) =
            resolve_add_target("@lpm.dev/acme.design@2.1.0?component=dialog&styling=panda")
                .unwrap();
        match &target {
            AddTarget::Lpm(pkg) => assert_eq!(pkg.scoped(), "@lpm.dev/acme.design"),
            AddTarget::Npm { .. } => panic!("expected Lpm variant"),
        }
        assert_eq!(version.as_deref(), Some("2.1.0"));
        assert_eq!(config.get("component").map(String::as_str), Some("dialog"));
        assert_eq!(config.get("styling").map(String::as_str), Some("panda"));
    }

    #[test]
    fn resolve_add_target_npm_bare() {
        let (target, version, _config) = resolve_add_target("react").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "react"),
            AddTarget::Lpm(pkg) => panic!("expected Npm, got Lpm({})", pkg.scoped()),
        }
        assert!(version.is_none());
    }

    #[test]
    fn resolve_add_target_npm_scoped() {
        let (target, _, _) = resolve_add_target("@juggle/resize-observer").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "@juggle/resize-observer"),
            AddTarget::Lpm(pkg) => panic!("expected Npm, got Lpm({})", pkg.scoped()),
        }
    }

    #[test]
    fn resolve_add_target_npm_with_version() {
        let (target, version, _) = resolve_add_target("react@18.3.1").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "react"),
            AddTarget::Lpm(_) => panic!("expected Npm"),
        }
        assert_eq!(version.as_deref(), Some("18.3.1"));
    }

    #[test]
    fn resolve_add_target_npm_with_dist_tag() {
        let (target, version, _) = resolve_add_target("react@beta").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "react"),
            AddTarget::Lpm(_) => panic!("expected Npm"),
        }
        assert_eq!(version.as_deref(), Some("beta"));
    }

    #[test]
    fn resolve_add_target_dotted_npm_name_is_npm_not_lpm_shorthand() {
        for spec in [
            "lodash.merge",
            "lodash.debounce",
            "lodash.throttle",
            "tolga.foo",
        ] {
            let (target, _, _) = resolve_add_target(spec).unwrap();
            match target {
                AddTarget::Npm { spec: s } => assert_eq!(s, spec),
                AddTarget::Lpm(pkg) => panic!(
                    "'{spec}' must resolve to Npm, not Lpm({}) — auto-prepend regression",
                    pkg.scoped()
                ),
            }
        }
    }

    #[test]
    fn resolve_add_target_npm_with_inline_config() {
        let (target, _, config) = resolve_add_target("react?theme=dark&variant=primary").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "react"),
            AddTarget::Lpm(_) => panic!("expected Npm"),
        }
        assert_eq!(config.get("theme").map(String::as_str), Some("dark"));
        assert_eq!(config.get("variant").map(String::as_str), Some("primary"));
    }

    #[test]
    fn resolve_add_target_rejects_malformed_inline_config() {
        for spec in ["react?missing-value", "react?=value", "react?key=value&"] {
            assert!(
                resolve_add_target(spec).is_err(),
                "malformed query must fail: {spec}"
            );
        }
    }

    #[test]
    fn resolve_add_target_empty_input_errors() {
        let err = resolve_add_target("").unwrap_err();
        match err {
            LpmError::InvalidPackageName(_) => {}
            other => panic!("expected InvalidPackageName, got {other:?}"),
        }
    }

    #[test]
    fn add_target_display_renders_lpm_scoped() {
        let (target, _, _) = resolve_add_target("@lpm.dev/owner.pkg").unwrap();
        assert_eq!(target.display(), "@lpm.dev/owner.pkg");
    }

    #[test]
    fn add_target_display_renders_npm_verbatim() {
        let (target, _, _) = resolve_add_target("@juggle/resize-observer").unwrap();
        assert_eq!(target.display(), "@juggle/resize-observer");

        let (target, _, _) = resolve_add_target("lodash.merge").unwrap();
        assert_eq!(target.display(), "lodash.merge");
    }
}
