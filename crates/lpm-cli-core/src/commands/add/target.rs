use super::shadcn::{
    ShadcnTarget, redact_url_for_storage, split_namespaced_dep, validate_item_segment,
    validate_namespace, validate_top_level_url,
};
use super::slots::ComponentsJson;
use lpm_common::{LpmError, PackageName};
use lpm_registry::RouteTable;
use lpm_source_config::{ConfigOp, InlineAnswer, InlineConfig};

/// Explicit source disambiguation mode for `lpm add --from <auto|npm|shadcn>` / `--shadcn`.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, clap::ValueEnum)]
pub enum AddSourceOrigin {
    #[default]
    Auto,
    Npm,
    Shadcn,
}

/// What `lpm add` resolved the user's input to.
///
/// The `Lpm` variant flows through the lpm.dev metadata API and
/// `PackageName`'s strict `owner.name` validation. The `Shadcn` variant
/// resolves against a shadcn registry (`https://...`, `components.json >
/// registries`, or explicit `shadcn:` / `--shadcn`). The `Npm` variant flows
/// through the npm metadata API (or `.npmrc`-declared registry per
/// `RouteTable`) and carries the original input string verbatim.
#[derive(Debug, Clone)]
pub(super) enum AddTarget {
    /// `@lpm.dev/owner.name` — the only form that means lpm.dev.
    Lpm(PackageName),
    /// Anything else npm accepts: bare names (`react`, `lodash.merge`),
    /// scoped names (`@juggle/resize-observer`, `@private/internal-pkg`).
    /// Stored verbatim so output renders the user's spec, not a
    /// reconstruction.
    Npm { spec: String },
    /// A shadcn registry item resolved via URL, `components.json`, or explicit
    /// `shadcn:` / `--shadcn`.
    Shadcn(ShadcnTarget),
}

impl AddTarget {
    /// Human-readable identity for `output::info` / `println!`.
    pub(super) fn display(&self) -> String {
        match self {
            Self::Lpm(pkg) => pkg.scoped(),
            Self::Npm { spec } => spec.clone(),
            Self::Shadcn(target) => target.display(),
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

/// Disambiguates a raw CLI `lpm add` argument according to the 5-step rule:
///
/// 1. `@lpm.dev/<owner>.<pkg>` → always LPM.dev Registry.
/// 2. `https://...` / `http://...` → shadcn `registry-item.json` URL (parsed
///    before `split_inline_configuration` so query strings are preserved for
///    fetching and stripped from logs/state).
/// 3. Explicit `shadcn:<spec>` prefix or `--shadcn` / `--from shadcn` flag →
///    official `@shadcn` or namespaced shadcn registry (with public directory
///    lookup allowed).
/// 4. `@<namespace>/<item>` declared in `components.json > registries` (unless
///    `--from npm` is set) → shadcn registry item, failing explicitly if the
///    same namespace is also mapped in `.npmrc`.
/// 5. Everything else → npm / `.npmrc` route table.
pub(super) fn resolve_command_line_target(
    argument: &str,
    source_origin: AddSourceOrigin,
    components_json: Option<&ComponentsJson>,
    components_json_error: Option<&str>,
    route_table: Option<&RouteTable>,
) -> Result<(AddTarget, Option<String>, InlineConfig), LpmError> {
    let trimmed = argument.trim();
    if trimmed.is_empty() {
        return Err(LpmError::InvalidPackageName(
            "package name cannot be empty".to_string(),
        ));
    }

    // Step 1: `@lpm.dev/*` always identifies an lpm.dev package.
    let before_query = trimmed.split_once('?').map_or(trimmed, |(head, _)| head);
    if before_query.to_ascii_lowercase().starts_with("@lpm.dev/") {
        if source_origin == AddSourceOrigin::Shadcn {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: format!(
                    "'{}' is an @lpm.dev package and cannot be combined with `--shadcn` or `--from shadcn`",
                    lpm_common::sanitize_terminal_inline(before_query)
                ),
            });
        }
        let (requested, inline_config) = split_inline_configuration(trimmed)?;
        let (target, version) = parse_add_target(requested)?;
        return Ok((target, version, inline_config));
    }

    // Step 2: HTTP(S) URLs are parsed before `split_inline_configuration`.
    if starts_with_http_scheme(trimmed) {
        if source_origin == AddSourceOrigin::Npm {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message:
                    "URL targets are shadcn registry items and cannot be combined with `--from npm`"
                        .to_string(),
            });
        }
        let parsed = validate_top_level_url(trimmed)?;
        let redacted_url = redact_url_for_storage(&parsed);
        return Ok((
            AddTarget::Shadcn(ShadcnTarget::Url {
                raw_url: parsed.to_string(),
                redacted_url,
            }),
            None,
            InlineConfig::new(),
        ));
    }

    // Step 3: Explicit `shadcn:` prefix or `--shadcn` / `--from shadcn`.
    if let Some(rest) = trimmed.strip_prefix("shadcn:") {
        if source_origin == AddSourceOrigin::Npm {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: "`shadcn:` targets cannot be combined with `--from npm`".to_string(),
            });
        }
        return parse_explicit_shadcn_spec(rest)
            .map(|t| (AddTarget::Shadcn(t), None, InlineConfig::new()));
    }
    if source_origin == AddSourceOrigin::Shadcn {
        return parse_explicit_shadcn_spec(trimmed)
            .map(|t| (AddTarget::Shadcn(t), None, InlineConfig::new()));
    }

    // Step 4: `@namespace/item` declared in `components.json > registries`.
    // Fail closed if `components.json` exists but could not be parsed, or if
    // the namespace is declared in `registries` (even with a malformed entry or
    // inline `?query`), so scoped shadcn targets never silently fall through to
    // public npm.
    if source_origin == AddSourceOrigin::Auto
        && let Some((namespace, item)) = split_namespaced_dep(before_query)
    {
        if components_json.is_none()
            && let Some(err) = components_json_error
        {
            return Err(LpmError::ProjectFile(format!(
                "cannot disambiguate scoped package '{}': {err}; fix components.json or pass `--from npm`",
                lpm_common::sanitize_terminal_inline(before_query)
            )));
        }
        if components_json.is_some_and(|cfg| cfg.registries_malformed) {
            return Err(LpmError::ProjectFile(format!(
                "cannot disambiguate scoped package '{}': components.json \"registries\" must be a JSON object; fix components.json or pass `--from npm`",
                lpm_common::sanitize_terminal_inline(before_query)
            )));
        }
        if components_json.is_some_and(|cfg| {
            cfg.registries.contains_key(namespace) || cfg.raw_registry_keys.contains(namespace)
        }) {
            if trimmed.contains('?') {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidValue,
                    message: format!(
                        "shadcn registry target '{}' does not accept inline `?key=value` configuration; pass `--from npm` if you intended an npm package",
                        lpm_common::sanitize_terminal_inline(before_query)
                    ),
                });
            }
            if route_table.is_some_and(|rt| rt.has_scoped_registry(namespace)) {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidValue,
                    message: format!(
                        "namespace '{}' is configured in both components.json (shadcn registry) and .npmrc (npm registry); pass `--from shadcn` or `--from npm` to disambiguate",
                        lpm_common::sanitize_terminal_inline(namespace)
                    ),
                });
            }
            validate_namespace(namespace)?;
            validate_item_segment(item, "item name")?;
            return Ok((
                AddTarget::Shadcn(ShadcnTarget::Namespaced {
                    namespace: namespace.to_string(),
                    item: item.to_string(),
                    allow_public_index: false,
                }),
                None,
                InlineConfig::new(),
            ));
        }
    }

    // Step 5: Everything else falls through to npm / `.npmrc`.
    let (requested, inline_config) = split_inline_configuration(trimmed)?;
    let (target, version) = parse_add_target(requested)?;
    Ok((target, version, inline_config))
}

fn starts_with_http_scheme(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

fn parse_explicit_shadcn_spec(raw: &str) -> Result<ShadcnTarget, LpmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: "expected a shadcn item name, `@namespace/item`, or URL after `shadcn:`"
                .to_string(),
        });
    }
    if starts_with_http_scheme(trimmed) {
        let parsed = validate_top_level_url(trimmed)?;
        let redacted_url = redact_url_for_storage(&parsed);
        return Ok(ShadcnTarget::Url {
            raw_url: parsed.to_string(),
            redacted_url,
        });
    }
    if let Some((namespace, item)) = split_namespaced_dep(trimmed) {
        validate_namespace(namespace)?;
        validate_item_segment(item, "item name")?;
        return Ok(ShadcnTarget::Namespaced {
            namespace: namespace.to_string(),
            item: item.to_string(),
            allow_public_index: true,
        });
    }
    if trimmed.starts_with('@') {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "invalid namespaced shadcn target '{}'; expected `@namespace/item`",
                lpm_common::sanitize_terminal_inline(trimmed)
            ),
        });
    }
    validate_item_segment(trimmed, "item name")?;
    Ok(ShadcnTarget::Official {
        item: trimmed.to_string(),
    })
}

/// Splits the `lpm add` argument at its first `?` into the package request
/// and the `key=value`, `key+=value`, or `key-=value` configuration entries
/// after it. An entry the error rejects is left out of it, as text pasted
/// after `?` can be a credential.
pub(super) fn split_inline_configuration(argument: &str) -> Result<(&str, InlineConfig), LpmError> {
    let Some((requested, query)) = argument.split_once('?') else {
        return Ok((argument, InlineConfig::new()));
    };
    let mut inline_config = InlineConfig::new();
    for param in query.split('&') {
        let Some((raw_key, value)) = param.split_once('=') else {
            return Err(invalid_inline_configuration(
                "invalid inline configuration; expected key=value entries joined by '&', as in \
                 pkg?theme=dark&size=sm"
                    .to_string(),
            ));
        };
        // Recognize trailing `+` or `-` on the raw key before URL decoding so
        // `+` is not decoded as a space.
        let (op, raw_key_name) = if let Some(stripped) = raw_key.strip_suffix('+') {
            (ConfigOp::Add, stripped)
        } else if let Some(stripped) = raw_key.strip_suffix('-') {
            (ConfigOp::Remove, stripped)
        } else {
            (ConfigOp::Set, raw_key)
        };
        let key = decode_config_component(raw_key_name)?;
        let value = decode_config_component(value)?;
        if key.is_empty() {
            return Err(invalid_inline_configuration(
                "inline configuration keys cannot be empty".to_string(),
            ));
        }
        if let Some(existing) = inline_config.insert(key.clone(), InlineAnswer { op, value }) {
            if existing.op != op {
                return Err(invalid_inline_configuration(
                    "inline configuration cannot mix '=', '+=' and '-=' operators for the same key"
                        .to_string(),
                ));
            }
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

fn is_valid_npm_add_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && !seg.starts_with('_')
        && !seg.contains("..")
        && seg.bytes().all(|b| {
            !b.is_ascii_control()
                && !b.is_ascii_whitespace()
                && !matches!(b, b'/' | b'\\' | b':' | b'@')
        })
}

fn validate_npm_add_target_name(name: &str) -> Result<(), LpmError> {
    let sanitized = lpm_common::sanitize_terminal_inline(name);
    if name.starts_with("./")
        || name.starts_with("../")
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.starts_with("file:")
        || name.starts_with("link:")
        || name == "."
        || name == ".."
    {
        return Err(LpmError::InvalidPackageName(format!(
            "local path '{sanitized}' is not a valid `lpm add` target; pass a package name (e.g. `lodash` or `@lpm.dev/owner.pkg`) or a shadcn registry item"
        )));
    }
    let valid = if let Some(rest) = name.strip_prefix('@') {
        rest.split_once('/').is_some_and(|(scope, pkg)| {
            is_valid_npm_add_segment(scope) && is_valid_npm_add_segment(pkg)
        })
    } else {
        is_valid_npm_add_segment(name)
    };
    if !valid {
        return Err(LpmError::InvalidPackageName(format!(
            "'{sanitized}' is not a valid `lpm add` package target; pass a package name (e.g. `lodash` or `@lpm.dev/owner.pkg`) or a shadcn registry item"
        )));
    }
    Ok(())
}

/// The target `name` identifies: only `@lpm.dev/` names route through
/// `PackageName`; everything else stays verbatim and flows through npm or
/// `.npmrc` after validating it is a package name rather than a local path or
/// malformed specifier.
pub(super) fn add_target_for_name(name: String) -> Result<AddTarget, LpmError> {
    if name.starts_with("@lpm.dev/") {
        Ok(AddTarget::Lpm(PackageName::parse(&name)?))
    } else {
        validate_npm_add_target_name(&name)?;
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
    type ResolvedAddInput = (AddTarget, Option<String>, InlineConfig);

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
        assert_eq!(config["theme"].value, "a&b'$(value)");
        assert_eq!(config["name"].value, "café space");
        assert_eq!(config["literal"].value, "%26");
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
    fn split_inline_configuration_parses_add_and_remove_operators_before_url_decoding() {
        let (req, add_cfg) =
            split_inline_configuration("@lpm.dev/acme.kit?components+=data-table,dialog").unwrap();
        assert_eq!(req, "@lpm.dev/acme.kit");
        assert_eq!(
            add_cfg.get("components"),
            Some(&InlineAnswer {
                op: ConfigOp::Add,
                value: "data-table,dialog".to_string(),
            })
        );

        let (_, rm_cfg) =
            split_inline_configuration("@lpm.dev/acme.kit?components-=chart").unwrap();
        assert_eq!(
            rm_cfg.get("components"),
            Some(&InlineAnswer {
                op: ConfigOp::Remove,
                value: "chart".to_string(),
            })
        );

        // Hyphenated key name with `=` stays `Set`, while trailing `-=` is `Remove`.
        let (_, hyphen_set) =
            split_inline_configuration("@lpm.dev/acme.kit?ui-parts=button").unwrap();
        assert_eq!(
            hyphen_set.get("ui-parts"),
            Some(&InlineAnswer {
                op: ConfigOp::Set,
                value: "button".to_string(),
            })
        );
        let (_, hyphen_rm) =
            split_inline_configuration("@lpm.dev/acme.kit?ui-parts-=button").unwrap();
        assert_eq!(
            hyphen_rm.get("ui-parts"),
            Some(&InlineAnswer {
                op: ConfigOp::Remove,
                value: "button".to_string(),
            })
        );
    }

    #[test]
    fn split_inline_configuration_rejects_mixed_operators_and_empty_operator_keys() {
        let mixed_err = split_inline_configuration(
            "@lpm.dev/acme.kit?ghp_secretKey=button&ghp_secretKey+=dialog",
        )
        .unwrap_err()
        .to_string();
        assert!(mixed_err.contains("cannot mix"), "{mixed_err}");
        assert!(!mixed_err.contains("ghp_secretKey"), "{mixed_err}");

        let mixed_add_rm =
            split_inline_configuration("@lpm.dev/acme.kit?components+=button&components-=dialog")
                .unwrap_err()
                .to_string();
        assert!(mixed_add_rm.contains("cannot mix"), "{mixed_add_rm}");

        for empty_key in ["pkg?+=button", "pkg?-=button"] {
            assert!(
                split_inline_configuration(empty_key).is_err(),
                "accepted {empty_key}"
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
            other => panic!("expected Lpm variant, got {other:?}"),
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
            other => panic!("expected Lpm variant, got {other:?}"),
        }
        assert_eq!(version.as_deref(), Some("2.1.0"));
        assert_eq!(
            config.get("component").map(|a| a.value.as_str()),
            Some("dialog")
        );
        assert_eq!(
            config.get("styling").map(|a| a.value.as_str()),
            Some("panda")
        );
    }

    #[test]
    fn resolve_add_target_npm_bare() {
        let (target, version, _config) = resolve_add_target("react").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "react"),
            other => panic!("expected Npm, got {other:?}"),
        }
        assert!(version.is_none());
    }

    #[test]
    fn resolve_add_target_npm_scoped() {
        let (target, _, _) = resolve_add_target("@juggle/resize-observer").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "@juggle/resize-observer"),
            other => panic!("expected Npm, got {other:?}"),
        }
    }

    #[test]
    fn resolve_add_target_npm_with_version() {
        let (target, version, _) = resolve_add_target("react@18.3.1").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "react"),
            other => panic!("expected Npm, got {other:?}"),
        }
        assert_eq!(version.as_deref(), Some("18.3.1"));
    }

    #[test]
    fn resolve_add_target_npm_with_dist_tag() {
        let (target, version, _) = resolve_add_target("react@beta").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "react"),
            other => panic!("expected Npm, got {other:?}"),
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
                other => {
                    panic!("'{spec}' must resolve to Npm, not {other:?} — auto-prepend regression")
                }
            }
        }
    }

    #[test]
    fn resolve_add_target_npm_with_inline_config() {
        let (target, _, config) = resolve_add_target("react?theme=dark&variant=primary").unwrap();
        match target {
            AddTarget::Npm { spec } => assert_eq!(spec, "react"),
            other => panic!("expected Npm, got {other:?}"),
        }
        assert_eq!(config.get("theme").map(|a| a.value.as_str()), Some("dark"));
        assert_eq!(
            config.get("variant").map(|a| a.value.as_str()),
            Some("primary")
        );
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

    #[test]
    fn disambiguates_urls_before_inline_config_and_redacts_query() {
        let (target, version, config) = resolve_command_line_target(
            "https://ui.acme.com/r/button.json?token=secret&v=2",
            AddSourceOrigin::Auto,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(version.is_none());
        assert!(config.is_empty());
        match target {
            AddTarget::Shadcn(ShadcnTarget::Url {
                raw_url,
                redacted_url,
            }) => {
                assert_eq!(
                    raw_url,
                    "https://ui.acme.com/r/button.json?token=secret&v=2"
                );
                assert_eq!(redacted_url, "https://ui.acme.com/r/button.json");
            }
            other => panic!("expected Shadcn Url, got {other:?}"),
        }
    }

    #[test]
    fn disambiguates_components_json_and_errors_on_npmrc_collision() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join(".npmrc"),
            "@acme:registry=https://npm.acme.example/\n",
        )
        .unwrap();
        let route_table = RouteTable::from_env_and_filesystem(dir.path()).unwrap();
        let components: ComponentsJson = serde_json::from_value(serde_json::json!({
            "registries": {
                "@acme": "https://ui.acme.example/r/{name}.json",
                "@magicui": "https://magicui.design/r/{name}"
            }
        }))
        .unwrap();

        // Non-colliding namespace resolves to shadcn from components.json.
        let (target, _, _) = resolve_command_line_target(
            "@magicui/marquee",
            AddSourceOrigin::Auto,
            Some(&components),
            None,
            Some(&route_table),
        )
        .unwrap();
        assert!(matches!(
            target,
            AddTarget::Shadcn(ShadcnTarget::Namespaced {
                ref namespace,
                ref item,
                allow_public_index: false
            }) if namespace == "@magicui" && item == "marquee"
        ));

        // Colliding namespace fails explicitly under Auto.
        let err = resolve_command_line_target(
            "@acme/button",
            AddSourceOrigin::Auto,
            Some(&components),
            None,
            Some(&route_table),
        )
        .unwrap_err();
        assert!(err.to_string().contains("--from shadcn"), "{err}");
        assert!(err.to_string().contains("--from npm"), "{err}");

        // Explicit --from npm and --from shadcn break the tie cleanly.
        let (npm_target, _, _) = resolve_command_line_target(
            "@acme/button",
            AddSourceOrigin::Npm,
            Some(&components),
            None,
            Some(&route_table),
        )
        .unwrap();
        assert!(matches!(npm_target, AddTarget::Npm { ref spec } if spec == "@acme/button"));

        let (shadcn_target, _, _) = resolve_command_line_target(
            "@acme/button",
            AddSourceOrigin::Shadcn,
            Some(&components),
            None,
            Some(&route_table),
        )
        .unwrap();
        assert!(matches!(
            shadcn_target,
            AddTarget::Shadcn(ShadcnTarget::Namespaced {
                ref namespace,
                ref item,
                ..
            }) if namespace == "@acme" && item == "button"
        ));
    }

    #[test]
    fn undeclared_scoped_package_stays_npm_without_explicit_shadcn_flag() {
        let components: ComponentsJson = serde_json::from_value(serde_json::json!({
            "registries": {}
        }))
        .unwrap();
        let (target, _, _) = resolve_command_line_target(
            "@private-corp/internal-ui",
            AddSourceOrigin::Auto,
            Some(&components),
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            target,
            AddTarget::Npm { ref spec } if spec == "@private-corp/internal-ui"
        ));

        let (explicit, _, _) = resolve_command_line_target(
            "shadcn:@magicui/marquee",
            AddSourceOrigin::Auto,
            Some(&components),
            None,
            None,
        )
        .unwrap();
        assert!(matches!(
            explicit,
            AddTarget::Shadcn(ShadcnTarget::Namespaced {
                ref namespace,
                ref item,
                allow_public_index: true
            }) if namespace == "@magicui" && item == "marquee"
        ));
    }
}
