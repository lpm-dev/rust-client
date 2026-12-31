//! Schema types for environment variable validation.
//!
//! Parsed from the `envSchema` section of `lpm.json`.

use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashMap;
use std::fmt;

/// The full env schema: a map of variable names to their rules.
///
/// Deserialized from `lpm.json`:
/// ```json
/// { "envSchema": { "vars": { "DATABASE_URL": { "required": true, "format": "url" } } } }
/// ```
#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, remote = "Self")]
#[schemars(deny_unknown_fields)]
pub struct EnvSchema {
    #[serde(default, deserialize_with = "deserialize_unique_vars")]
    #[schemars(extend("propertyNames" = {"pattern": "^[A-Za-z_][A-Za-z0-9_]{0,255}$"}, "maxProperties" = 4096))]
    pub vars: HashMap<String, EnvVarRule>,
    /// Additional browser-visible variable prefixes. Framework prefixes remain enforced.
    #[serde(
        default,
        rename = "clientPrefixes",
        deserialize_with = "deserialize_client_prefixes",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[schemars(length(max = 32))]
    #[schemars(extend("uniqueItems" = true, "items" = {"type":"string","pattern":"^(?:_|[A-Za-z_][A-Za-z0-9_]{0,254}_)$"}))]
    pub client_prefixes: Vec<String>,
    /// Relationships between declared variables.
    #[serde(
        default,
        deserialize_with = "deserialize_unique_groups",
        skip_serializing_if = "HashMap::is_empty"
    )]
    #[schemars(extend("propertyNames" = {"pattern":"^[A-Za-z_][A-Za-z0-9_]{0,255}$"}, "maxProperties" = 128))]
    pub groups: HashMap<String, VarGroup>,
    /// Client-visible keys inherited from workspace dependencies whose own
    /// `clientPrefixes` authorized them. Kept separate from `client_prefixes`
    /// so dependency prefixes never reclassify undeclared consumer variables.
    #[serde(skip)]
    #[schemars(skip)]
    pub inherited_client_keys: std::collections::BTreeSet<String>,
    /// When true, Vault values and Level-3 broker leases are narrowed strictly
    /// to variables declared in this (or composed workspace dependency) schema.
    #[serde(default, rename = "strictClosure", skip_serializing_if = "is_false")]
    pub strict_closure: bool,
}

#[inline]
pub(crate) const fn is_false(value: &bool) -> bool {
    !*value
}

/// Validation rules for a single environment variable.
#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, remote = "Self")]
#[schemars(deny_unknown_fields)]
#[schemars(extend("allOf" = [{"if":{"properties":{"secret":{"const":true}},"required":["secret"]},"then":{"properties":{"defaultsIn":{"maxItems":0},"default":{"type":"null"},"enum":{"type":"null"},"client":{"const":false},"ci":{"enum":["secret",null]}}}}]))]
pub struct EnvVarRule {
    /// Whether the variable must be set and non-empty.
    #[serde(default)]
    pub required: bool,

    /// Built-in format validator.
    #[serde(default)]
    pub format: Option<VarFormat>,

    /// Rust regular expression the value must match.
    /// Use `^` and `$` to require a full-value match.
    #[serde(default)]
    #[schemars(extend("pattern" = r"^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]*$"))]
    pub pattern: Option<String>,

    /// Allowlist of valid values.
    #[serde(default, rename = "enum")]
    #[schemars(length(min = 1))]
    #[schemars(extend("items" = {"type":"string", "pattern":r"^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]*$"}))]
    pub enum_values: Option<Vec<String>>,

    /// Default value if not set. It must satisfy the same validation rules.
    #[serde(default)]
    #[schemars(extend("pattern" = r"^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]*$"))]
    pub default: Option<String>,

    /// Whether this variable contains sensitive data (fully redacted in errors and logs).
    #[serde(default)]
    pub secret: bool,

    /// Whether `secret` was explicitly set to `false` in the schema source
    /// (as opposed to omitted and defaulted to `false`).
    #[serde(skip)]
    #[schemars(skip)]
    pub secret_explicitly_false: bool,

    /// Whether this variable is safe for client-side exposure.
    #[serde(default)]
    pub client: bool,

    /// GitHub Actions storage classification, independent of browser visibility.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<CiStorage>,

    /// Inclusive exact integer bound. Serialized as decimal text for lossless metadata.
    #[serde(
        default,
        deserialize_with = "deserialize_bound",
        serialize_with = "serialize_bound",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<NumericBound>")]
    pub min: Option<i64>,
    /// Inclusive exact integer bound. Serialized as decimal text for lossless metadata.
    #[serde(
        default,
        deserialize_with = "deserialize_bound",
        serialize_with = "serialize_bound",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<NumericBound>")]
    pub max: Option<i64>,
    /// Minimum Unicode scalar count.
    #[serde(
        default,
        rename = "minLength",
        deserialize_with = "deserialize_length",
        serialize_with = "serialize_length",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<LengthBound>")]
    pub min_length: Option<u32>,
    /// Maximum Unicode scalar count.
    #[serde(
        default,
        rename = "maxLength",
        deserialize_with = "deserialize_length",
        serialize_with = "serialize_length",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "Option<LengthBound>")]
    pub max_length: Option<u32>,
    /// Allowed lowercase URL schemes, without a colon.
    #[serde(
        default,
        deserialize_with = "deserialize_protocols",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(length(min = 1, max = 32))]
    #[schemars(extend("uniqueItems" = true, "items" = {"type":"string","pattern":"^[a-z][a-z0-9+.-]{0,255}$"}))]
    pub protocols: Option<Vec<String>>,
    /// Require a nonempty value when another declared variable satisfies this predicate.
    #[serde(
        default,
        rename = "requiredWhen",
        skip_serializing_if = "Option::is_none"
    )]
    pub required_when: Option<RequiredWhen>,

    /// Additional contexts in which this value must be nonempty.
    #[serde(
        default,
        rename = "requiredIn",
        deserialize_with = "crate::scopes::deserialize_selectors",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[schemars(length(max = 32))]
    pub required_in: Vec<crate::ScopeSelector>,
    /// Context-specific literal defaults, evaluated before the global default.
    #[serde(
        default,
        rename = "defaultsIn",
        deserialize_with = "crate::scopes::deserialize_defaults",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[schemars(length(max = 32))]
    pub defaults_in: Vec<crate::ScopedDefault>,

    /// Human-readable description (shown in error messages and .env.example).
    #[serde(default)]
    #[schemars(extend("pattern" = r"^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]*$"))]
    pub description: Option<String>,

    /// Treatment of an explicitly empty value. Missing preserves the child override.
    #[serde(default)]
    pub empty: EmptyPolicy,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
enum NumericBound {
    Number(i64),
    Decimal(#[schemars(extend("pattern" = r"^[+-]?[0-9]{1,19}$"))] String),
}

fn deserialize_bound<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    Option::<NumericBound>::deserialize(deserializer)?
        .map(|bound| match bound {
            NumericBound::Number(value) => Ok(value),
            NumericBound::Decimal(text) => {
                let digits = text.strip_prefix(['+', '-']).unwrap_or(&text);
                if digits.is_empty()
                    || digits.len() > 19
                    || !digits.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(serde::de::Error::custom(
                        "integer bound must be signed decimal text with at most 19 digits",
                    ));
                }
                text.parse().map_err(|_| {
                    serde::de::Error::custom("integer bound is outside the signed 64-bit range")
                })
            }
        })
        .transpose()
}

fn serialize_bound<S: serde::Serializer>(
    value: &Option<i64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_str(&value.to_string()),
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
enum LengthBound {
    Number(u32),
    Decimal(#[schemars(extend("pattern" = r"^[0-9]{1,10}$"))] String),
}

fn deserialize_length<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u32>, D::Error> {
    Option::<LengthBound>::deserialize(deserializer)?
        .map(|bound| match bound {
            LengthBound::Number(value) => Ok(value),
            LengthBound::Decimal(text)
                if !text.is_empty()
                    && text.len() <= 10
                    && text.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                text.parse().map_err(|_| {
                    serde::de::Error::custom("length bound is outside the unsigned 32-bit range")
                })
            }
            LengthBound::Decimal(_) => Err(serde::de::Error::custom(
                "length bound must be decimal text with at most 10 digits",
            )),
        })
        .transpose()
}

fn serialize_length<S: serde::Serializer>(
    value: &Option<u32>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_str(&value.to_string()),
        None => serializer.serialize_none(),
    }
}

/// Exactly one predicate is accepted. Presence means a nonempty effective value.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum RequiredWhen {
    Equals(EqualityCondition),
    Present(PresenceCondition),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct EqualityCondition {
    #[schemars(extend("pattern" = "^[A-Za-z_][A-Za-z0-9_]{0,255}$"))]
    pub variable: String,
    #[schemars(extend("pattern" = r"^[^\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]*$"))]
    pub equals: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct PresenceCondition {
    #[schemars(extend("pattern" = "^[A-Za-z_][A-Za-z0-9_]{0,255}$"))]
    pub variable: String,
    pub present: bool,
}

impl RequiredWhen {
    pub fn variable(&self) -> &str {
        match self {
            Self::Equals(condition) => &condition.variable,
            Self::Present(condition) => &condition.variable,
        }
    }
    pub fn matches(&self, values: &HashMap<String, String>) -> bool {
        match self {
            Self::Equals(condition) => values
                .get(&condition.variable)
                .is_some_and(|value| value == &condition.equals),
            Self::Present(condition) => {
                values
                    .get(&condition.variable)
                    .is_some_and(|value| !value.is_empty())
                    == condition.present
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct VarGroup {
    pub mode: VarGroupMode,
    #[schemars(length(min = 1, max = 4096))]
    #[schemars(extend("uniqueItems" = true, "items" = {"type":"string","pattern":"^[A-Za-z_][A-Za-z0-9_]{0,255}$"}))]
    #[serde(deserialize_with = "deserialize_group_members")]
    pub vars: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum VarGroupMode {
    AllOrNone,
    ExactlyOne,
    AtLeastOne,
}

pub(crate) fn deserialize_unique_groups<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<HashMap<String, VarGroup>, D::Error> {
    struct Groups;
    impl<'de> Visitor<'de> for Groups {
        type Value = HashMap<String, VarGroup>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter
                .write_str("at most 128 unique variable groups with at most 4096 total members")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            let mut groups = HashMap::with_capacity(access.size_hint().unwrap_or(0).min(128));
            let mut members = 0usize;
            while let Some(name) = access.next_key::<String>()? {
                if groups.contains_key(&name) {
                    return Err(serde::de::Error::custom("duplicate variable group"));
                }
                if groups.len() == 128 {
                    return Err(serde::de::Error::custom(
                        "envSchema group count exceeded 128",
                    ));
                }
                let group = access.next_value::<VarGroup>()?;
                if group.vars.len() > 4096 - members {
                    return Err(serde::de::Error::custom(
                        "envSchema group count or member budget exceeded",
                    ));
                }
                members += group.vars.len();
                if groups.insert(name, group).is_some() {
                    return Err(serde::de::Error::custom("duplicate variable group"));
                }
            }
            Ok(groups)
        }
    }
    deserializer.deserialize_map(Groups)
}

fn deserialize_group_members<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<String>, D::Error> {
    struct Members;
    impl<'de> Visitor<'de> for Members {
        type Value = Vec<String>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("at most 4096 group members")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut access: A) -> Result<Self::Value, A::Error> {
            let mut members = Vec::with_capacity(access.size_hint().unwrap_or(0).min(4096));
            for _ in 0..4096 {
                let Some(member) = access.next_element::<String>()? else {
                    return Ok(members);
                };
                members.push(member);
            }
            if access.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom("groups exceed 4096 members"));
            }
            Ok(members)
        }
    }
    deserializer.deserialize_seq(Members)
}

fn deserialize_protocols<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error> {
    struct OptionalList;
    impl<'de> Visitor<'de> for OptionalList {
        type Value = Option<Vec<String>>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("null or at most 32 protocols")
        }
        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserialize_client_prefixes(deserializer).map(Some)
        }
    }
    deserializer.deserialize_option(OptionalList)
}

/// Storage namespace used when synchronizing to GitHub Actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CiStorage {
    Secret,
    Variable,
}

/// Empty values can trigger defaults, remain subject to validation, or be rejected.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum EmptyPolicy {
    #[default]
    Missing,
    Allow,
    Reject,
}

pub(crate) fn deserialize_client_prefixes<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Prefixes;
    impl<'de> Visitor<'de> for Prefixes {
        type Value = Vec<String>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("at most 32 client prefixes")
        }
        fn visit_seq<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut prefixes = Vec::with_capacity(access.size_hint().unwrap_or(0).min(32));
            while let Some(prefix) = access.next_element::<String>()? {
                if prefixes.len() == 32 {
                    return Err(serde::de::Error::custom(
                        "envSchema exceeds 32 client prefixes",
                    ));
                }
                prefixes.push(prefix);
            }
            Ok(prefixes)
        }
    }
    deserializer.deserialize_seq(Prefixes)
}

pub(crate) fn deserialize_unique_vars<'de, D>(
    deserializer: D,
) -> Result<HashMap<String, EnvVarRule>, D::Error>
where
    D: Deserializer<'de>,
{
    struct UniqueVars;
    impl<'de> Visitor<'de> for UniqueVars {
        type Value = HashMap<String, EnvVarRule>;
        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an object with unique environment variable names")
        }
        fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut vars = HashMap::with_capacity(access.size_hint().unwrap_or(0).min(4096));
            while let Some((name, rule)) = access.next_entry::<String, EnvVarRule>()? {
                if vars.insert(name, rule).is_some() {
                    return Err(serde::de::Error::custom(
                        "duplicate environment variable definition",
                    ));
                }
                if vars.len() > 4096 {
                    return Err(serde::de::Error::custom(
                        "envSchema exceeds 4096 variable definitions",
                    ));
                }
            }
            Ok(vars)
        }
    }
    deserializer.deserialize_map(UniqueVars)
}

/// Built-in format validators for common value types.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum VarFormat {
    Url,
    Port,
    Email,
    Boolean,
    Integer,
    Hostname,
    Ip,
}

impl std::fmt::Display for VarFormat {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Url => "url",
            Self::Port => "port",
            Self::Email => "email",
            Self::Boolean => "boolean",
            Self::Integer => "integer",
            Self::Hostname => "hostname",
            Self::Ip => "ip",
        })
    }
}

impl EnvVarRule {
    /// Whether this variable is a secret that should be redacted in output.
    pub fn is_secret(&self) -> bool {
        self.secret
    }

    /// Whether this variable was explicitly declared `secret: false` in the schema.
    pub fn is_explicitly_non_secret(&self) -> bool {
        !self.secret && self.secret_explicitly_false
    }
}

impl EnvSchema {
    /// Whether a name is public under a framework or project prefix.
    pub fn has_client_prefix(&self, name: &str) -> bool {
        Self::has_framework_client_prefix(name)
            || self
                .client_prefixes
                .iter()
                .take(32)
                .any(|prefix| name.starts_with(prefix))
    }

    pub fn has_framework_client_prefix(name: &str) -> bool {
        name.get(..10)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("REACT_APP_"))
            || [
                "NEXT_PUBLIC_",
                "VITE_",
                "PUBLIC_",
                "EXPO_PUBLIC_",
                "GATSBY_",
                "NUXT_PUBLIC_",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    }

    /// Returns true if the schema has no variable definitions.
    pub fn is_empty(&self) -> bool {
        self.vars.is_empty()
    }

    /// Returns the number of variables defined in the schema.
    pub fn len(&self) -> usize {
        self.vars.len()
    }

    /// Check if a given key is marked as `secret` in the schema.
    pub fn is_secret(&self, key: &str) -> bool {
        self.vars.get(key).is_some_and(|r| r.secret)
    }

    /// Check if a given key was explicitly marked `secret: false` in the schema.
    pub fn is_explicitly_non_secret(&self, key: &str) -> bool {
        self.vars
            .get(key)
            .is_some_and(EnvVarRule::is_explicitly_non_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_than_32_client_prefixes_are_rejected_during_parsing() {
        let input = serde_json::json!({"clientPrefixes": (0..33).map(|index| format!("CUSTOM_{index}_")).collect::<Vec<_>>()});
        assert!(serde_json::from_value::<EnvSchema>(input).is_err());
    }

    #[test]
    fn deserialize_minimal_rule() {
        let json = r#"{"required": true}"#;
        let rule: EnvVarRule = serde_json::from_str(json).unwrap();
        assert!(rule.required);
        assert!(rule.format.is_none());
        assert!(rule.pattern.is_none());
        assert!(rule.enum_values.is_none());
        assert!(rule.default.is_none());
        assert!(!rule.secret);
        assert!(!rule.client);
        assert!(rule.description.is_none());
    }

    #[test]
    fn deserialize_full_rule() {
        let json = r#"{
            "required": true,
            "format": "url",
            "pattern": "^postgres://.*$",
            "secret": true,
            "client": false,
            "description": "PostgreSQL connection string",
            "default": "postgres://localhost:5432/dev"
        }"#;
        let rule: EnvVarRule = serde_json::from_str(json).unwrap();
        assert!(rule.required);
        assert_eq!(rule.format, Some(VarFormat::Url));
        assert_eq!(rule.pattern.as_deref(), Some("^postgres://.*$"));
        assert!(rule.secret);
        assert!(!rule.client);
        assert_eq!(
            rule.description.as_deref(),
            Some("PostgreSQL connection string")
        );
        assert_eq!(
            rule.default.as_deref(),
            Some("postgres://localhost:5432/dev")
        );
    }

    #[test]
    fn deserialize_enum_rule() {
        let json = r#"{"enum": ["debug", "info", "warn", "error"], "default": "info"}"#;
        let rule: EnvVarRule = serde_json::from_str(json).unwrap();
        assert_eq!(
            rule.enum_values.as_deref(),
            Some(
                &[
                    "debug".to_string(),
                    "info".into(),
                    "warn".into(),
                    "error".into()
                ][..]
            )
        );
        assert_eq!(rule.default.as_deref(), Some("info"));
    }

    #[test]
    fn deserialize_all_formats() {
        for (json, expected) in [
            (r#""url""#, VarFormat::Url),
            (r#""port""#, VarFormat::Port),
            (r#""email""#, VarFormat::Email),
            (r#""boolean""#, VarFormat::Boolean),
            (r#""integer""#, VarFormat::Integer),
            (r#""hostname""#, VarFormat::Hostname),
            (r#""ip""#, VarFormat::Ip),
        ] {
            let format: VarFormat = serde_json::from_str(json).unwrap();
            assert_eq!(format, expected);
        }
    }

    #[test]
    fn deserialize_schema_from_lpm_json_fragment() {
        let json = r#"{
            "vars": {
                "DATABASE_URL": { "required": true, "format": "url", "secret": true },
                "PORT": { "default": "3000", "format": "port" },
                "LOG_LEVEL": { "enum": ["debug", "info", "warn", "error"], "default": "info" }
            }
        }"#;
        let schema: EnvSchema = serde_json::from_str(json).unwrap();
        assert_eq!(schema.len(), 3);
        assert!(!schema.is_empty());
        assert!(schema.is_secret("DATABASE_URL"));
        assert!(!schema.is_secret("PORT"));
        assert!(!schema.is_secret("UNKNOWN_KEY"));
    }

    #[test]
    fn empty_schema() {
        let schema = EnvSchema::default();
        assert!(schema.is_empty());
        assert_eq!(schema.len(), 0);
        assert!(!schema.is_secret("anything"));
    }

    #[test]
    fn default_rule_is_permissive() {
        let rule = EnvVarRule::default();
        assert!(!rule.required);
        assert!(!rule.secret);
        assert!(!rule.client);
        assert!(rule.format.is_none());
        assert!(rule.pattern.is_none());
        assert!(rule.enum_values.is_none());
        assert!(rule.default.is_none());
        assert!(rule.description.is_none());
    }
    #[test]
    fn misspelled_secret_fields_are_rejected() {
        assert!(
            serde_json::from_str::<EnvSchema>(r#"{"vars":{"TOKEN":{"secert":true}}}"#).is_err()
        );
    }

    #[test]
    fn duplicate_variable_definitions_are_rejected() {
        assert!(
            serde_json::from_str::<EnvSchema>(
                r#"{"vars":{"TOKEN":{"secret":true},"TOKEN":{"secret":false}}}"#
            )
            .is_err()
        );
    }
    #[test]
    fn variable_limit_matches_the_generated_schema() {
        let generated = serde_json::to_value(schemars::schema_for!(EnvSchema)).unwrap();
        assert_eq!(generated["properties"]["vars"]["maxProperties"], 4096);
        for count in [4096, 4097] {
            let vars: std::collections::BTreeMap<_, _> = (0..count)
                .map(|index| (format!("V_{index}"), serde_json::json!({})))
                .collect();
            assert_eq!(
                serde_json::from_value::<EnvSchema>(serde_json::json!({"vars":vars})).is_ok(),
                count == 4096
            );
        }
    }
}

#[cfg(test)]
mod object_shape_tests {
    use super::*;
    #[test]
    fn schema_and_rules_require_json_objects() {
        for input in ["[]", "[{}]", r#"{"vars":{"VALUE":[]}}"#] {
            assert!(serde_json::from_str::<EnvSchema>(input).is_err(), "{input}");
        }
        assert!(serde_json::from_str::<EnvVarRule>("[]").is_err());
        assert!(serde_json::from_str::<EnvSchema>(r#"{"vars":{"VALUE":{}}}"#).is_ok());
    }

    #[test]
    fn env_var_rule_distinguishes_explicit_secret_false_from_omitted_secret() {
        let omitted: EnvVarRule = serde_json::from_str(r#"{"required":true}"#).unwrap();
        assert!(!omitted.is_secret());
        assert!(!omitted.is_explicitly_non_secret());

        let empty: EnvVarRule = serde_json::from_str(r#"{}"#).unwrap();
        assert!(!empty.is_secret());
        assert!(!empty.is_explicitly_non_secret());

        let explicit_false: EnvVarRule =
            serde_json::from_str(r#"{"required":true,"secret":false}"#).unwrap();
        assert!(!explicit_false.is_secret());
        assert!(explicit_false.is_explicitly_non_secret());

        let explicit_true: EnvVarRule = serde_json::from_str(r#"{"secret":true}"#).unwrap();
        assert!(explicit_true.is_secret());
        assert!(!explicit_true.is_explicitly_non_secret());

        let schema: EnvSchema = serde_json::from_str(
            r#"{"vars":{"DB_URL":{"required":true},"PUB":{"secret":false},"SEC":{"secret":true}}}"#,
        )
        .unwrap();
        assert!(!schema.is_secret("DB_URL"));
        assert!(!schema.is_explicitly_non_secret("DB_URL"));
        assert!(!schema.is_secret("PUB"));
        assert!(schema.is_explicitly_non_secret("PUB"));
        assert!(schema.is_secret("SEC"));
        assert!(!schema.is_explicitly_non_secret("SEC"));

        // JSON round-tripping must preserve omitted `secret` vs explicit `secret: false`.
        let serialized_omitted = serde_json::to_value(&omitted).unwrap();
        assert!(
            serialized_omitted.get("secret").is_none(),
            "omitted secret must stay omitted when serialized: {serialized_omitted}"
        );
        let roundtripped_omitted: EnvVarRule = serde_json::from_value(serialized_omitted).unwrap();
        assert!(!roundtripped_omitted.is_secret());
        assert!(!roundtripped_omitted.is_explicitly_non_secret());

        let serialized_explicit_false = serde_json::to_value(&explicit_false).unwrap();
        assert_eq!(
            serialized_explicit_false.get("secret"),
            Some(&serde_json::json!(false))
        );
        let roundtripped_explicit_false: EnvVarRule =
            serde_json::from_value(serialized_explicit_false).unwrap();
        assert!(!roundtripped_explicit_false.is_secret());
        assert!(roundtripped_explicit_false.is_explicitly_non_secret());
    }
}

crate::object::object_only!(EnvSchema);

impl serde::Serialize for EnvVarRule {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.secret || self.secret_explicitly_false {
            return Self::serialize(self, serializer);
        }

        // Preserve omitted `secret` on round-tripped schemas so publishing or
        // rewriting an `EnvSchema` never turns an omitted `secret` field into
        // an explicit `"secret": false`.
        struct OmitSecretStruct<T>(T);

        impl<T: serde::ser::SerializeStruct> serde::ser::SerializeStruct for OmitSecretStruct<T> {
            type Ok = T::Ok;
            type Error = T::Error;

            fn serialize_field<V: ?Sized + serde::Serialize>(
                &mut self,
                key: &'static str,
                value: &V,
            ) -> Result<(), Self::Error> {
                if key == "secret" {
                    return Ok(());
                }
                self.0.serialize_field(key, value)
            }

            fn end(self) -> Result<Self::Ok, Self::Error> {
                self.0.end()
            }
        }

        struct OmitSecretSerializer<S>(S);

        impl<S: serde::Serializer> serde::Serializer for OmitSecretSerializer<S> {
            type Ok = S::Ok;
            type Error = S::Error;
            type SerializeSeq = S::SerializeSeq;
            type SerializeTuple = S::SerializeTuple;
            type SerializeTupleStruct = S::SerializeTupleStruct;
            type SerializeTupleVariant = S::SerializeTupleVariant;
            type SerializeMap = S::SerializeMap;
            type SerializeStruct = OmitSecretStruct<S::SerializeStruct>;
            type SerializeStructVariant = S::SerializeStructVariant;

            fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_bool(v)
            }
            fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_i8(v)
            }
            fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_i16(v)
            }
            fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_i32(v)
            }
            fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_i64(v)
            }
            fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_u8(v)
            }
            fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_u16(v)
            }
            fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_u32(v)
            }
            fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_u64(v)
            }
            fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_f32(v)
            }
            fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_f64(v)
            }
            fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_char(v)
            }
            fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_str(v)
            }
            fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_bytes(v)
            }
            fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_none()
            }
            fn serialize_some<T: ?Sized + serde::Serialize>(
                self,
                value: &T,
            ) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_some(value)
            }
            fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_unit()
            }
            fn serialize_unit_struct(self, name: &'static str) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_unit_struct(name)
            }
            fn serialize_unit_variant(
                self,
                name: &'static str,
                variant_index: u32,
                variant: &'static str,
            ) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_unit_variant(name, variant_index, variant)
            }
            fn serialize_newtype_struct<T: ?Sized + serde::Serialize>(
                self,
                name: &'static str,
                value: &T,
            ) -> Result<Self::Ok, Self::Error> {
                self.0.serialize_newtype_struct(name, value)
            }
            fn serialize_newtype_variant<T: ?Sized + serde::Serialize>(
                self,
                name: &'static str,
                variant_index: u32,
                variant: &'static str,
                value: &T,
            ) -> Result<Self::Ok, Self::Error> {
                self.0
                    .serialize_newtype_variant(name, variant_index, variant, value)
            }
            fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
                self.0.serialize_seq(len)
            }
            fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
                self.0.serialize_tuple(len)
            }
            fn serialize_tuple_struct(
                self,
                name: &'static str,
                len: usize,
            ) -> Result<Self::SerializeTupleStruct, Self::Error> {
                self.0.serialize_tuple_struct(name, len)
            }
            fn serialize_tuple_variant(
                self,
                name: &'static str,
                variant_index: u32,
                variant: &'static str,
                len: usize,
            ) -> Result<Self::SerializeTupleVariant, Self::Error> {
                self.0
                    .serialize_tuple_variant(name, variant_index, variant, len)
            }
            fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
                self.0.serialize_map(len)
            }
            fn serialize_struct(
                self,
                name: &'static str,
                len: usize,
            ) -> Result<Self::SerializeStruct, Self::Error> {
                self.0
                    .serialize_struct(name, len.saturating_sub(1))
                    .map(OmitSecretStruct)
            }
            fn serialize_struct_variant(
                self,
                name: &'static str,
                variant_index: u32,
                variant: &'static str,
                len: usize,
            ) -> Result<Self::SerializeStructVariant, Self::Error> {
                self.0
                    .serialize_struct_variant(name, variant_index, variant, len)
            }
        }

        Self::serialize(self, OmitSecretSerializer(serializer))
    }
}

impl<'de> serde::Deserialize<'de> for EnvVarRule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TrackSecretKeyMapAccess<'a, A> {
            inner: A,
            saw_secret: &'a mut bool,
        }

        struct PeekKeySeed<'a, K> {
            inner: K,
            saw_secret: &'a mut bool,
        }

        struct PeekKeyDeserializer<'a, D> {
            inner: D,
            saw_secret: &'a mut bool,
        }

        struct PeekKeyVisitor<'a, V> {
            inner: V,
            saw_secret: &'a mut bool,
        }

        impl<'de, V: serde::de::Visitor<'de>> serde::de::Visitor<'de> for PeekKeyVisitor<'_, V> {
            type Value = V::Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.inner.expecting(f)
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                if v == "secret" {
                    *self.saw_secret = true;
                }
                self.inner.visit_str(v)
            }

            fn visit_borrowed_str<E: serde::de::Error>(
                self,
                v: &'de str,
            ) -> Result<Self::Value, E> {
                if v == "secret" {
                    *self.saw_secret = true;
                }
                self.inner.visit_borrowed_str(v)
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                if v == "secret" {
                    *self.saw_secret = true;
                }
                self.inner.visit_string(v)
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                if v == b"secret" {
                    *self.saw_secret = true;
                }
                self.inner.visit_bytes(v)
            }

            fn visit_borrowed_bytes<E: serde::de::Error>(
                self,
                v: &'de [u8],
            ) -> Result<Self::Value, E> {
                if v == b"secret" {
                    *self.saw_secret = true;
                }
                self.inner.visit_borrowed_bytes(v)
            }

            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                if v == b"secret" {
                    *self.saw_secret = true;
                }
                self.inner.visit_byte_buf(v)
            }
        }

        impl<'de, D: serde::Deserializer<'de>> serde::Deserializer<'de> for PeekKeyDeserializer<'_, D> {
            type Error = D::Error;

            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                self.inner.deserialize_any(PeekKeyVisitor {
                    inner: visitor,
                    saw_secret: self.saw_secret,
                })
            }

            fn deserialize_identifier<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                self.inner.deserialize_identifier(PeekKeyVisitor {
                    inner: visitor,
                    saw_secret: self.saw_secret,
                })
            }

            fn deserialize_str<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                self.inner.deserialize_str(PeekKeyVisitor {
                    inner: visitor,
                    saw_secret: self.saw_secret,
                })
            }

            fn deserialize_string<V: serde::de::Visitor<'de>>(
                self,
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                self.inner.deserialize_string(PeekKeyVisitor {
                    inner: visitor,
                    saw_secret: self.saw_secret,
                })
            }

            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map struct enum ignored_any
            }
        }

        impl<'de, K: serde::de::DeserializeSeed<'de>> serde::de::DeserializeSeed<'de>
            for PeekKeySeed<'_, K>
        {
            type Value = K::Value;

            fn deserialize<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                self.inner.deserialize(PeekKeyDeserializer {
                    inner: deserializer,
                    saw_secret: self.saw_secret,
                })
            }
        }

        impl<'de, A: MapAccess<'de>> MapAccess<'de> for TrackSecretKeyMapAccess<'_, A> {
            type Error = A::Error;

            fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: K,
            ) -> Result<Option<K::Value>, Self::Error> {
                self.inner.next_key_seed(PeekKeySeed {
                    inner: seed,
                    saw_secret: self.saw_secret,
                })
            }

            fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
                &mut self,
                seed: V,
            ) -> Result<V::Value, Self::Error> {
                self.inner.next_value_seed(seed)
            }
        }

        struct Object;
        impl<'de> Visitor<'de> for Object {
            type Value = EnvVarRule;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a schema declaration object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                let mut saw_secret = false;
                let mut rule = EnvVarRule::deserialize(
                    serde::de::value::MapAccessDeserializer::new(TrackSecretKeyMapAccess {
                        inner: map,
                        saw_secret: &mut saw_secret,
                    }),
                )?;
                rule.secret_explicitly_false = saw_secret && !rule.secret;
                Ok(rule)
            }
        }

        deserializer.deserialize_map(Object)
    }
}

#[cfg(test)]
mod relationship_object_tests {
    use super::*;
    #[test]
    fn conditions_and_groups_require_json_objects() {
        for input in [
            r#"{"vars":{"A":{},"B":{"requiredWhen":["A",true]}}}"#,
            r#"{"vars":{"A":{},"B":{"requiredWhen":["A","live"]}}}"#,
            r#"{"vars":{"A":{}},"groups":{"pair":["allOrNone",["A"]]}}"#,
        ] {
            assert!(serde_json::from_str::<EnvSchema>(input).is_err(), "{input}");
        }
    }
}

crate::object::object_only!(EqualityCondition);
crate::object::object_only!(PresenceCondition);
crate::object::object_only!(VarGroup);
