//! Shared secret-shaped environment variable name predicate.

const EXACT_SECRET_NAMES: &[&str] = &[
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PASSPHRASE",
    "APIKEY",
    "API_KEY",
    "AUTH_TOKEN",
    "PRIVATE_KEY",
    "SECRET_KEY",
    "ACCESS_KEY",
    "CLIENT_SECRET",
    "SESSION_SECRET",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "CREDENTIAL",
    "CREDENTIALS",
    "DSN",
    "DATABASE_URL",
    "DB_URL",
    "REDIS_URL",
    "MONGO_URL",
    "MONGODB_URI",
    "POSTGRES_URL",
    "POSTGRESQL_URL",
];

const NON_SECRET_EXACT_NAMES: &[&str] = &[
    "PUBLIC_KEY",
    "PUBLIC_KEYS",
    "PUBLISHABLE_KEY",
    "PUBLISHABLE_KEYS",
    "SORT_KEY",
    "FOREIGN_KEY",
    "PARTITION_KEY",
    "SHARD_KEY",
    "FEATURE_AUTH",
    "ENABLE_AUTH",
    "DISABLE_AUTH",
];

const NON_SECRET_PREFIXES: &[&str] = &["NEXT_PUBLIC_"];

const NON_SECRET_SUFFIXES: &[&str] = &[
    "_PUBLIC_KEY",
    "_PUBLIC_KEYS",
    "_PUBLISHABLE_KEY",
    "_PUBLISHABLE_KEYS",
    "_SORT_KEY",
    "_FOREIGN_KEY",
    "_PARTITION_KEY",
    "_SHARD_KEY",
];

const SECRET_SUFFIXES: &[&str] = &[
    "_SECRET",
    "_SECRETS",
    "_TOKEN",
    "_TOKENS",
    "_KEY",
    "_KEYS",
    "_PASSWORD",
    "_PASSWORDS",
    "_PASSWD",
    "_PASSPHRASE",
    "_PASS",
    "_CREDENTIAL",
    "_CREDENTIALS",
    "_PRIVATE_KEY",
    "_PEM",
    "_AUTH",
    "_APIKEY",
    "_DSN",
    "_CONNECTION_STRING",
    "_JWT",
    "_DATABASE_URL",
    "_DB_URL",
    "_REDIS_URL",
    "_MONGO_URL",
    "_MONGODB_URI",
    "_POSTGRES_URL",
    "_POSTGRESQL_URL",
];

#[inline]
fn starts_with_ignore_ascii_case(haystack: &str, prefix: &str) -> bool {
    haystack.len() >= prefix.len()
        && haystack.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

#[inline]
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack.len() >= suffix.len()
        && haystack.as_bytes()[haystack.len() - suffix.len()..]
            .eq_ignore_ascii_case(suffix.as_bytes())
}

/// Returns whether `name` looks like an environment variable holding a secret
/// (credential, token, password, private/API key, or database connection URL).
///
/// Client-exposed prefixes (such as `NEXT_PUBLIC_*`), publishable/public keys
/// (`PUBLIC_KEY`, `STRIPE_PUBLISHABLE_KEY`), structural sort/partition keys
/// (`SORT_KEY`, `PARTITION_KEY`), and explicit boolean auth toggles
/// (`FEATURE_AUTH`, `ENABLE_AUTH`, `DISABLE_AUTH`) return `false`.
pub fn is_secret_env_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return false;
    }
    if NON_SECRET_PREFIXES
        .iter()
        .any(|prefix| starts_with_ignore_ascii_case(trimmed, prefix))
        || NON_SECRET_EXACT_NAMES
            .iter()
            .any(|exact| trimmed.eq_ignore_ascii_case(exact))
        || NON_SECRET_SUFFIXES
            .iter()
            .any(|suffix| ends_with_ignore_ascii_case(trimmed, suffix))
    {
        return false;
    }
    EXACT_SECRET_NAMES
        .iter()
        .any(|exact| trimmed.eq_ignore_ascii_case(exact))
        || SECRET_SUFFIXES
            .iter()
            .any(|suffix| ends_with_ignore_ascii_case(trimmed, suffix))
}

#[cfg(test)]
mod tests {
    use super::is_secret_env_name;

    #[test]
    fn recognizes_common_secret_env_names_case_insensitively() {
        for name in [
            "STRIPE_SECRET_KEY",
            "OPENAI_API_KEY",
            "GITHUB_TOKEN",
            "DB_PASSWORD",
            "AUTH_SECRET",
            "JWT_SECRET",
            "SESSION_PASS",
            "AWS_SECRET_ACCESS_KEY",
            "PRIVATE_KEY",
            "DATABASE_URL",
            "PRIMARY_DATABASE_URL",
            "ANALYTICS_DB_URL",
            "SESSION_REDIS_URL",
            "REPORTING_MONGO_URL",
            "APP_MONGODB_URI",
            "READ_REPLICA_POSTGRES_URL",
            "MAIN_POSTGRESQL_URL",
            "REDIS_URL",
            "SENTRY_DSN",
            "HTTP_BASIC_AUTH",
            "REDIS_AUTH",
            "NPM_CONFIG__AUTH",
            "COSMOS_PRIMARY_KEY",
            "AZURE_REDIS_CACHE_KEY",
            "stripe_secret_key",
            "api_token",
            "primary_database_url",
        ] {
            assert!(is_secret_env_name(name), "expected secret name: {name}");
        }
    }

    #[test]
    fn excludes_non_secret_and_publishable_key_names() {
        for name in [
            "",
            "NODE_ENV",
            "PORT",
            "PUBLIC_TAG",
            "APP_NAME",
            "PUBLIC_KEY",
            "STRIPE_PUBLISHABLE_KEY",
            "NEXT_PUBLIC_PUBLISHABLE_KEY",
            "NEXT_PUBLIC_API_KEY",
            "NEXT_PUBLIC_SUPABASE_ANON_KEY",
            "next_public_api_token",
            "SIGNING_PUBLIC_KEY",
            "SORT_KEY",
            "TABLE_SORT_KEY",
            "FOREIGN_KEY",
            "PARTITION_KEY",
            "SHARD_KEY",
            "FEATURE_AUTH",
            "ENABLE_AUTH",
            "DISABLE_AUTH",
            "LOG_LEVEL",
        ] {
            assert!(
                !is_secret_env_name(name),
                "expected non-secret name: {name}"
            );
        }
    }
}
