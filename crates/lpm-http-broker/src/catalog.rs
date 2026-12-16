//! Provider Catalog v1 (18 presets): minting-route refusal rules, default
//! response JSON field redaction lists, and admin-class secret shape detection.

/// A segment-pattern minting-refusal rule evaluated against a folded request path.
///
/// Segments equal to `"*"` match any single non-empty folded path segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MintingDenyRule {
    /// Uppercase HTTP methods matched by this rule; empty matches any method.
    pub methods: &'static [&'static str],
    /// Lowercase folded path segments (`"*"` matches any single segment).
    pub segments: &'static [&'static str],
    /// When true, the folded path must have the exact segment count; when false,
    /// matching `segments` as a prefix also denies deeper sub-paths.
    pub exact: bool,
}

impl MintingDenyRule {
    pub fn matches(&self, method_upper: &str, folded_segments: &[&str]) -> bool {
        if !self.methods.is_empty() && !self.methods.contains(&method_upper) {
            return false;
        }
        if self.exact {
            if folded_segments.len() != self.segments.len() {
                return false;
            }
        } else if folded_segments.len() < self.segments.len() {
            return false;
        }
        self.segments
            .iter()
            .zip(folded_segments.iter())
            .all(|(&pat, &seg)| {
                if pat == "*" {
                    true
                } else if pat == "v*" {
                    seg.len() >= 2
                        && seg.starts_with('v')
                        && seg[1..].bytes().all(|b| b.is_ascii_digit())
                } else {
                    pat == seg
                }
            })
    }
}

/// Runtime enforcement metadata for a Catalog v1 preset.
#[derive(Debug, Clone, Copy)]
pub struct CatalogPreset {
    pub id: &'static str,
    pub minting_denies: &'static [MintingDenyRule],
    pub default_redact_fields: &'static [&'static str],
}

const POST_PUT: &[&str] = &["POST", "PUT"];
const POST_PUT_PATCH: &[&str] = &["POST", "PUT", "PATCH"];
const POST_ONLY: &[&str] = &["POST"];
const PUT_ONLY: &[&str] = &["PUT"];
const GET_POST: &[&str] = &["GET", "POST"];
const GET_ONLY: &[&str] = &["GET"];
const ANY_METHOD: &[&str] = &[];

const OPENAI_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "organization", "admin_api_keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "organization", "projects", "*", "api_keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "organization", "projects", "*", "service_accounts"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "organization", "users", "*", "api_keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["v1", "realtime", "client_secrets"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["v1", "realtime", "sessions"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["v1", "realtime", "transcription_sessions"],
        exact: false,
    },
];

const ANTHROPIC_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "organizations", "api_keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "organizations", "workspaces", "*", "api_keys"],
        exact: false,
    },
];

const SUPABASE_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["functions", "v1"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "projects", "*", "api-keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "projects", "*", "cli", "login-role"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "projects", "*", "login-roles"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["v1", "projects", "*", "database", "password"],
        exact: false,
    },
];

const GITHUB_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["repos", "*", "*", "keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["user", "keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["user", "ssh_signing_keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["user", "gpg_keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &[
            "repos",
            "*",
            "*",
            "actions",
            "runners",
            "registration-token",
        ],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["orgs", "*", "actions", "runners", "registration-token"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &[
            "enterprises",
            "*",
            "actions",
            "runners",
            "registration-token",
        ],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &[
            "repos",
            "*",
            "*",
            "actions",
            "runners",
            "generate-jitconfig",
        ],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["orgs", "*", "actions", "runners", "generate-jitconfig"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &[
            "enterprises",
            "*",
            "actions",
            "runners",
            "generate-jitconfig",
        ],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["app", "installations", "*", "access_tokens"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_PUT,
        segments: &["authorizations"],
        exact: false,
    },
];

const VERCEL_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: POST_PUT,
        segments: &["v*", "user", "tokens"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_PUT,
        segments: &["user", "tokens"],
        exact: false,
    },
];

const CLOUDFLARE_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["client", "v4", "user", "tokens"],
        exact: false,
    },
    MintingDenyRule {
        methods: PUT_ONLY,
        segments: &["client", "v4", "user", "tokens", "*", "value"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["client", "v4", "accounts", "*", "tokens"],
        exact: false,
    },
    MintingDenyRule {
        methods: PUT_ONLY,
        segments: &["client", "v4", "accounts", "*", "tokens", "*", "value"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["user", "tokens"],
        exact: false,
    },
    MintingDenyRule {
        methods: PUT_ONLY,
        segments: &["user", "tokens", "*", "value"],
        exact: false,
    },
];

const TWILIO_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: GET_POST,
        segments: &["2010-04-01", "accounts", "*", "keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: GET_POST,
        segments: &["2010-04-01", "accounts", "*", "signingkeys"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["2010-04-01", "accounts"],
        exact: true,
    },
    // Account & subaccount reads/updates return `auth_token` in XML or JSON;
    // deeper sub-resources (`.../accounts/{sid}/messages`) remain permitted.
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["2010-04-01", "accounts", "*"],
        exact: true,
    },
    MintingDenyRule {
        methods: GET_POST,
        segments: &["accounts", "*", "keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["accounts"],
        exact: true,
    },
    MintingDenyRule {
        methods: ANY_METHOD,
        segments: &["accounts", "*"],
        exact: true,
    },
];

const SENDGRID_MINTING: &[MintingDenyRule] = &[MintingDenyRule {
    methods: POST_PUT_PATCH,
    segments: &["v3", "api_keys"],
    exact: false,
}];

const RESEND_MINTING: &[MintingDenyRule] = &[MintingDenyRule {
    methods: POST_ONLY,
    segments: &["api-keys"],
    exact: false,
}];

const POSTMARK_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: GET_POST,
        segments: &["servers"],
        exact: true,
    },
    MintingDenyRule {
        methods: POST_PUT,
        segments: &["servers", "*", "edit"],
        exact: false,
    },
];

const MAILGUN_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["v1", "keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["v3", "domains", "*", "credentials"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["v4", "domains", "*", "credentials"],
        exact: false,
    },
];

const ALGOLIA_MINTING: &[MintingDenyRule] = &[MintingDenyRule {
    methods: ANY_METHOD,
    segments: &["1", "keys"],
    exact: false,
}];

const SENTRY_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["api", "0", "api-tokens"],
        exact: false,
    },
    MintingDenyRule {
        methods: GET_POST,
        segments: &["api", "0", "projects", "*", "*", "keys"],
        exact: false,
    },
];

const CLERK_MINTING: &[MintingDenyRule] = &[
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["v1", "api_keys"],
        exact: false,
    },
    MintingDenyRule {
        methods: POST_ONLY,
        segments: &["v1", "oauth_applications"],
        exact: false,
    },
    MintingDenyRule {
        methods: GET_ONLY,
        segments: &["v1", "instance", "organization_settings"],
        exact: false,
    },
];

/// Returns the catalog preset enforcement metadata for `preset_id`.
pub fn catalog_preset(preset_id: &str) -> Option<CatalogPreset> {
    Some(match preset_id {
        "stripe" => CatalogPreset {
            id: "stripe",
            minting_denies: &[],
            default_redact_fields: &[],
        },
        "openai" => CatalogPreset {
            id: "openai",
            minting_denies: OPENAI_MINTING,
            default_redact_fields: &[],
        },
        "anthropic" => CatalogPreset {
            id: "anthropic",
            minting_denies: ANTHROPIC_MINTING,
            default_redact_fields: &[],
        },
        "supabase" => CatalogPreset {
            id: "supabase",
            minting_denies: SUPABASE_MINTING,
            default_redact_fields: &[],
        },
        "github" => CatalogPreset {
            id: "github",
            minting_denies: GITHUB_MINTING,
            default_redact_fields: &[],
        },
        "vercel" => CatalogPreset {
            id: "vercel",
            minting_denies: VERCEL_MINTING,
            default_redact_fields: &["bearerToken"],
        },
        "cloudflare" => CatalogPreset {
            id: "cloudflare",
            minting_denies: CLOUDFLARE_MINTING,
            default_redact_fields: &["auth_token", "secret"],
        },
        "twilio" => CatalogPreset {
            id: "twilio",
            minting_denies: TWILIO_MINTING,
            default_redact_fields: &["auth_token", "secret"],
        },
        "sendgrid" => CatalogPreset {
            id: "sendgrid",
            minting_denies: SENDGRID_MINTING,
            default_redact_fields: &["api_key"],
        },
        "resend" => CatalogPreset {
            id: "resend",
            minting_denies: RESEND_MINTING,
            default_redact_fields: &["token"],
        },
        "postmark" => CatalogPreset {
            id: "postmark",
            minting_denies: POSTMARK_MINTING,
            default_redact_fields: &["ApiTokens"],
        },
        "mailgun" => CatalogPreset {
            id: "mailgun",
            minting_denies: MAILGUN_MINTING,
            default_redact_fields: &["secret"],
        },
        "upstash" => CatalogPreset {
            id: "upstash",
            minting_denies: &[],
            default_redact_fields: &[],
        },
        "turso" => CatalogPreset {
            id: "turso",
            minting_denies: &[],
            default_redact_fields: &[],
        },
        "algolia" => CatalogPreset {
            id: "algolia",
            minting_denies: ALGOLIA_MINTING,
            default_redact_fields: &["key"],
        },
        "sentry" => CatalogPreset {
            id: "sentry",
            minting_denies: SENTRY_MINTING,
            default_redact_fields: &["token"],
        },
        "prisma-accelerate" => CatalogPreset {
            id: "prisma-accelerate",
            minting_denies: &[],
            default_redact_fields: &[],
        },
        "clerk" => CatalogPreset {
            id: "clerk",
            minting_denies: CLERK_MINTING,
            default_redact_fields: &[],
        },
        _ => return None,
    })
}

/// Returns true if the raw secret value has an admin-class key shape that MUST
/// run in strict allowlist mode (`sk-admin-`, `sk-ant-admin01-`, etc.).
pub fn is_admin_class_secret_shape(secret: &[u8]) -> bool {
    secret.starts_with(b"sk-admin-") || secret.starts_with(b"sk-ant-admin")
}

/// Checks whether a preset's minting deny rules refuse `(method_upper, folded_segments)`.
pub fn is_minting_route_denied(
    preset_id: Option<&str>,
    method_upper: &str,
    folded_segments: &[&str],
) -> bool {
    let Some(id) = preset_id else {
        return false;
    };
    let Some(preset) = catalog_preset(id) else {
        return false;
    };
    preset
        .minting_denies
        .iter()
        .any(|rule| rule.matches(method_upper, folded_segments))
}

/// Collects the effective JSON response field redaction list for a binding
/// (union of preset defaults and explicit `binding.redact_response_fields`).
pub fn effective_redact_fields(preset_id: Option<&str>, explicit: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(id) = preset_id
        && let Some(preset) = catalog_preset(id)
    {
        for &field in preset.default_redact_fields {
            if !out.iter().any(|existing: &String| existing == field) {
                out.push(field.to_owned());
            }
        }
    }
    for field in explicit {
        if !out.iter().any(|existing| existing == field) {
            out.push(field.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_env_companion::brokered::KNOWN_HTTP_PRESETS;

    #[test]
    fn catalog_covers_all_18_known_http_presets() {
        assert_eq!(KNOWN_HTTP_PRESETS.len(), 18);
        for &id in KNOWN_HTTP_PRESETS {
            let preset =
                catalog_preset(id).unwrap_or_else(|| panic!("missing catalog preset {id}"));
            assert_eq!(preset.id, id);
        }
    }

    #[test]
    fn catalog_minting_rules_match_openai_twilio_github_cloudflare_and_supabase() {
        assert!(is_minting_route_denied(
            Some("openai"),
            "POST",
            &["v1", "organization", "admin_api_keys"]
        ));
        assert!(is_minting_route_denied(
            Some("openai"),
            "POST",
            &[
                "v1",
                "organization",
                "projects",
                "proj_123",
                "service_accounts"
            ]
        ));
        assert!(is_minting_route_denied(
            Some("twilio"),
            "POST",
            &["2010-04-01", "accounts", "ac1", "keys"]
        ));
        assert!(is_minting_route_denied(
            Some("twilio"),
            "GET",
            &["2010-04-01", "accounts"]
        ));
        // Account and subaccount reads return `auth_token` (in XML or JSON) and must be refused,
        // while deeper sub-resources like Messages remain permitted.
        assert!(is_minting_route_denied(
            Some("twilio"),
            "GET",
            &["2010-04-01", "accounts", "ac1"]
        ));
        assert!(!is_minting_route_denied(
            Some("twilio"),
            "POST",
            &["2010-04-01", "accounts", "ac1", "messages"]
        ));
        // Vercel version wildcard catches v2, v3, v4, etc.
        assert!(is_minting_route_denied(
            Some("vercel"),
            "POST",
            &["v4", "user", "tokens"]
        ));
        // Supabase Management API CLI login-role route is denied.
        assert!(is_minting_route_denied(
            Some("supabase"),
            "POST",
            &["v1", "projects", "myref", "cli", "login-role"]
        ));
        assert!(is_minting_route_denied(
            Some("github"),
            "POST",
            &["repos", "org", "repo", "keys"]
        ));
        assert!(is_minting_route_denied(
            Some("cloudflare"),
            "PUT",
            &["client", "v4", "user", "tokens", "tok1", "value"]
        ));
        assert!(is_minting_route_denied(
            Some("supabase"),
            "POST",
            &["functions", "v1", "echo"]
        ));
        assert!(is_minting_route_denied(
            Some("openai"),
            "POST",
            &["v1", "realtime", "sessions"]
        ));
        assert!(is_minting_route_denied(
            Some("openai"),
            "POST",
            &["v1", "realtime", "transcription_sessions"]
        ));
    }
}
