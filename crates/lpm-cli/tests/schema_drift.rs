//! **Tier placement: cli-binary.** Justification class:
//! **parser/schema corpus**. This file invokes the shipped `lpm-rs` binary's
//! `schema` subcommand, validates the emitted JSON Schemas, and optionally
//! diffs them against an explicit public schema directory (`LPM_SCHEMAS_PUBLIC_DIR`).
//!
//! Drift guard between the rust-client schema source-of-truth and the
//! static copies served from public schema URLs.
//!
//! When this test fails, regenerate the public copies via:
//!
//! ```bash
//! lpm schema lpm.json        -o public/schemas/lpm.json
//! lpm schema lpm.config.json -o public/schemas/lpm.config.json
//! lpm schema lpm.toml        -o public/schemas/lpm.toml.json
//! ```
//!
//! and commit the diff alongside the rust-client change. Done in lockstep so
//! the public copy never lags the binary.
//!
//! ## How the test finds the public schemas dir
//!
//! Cross-repo sync is strictly opt-in so running tests inside `rust-client`
//! (or any worktree) stays hermetic and never fails because an unrelated
//! sibling checkout (`rust-client-docs`, `a-package-manager`) is on another
//! branch or out of date.
//!
//! Resolution order:
//!
//! 1. `LPM_SCHEMAS_PUBLIC_DIR=<path>` — explicit path. **Hard-fails**
//!    when the path is empty or doesn't exist, and enforces exact line-by-line
//!    sync (ignoring trailing whitespace) against the public copies in `<path>`.
//! 2. `LPM_SCHEMAS_PUBLIC_DIR=skip` — explicit opt-out, with a stderr
//!    note.
//! 3. Unset — validates that `lpm schema <kind>` emits valid, compiling
//!    JSON Schema and skips cross-repo comparison with a stderr note.

mod common;

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use jsonschema::Validator;

const SKIP_SENTINEL: &str = "skip";

/// Search strategy for the synced schemas dir.
#[derive(Debug, PartialEq, Eq)]
enum Located {
    /// Explicit path resolved — gate enforces against it.
    Found(PathBuf),
    /// Skip cross-repo comparison with a stderr note. Test still validates
    /// that `lpm schema <kind>` emits a valid JSON Schema.
    Skipped(String),
    /// Path was set explicitly but is empty or doesn't exist on disk.
    /// Hard fail; the user asked for enforcement and we can't deliver.
    ExplicitMissing(PathBuf),
}

fn locate_public_schemas_dir_from(explicit: Option<OsString>) -> Located {
    match explicit {
        Some(value) if value == SKIP_SENTINEL => Located::Skipped(format!(
            "LPM_SCHEMAS_PUBLIC_DIR={SKIP_SENTINEL} (explicit opt-out)"
        )),
        Some(value) => {
            let path = PathBuf::from(value);
            if !path.as_os_str().is_empty() && path.is_dir() {
                Located::Found(path)
            } else {
                Located::ExplicitMissing(path)
            }
        }
        None => Located::Skipped(
            "LPM_SCHEMAS_PUBLIC_DIR is not set; skipping cross-repo public schema sync. \
             Set LPM_SCHEMAS_PUBLIC_DIR=<path> to enforce."
                .into(),
        ),
    }
}

fn locate_public_schemas_dir() -> Located {
    locate_public_schemas_dir_from(std::env::var_os("LPM_SCHEMAS_PUBLIC_DIR"))
}

fn render_canonical(kind: &str) -> String {
    let temp = tempfile::tempdir().expect("create isolated schema tempdir");
    let lpm_home = temp.path().join("lpm-home");
    std::fs::create_dir_all(&lpm_home).expect("create isolated LPM_HOME");
    let output = common::lpm_command(temp.path(), &lpm_home, None, &["schema", kind])
        .output()
        .unwrap_or_else(|e| panic!("could not invoke `lpm schema {kind}`: {e}"));
    assert!(
        output.status.success(),
        "`lpm schema {kind}` exited non-zero: stderr=\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap_or_else(|e| panic!("`lpm schema {kind}` produced non-UTF8 stdout: {e}"))
}

fn assert_public_copy_matches(kind: &str, canonical: &str, dir: &Path, public_filename: &str) {
    let public_path = dir.join(public_filename);
    let public = std::fs::read_to_string(&public_path).unwrap_or_else(|e| {
        panic!(
            "could not read {}: {e}\nExpected the synced copy to live next to a public schema repo. \
             Run `lpm schema {kind} -o {}` to regenerate.",
            public_path.display(),
            public_path.display(),
        )
    });
    // Trim trailing whitespace on both sides — `lpm schema` writes
    // a single trailing newline via `std::fs::write`, while the
    // file is committed without a final newline depending on editor.
    if canonical.trim_end() != public.trim_end() {
        let public_first_diff = public
            .lines()
            .zip(canonical.lines())
            .position(|(a, b)| a != b)
            .map_or_else(
                || public.lines().count().max(canonical.lines().count()),
                |i| i + 1,
            );
        panic!(
            "schema drift: {} differs from `lpm schema {kind}` output.\n\
             First diverging line: ~{public_first_diff}\n\
             Regenerate with: lpm schema {kind} -o {}",
            public_path.display(),
            public_path.display(),
        );
    }
}

fn assert_in_sync_with_public_filename(kind: &str, public_filename: &str) {
    let canonical = render_canonical(kind);
    let parsed: serde_json::Value = serde_json::from_str(&canonical)
        .unwrap_or_else(|e| panic!("`lpm schema {kind}` emitted invalid JSON: {e}"));
    Validator::new(&parsed)
        .unwrap_or_else(|e| panic!("`lpm schema {kind}` emitted invalid JSON Schema: {e}"));

    match locate_public_schemas_dir() {
        Located::Found(dir) => assert_public_copy_matches(kind, &canonical, &dir, public_filename),
        Located::Skipped(reason) => {
            eprintln!("[schema_drift] {kind}: skipped — {reason}");
        }
        Located::ExplicitMissing(path) => panic!(
            "LPM_SCHEMAS_PUBLIC_DIR points at {} which is not a directory. \
             Either fix the path, unset the variable to skip cross-repo sync, \
             or set LPM_SCHEMAS_PUBLIC_DIR=skip to opt out explicitly.",
            path.display()
        ),
    }
}

fn assert_in_sync(kind: &str) {
    assert_in_sync_with_public_filename(kind, kind);
}

#[test]
fn public_schema_sync_requires_explicit_env_var_and_checks_exact_match() {
    assert!(matches!(
        locate_public_schemas_dir_from(None),
        Located::Skipped(_)
    ));
    assert_eq!(
        locate_public_schemas_dir_from(Some(OsString::new())),
        Located::ExplicitMissing(PathBuf::new())
    );
    assert!(matches!(
        locate_public_schemas_dir_from(Some(OsString::from(SKIP_SENTINEL))),
        Located::Skipped(_)
    ));

    let temp = tempfile::tempdir().expect("tempdir");
    let missing = temp.path().join("does-not-exist");
    assert_eq!(
        locate_public_schemas_dir_from(Some(missing.as_os_str().to_os_string())),
        Located::ExplicitMissing(missing)
    );
    assert_eq!(
        locate_public_schemas_dir_from(Some(temp.path().as_os_str().to_os_string())),
        Located::Found(temp.path().to_path_buf())
    );

    let canonical = "{\n  \"title\": \"example\"\n}\n";
    std::fs::write(
        temp.path().join("example.json"),
        "{\n  \"title\": \"example\"\n}",
    )
    .unwrap();
    assert_public_copy_matches("example.json", canonical, temp.path(), "example.json");

    std::fs::write(
        temp.path().join("drifted.json"),
        "{\n  \"title\": \"stale\"\n}",
    )
    .unwrap();
    let drift_panic = std::panic::catch_unwind(|| {
        assert_public_copy_matches("example.json", canonical, temp.path(), "drifted.json");
    });
    assert!(
        drift_panic.is_err(),
        "drifted public copy must fail when explicit dir is checked"
    );
}

#[test]
fn lpm_json_schema_in_sync_with_public_copy() {
    assert_in_sync("lpm.json");
}

#[test]
fn lpm_config_schema_in_sync_with_public_copy() {
    assert_in_sync("lpm.config.json");
}

#[test]
fn lpm_toml_schema_in_sync_with_public_copy() {
    assert_in_sync_with_public_filename("lpm.toml", "lpm.toml.json");
}

#[test]
fn lpm_toml_schema_accepts_valid_config_and_rejects_unknown_keys() {
    let schema = lpm_cli_config::project_config::generate_schema();
    let validator = Validator::new(&schema).expect("generated lpm.toml schema must compile");

    let valid = serde_json::json!({
        "$schema": "https://cli.lpm.dev/schemas/lpm.toml.json",
        "save-prefix": "~",
        "save-exact": false,
        "prefer-offline": true,
        "resolution-mode": "HIGHEST",
        "pm-on-fail": "WARN",
        "add": {
            "paths": {
                "ui": "src/components/ui",
                "components": "src/components",
                "hooks": "src/hooks",
                "lib": "src/lib",
                "utils": "src/lib",
                "styles": "src/styles",
                "root": "."
            }
        },
        "workspace": {
            "concurrency": 4,
            "changed-files-ignore-pattern": ["**/README.md"],
            "test-pattern": "**/*.test.ts",
            "rules": {
                "singletons": ["react", "react-dom"],
                "no-circular-workspace-deps": "error"
            },
            "boundaries": [
                {
                    "from": "packages/core/*",
                    "deny": ["apps/*", "packages/ui/*"]
                }
            ]
        },
        "sandbox": {
            "mode": "strict",
            "allow-degraded": false
        },
        "tidy": {
            "ignore-unused": ["typescript"],
            "ignore-phantom": ["virtual:*"],
            "ignore-paths": ["dist/**"]
        },
        "policy": {
            "typosquat": {
                "allow": [
                    {
                        "package": "axois",
                        "reason": "intentional internal mirror",
                        "similar-to": "axios"
                    },
                    {
                        "package": "lodsh",
                        "reason": "legacy alias",
                        "similar_to": "lodash"
                    }
                ]
            }
        }
    });
    assert!(
        validator.is_valid(&valid),
        "valid lpm.toml must pass schema"
    );
    assert!(
        !validator.is_valid(&serde_json::json!({ "save-exact": "maybe" })),
        "invalid bool string must fail schema"
    );
    assert!(
        !validator.is_valid(&serde_json::json!({ "workspace": { "concurrency": "0" } })),
        "zero concurrency string must fail schema"
    );

    for invalid in [
        serde_json::json!({ "linker": "isolated" }),
        serde_json::json!({ "workspace": { "concurency": 4 } }),
        serde_json::json!({ "sandbox": { "unknown": true } }),
        serde_json::json!({ "add": { "unknown": {} } }),
        serde_json::json!({ "add": { "paths": { "unknown": "src/x" } } }),
        serde_json::json!({ "add": { "paths": { "ui": 123 } } }),
        serde_json::json!({ "pm-on-fail": "download" }),
    ] {
        assert!(
            !validator.is_valid(&invalid),
            "generated lpm.toml schema accepted invalid config: {invalid}"
        );
    }
}

fn lpm_json_validator() -> Validator {
    Validator::new(&lpm_runner::lpm_json::generate_schema())
        .expect("generated lpm.json schema must compile")
}

#[test]
fn lpm_json_schema_does_not_advertise_an_invalid_checkpoint_default() {
    let schema = lpm_runner::lpm_json::generate_schema();
    let synced_at = &schema["$defs"]["VaultSyncAuthorityCheckpoint"]["properties"]["syncedAt"];

    assert!(
        synced_at.get("default").is_none(),
        "optional syncedAt must not advertise a default rejected by its own string type: {synced_at}",
    );
}

#[test]
fn lpm_json_schema_accepts_checkpoint_without_synced_at() {
    let validator = lpm_json_validator();
    let document = serde_json::json!({
        "vaultSync": {
            "authorityCheckpoints": {
                "personal": {
                    "https://lpm.dev": {
                        "account-1": {"version": 1},
                    },
                },
            },
        },
    });

    assert!(
        validator.is_valid(&document),
        "published schema must accept an optional omitted syncedAt field",
    );
}

#[test]
fn lpm_json_schema_rejects_malformed_sync_authority_metadata() {
    let validator = lpm_json_validator();
    for document in [
        serde_json::json!({
            "vaultSync": {
                "personalBinding": {
                    "registryUrl": "https://lpm.dev",
                    "principalId": "account-1",
                },
            },
        }),
        serde_json::json!({
            "vaultSync": {
                "orgBindings": {
                    "acme": {
                        "registryUrl": "https://lpm.dev",
                        "principalId": "11111111-1111-4111-8111-111111111111",
                    },
                },
            },
        }),
        serde_json::json!({"vaultSync": {"personalBinding": 17}}),
        serde_json::json!({"vaultSync": {"personalPlatformBindings": {"https://lpm.dev": 17}}}),
        serde_json::json!({"vaultSync": {"orgBindings": {"acme": "account-1"}}}),
        serde_json::json!({"vaultSync": {"authorityCheckpoints": {"personal": 5}}}),
        serde_json::json!({
            "vaultSync": {
                "authorityCheckpoints": {
                    "personal": {
                        "https://lpm.dev": {
                            "account-1": {"version": 0},
                        },
                    },
                },
            },
        }),
        serde_json::json!({
            "vaultSync": {
                "authorityCheckpoints": {
                    "personal": {
                        "https://lpm.dev": {
                            "account-1": {"version": 1, "syncedAt": null},
                        },
                    },
                },
            },
        }),
        serde_json::json!({
            "vaultSync": {
                "personalBinding": {
                    "registryUrl": "https://lpm.dev",
                    "principalId": "account-1\u{0000}substitute",
                },
            },
        }),
        serde_json::json!({
            "vaultSync": {
                "authorityCheckpoints": {
                    "organizations": {
                        "acme\u{0085}substitute": {},
                    },
                },
            },
        }),
    ] {
        assert!(
            !validator.is_valid(&document),
            "published schema accepted malformed sync authority metadata: {document}",
        );
    }
}

#[test]
fn lpm_json_schema_documents_runtime_only_sync_authority_constraints() {
    let validator = lpm_json_validator();
    let noncanonical_registry = serde_json::json!({
        "vaultSync": {
            "authorityCheckpoints": {
                "personal": {
                    "https://LPM.dev/": {
                        "account-1": {"version": 1},
                    },
                },
            },
        },
    });
    assert!(validator.is_valid(&noncanonical_registry));
    let manifest = lpm_vault::vault_id::VaultManifestSnapshot::from_parts(
        None,
        None,
        Some(noncanonical_registry["vaultSync"].clone()),
    );
    assert!(
        manifest
            .personal_sync_principal_for_registry("https://lpm.dev")
            .is_err(),
        "runtime must enforce canonical Registry property names",
    );

    let multibyte_principal = "é".repeat(65);
    let oversized_principal = serde_json::json!({
        "vaultSync": {
            "authorityCheckpoints": {
                "personal": {
                    "https://lpm.dev": {
                        multibyte_principal: {"version": 1},
                    },
                },
            },
        },
    });
    assert!(validator.is_valid(&oversized_principal));
    let manifest = lpm_vault::vault_id::VaultManifestSnapshot::from_parts(
        None,
        None,
        Some(oversized_principal["vaultSync"].clone()),
    );
    assert!(
        manifest
            .personal_sync_principal_for_registry("https://lpm.dev")
            .is_err(),
        "runtime must enforce the principal ID UTF-8 byte limit",
    );

    let multibyte_organization = "é".repeat(65);
    let oversized_organization = serde_json::json!({
        "vaultSync": {
            "authorityCheckpoints": {
                "organizations": {
                    (&multibyte_organization): {},
                },
            },
        },
    });
    assert!(validator.is_valid(&oversized_organization));
    let manifest = lpm_vault::vault_id::VaultManifestSnapshot::from_parts(
        None,
        None,
        Some(oversized_organization["vaultSync"].clone()),
    );
    assert!(
        manifest
            .org_sync_principal_for_registry(&multibyte_organization, "https://lpm.dev",)
            .is_err(),
        "runtime must enforce the organization slug UTF-8 byte limit",
    );

    let principals = (0..33)
        .map(|index| {
            (
                format!("account-{index}"),
                serde_json::json!({"version": 1}),
            )
        })
        .collect::<serde_json::Map<_, _>>();
    let global_capacity = serde_json::json!({
        "vaultSync": {
            "authorityCheckpoints": {
                "personal": {
                    "https://one.example": principals,
                    "https://two.example": principals,
                },
            },
        },
    });
    assert!(validator.is_valid(&global_capacity));
    let manifest = lpm_vault::vault_id::VaultManifestSnapshot::from_parts(
        None,
        None,
        Some(global_capacity["vaultSync"].clone()),
    );
    assert!(
        manifest
            .personal_sync_principal_for_registry("https://one.example")
            .is_err(),
        "runtime must enforce the global authority-checkpoint leaf limit",
    );
}

#[test]
fn lpm_json_schema_accepts_valid_sync_authority_metadata() {
    let validator = lpm_json_validator();
    let document = serde_json::json!({
        "vaultSync": {
            "personalVersion": 7,
            "personalPlatformBindings": {
                "https://lpm.dev": {
                    "registryUrl": "https://lpm.dev",
                    "principalId": "account-1",
                },
            },
            "authorityCheckpoints": {
                "personal": {
                    "https://lpm.dev": {
                        "account-1": {
                            "version": 7,
                            "syncedAt": "2026-09-04T00:00:00Z",
                        },
                    },
                },
                "organizations": {
                    "acme": {
                        "https://lpm.dev": {
                            "11111111-1111-4111-8111-111111111111": {
                                "version": 3,
                                "syncedAt": "2026-09-04T00:00:00Z",
                            },
                        },
                    },
                },
            },
        },
    });

    assert!(
        validator.is_valid(&document),
        "published schema rejected valid sync authority metadata",
    );
}

#[test]
fn service_schema_and_parser_reject_invalid_service_bounds() {
    let validator = lpm_json_validator();
    let mut invalid = vec![
        serde_json::json!({"services":{"web":{"command":"node server.js", "port":0}}}),
        serde_json::json!({"services":{"web":{"command":"node server.js", "port":65536}}}),
        serde_json::json!({"services":{"web":{"command":"node server.js", "readyPort":0}}}),
        serde_json::json!({"services":{"web":{"command":"node server.js", "readyTimeout":0}}}),
        serde_json::json!({"services":{"web":{"command":"node server.js", "readyTimeout":3601}}}),
        serde_json::json!({"services":{"web":{"command":" \t\n"}}}),
        serde_json::json!({"services":{"1web":{"command":"node server.js"}}}),
        serde_json::json!({"services":{"web.dot":{"command":"node server.js"}}}),
        serde_json::json!({"services":{"é":{"command":"node server.js"}}}),
    ];
    invalid.push(serde_json::json!({"services":{ "a".repeat(65): {"command":"node server.js"}}}));
    let services: serde_json::Map<String, serde_json::Value> = (0..257)
        .map(|i| {
            (
                format!("s{i}"),
                serde_json::json!({"command":"node server.js"}),
            )
        })
        .collect();
    invalid.push(serde_json::json!({"services":services}));
    for document in invalid {
        assert!(!validator.is_valid(&document), "schema accepted {document}");
        assert!(
            lpm_runner::lpm_json::parse_lpm_json(&document.to_string()).is_err(),
            "parser accepted {document}"
        );
    }
}

#[test]
fn service_schema_and_parser_accept_valid_service_bounds() {
    let validator = lpm_json_validator();
    for timeout in [1, 30, 3600] {
        for port in [1, 65535] {
            let document = serde_json::json!({"services":{"Web_1-test":{"command":" node server.js ","port":port,"readyPort":port,"readyTimeout":timeout}}});
            assert!(validator.is_valid(&document), "schema rejected {document}");
            assert!(
                lpm_runner::lpm_json::parse_lpm_json(&document.to_string()).is_ok(),
                "parser rejected {document}"
            );
        }
    }
    let services: serde_json::Map<String, serde_json::Value> = (0..256)
        .map(|i| {
            (
                format!("s{i}"),
                serde_json::json!({"command":"node server.js"}),
            )
        })
        .collect();
    let document = serde_json::json!({"services":services});
    assert!(validator.is_valid(&document));
    assert!(lpm_runner::lpm_json::parse_lpm_json(&document.to_string()).is_ok());
}

#[test]
fn env_schema_editor_rejects_secret_literal_defaults_and_enums() {
    let validator = lpm_json_validator();
    for literal in [
        serde_json::json!({"default":"private"}),
        serde_json::json!({"enum":["private"]}),
    ] {
        let mut rule = literal;
        rule["secret"] = serde_json::json!(true);
        assert!(!validator.is_valid(&serde_json::json!({"envSchema":{"vars":{"TOKEN":rule}}})));
    }
}

#[test]
fn prefix_schema_and_runtime_agree_on_prefix_shape_and_uniqueness() {
    let validator = lpm_json_validator();
    for (prefixes, valid) in [
        (serde_json::json!(["_"]), true),
        (serde_json::json!(["APP_"]), true),
        (serde_json::json!(["APP_", "APP_"]), false),
        (serde_json::json!([""]), false),
        (serde_json::json!(["APP"]), false),
        (serde_json::json!(["BAD-PREFIX_"]), false),
        (serde_json::json!(["1BAD_"]), false),
    ] {
        let document = serde_json::json!({"envSchema":{"clientPrefixes":prefixes,"vars":{}}});
        assert_eq!(validator.is_valid(&document), valid, "{document}");
        let parsed = lpm_runner::lpm_json::parse_lpm_json(&document.to_string());
        assert_eq!(parsed.is_ok(), valid, "{document}");
    }
}

#[test]
fn editor_schema_accepts_scope_shapes_and_rejects_unsafe_selectors() {
    let validator = lpm_json_validator();
    for rule in [
        serde_json::json!({"requiredIn":[{"environment":["production"],"stage":["build"],"service":["api"]}]}),
        serde_json::json!({"defaultsIn":[{"when":{"stage":["test"]},"value":"line\nvalue"}]}),
        serde_json::json!({"secret":true,"defaultsIn":[]}),
    ] {
        assert!(
            validator.is_valid(&serde_json::json!({"envSchema":{"vars":{"VALUE":rule}}})),
            "editor rejected {rule}"
        );
    }
    for rule in [
        serde_json::json!({"requiredIn":[{}]}),
        serde_json::json!({"requiredIn":[{"stage":null}]}),
        serde_json::json!({"requiredIn":[{"stage":[]}]}),
        serde_json::json!({"requiredIn":[{"stage":["deploy"]}]}),
        serde_json::json!({"requiredIn":[{"environment":["../production"]}]}),
        serde_json::json!({"requiredIn":[{"service":["__index__"]}]}),
        serde_json::json!({"requiredIn":[{"service":["api","api"]}]}),
        serde_json::json!({"defaultsIn":[{"when":{"stage":["test"]},"value":"unsafe\u{0000}"}]}),
        serde_json::json!({"secret":true,"defaultsIn":[{"when":{"stage":["test"]},"value":"private"}]}),
    ] {
        assert!(
            !validator.is_valid(&serde_json::json!({"envSchema":{"vars":{"VALUE":rule}}})),
            "editor accepted {rule}"
        );
    }
}
