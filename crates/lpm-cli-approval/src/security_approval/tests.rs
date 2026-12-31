use super::prelude::*;
use super::test_support::{audit_details, guarded_attempts, with_test_env};
use super::*;
use tempfile::tempdir;

fn with_file_secret_env<T>(dir: &Path, f: impl FnOnce() -> T) -> T {
    with_test_env(dir, || {
        unsafe {
            std::env::remove_var(TEST_SECRET_ENV);
            std::env::set_var("LPM_FORCE_FILE_VAULT", "1");
        }
        f()
    })
}

fn with_lpm_home<T>(home: &Path, f: impl FnOnce() -> T) -> T {
    struct RestoreLpmHome(Option<std::ffi::OsString>);

    impl Drop for RestoreLpmHome {
        fn drop(&mut self) {
            unsafe {
                match self.0.as_ref() {
                    Some(value) => std::env::set_var("LPM_HOME", value),
                    None => std::env::remove_var("LPM_HOME"),
                }
            }
        }
    }

    let _restore = RestoreLpmHome(std::env::var_os("LPM_HOME"));
    unsafe {
        std::env::set_var("LPM_HOME", home);
    }
    f()
}

fn without_test_native_auth<T>(f: impl FnOnce() -> T) -> T {
    struct RestoreTestAuth(Option<std::ffi::OsString>);

    impl Drop for RestoreTestAuth {
        fn drop(&mut self) {
            unsafe {
                match self.0.as_ref() {
                    Some(value) => std::env::set_var(TEST_AUTH_RESULT_ENV, value),
                    None => std::env::remove_var(TEST_AUTH_RESULT_ENV),
                }
            }
        }
    }

    let _restore = RestoreTestAuth(std::env::var_os(TEST_AUTH_RESULT_ENV));
    unsafe {
        std::env::remove_var(TEST_AUTH_RESULT_ENV);
    }
    f()
}

fn write_managed_policy(dir: &Path, body: &str) {
    let policy_path = dir.join("managed-security-policy.toml");
    std::fs::write(policy_path, body).unwrap();
}

fn firewall_global_config(mode: &str) -> lpm_cli_config::global_config::GlobalConfig {
    let mut firewall = toml::map::Map::new();
    firewall.insert(
        lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_MODE_KEY.to_string(),
        toml::Value::String(mode.to_string()),
    );
    let mut table = toml::map::Map::new();
    table.insert(
        lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_SECTION.to_string(),
        toml::Value::Table(firewall),
    );
    lpm_cli_config::global_config::GlobalConfig::from_table(table)
}

fn firewall_policy_global_config(
    mode: &str,
    policies: &[(&str, &str)],
) -> lpm_cli_config::global_config::GlobalConfig {
    let mut config = firewall_global_config(mode);
    let mut policy_table = toml::map::Map::new();
    for (key, action) in policies {
        policy_table.insert(
            (*key).to_string(),
            toml::Value::String((*action).to_string()),
        );
    }
    let mut npm = toml::map::Map::new();
    npm.insert(
        lpm_cli_config::npm_firewall_config::FIREWALL_NPM_POLICIES_CONFIG_SECTION.to_string(),
        toml::Value::Table(policy_table),
    );
    config
        .table_mut()
        .get_mut(lpm_cli_config::npm_firewall_config::FIREWALL_CONFIG_SECTION)
        .and_then(toml::Value::as_table_mut)
        .unwrap()
        .insert(
            lpm_cli_config::npm_firewall_config::FIREWALL_NPM_CONFIG_SECTION.to_string(),
            toml::Value::Table(npm),
        );
    config
}

fn approve_enforced_firewall(policies: &[(&str, &str)]) {
    persist_authorized_posture(&AuthorizedPosture {
        firewall_mode: lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
            .as_str()
            .to_string(),
        firewall_policies: policies
            .iter()
            .map(|(key, action)| ((*key).to_string(), (*action).to_string()))
            .collect(),
        ..AuthorizedPosture::default()
    })
    .unwrap();
}

#[test]
fn authorized_posture_round_trips_through_signed_store() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let posture = AuthorizedPosture {
            script_policy: "allow".into(),
            minimum_release_age_secs: 0,
            sandbox_mode: "none".into(),
            ..AuthorizedPosture::default()
        };
        persist_authorized_posture(&posture).unwrap();
        let loaded = load_authorized_posture().unwrap();
        assert_eq!(loaded.script_policy(), ScriptPolicy::Allow);
        assert_eq!(loaded.minimum_release_age_secs(), 0);
        assert_eq!(loaded.sandbox_mode(), ResolvedSandboxMode::None);
    });
}

#[test]
fn authorized_posture_disables_install_time_source_analysis_by_default() {
    assert!(!AuthorizedPosture::default().install_time_source_analysis());
}

#[test]
fn persistent_source_analysis_disable_is_signed_and_reenable_strengthens_without_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        authorize_persistent_install_time_source_analysis(
            false,
            false,
            "lpm config source-analysis --set false",
        )
        .unwrap();
        assert!(
            !load_authorized_posture()
                .unwrap()
                .install_time_source_analysis()
        );

        without_test_native_auth(|| {
            authorize_persistent_install_time_source_analysis(
                true,
                true,
                "lpm config source-analysis --set true",
            )
        })
        .unwrap();
        assert!(
            load_authorized_posture()
                .unwrap()
                .install_time_source_analysis()
        );
    });
}

#[test]
fn authorized_posture_leaves_the_socket_dev_firewall_off_by_default() {
    assert!(!AuthorizedPosture::default().socket_firewall());
}

#[test]
fn turning_the_socket_dev_firewall_on_needs_no_approval_and_turning_it_off_is_signed() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        without_test_native_auth(|| {
            authorize_persistent_socket_firewall(true, true, "lpm config set socket.firewall true")
        })
        .unwrap();
        assert!(load_authorized_posture().unwrap().socket_firewall());

        authorize_persistent_socket_firewall(false, false, "lpm config set socket.firewall false")
            .unwrap();

        assert!(!load_authorized_posture().unwrap().socket_firewall());
        assert_eq!(guarded_attempts(), 1);
    });
}

#[test]
fn turning_the_socket_dev_firewall_off_unattended_needs_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        authorize_persistent_socket_firewall(true, true, "lpm config set socket.firewall true")
            .unwrap();

        let error = without_test_native_auth(|| {
            authorize_persistent_socket_firewall(
                false,
                true,
                "lpm config set socket.firewall false",
            )
        })
        .unwrap_err();

        assert!(matches!(
            error,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["socket-firewall-disable"]
        ));
        assert!(load_authorized_posture().unwrap().socket_firewall());
    });
}

#[test]
fn a_managed_socket_dev_firewall_policy_holds_the_firewall_on() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "[socket]\nfirewall = true\n");

        let effective = load_effective_authorized_posture().unwrap();
        assert!(effective.posture.socket_firewall());
        assert_eq!(
            effective.sources.socket_firewall,
            PostureSourceKind::ManagedPolicy
        );
        assert!(
            effective
                .managed_policy
                .unwrap()
                .enforced_controls
                .contains(&"socket.firewall".to_string())
        );

        let error = authorize_persistent_socket_firewall(
            false,
            false,
            "lpm config set socket.firewall false",
        )
        .unwrap_err();
        assert_eq!(error.error_code(), "managed_policy_denied");
        assert!(error.to_string().contains("socket.firewall"), "{error}");
    });
}

#[test]
fn a_managed_policy_whose_socket_dev_firewall_is_not_a_boolean_is_refused() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        for body in ["socket = true\n", "[socket]\nfirewall = \"yes\"\n"] {
            write_managed_policy(temp.path(), body);
            assert!(load_effective_authorized_posture().is_err(), "{body}");
        }
    });
}

#[test]
fn authorized_posture_leaves_trust_policy_off_by_default() {
    assert_eq!(
        AuthorizedPosture::default().trust_policy(),
        lpm_common::TrustPolicyMode::Off
    );
}

#[test]
fn enabling_trust_policy_needs_no_approval_and_disabling_is_signed() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        without_test_native_auth(|| {
            authorize_persistent_trust_policy(
                lpm_common::TrustPolicyMode::NoDowngrade,
                None,
                true,
                "lpm config trust-policy --set no-downgrade",
            )
        })
        .unwrap();
        assert_eq!(
            load_authorized_posture().unwrap().trust_policy(),
            lpm_common::TrustPolicyMode::NoDowngrade
        );

        authorize_persistent_trust_policy(
            lpm_common::TrustPolicyMode::Off,
            Some(lpm_common::TrustPolicyMode::NoDowngrade),
            false,
            "lpm config trust-policy --set off",
        )
        .unwrap();
        assert_eq!(
            load_authorized_posture().unwrap().trust_policy(),
            lpm_common::TrustPolicyMode::Off
        );
        assert_eq!(guarded_attempts(), 1);
    });
}

#[test]
fn disabling_trust_policy_unattended_requires_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        authorize_persistent_trust_policy(
            lpm_common::TrustPolicyMode::NoDowngrade,
            None,
            true,
            "lpm config trust-policy --set no-downgrade",
        )
        .unwrap();

        let error = without_test_native_auth(|| {
            authorize_persistent_trust_policy(
                lpm_common::TrustPolicyMode::Off,
                Some(lpm_common::TrustPolicyMode::NoDowngrade),
                true,
                "lpm config trust-policy --set off",
            )
        })
        .unwrap_err();

        assert!(matches!(
            error,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));
        assert_eq!(
            load_authorized_posture().unwrap().trust_policy(),
            lpm_common::TrustPolicyMode::NoDowngrade
        );
    });
}

#[test]
fn managed_trust_policy_holds_no_downgrade_and_refuses_weakening() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "trust-policy = \"no-downgrade\"\n");

        let effective = load_effective_authorized_posture().unwrap();
        assert_eq!(
            effective.posture.trust_policy(),
            lpm_common::TrustPolicyMode::NoDowngrade
        );
        assert_eq!(
            effective.sources.trust_policy,
            PostureSourceKind::ManagedPolicy
        );
        assert!(
            effective
                .managed_policy
                .unwrap()
                .enforced_controls
                .contains(&"trust-policy".to_string())
        );

        let error = authorize_persistent_trust_policy(
            lpm_common::TrustPolicyMode::Off,
            None,
            false,
            "lpm config set trust-policy off",
        )
        .unwrap_err();
        assert_eq!(error.error_code(), "managed_policy_denied");
        assert!(error.to_string().contains("trust-policy"), "{error}");
    });
}

#[test]
fn managed_policy_with_invalid_trust_policy_is_refused() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        for body in ["trust-policy = true\n", "trust-policy = \"strict\"\n"] {
            write_managed_policy(temp.path(), body);
            assert!(load_effective_authorized_posture().is_err(), "{body}");
        }
    });
}

#[test]
fn runtime_trust_policy_inherits_approved_posture_when_config_omits_key_and_blocks_weaker_config() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        authorize_persistent_trust_policy(
            lpm_common::TrustPolicyMode::NoDowngrade,
            None,
            true,
            "lpm config trust-policy --set no-downgrade",
        )
        .unwrap();

        let inherited = resolve_runtime_trust_policy(
            &project,
            true,
            lpm_cli_config::trust_policy_config::TrustPolicyRequest {
                mode: lpm_common::TrustPolicyMode::Off,
                source: lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Default,
            },
        )
        .unwrap();
        assert_eq!(inherited, lpm_common::TrustPolicyMode::NoDowngrade);

        let error = without_test_native_auth(|| {
            resolve_runtime_trust_policy(
                &project,
                true,
                lpm_cli_config::trust_policy_config::TrustPolicyRequest {
                    mode: lpm_common::TrustPolicyMode::Off,
                    source: lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config,
                },
            )
        })
        .unwrap_err();
        assert!(matches!(
            error,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));
    });
}

#[test]
fn looser_managed_trust_policy_does_not_allow_unapproved_weakening_of_local_signed_posture() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        authorize_persistent_trust_policy(
            lpm_common::TrustPolicyMode::NoDowngrade,
            None,
            true,
            "lpm config trust-policy --set no-downgrade",
        )
        .unwrap();
        write_managed_policy(temp.path(), "trust-policy = \"off\"\n");

        let error = without_test_native_auth(|| {
            authorize_persistent_trust_policy(
                lpm_common::TrustPolicyMode::Off,
                None,
                true,
                "lpm config set trust-policy off",
            )
        })
        .unwrap_err();
        assert!(matches!(
            error,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));
        assert_eq!(
            load_authorized_posture().unwrap().trust_policy(),
            lpm_common::TrustPolicyMode::NoDowngrade
        );
    });
}

#[test]
fn explicit_enable_under_matching_managed_trust_policy_persists_local_signed_posture() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "trust-policy = \"no-downgrade\"\n");
        without_test_native_auth(|| {
            authorize_persistent_trust_policy(
                lpm_common::TrustPolicyMode::NoDowngrade,
                None,
                true,
                "lpm config trust-policy --set no-downgrade",
            )
        })
        .unwrap();
        std::fs::remove_file(temp.path().join("managed-security-policy.toml")).unwrap();
        assert_eq!(
            load_authorized_posture().unwrap().trust_policy(),
            lpm_common::TrustPolicyMode::NoDowngrade
        );
    });
}

#[test]
fn pre_existing_config_no_downgrade_without_signed_store_requires_approval_to_disable() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let error = without_test_native_auth(|| {
            authorize_persistent_trust_policy(
                lpm_common::TrustPolicyMode::Off,
                Some(lpm_common::TrustPolicyMode::NoDowngrade),
                true,
                "lpm config set trust-policy off",
            )
        })
        .unwrap_err();
        assert!(matches!(
            error,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));
    });
}

#[test]
fn unknown_stored_trust_policy_mode_fails_closed_to_no_downgrade() {
    let posture = AuthorizedPosture {
        trust_policy: "future-strict".to_string(),
        ..AuthorizedPosture::default()
    };
    assert_eq!(
        posture.trust_policy(),
        lpm_common::TrustPolicyMode::NoDowngrade
    );
}

#[test]
fn force_security_floor_enforces_local_signed_trust_policy_under_looser_managed_policy() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        authorize_persistent_trust_policy(
            lpm_common::TrustPolicyMode::NoDowngrade,
            None,
            true,
            "lpm config trust-policy --set no-downgrade",
        )
        .unwrap();
        write_managed_policy(temp.path(), "trust-policy = \"off\"\n");

        let table: toml::Table = toml::from_str("force-security-floor = true\n").unwrap();
        let global = lpm_cli_config::global_config::GlobalConfig::from_table(table);
        let error = crate::security_floor::reject_looser_trust_policy_write(
            &global,
            lpm_common::TrustPolicyMode::Off,
        )
        .unwrap_err();
        assert_eq!(error.error_code(), "security_floor");
    });
}

#[test]
fn trust_policy_ignore_after_enabling_or_shortening_requires_approval_while_lengthening_or_clearing_is_free()
 {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let error = without_test_native_auth(|| {
            authorize_persistent_trust_policy_ignore_after(
                Some(30 * 86_400),
                None,
                true,
                "lpm config trust-policy-ignore-after --set 30d",
            )
        })
        .unwrap_err();
        assert!(matches!(
            error,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));

        authorize_persistent_trust_policy_ignore_after(
            Some(30 * 86_400),
            None,
            false,
            "lpm config trust-policy-ignore-after --set 30d",
        )
        .unwrap();
        assert_eq!(
            load_authorized_posture()
                .unwrap()
                .trust_policy_ignore_after_secs(),
            Some(30 * 86_400)
        );

        without_test_native_auth(|| {
            authorize_persistent_trust_policy_ignore_after(
                Some(180 * 86_400),
                None,
                true,
                "lpm config trust-policy-ignore-after --set 180d",
            )
        })
        .unwrap();
        assert_eq!(
            load_authorized_posture()
                .unwrap()
                .trust_policy_ignore_after_secs(),
            Some(180 * 86_400)
        );

        let shorten_err = without_test_native_auth(|| {
            authorize_persistent_trust_policy_ignore_after(
                Some(60 * 86_400),
                None,
                true,
                "lpm config trust-policy-ignore-after --set 60d",
            )
        })
        .unwrap_err();
        assert!(matches!(
            shorten_err,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));

        without_test_native_auth(|| {
            authorize_persistent_trust_policy_ignore_after(
                None,
                None,
                true,
                "lpm config trust-policy-ignore-after --set off",
            )
        })
        .unwrap();
        assert_eq!(
            load_authorized_posture()
                .unwrap()
                .trust_policy_ignore_after_secs(),
            None
        );
    });
}

#[test]
fn adding_trust_policy_exclusion_requires_approval_even_when_trust_policy_is_off_and_removing_is_free()
 {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let error = without_test_native_auth(|| {
            authorize_persistent_trust_policy_exclusion(
                "legacy-pkg@1.0.0",
                true,
                true,
                "lpm config trust-policy-exclude add legacy-pkg@1.0.0",
            )
        })
        .unwrap_err();
        assert!(matches!(
            error,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));

        authorize_persistent_trust_policy_exclusion(
            "legacy-pkg@1.0.0",
            true,
            false,
            "lpm config trust-policy-exclude add legacy-pkg@1.0.0",
        )
        .unwrap();
        assert_eq!(
            load_authorized_posture().unwrap().trust_policy_exclude,
            vec!["legacy-pkg@1.0.0".to_string()]
        );

        without_test_native_auth(|| {
            authorize_persistent_trust_policy_exclusion(
                "legacy-pkg@1.0.0",
                false,
                true,
                "lpm config trust-policy-exclude remove legacy-pkg@1.0.0",
            )
        })
        .unwrap();
        assert!(
            load_authorized_posture()
                .unwrap()
                .trust_policy_exclude
                .is_empty()
        );
    });
}

#[test]
fn runtime_unapproved_trust_policy_exclude_and_shorter_ignore_after_require_unlock() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        let exclude_err = without_test_native_auth(|| {
            ensure_runtime_trust_policy_excludes_authorized(
                &project,
                true,
                &["legacy-pkg@1.0.0".to_string()],
            )
        })
        .unwrap_err();
        assert!(matches!(
            exclude_err,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));

        let ignore_err = without_test_native_auth(|| {
            resolve_runtime_trust_policy_ignore_after(
                &project,
                true,
                lpm_cli_config::trust_policy_config::TrustPolicyIgnoreAfterRequest {
                    secs: Some(86_400),
                    source: lpm_cli_config::trust_policy_config::TrustPolicyRequestSource::Config,
                },
            )
        })
        .unwrap_err();
        assert!(matches!(
            ignore_err,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["trust-policy-disable"]
        ));
    });
}

#[test]
fn managed_trust_policy_without_ignore_after_blocks_local_ignore_after_weakening() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "trust-policy = \"no-downgrade\"\n");

        let effective = load_effective_authorized_posture().unwrap();
        assert_eq!(effective.posture.trust_policy_ignore_after_secs(), None);
        assert_eq!(
            effective.sources.trust_policy_ignore_after_secs,
            PostureSourceKind::ManagedPolicy
        );

        let err = authorize_persistent_trust_policy_ignore_after(
            Some(60),
            None,
            true,
            "lpm config trust-policy-ignore-after --set 60s",
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    });
}

#[test]
fn managed_trust_policy_clears_previously_approved_exclusions_at_runtime() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        authorize_persistent_trust_policy_exclusion(
            "legacy-pkg@1.0.0",
            true,
            true,
            "lpm config trust-policy-exclude add legacy-pkg@1.0.0",
        )
        .unwrap();
        assert_eq!(
            load_authorized_posture().unwrap().trust_policy_exclude,
            vec!["legacy-pkg@1.0.0".to_string()]
        );

        write_managed_policy(temp.path(), "trust-policy = \"no-downgrade\"\n");

        let effective = load_effective_authorized_posture().unwrap();
        assert!(effective.posture.trust_policy_exclude.is_empty());

        let err = without_test_native_auth(|| {
            ensure_runtime_trust_policy_excludes_authorized(
                &project,
                true,
                &["legacy-pkg@1.0.0".to_string()],
            )
        })
        .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    });
}

#[test]
fn tightening_under_looser_managed_ignore_after_still_guards_local_signed_posture() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        // Local signed posture is None (strictest), while managed policy permits 180d.
        persist_authorized_posture(&AuthorizedPosture::default()).unwrap();
        write_managed_policy(
            temp.path(),
            "trust-policy = \"no-downgrade\"\ntrust-policy-ignore-after-secs = 15552000\n",
        );

        // Requesting 365d tightens relative to 180d managed window, but loosens local None.
        let err = without_test_native_auth(|| {
            authorize_persistent_trust_policy_ignore_after(
                Some(365 * 86_400),
                None,
                true,
                "lpm config trust-policy-ignore-after --set 1y",
            )
        })
        .unwrap_err();
        assert!(matches!(err, LpmError::SecurityApprovalRequired(_)));
        assert_eq!(
            load_authorized_posture()
                .unwrap()
                .trust_policy_ignore_after_secs(),
            None
        );
    });
}

#[test]
fn managed_ignore_after_only_policy_names_ignore_after_key_in_error() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "trust-policy-ignore-after-secs = 31536000\n");

        let err = authorize_persistent_trust_policy_ignore_after(
            Some(86_400),
            None,
            true,
            "lpm config trust-policy-ignore-after --set 1d",
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
        assert!(
            err.to_string().contains("trust-policy-ignore-after-secs"),
            "expected error to name trust-policy-ignore-after-secs, got: {err}"
        );
    });
}

#[test]
fn force_floor_allows_tightening_inherited_ignore_after_and_blocks_loosening_delete() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "trust-policy-ignore-after-secs = 2592000\n");

        // Absent config key inherits managed 30d; tightening to 180d is allowed under force floor.
        let absent_table: toml::Table = toml::from_str("force-security-floor = true\n").unwrap();
        let absent_global = lpm_cli_config::global_config::GlobalConfig::from_table(absent_table);
        crate::security_floor::reject_looser_trust_policy_ignore_after_write(
            &absent_global,
            Some(180 * 86_400),
        )
        .expect("tightening an inherited ignore-after window must be allowed under force floor");

        // Explicit local 0 under managed 30d blocks loosening back to managed 30d.
        let strict_table: toml::Table =
            toml::from_str("force-security-floor = true\ntrust-policy-ignore-after-secs = 0\n")
                .unwrap();
        let strict_global = lpm_cli_config::global_config::GlobalConfig::from_table(strict_table);
        let err = crate::security_floor::reject_looser_trust_policy_ignore_after_write(
            &strict_global,
            Some(2_592_000),
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "security_floor");
    });
}

#[test]
fn quote_shell_arg_quotes_shell_metacharacters_and_preserves_plain_names() {
    assert_eq!(quote_shell_arg("lodash@4.17.21"), "lodash@4.17.21");
    assert_eq!(quote_shell_arg("@scope/pkg-1_2+3"), "@scope/pkg-1_2+3");
    let wildcard = quote_shell_arg("@org/*");
    assert!(wildcard.starts_with('\'') || wildcard.starts_with('"'));
    let subshell = quote_shell_arg("@org/$(id)");
    assert!(subshell.starts_with('\'') || subshell.starts_with('"'));
}

#[test]
fn block_exotic_subdeps_defaults_enabled_requires_approval_to_disable_and_respects_managed_policy()
{
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        assert!(AuthorizedPosture::default().block_exotic_subdeps());

        let disable_err = without_test_native_auth(|| {
            authorize_persistent_block_exotic_subdeps(
                false,
                true,
                "lpm config exotic-subdeps --set false",
            )
        })
        .unwrap_err();
        assert!(matches!(
            disable_err,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["exotic-subdeps-disable"]
        ));

        authorize_persistent_block_exotic_subdeps(
            false,
            false,
            "lpm config exotic-subdeps --set false",
        )
        .unwrap();
        assert!(!load_authorized_posture().unwrap().block_exotic_subdeps());

        without_test_native_auth(|| {
            authorize_persistent_block_exotic_subdeps(
                true,
                true,
                "lpm config exotic-subdeps --set true",
            )
        })
        .unwrap();
        assert!(load_authorized_posture().unwrap().block_exotic_subdeps());

        let runtime_err = without_test_native_auth(|| {
            resolve_runtime_block_exotic_subdeps(
                &project,
                true,
                lpm_cli_config::exotic_subdeps_config::ExoticSubdepsRequest {
                    enabled: false,
                    source:
                        lpm_cli_config::exotic_subdeps_config::ExoticSubdepsRequestSource::Config,
                },
            )
        })
        .unwrap_err();
        assert!(matches!(
            runtime_err,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["exotic-subdeps-disable"]
        ));

        write_managed_policy(temp.path(), "block-exotic-subdeps = true\n");
        let managed_err = authorize_persistent_block_exotic_subdeps(
            false,
            false,
            "lpm config exotic-subdeps --set false",
        )
        .unwrap_err();
        assert_eq!(managed_err.error_code(), "managed_policy_denied");
    });
}

#[test]
fn looser_managed_block_exotic_subdeps_still_guards_local_signed_true_posture() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            block_exotic_subdeps: true,
            ..AuthorizedPosture::default()
        })
        .unwrap();
        write_managed_policy(temp.path(), "block-exotic-subdeps = false\n");

        let err = without_test_native_auth(|| {
            authorize_persistent_block_exotic_subdeps(
                false,
                true,
                "lpm config exotic-subdeps --set false",
            )
        })
        .unwrap_err();
        assert!(matches!(err, LpmError::SecurityApprovalRequired(_)));
        assert!(load_authorized_posture().unwrap().block_exotic_subdeps());
    });
}

#[test]
fn runtime_source_analysis_disable_requires_project_unlock_when_posture_is_enabled() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            install_time_source_analysis: true,
            ..AuthorizedPosture::default()
        })
        .unwrap();
        let error = ensure_runtime_install_time_source_analysis_authorized(&project, true, false)
            .unwrap_err();

        assert_eq!(error.error_code(), "security_approval_required");
        assert!(matches!(
            error,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["source-analysis-disable"]
        ));
    });
}

#[test]
fn managed_source_analysis_policy_blocks_persistent_disable() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "install-time-source-analysis = true\n");

        let error = authorize_persistent_install_time_source_analysis(
            false,
            false,
            "lpm config source-analysis --set false",
        )
        .unwrap_err();

        assert_eq!(error.error_code(), "managed_policy_denied");
        assert!(error.to_string().contains("install-time-source-analysis"));
    });
}

#[test]
fn load_authorized_posture_does_not_create_secret_when_existing_file_cannot_verify() {
    let temp = tempdir().unwrap();
    with_file_secret_env(temp.path(), || {
        let path = approved_posture_path().unwrap();
        let posture = AuthorizedPosture::default();
        let envelope = SignedEnvelope {
            payload: posture,
            signature: "00".repeat(32),
        };
        std::fs::write(&path, serde_json::to_string_pretty(&envelope).unwrap()).unwrap();

        let err = load_authorized_posture().unwrap_err();

        assert_eq!(err.error_code(), "security_approval_store");
        assert!(
            err.to_string().contains("signature") || err.to_string().contains("signing secret"),
            "unexpected error: {err}",
        );
        assert!(
            !signing_secret_path().unwrap().exists(),
            "verification must not create a replacement signing secret",
        );
    });
}

#[test]
fn persist_authorized_posture_creates_secret_for_new_signed_state() {
    let temp = tempdir().unwrap();
    with_file_secret_env(temp.path(), || {
        assert!(!signing_secret_path().unwrap().exists());

        persist_authorized_posture(&AuthorizedPosture::default()).unwrap();

        assert!(
            signing_secret_path().unwrap().exists(),
            "signing new state must create the signing secret",
        );
        load_authorized_posture().unwrap();
    });
}

#[test]
fn repair_security_state_quarantines_existing_state_when_secret_is_missing() {
    let temp = tempdir().unwrap();
    with_file_secret_env(temp.path(), || {
        let path = approved_posture_path().unwrap();
        let posture = AuthorizedPosture::default();
        let envelope = SignedEnvelope {
            payload: posture,
            signature: "00".repeat(32),
        };
        std::fs::write(&path, serde_json::to_string_pretty(&envelope).unwrap()).unwrap();

        let report = repair_security_state().unwrap();

        assert_eq!(report.quarantined.len(), 1);
        assert_eq!(
            report.quarantined[0].original_path,
            path.display().to_string()
        );
        assert_eq!(report.quarantined[0].reason, "signing secret missing");
        assert!(!path.exists());
        assert!(Path::new(&report.quarantined[0].quarantine_path).exists());
        assert!(
            !signing_secret_path().unwrap().exists(),
            "repair must not create a replacement signing secret",
        );
    });
}

#[test]
fn repair_security_state_quarantines_audit_log_when_secret_is_missing() {
    let temp = tempdir().unwrap();
    with_file_secret_env(temp.path(), || {
        let path = audit_log_path().unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "{}\n").unwrap();

        let report = repair_security_state().unwrap();

        assert_eq!(report.quarantined.len(), 1);
        assert_eq!(
            report.quarantined[0].original_path,
            path.display().to_string()
        );
        assert_eq!(report.quarantined[0].reason, "signing secret missing");
        assert!(!path.exists());
        assert!(Path::new(&report.quarantined[0].quarantine_path).exists());
    });
}

#[test]
fn unlock_grant_round_trips_and_matches_project_scope() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        let grant = create_unlock_grant(
            ApprovalScope::SandboxNone,
            &project,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &[],
        );
        persist_unlock_grant(&grant).unwrap();
        assert!(
            has_active_project_unlock(ApprovalScope::SandboxNone, &project, None, &[]).unwrap()
        );
    });
}

#[test]
fn unlock_duration_formats_compact_units() {
    assert_eq!(format_unlock_duration(600), "10m");
    assert_eq!(format_unlock_duration(3_600), "1h");
    assert_eq!(format_unlock_duration(365 * 24 * 60 * 60), "365d");
    assert_eq!(format_unlock_duration(45), "45s");
}

#[test]
fn default_unlock_bundle_excludes_trust_capability_and_floor_scopes() {
    let scopes = ApprovalScope::default_unlock_scopes();
    assert!(scopes.contains(&ApprovalScope::CooldownBypass));
    assert!(scopes.contains(&ApprovalScope::SandboxNone));
    assert!(scopes.contains(&ApprovalScope::SourceAnalysisDisable));
    assert!(scopes.contains(&ApprovalScope::SocketFirewallDisable));
    assert!(scopes.contains(&ApprovalScope::TrustPolicyDisable));
    assert!(!scopes.contains(&ApprovalScope::TrustBulkApprove));
    assert!(!scopes.contains(&ApprovalScope::TrustScopeWiden));
    assert!(!scopes.contains(&ApprovalScope::CapabilityWiden));
    assert!(!scopes.contains(&ApprovalScope::FloorEdit));
    assert!(!scopes.contains(&ApprovalScope::PackageManagerDowngrade));
}

#[test]
fn unlock_scopes_command_accepts_year_long_ttl() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        let grant = unlock_scopes_command(
            "default",
            ApprovalScope::default_unlock_scopes(),
            &project,
            UnlockTtl::from_secs(MAX_UNLOCK_TTL_SECS).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();

        assert_eq!(grant.scopes, ApprovalScope::default_unlock_scopes());
        assert_eq!(
            (grant.expires_at - grant.issued_at).whole_seconds(),
            MAX_UNLOCK_TTL_SECS as i64
        );
    });
}

#[test]
fn lock_global_scopes_command_revokes_only_requested_scopes() {
    let temp = tempdir().unwrap();

    with_test_env(temp.path(), || {
        let grant = create_global_unlock_grant_for_scopes(
            &[
                ApprovalScope::CooldownBypass,
                ApprovalScope::TrustBulkApprove,
            ],
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &[],
        );
        persist_unlock_grant(&grant).unwrap();

        let revocations =
            lock_global_scopes_command("default", ApprovalScope::default_unlock_scopes(), &[])
                .unwrap();

        assert_eq!(revocations.len(), 1);
        assert_eq!(
            revocations[0].revoked_scopes,
            vec![ApprovalScope::CooldownBypass]
        );
        assert_eq!(
            revocations[0].remaining_scopes,
            vec![ApprovalScope::TrustBulkApprove]
        );

        let grants = list_active_global_unlocks().unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].id, grant.id);
        assert_eq!(grants[0].scopes, vec![ApprovalScope::TrustBulkApprove]);
    });
}

#[test]
fn lock_project_scopes_command_matches_exact_package_sets() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        let grant = create_unlock_grant_for_scopes(
            &[ApprovalScope::ProvenanceUnverified],
            &project,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &["esbuild".to_string(), "sharp".to_string()],
        );
        persist_unlock_grant(&grant).unwrap();

        let revocations = lock_project_scopes_command(
            "provenance-unverified",
            &[ApprovalScope::ProvenanceUnverified],
            &project,
            &["esbuild".to_string()],
        )
        .unwrap();

        assert!(revocations.is_empty());
        assert!(
            has_active_project_unlock(
                ApprovalScope::ProvenanceUnverified,
                &project,
                None,
                &["esbuild".to_string(), "sharp".to_string()],
            )
            .unwrap()
        );
    });
}

#[test]
fn managed_policy_overrides_selected_floor_controls() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let posture = AuthorizedPosture {
            script_policy: "deny".into(),
            minimum_release_age_secs: DEFAULT_MIN_RELEASE_AGE_SECS,
            sandbox_mode: "default".into(),
            sandbox_allow_degraded: false,
            sigstore_verify: "deny".into(),
            ..AuthorizedPosture::default()
        };
        persist_authorized_posture(&posture).unwrap();
        write_managed_policy(
            temp.path(),
            r#"
minimum-release-age-secs = "86400"

[sandbox]
mode = "strict"

[policy]
name = "ci"
source = "test"
"#,
        );

        let effective = load_effective_authorized_posture().unwrap();
        assert_eq!(effective.posture.script_policy(), ScriptPolicy::Deny);
        assert_eq!(effective.posture.minimum_release_age_secs(), 86_400);
        assert_eq!(
            effective.posture.sandbox_mode(),
            ResolvedSandboxMode::Strict
        );
        assert_eq!(
            effective.sources.minimum_release_age_secs,
            PostureSourceKind::ManagedPolicy
        );
        assert_eq!(
            effective.sources.sandbox_mode,
            PostureSourceKind::ManagedPolicy
        );
        assert_eq!(
            effective.sources.script_policy,
            PostureSourceKind::ApprovedStore
        );
        assert_eq!(
            effective.sources.sigstore_verify,
            PostureSourceKind::ApprovedStore
        );
        assert_eq!(
            effective
                .managed_policy
                .as_ref()
                .and_then(|policy| policy.name.as_deref()),
            Some("ci")
        );
    });
}

#[test]
fn managed_policy_rejects_non_table_firewall_section() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
firewall = "enforce"

[policy]
name = "ci"
source = "test"
"#,
        );

        let err = load_effective_authorized_posture().unwrap_err();

        assert!(
            err.to_string()
                .contains("must set `[firewall]` to a TOML table"),
            "unexpected error: {err}"
        );
    });
}

#[test]
fn runtime_firewall_mode_uses_managed_policy_floor_when_config_is_absent() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"
"#,
        );
        let mode = crate::npm_firewall_runtime::resolve_runtime_firewall(
            &lpm_cli_config::global_config::GlobalConfig::empty(),
            &project,
            true,
            crate::npm_firewall_runtime::BypassRuleScope::GlobalOnly,
        )
        .unwrap()
        .mode;

        assert_eq!(
            mode,
            lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
        );
    });
}

#[test]
fn runtime_firewall_mode_rejects_explicit_config_below_managed_policy_floor() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"
"#,
        );
        let err = crate::npm_firewall_runtime::resolve_runtime_firewall(
            &firewall_global_config("off"),
            &project,
            true,
            crate::npm_firewall_runtime::BypassRuleScope::GlobalOnly,
        )
        .unwrap_err();

        assert_eq!(err.error_code(), "managed_policy_denied");
    });
}

#[test]
fn managed_firewall_protection_enforces_floor_when_lpm_home_changes() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let report = install_managed_firewall_protection(ProtectedFirewallMode::Enforce).unwrap();

        assert_eq!(report.change, ManagedProtectionChange::Enabled);
        assert_eq!(report.status.firewall_mode.as_deref(), Some("enforce"));
        let alternate_home = temp.path().join("alternate-lpm-home");
        with_lpm_home(&alternate_home, || {
            let effective = load_effective_authorized_posture().unwrap();
            assert_eq!(
                effective.posture.firewall_mode(),
                lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
            );
            assert_eq!(
                effective.sources.firewall_mode,
                PostureSourceKind::ManagedPolicy
            );
        });
    });
}

#[test]
fn managed_firewall_protection_enable_preserves_other_managed_controls() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
script-policy = "deny"
"#,
        );

        let report = install_managed_firewall_protection(ProtectedFirewallMode::Monitor).unwrap();

        assert_eq!(report.change, ManagedProtectionChange::Enabled);
        let effective = load_effective_authorized_posture().unwrap();
        assert_eq!(effective.posture.script_policy(), ScriptPolicy::Deny);
        assert_eq!(
            effective.sources.script_policy,
            PostureSourceKind::ManagedPolicy
        );
        assert_eq!(
            effective.posture.firewall_mode(),
            lpm_cli_config::npm_firewall_config::NpmFirewallMode::Monitor
        );
        assert_eq!(
            effective.sources.firewall_mode,
            PostureSourceKind::ManagedPolicy
        );
    });
}

#[test]
fn managed_firewall_protection_disable_preserves_other_managed_controls() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
script-policy = "deny"

[firewall]
mode = "enforce"
"#,
        );

        let report = remove_managed_firewall_protection().unwrap();

        assert_eq!(report.change, ManagedProtectionChange::Disabled);
        assert!(!report.status.active);
        let effective = load_effective_authorized_posture().unwrap();
        assert_eq!(effective.posture.script_policy(), ScriptPolicy::Deny);
        assert_eq!(
            effective.sources.script_policy,
            PostureSourceKind::ManagedPolicy
        );
        assert_eq!(
            effective.sources.firewall_mode,
            PostureSourceKind::BuiltinDefault
        );
    });
}

#[test]
fn managed_firewall_protection_disable_refuses_while_the_policy_sets_a_firewall_profile() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"

[firewall.npm.policies]
lpm_ai_agent_control_surface = "block"
"#,
        );

        let err = remove_managed_firewall_protection().unwrap_err();

        assert!(err.to_string().contains("[firewall.npm.policies]"), "{err}");
        let effective = load_effective_authorized_posture().unwrap();
        assert_eq!(
            effective.sources.firewall_mode,
            PostureSourceKind::ManagedPolicy
        );
    });
}

#[test]
fn security_status_does_not_report_absent_firewall_config_as_runtime_override() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"
"#,
        );
        let status = load_security_status(Some(&project), false).unwrap();

        assert!(status.active_runtime_overrides.is_empty());
    });
}

#[test]
fn persistent_weakening_rejects_when_managed_policy_owns_that_floor() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
script-policy = "deny"
"#,
        );

        let err = authorize_persistent_script_policy(
            ScriptPolicy::Allow,
            true,
            "lpm config scripts --set allow",
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
        assert!(err.to_string().contains("managed security policy"));
    });
}

#[test]
fn persistent_strict_sigstore_write_from_builtin_default_skips_signed_store() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let posture_path = approved_posture_path().unwrap();
        assert!(!posture_path.exists());

        authorize_persistent_sigstore(EnforceMode::Deny, true, "lpm config sigstore --set deny")
            .unwrap();

        assert!(
            !posture_path.exists(),
            "strict/equal writes from the builtin floor must not require native secure storage",
        );
    });
}

#[test]
fn persistent_strict_sigstore_write_revokes_existing_weaker_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let posture = AuthorizedPosture {
            sigstore_verify: "off".into(),
            ..AuthorizedPosture::default()
        };
        persist_authorized_posture(&posture).unwrap();

        authorize_persistent_sigstore(EnforceMode::Deny, true, "lpm config sigstore --set deny")
            .unwrap();

        let loaded = load_authorized_posture().unwrap();
        assert_eq!(loaded.sigstore_verify(), EnforceMode::Deny);
    });
}

#[test]
fn persistent_default_release_age_from_builtin_default_skips_signed_store() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let posture_path = approved_posture_path().unwrap();
        assert!(!posture_path.exists());

        authorize_persistent_release_age(
            DEFAULT_MIN_RELEASE_AGE_SECS,
            true,
            "lpm config release-age --set default",
        )
        .unwrap();

        assert!(
            !posture_path.exists(),
            "default release-age writes must not create a signed posture record",
        );
    });
}

#[test]
fn security_status_filters_unlocks_to_the_requested_project() {
    let temp = tempdir().unwrap();
    let project_a = temp.path().join("project-a");
    let project_b = temp.path().join("project-b");
    std::fs::create_dir_all(&project_a).unwrap();
    std::fs::create_dir_all(&project_b).unwrap();
    with_test_env(temp.path(), || {
        persist_unlock_grant(&create_unlock_grant(
            ApprovalScope::SandboxNone,
            &project_a,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &[],
        ))
        .unwrap();
        persist_unlock_grant(&create_unlock_grant(
            ApprovalScope::CooldownBypass,
            &project_b,
            DEFAULT_UNLOCK_TTL_SECS,
            Some(0),
            &[],
        ))
        .unwrap();

        let status = load_security_status(Some(&project_a), false).unwrap();
        let expected_root = canonical_project_root(&project_a);
        assert_eq!(status.target, UnlockTargetKind::Project);
        assert_eq!(status.project_root.as_deref(), Some(expected_root.as_str()));
        assert_eq!(status.active_unlocks.len(), 1);
        assert_eq!(
            status.active_unlocks[0].scopes,
            vec![ApprovalScope::SandboxNone]
        );
    });
}

#[test]
fn automation_mode_includes_json() {
    let automation = {
        let _env =
            lpm_cli_test_support::test_env::ScopedEnv::update([(TEST_AUTH_RESULT_ENV, None)]);
        is_automation(true)
    };
    assert!(automation);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_local_auth_reason_formats_prompt_as_action_phrase() {
    assert_eq!(
        super::native_auth::macos_local_auth_reason(
            "Approve cooldown-bypass for this project for 10m?"
        ),
        "approve cooldown-bypass for this project for 10m"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_local_auth_reason_uses_default_when_prompt_is_empty() {
    assert_eq!(
        super::native_auth::macos_local_auth_reason(" ? "),
        "approve this LPM security action"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_local_auth_allows_biometrics_or_password() {
    assert_eq!(
        super::native_auth::macos_local_auth_policy(),
        objc2_local_authentication::LAPolicy::DeviceOwnerAuthentication
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_local_auth_uses_default_password_fallback_title() {
    assert_eq!(super::native_auth::macos_local_auth_fallback_title(), None);
}

#[test]
fn windows_hello_availability_uses_native_prompt_when_available() {
    assert_eq!(
        super::native_auth::windows_hello_availability_action(0),
        super::native_auth::WindowsHelloAvailabilityAction::UseWindowsHello
    );
}

#[test]
fn windows_hello_availability_fails_closed_when_pin_is_not_configured() {
    assert_eq!(
        super::native_auth::windows_hello_availability_action(2),
        super::native_auth::WindowsHelloAvailabilityAction::FailClosed(
            "Windows Hello or PIN is not configured for this user"
        )
    );
}

#[test]
fn windows_hello_availability_fails_closed_when_policy_disables_verification() {
    assert_eq!(
        super::native_auth::windows_hello_availability_action(3),
        super::native_auth::WindowsHelloAvailabilityAction::FailClosed(
            "Windows Hello or PIN verification is disabled by policy"
        )
    );
}

#[test]
fn windows_hello_verification_approves_when_user_is_verified() {
    assert_eq!(
        super::native_auth::windows_hello_verification_action(0),
        super::native_auth::WindowsHelloVerificationAction::Approved
    );
}

#[test]
fn windows_hello_verification_denies_when_user_cancels() {
    assert_eq!(
        super::native_auth::windows_hello_verification_action(6),
        super::native_auth::WindowsHelloVerificationAction::Denied
    );
}

#[test]
fn project_trust_widening_requires_approval_at_runtime() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{
  "name": "demo",
  "version": "1.0.0",
  "lpm": {
    "trustedDependencies": {
      "esbuild@0.25.1": {
        "integrity": "sha512-demo",
        "scriptHash": "sha256-demo"
      }
    }
  }
}"#,
    )
    .unwrap();

    with_test_env(temp.path(), || {
        let err = ensure_project_policy_authorized(&project, true, ApprovalSource::ProjectConfig)
            .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
        assert!(
            err.to_string()
                .contains("project trust or capability state changed")
        );
    });
}

#[test]
fn project_trusted_scope_widening_requires_approval_at_runtime() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{
  "name": "demo",
  "version": "1.0.0",
  "lpm": {
    "scripts": {
      "trustedScopes": ["@myorg/*"]
    }
  }
}"#,
    )
    .unwrap();

    with_test_env(temp.path(), || {
        let err = ensure_project_policy_authorized(&project, true, ApprovalSource::ProjectConfig)
            .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
        assert!(
            err.to_string()
                .contains("project trust or capability state changed")
        );
    });
}

#[test]
fn project_capability_widening_requires_approval_at_runtime() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{
  "name": "demo",
  "version": "1.0.0",
  "lpm": {
    "scripts": {
      "readProject": "full",
      "passEnv": ["SSH_AUTH_SOCK"]
    }
  }
}"#,
    )
    .unwrap();

    with_test_env(temp.path(), || {
        let err = ensure_project_policy_authorized(&project, true, ApprovalSource::ProjectConfig)
            .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
        assert!(
            err.to_string()
                .contains("project trust or capability state changed")
        );
    });
}

#[test]
fn blocked_runtime_attempt_is_written_to_audit_log() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{
  "name": "demo",
  "version": "1.0.0",
  "lpm": {
    "scripts": {
      "trustedScopes": ["@myorg/*"]
    }
  }
}"#,
    )
    .unwrap();

    with_test_env(temp.path(), || {
        let err = ensure_project_policy_authorized(&project, true, ApprovalSource::ProjectConfig)
            .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");

        let audit_path = audit_log_path().unwrap();
        let content = std::fs::read_to_string(audit_path).unwrap();
        let envelope: SignedAuditEnvelope = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(envelope.payload.event, "guarded-attempt");
        assert!(
            envelope
                .payload
                .scopes
                .iter()
                .any(|scope| scope == "trust-scope-widen")
        );
        // Compared parsed: JSON escapes the backslashes of a Windows path.
        assert_eq!(
            envelope.payload.project_root.as_deref(),
            Some(canonical_project_root(&project).as_str())
        );
    });
}

#[test]
fn cli_trust_authorization_persists_candidate_state() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    )
    .unwrap();

    with_test_env(temp.path(), || {
        let mut bindings = std::collections::HashMap::new();
        bindings.insert(
            "esbuild@0.25.1".to_string(),
            lpm_workspace::TrustedDependencyBinding {
                integrity: Some("sha512-demo".to_string()),
                script_hash: Some("sha256-demo".to_string()),
                ..Default::default()
            },
        );
        let trusted = lpm_workspace::TrustedDependencies::Rich(bindings);
        ensure_project_trust_candidate_authorized(
            &project,
            &trusted,
            false,
            ApprovalSource::CliFlag,
        )
        .unwrap();

        let approved = load_approved_project_policy_state(&project).unwrap();
        assert!(approved.trusted_dependencies.contains_key("esbuild@0.25.1"));
    });
}

#[test]
fn managed_approval_flow_persists_project_trust_without_unlock() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    )
    .unwrap();

    with_test_env(temp.path(), || {
        let mut bindings = std::collections::HashMap::new();
        bindings.insert(
            "esbuild@0.25.1".to_string(),
            lpm_workspace::TrustedDependencyBinding {
                integrity: Some("sha512-demo".to_string()),
                script_hash: Some("sha256-demo".to_string()),
                ..Default::default()
            },
        );
        let trusted = lpm_workspace::TrustedDependencies::Rich(bindings);

        record_project_trust_candidate_authorized_from_managed_flow(
            &project,
            &trusted,
            ApprovalSource::ApproveScripts,
        )
        .unwrap();

        let approved = load_approved_project_policy_state(&project).unwrap();
        assert!(approved.trusted_dependencies.contains_key("esbuild@0.25.1"));
        assert!(
            !read_active_unlocks()
                .unwrap()
                .iter()
                .any(|grant| { grant.scopes.contains(&ApprovalScope::TrustBulkApprove) })
        );
    });
}

#[test]
fn package_scoped_unlock_only_matches_granted_packages() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        let grant = create_unlock_grant(
            ApprovalScope::ProvenanceUnverified,
            &project,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &["esbuild".to_string()],
        );
        persist_unlock_grant(&grant).unwrap();
        assert!(
            has_active_project_unlock(
                ApprovalScope::ProvenanceUnverified,
                &project,
                None,
                &["esbuild".to_string()],
            )
            .unwrap()
        );
        assert!(
            !has_active_project_unlock(
                ApprovalScope::ProvenanceUnverified,
                &project,
                None,
                &["sharp".to_string()],
            )
            .unwrap()
        );
        assert!(
            !has_active_project_unlock(ApprovalScope::ProvenanceUnverified, &project, None, &[],)
                .unwrap()
        );
    });
}

#[test]
fn security_status_reports_runtime_sigstore_env_override() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        let original = std::env::var_os("LPM_PROVENANCE_ENFORCE");
        unsafe {
            std::env::set_var("LPM_PROVENANCE_ENFORCE", "warn");
        }
        let status = load_security_status(Some(&project), false).unwrap();
        assert_eq!(status.active_runtime_overrides.len(), 1);
        assert_eq!(
            status.active_runtime_overrides[0].control,
            "sigstore.verify"
        );
        assert_eq!(status.active_runtime_overrides[0].value, "warn");
        match original {
            Some(value) => unsafe { std::env::set_var("LPM_PROVENANCE_ENFORCE", value) },
            None => unsafe { std::env::remove_var("LPM_PROVENANCE_ENFORCE") },
        }
    });
}

#[test]
fn global_status_only_lists_global_unlocks() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        persist_unlock_grant(&create_unlock_grant(
            ApprovalScope::SandboxNone,
            &project,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &[],
        ))
        .unwrap();
        persist_unlock_grant(&create_global_unlock_grant(
            ApprovalScope::TrustBulkApprove,
            DEFAULT_UNLOCK_TTL_SECS,
            &[],
        ))
        .unwrap();

        let status = load_security_status(None, true).unwrap();
        assert_eq!(status.target, UnlockTargetKind::Global);
        assert_eq!(status.active_unlocks.len(), 1);
        assert_eq!(status.active_unlocks[0].target, UnlockTargetKind::Global);
    });
}

#[test]
fn runtime_sigstore_config_downgrade_requires_project_unlock() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        let err = ensure_runtime_sigstore_posture(
            &project,
            true,
            EnforceMode::Warn,
            lpm_common::EnforceModeSource::Config,
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
        assert!(err.to_string().contains("provenance-unverified"));
    });
}

#[test]
fn runtime_sigstore_config_downgrade_uses_active_project_unlock() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        let grant = create_unlock_grant(
            ApprovalScope::ProvenanceUnverified,
            &project,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &[],
        );
        persist_unlock_grant(&grant).unwrap();
        ensure_runtime_sigstore_posture(
            &project,
            true,
            EnforceMode::Warn,
            lpm_common::EnforceModeSource::Config,
        )
        .unwrap();
    });
}

#[test]
fn runtime_firewall_config_downgrade_requires_project_unlock() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            firewall_mode: lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
                .as_str()
                .to_string(),
            ..AuthorizedPosture::default()
        })
        .unwrap();

        let err = ensure_runtime_npm_firewall_config_authorized(
            &project,
            true,
            lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off,
        )
        .unwrap_err();

        assert_eq!(err.error_code(), "security_approval_required");
        assert!(matches!(
            err,
            LpmError::SecurityApprovalRequired(ref approval)
                if approval.requested_scopes == ["firewall-disable"]
        ));
    });
}

#[test]
fn runtime_firewall_config_downgrade_uses_active_project_unlock() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            firewall_mode: lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
                .as_str()
                .to_string(),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        persist_unlock_grant(&create_unlock_grant(
            ApprovalScope::FirewallDisable,
            &project,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &[],
        ))
        .unwrap();

        ensure_runtime_npm_firewall_config_authorized(
            &project,
            true,
            lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off,
        )
        .unwrap();
    });
}

#[test]
fn runtime_firewall_env_downgrade_records_env_source() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            firewall_mode: lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
                .as_str()
                .to_string(),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        let effective = load_effective_authorized_posture().unwrap();

        let err = without_test_native_auth(|| {
            ensure_runtime_npm_firewall_config_authorized_with_effective(
                &effective,
                &project,
                true,
                Some(
                    lpm_cli_config::npm_firewall_config::NpmFirewallModeRequest::from_env(
                        lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off,
                    ),
                ),
                None,
            )
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "security_approval_required");
        let content = std::fs::read_to_string(audit_log_path().unwrap()).unwrap();
        let envelope: SignedAuditEnvelope = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(envelope.payload.source.as_deref(), Some("env-var"));
        assert_eq!(
            envelope.payload.detail.as_deref(),
            Some(
                "The environment npm firewall setting weakens npm firewall checks for this project."
            )
        );
    });
}

#[test]
fn runtime_cli_approval_does_not_persist_signed_unlock_state() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_file_secret_env(temp.path(), || {
        approve_project_runtime_override(
            ApprovalScope::CooldownBypass,
            &project,
            false,
            ApprovalSource::CliFlag,
            "This install bypasses the minimum release age for this project.",
            &[],
        )
        .unwrap();

        assert!(!signing_secret_path().unwrap().exists());
        assert!(!audit_head_path().unwrap().exists());
        assert!(!audit_log_path().unwrap().exists());
        assert!(!unlocks_dir().unwrap().exists());
    });
}

#[test]
fn runtime_cli_approval_respects_managed_policy_without_signed_state() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_file_secret_env(temp.path(), || {
        write_managed_policy(temp.path(), "minimum-release-age-secs = 86400\n");

        let err = approve_project_runtime_override(
            ApprovalScope::CooldownBypass,
            &project,
            false,
            ApprovalSource::CliFlag,
            "This install bypasses the minimum release age for this project.",
            &[],
        )
        .unwrap_err();

        assert_eq!(err.error_code(), "managed_policy_denied");
        assert!(!signing_secret_path().unwrap().exists());
    });
}

#[test]
fn runtime_cli_approval_for_global_install_suggests_global_unlock() {
    let temp = tempdir().unwrap();

    with_file_secret_env(temp.path(), || {
        let lpm_home = temp.path().join("lpm-home");
        with_lpm_home(&lpm_home, || {
            without_test_native_auth(|| {
                let project = lpm_common::LpmRoot::from_env()
                    .unwrap()
                    .global_installs()
                    .join("fresh-tool");
                std::fs::create_dir_all(&project).unwrap();

                let err = approve_project_runtime_override(
                    ApprovalScope::CooldownBypass,
                    &project,
                    true,
                    ApprovalSource::CliFlag,
                    "This install bypasses the minimum release age for this project.",
                    &[],
                )
                .unwrap_err();

                match err {
                    LpmError::SecurityApprovalRequired(approval) => {
                        assert_eq!(approval.project_root, None);
                        assert_eq!(
                            approval.suggested_command.as_deref(),
                            Some("lpm security unlock cooldown-bypass --global --ttl 10m")
                        );
                    }
                    other => panic!("expected security approval error, got {other:?}"),
                }
                assert!(!signing_secret_path().unwrap().exists());
            });
        });
    });
}

#[test]
fn persistent_automation_refusal_is_written_to_audit_log() {
    let temp = tempdir().unwrap();

    with_test_env(temp.path(), || {
        let original_auth = std::env::var_os(TEST_AUTH_RESULT_ENV);
        unsafe {
            std::env::remove_var(TEST_AUTH_RESULT_ENV);
        }
        let err = authorize_persistent_script_policy(
            ScriptPolicy::Allow,
            true,
            "lpm config scripts --set allow",
        )
        .unwrap_err();
        match original_auth {
            Some(value) => unsafe { std::env::set_var(TEST_AUTH_RESULT_ENV, value) },
            None => unsafe { std::env::remove_var(TEST_AUTH_RESULT_ENV) },
        }
        assert_eq!(err.error_code(), "security_approval_required");

        let content = std::fs::read_to_string(audit_log_path().unwrap()).unwrap();
        assert!(content.contains("\"event\":\"persistent-guarded-attempt\""));
        assert!(content.contains("\"allowed\":false"));
        assert!(content.contains("scripts-allow"));
    });
}

#[test]
fn audit_log_truncation_is_detected_by_signed_head() {
    let temp = tempdir().unwrap();

    with_test_env(temp.path(), || {
        let event = AuditEvent {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            occurred_at: Timestamp::now(),
            event: "guarded-attempt".into(),
            allowed: false,
            scopes: vec![ApprovalScope::SandboxNone.as_str().to_string()],
            project_root: None,
            packages: Vec::new(),
            source: Some(ApprovalSource::CliFlag.as_str().to_string()),
            unlock_id: None,
            detail: Some("test".into()),
        };
        append_audit_event(&event).unwrap();
        std::fs::write(audit_log_path().unwrap(), "").unwrap();

        let err = append_audit_event(&event).unwrap_err();
        assert!(err.to_string().contains("signed audit head"));
    });
}

#[test]
fn audit_event_persists_signed_audit_head_file() {
    let temp = tempdir().unwrap();

    with_test_env(temp.path(), || {
        let event = AuditEvent {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            occurred_at: Timestamp::now(),
            event: "unlock-granted".into(),
            allowed: true,
            scopes: vec![ApprovalScope::CooldownBypass.as_str().to_string()],
            project_root: None,
            packages: Vec::new(),
            source: Some(ApprovalSource::CliFlag.as_str().to_string()),
            unlock_id: Some("unl_test".into()),
            detail: Some("test".into()),
        };

        append_audit_event(&event).unwrap();

        let head = read_signed_json::<AuditHead>(&audit_head_path().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(head.entry_count, 1);
    });
}

#[test]
fn audit_log_concurrent_appends_preserve_jsonl_and_hash_chain() {
    let temp = tempdir().unwrap();

    with_test_env(temp.path(), || {
        const WRITERS: usize = 32;
        let start = std::sync::Arc::new(std::sync::Barrier::new(WRITERS));
        let mut handles = Vec::with_capacity(WRITERS);

        for index in 0..WRITERS {
            let start = std::sync::Arc::clone(&start);
            handles.push(std::thread::spawn(move || {
                let event = AuditEvent {
                    schema_version: AUDIT_EVENT_SCHEMA_VERSION,
                    occurred_at: Timestamp::now(),
                    event: "guarded-attempt".into(),
                    allowed: false,
                    scopes: vec![ApprovalScope::CooldownBypass.as_str().to_string()],
                    project_root: None,
                    packages: Vec::new(),
                    source: Some(ApprovalSource::CliFlag.as_str().to_string()),
                    unlock_id: None,
                    detail: Some(format!("concurrent append {index}")),
                };
                start.wait();
                append_audit_event(&event)
            }));
        }

        for handle in handles {
            handle.join().unwrap().unwrap();
        }

        let log_path = audit_log_path().unwrap();
        let (_tail, count) = read_audit_log_tail(&log_path).unwrap();
        assert_eq!(count, WRITERS as u64);
    });
}

#[test]
fn audit_log_appends_after_unsigned_legacy_entries() {
    let temp = tempdir().unwrap();

    with_test_env(temp.path(), || {
        let event = AuditEvent {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            occurred_at: Timestamp::now(),
            event: "guarded-attempt".into(),
            allowed: false,
            scopes: vec![ApprovalScope::TrustBulkApprove.as_str().to_string()],
            project_root: None,
            packages: Vec::new(),
            source: Some(ApprovalSource::CliFlag.as_str().to_string()),
            unlock_id: None,
            detail: Some("legacy unsigned".into()),
        };
        let log_path = audit_log_path().unwrap();
        std::fs::write(
            &log_path,
            format!("{}\n", serde_json::to_string(&event).unwrap()),
        )
        .unwrap();

        append_audit_event(&event).unwrap();

        let (tail, count) = read_audit_log_tail(&log_path).unwrap();
        assert!(tail.is_some());
        assert_eq!(count, 2);
    });
}

#[test]
fn audit_log_appends_after_legacy_signed_entries() {
    let temp = tempdir().unwrap();

    with_test_env(temp.path(), || {
        let event = AuditEvent {
            schema_version: AUDIT_EVENT_SCHEMA_VERSION,
            occurred_at: Timestamp::now(),
            event: "guarded-attempt".into(),
            allowed: false,
            scopes: vec![ApprovalScope::SandboxNone.as_str().to_string()],
            project_root: None,
            packages: Vec::new(),
            source: Some(ApprovalSource::CliFlag.as_str().to_string()),
            unlock_id: None,
            detail: Some("legacy".into()),
        };
        let payload = serde_json::to_value(&event).unwrap();
        let legacy = SignedEnvelope {
            payload: event.clone(),
            signature: sign_payload_value(&payload).unwrap(),
        };
        let legacy_value = serde_json::to_value(&legacy).unwrap();
        let legacy_hash = hash_json_value(&legacy_value).unwrap();
        let log_path = audit_log_path().unwrap();
        std::fs::write(
            &log_path,
            format!("{}\n", serde_json::to_string(&legacy).unwrap()),
        )
        .unwrap();

        append_audit_event(&event).unwrap();

        let (tail, count) = read_audit_log_tail(&log_path).unwrap();
        assert!(tail.is_some());
        assert_eq!(count, 2);
        let content = std::fs::read_to_string(&log_path).unwrap();
        assert!(content.contains(&legacy_hash));
    });
}

#[test]
fn unavailable_windows_hello_never_approves_through_terminal_confirmation() {
    for code in [1, 2] {
        assert!(matches!(
            super::native_auth::windows_hello_availability_action(code),
            super::native_auth::WindowsHelloAvailabilityAction::FailClosed(_)
        ));
        assert!(matches!(
            super::native_auth::windows_hello_verification_action(code),
            super::native_auth::WindowsHelloVerificationAction::FailClosed(_)
        ));
    }
}

#[test]
fn diagnostic_sigstore_posture_honors_unlocks_and_managed_policy_without_mutation() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        assert!(check_runtime_sigstore_posture(&project, EnforceMode::Off).is_err());
        assert!(!super::paths::unlocks_lock_path().unwrap().exists());
        assert!(!audit_log_path().unwrap().exists());
        let mut expired = create_unlock_grant(
            ApprovalScope::ProvenanceUnverified,
            &project,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &[],
        );
        expired.expires_at = Timestamp::now() - lpm_common::timestamp::Duration::seconds(1);
        persist_unlock_grant(&expired).unwrap();
        let expired_path = unlocks_dir().unwrap().join(format!("{}.json", expired.id));
        assert!(check_runtime_sigstore_posture(&project, EnforceMode::Off).is_err());
        assert!(
            expired_path.exists(),
            "diagnostics must retain expired grants"
        );
        let active = create_unlock_grant(
            ApprovalScope::ProvenanceUnverified,
            &project,
            DEFAULT_UNLOCK_TTL_SECS,
            None,
            &[],
        );
        persist_unlock_grant(&active).unwrap();
        assert!(check_runtime_sigstore_posture(&project, EnforceMode::Off).is_ok());
        write_managed_policy(temp.path(), "[sigstore]\nverify = \"deny\"\n");
        let error = check_runtime_sigstore_posture(&project, EnforceMode::Off).unwrap_err();
        assert!(
            error.to_string().contains("managed security policy"),
            "{error}"
        );
        assert!(expired_path.exists());
        assert!(!audit_log_path().unwrap().exists());
    });
}

fn with_test_native_auth_result<T>(result: &str, f: impl FnOnce() -> T) -> T {
    struct RestoreTestAuth(Option<std::ffi::OsString>);

    impl Drop for RestoreTestAuth {
        fn drop(&mut self) {
            unsafe {
                match self.0.as_ref() {
                    Some(value) => std::env::set_var(TEST_AUTH_RESULT_ENV, value),
                    None => std::env::remove_var(TEST_AUTH_RESULT_ENV),
                }
            }
        }
    }

    let _restore = RestoreTestAuth(std::env::var_os(TEST_AUTH_RESULT_ENV));
    unsafe {
        std::env::set_var(TEST_AUTH_RESULT_ENV, result);
    }
    f()
}

fn resolve_firewall(
    config: &lpm_cli_config::global_config::GlobalConfig,
    project: &Path,
) -> Result<crate::npm_firewall_runtime::RuntimeFirewall, LpmError> {
    crate::npm_firewall_runtime::resolve_runtime_firewall(
        config,
        project,
        true,
        crate::npm_firewall_runtime::BypassRuleScope::GlobalOnly,
    )
}

#[test]
fn runtime_firewall_requires_approval_for_config_policy_that_allows_approved_blocks() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                "allow",
            )],
        );

        let err = without_test_native_auth(|| resolve_firewall(&config, &project)).unwrap_err();

        let LpmError::SecurityApprovalRequired(context) = &err else {
            panic!("expected an approval error, got {err}");
        };
        assert!(
            context
                .message
                .contains("lpm_ai_confirmed_malware = allow (approved: block)"),
            "{}",
            context.message
        );
        assert_eq!(
            context.suggested_command.as_deref(),
            Some("lpm config firewall")
        );
        assert_eq!(
            context.requested_scopes,
            vec!["firewall-disable".to_string()]
        );
    });
}

#[test]
fn runtime_firewall_uses_config_policy_the_signed_posture_approved() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[(
            lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
            "allow",
        )]);
        let config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                "allow",
            )],
        );

        let firewall = without_test_native_auth(|| resolve_firewall(&config, &project)).unwrap();

        assert_eq!(
            firewall.policy_profile.lpm_ai_confirmed_malware,
            lpm_common::NpmFirewallPolicyAction::Allow
        );
    });
}

#[test]
fn runtime_firewall_accepts_stricter_config_policy_without_approval() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY,
                "block",
            )],
        );

        let firewall = without_test_native_auth(|| resolve_firewall(&config, &project)).unwrap();

        assert_eq!(
            firewall.policy_profile.lpm_ai_agent_control_surface,
            lpm_common::NpmFirewallPolicyAction::Block
        );
    });
}

#[test]
fn runtime_firewall_policy_needs_no_approval_where_the_approved_firewall_is_off() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        let config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                "allow",
            )],
        );

        let firewall = without_test_native_auth(|| resolve_firewall(&config, &project)).unwrap();

        assert_eq!(
            firewall.mode,
            lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
        );
        assert_eq!(
            firewall.policy_profile.lpm_ai_confirmed_malware,
            lpm_common::NpmFirewallPolicyAction::Allow
        );
    });
}

#[test]
fn runtime_firewall_uses_approved_policies_when_config_has_no_policy_table() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[(
            lpm_cli_config::npm_firewall_config::CRITICAL_VULNERABILITY_POLICY_KEY,
            "block",
        )]);

        let firewall = resolve_firewall(&firewall_global_config("enforce"), &project).unwrap();

        assert_eq!(
            firewall.policy_profile.critical_vulnerability,
            lpm_common::NpmFirewallPolicyAction::Block
        );
    });
}

#[test]
fn runtime_firewall_refuses_policy_loosening_under_managed_firewall_mode() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"
"#,
        );
        let config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::TRUSTED_PUBLIC_MALICIOUS_ADVISORIES_POLICY_KEY,
                "warn",
            )],
        );

        let err = resolve_firewall(&config, &project).unwrap_err();

        assert_eq!(err.error_code(), "managed_policy_denied");
        assert!(err.to_string().contains("[firewall.npm.policies]"), "{err}");
    });
}

#[test]
fn managed_policy_firewall_policies_set_the_effective_profile() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"

[firewall.npm.policies]
lpm_ai_agent_control_surface = "block"
"#,
        );

        let effective = load_effective_authorized_posture().unwrap();

        assert_eq!(
            effective
                .posture
                .firewall_policy_profile()
                .lpm_ai_agent_control_surface,
            lpm_common::NpmFirewallPolicyAction::Block
        );
        assert_eq!(
            effective.sources.firewall_policies,
            PostureSourceKind::ManagedPolicy
        );
        assert!(
            effective
                .managed_policy
                .unwrap()
                .enforced_controls
                .contains(&"firewall.npm.policies".to_string())
        );
    });
}

#[test]
fn managed_policy_rejects_firewall_policies_without_a_firewall_mode() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall.npm.policies]
lpm_ai_agent_control_surface = "block"
"#,
        );

        let err = load_effective_authorized_posture().unwrap_err();

        assert!(
            err.to_string()
                .contains("must set `[firewall].mode` when it sets `[firewall.npm.policies]`"),
            "{err}"
        );
    });
}

#[test]
fn managed_policy_rejects_invalid_firewall_policy_action() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"

[firewall.npm.policies]
lpm_ai_confirmed_malware = "ignore"
"#,
        );

        let err = load_effective_authorized_posture().unwrap_err();

        assert!(
            err.to_string().contains(
                "invalid `[firewall.npm.policies].lpm_ai_confirmed_malware` value `ignore`"
            ),
            "{err}"
        );
    });
}

#[test]
fn persistent_firewall_policy_loosening_is_signed_after_native_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: lpm_common::NpmFirewallPolicyAction::Allow,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        with_test_native_auth_result("approve", || {
            authorize_persistent_npm_firewall_policies(&requested, false, "lpm config firewall")
        })
        .unwrap();

        let posture = load_authorized_posture().unwrap();
        assert_eq!(posture.firewall_policy_profile(), requested);
        assert_eq!(
            posture.firewall_mode(),
            lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
        );
    });
}

#[test]
fn persistent_firewall_policy_loosening_is_refused_when_native_approval_is_denied() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_dependency_script_policy: lpm_common::NpmFirewallPolicyAction::Warn,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let err = with_test_native_auth_result("deny", || {
            authorize_persistent_npm_firewall_policies(&requested, false, "lpm config firewall")
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "security_approval_required");
        assert_eq!(
            load_authorized_posture().unwrap().firewall_policy_profile(),
            lpm_common::NpmFirewallPolicyProfile::default()
        );
    });
}

#[test]
fn persistent_firewall_policy_tightening_needs_no_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_telemetry: lpm_common::NpmFirewallPolicyAction::Block,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        without_test_native_auth(|| {
            authorize_persistent_npm_firewall_policies(&requested, true, "lpm config firewall")
        })
        .unwrap();

        assert_eq!(
            load_authorized_posture().unwrap().firewall_policy_profile(),
            requested
        );
    });
}

#[test]
fn persistent_firewall_policy_loosening_is_refused_under_managed_firewall_mode() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"
"#,
        );
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: lpm_common::NpmFirewallPolicyAction::Allow,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let err = with_test_native_auth_result("approve", || {
            authorize_persistent_npm_firewall_policies(&requested, false, "lpm config firewall")
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "managed_policy_denied");
        assert!(
            err.to_string()
                .contains("[firewall.npm.policies].lpm_ai_confirmed_malware"),
            "{err}"
        );
    });
}

#[test]
fn security_status_reports_config_policy_that_differs_from_the_effective_profile() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let config_dir = temp.path().join("lpm-home");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_confirmed_malware = \"allow\"\n",
        )
        .unwrap();

        let status = load_security_status(None, true).unwrap();

        let override_entry = status
            .active_runtime_overrides
            .iter()
            .find(|entry| entry.control == "[firewall.npm.policies]")
            .expect("policy override is reported");
        assert_eq!(override_entry.value, "lpm_ai_confirmed_malware=allow");
        assert_eq!(
            status.effective_floor.firewall_policies["lpm_ai_confirmed_malware"],
            "block"
        );
    });
}

fn bypass_rule(raw: &str) -> crate::firewall_bypass::FirewallBypassRule {
    crate::firewall_bypass::FirewallBypassRule::new(
        &crate::firewall_bypass::FirewallBypassSpec::parse(raw).unwrap(),
        crate::firewall_bypass::FirewallBypassScope::Global,
        None,
        false,
        Timestamp::now(),
    )
}

fn add_bypass(
    rules: Vec<crate::firewall_bypass::FirewallBypassRule>,
    json_output: bool,
) -> Result<FirewallBypassAdded, LpmError> {
    add_firewall_bypass_rules(FirewallBypassApproval {
        rules,
        prompt: "Allow foldrun@32.8.2 past LPM Firewall in every project",
        command_hint: Some("lpm firewall bypass add \"foldrun@32.8.2\""),
        json_output,
    })
}

#[test]
fn approved_firewall_bypass_is_saved_in_the_signed_store() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let added = with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap();

        assert_eq!(added.added.len(), 1);
        let saved = load_local_firewall_bypass_rules().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].spec, "foldrun@32.8.2");
        let audit = std::fs::read_to_string(audit_log_path().unwrap()).unwrap();
        assert!(audit.contains("firewall-bypass-added"), "{audit}");
    });
}

#[test]
fn declined_firewall_bypass_saves_nothing() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let err = with_test_native_auth_result("deny", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "security_approval_required");
        assert!(load_local_firewall_bypass_rules().unwrap().is_empty());
    });
}

#[test]
fn firewall_bypass_in_automation_asks_a_person_to_run_the_command() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let err =
            without_test_native_auth(|| add_bypass(vec![bypass_rule("foldrun@32.8.2")], true))
                .unwrap_err();

        let LpmError::SecurityApprovalRequired(context) = &err else {
            panic!("expected an approval error, got {err}");
        };
        assert_eq!(
            context.suggested_command.as_deref(),
            Some("lpm firewall bypass add \"foldrun@32.8.2\"")
        );
        assert!(load_local_firewall_bypass_rules().unwrap().is_empty());
    });
}

#[test]
fn adding_a_saved_firewall_bypass_again_asks_for_nothing() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap();

        let again =
            without_test_native_auth(|| add_bypass(vec![bypass_rule("foldrun@32.8.2")], true))
                .unwrap();

        assert!(again.added.is_empty());
        assert_eq!(again.unchanged.len(), 1);
    });
}

#[test]
fn firewall_bypass_is_refused_where_a_managed_policy_owns_the_firewall() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "enforce"
"#,
        );

        let err = with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "managed_policy_denied");
        assert!(err.to_string().contains("[firewall].bypass"), "{err}");
        assert!(load_local_firewall_bypass_rules().unwrap().is_empty());

        // Managed monitor still owns the firewall even when local approved posture is stricter (enforce).
        authorize_persistent_npm_firewall_mode(
            lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce,
            true,
            "lpm config firewall --set enforce",
        )
        .unwrap();
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
mode = "monitor"
"#,
        );
        let status = load_security_status(None, true).unwrap();
        assert!(
            !status.firewall_bypass.local_rules_apply,
            "managed monitor must still disable local firewall bypass rules under approved enforce"
        );
        let effective = load_effective_authorized_posture().unwrap();
        let rules =
            crate::firewall_bypass::FirewallBypassRules::for_command(&effective, None, true);
        assert!(rules.managed_policy_path().is_some());
        let err = with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
    });
}

#[test]
fn removing_firewall_bypass_rules_needs_no_approval_and_empties_the_store() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            add_bypass(
                vec![bypass_rule("foldrun@32.8.2"), bypass_rule("left-pad")],
                false,
            )
        })
        .unwrap();

        let (removed, remaining) = without_test_native_auth(|| {
            remove_firewall_bypass_rules(|rule| rule.spec == "left-pad", "firewall-bypass-removed")
        })
        .unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(remaining, 1);
        assert_eq!(load_local_firewall_bypass_rules().unwrap().len(), 1);

        let (cleared, remaining) = without_test_native_auth(|| {
            remove_firewall_bypass_rules(|_| true, "firewall-bypass-cleared")
        })
        .unwrap();
        assert_eq!(cleared.len(), 1);
        assert_eq!(remaining, 0);
        assert!(!firewall_bypass_file_exists().unwrap());
    });
}

#[test]
fn tampered_firewall_bypass_store_is_rejected_and_repair_quarantines_it() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap();
        let path = firewall_bypass_path().unwrap();
        let tampered = std::fs::read_to_string(&path)
            .unwrap()
            .replace("foldrun@32.8.2", "foldrun@32.8.3");
        std::fs::write(&path, tampered).unwrap();

        assert!(load_local_firewall_bypass_rules().is_err());
        let status = load_security_status(None, true).unwrap();
        assert!(status.firewall_bypass.error.is_some());
        assert!(status.firewall_bypass.rules.is_empty());

        let report = repair_security_state().unwrap();
        assert!(
            report
                .quarantined
                .iter()
                .any(|entry| entry.original_path.ends_with("firewall-bypass.json")),
            "{report:?}"
        );
        assert!(load_local_firewall_bypass_rules().unwrap().is_empty());
    });
}

#[test]
fn firewall_bypass_store_from_a_newer_lpm_applies_no_rules() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_signed_json(
            &firewall_bypass_path().unwrap(),
            &serde_json::json!({
                "kind": "firewall-bypass",
                "schema_version": 2,
                "rules": [],
            }),
        )
        .unwrap();

        let err = load_local_firewall_bypass_rules().unwrap_err();

        assert!(err.to_string().contains("newer LPM CLI"), "{err}");
    });
}

#[test]
fn signed_json_of_another_kind_is_not_read_as_firewall_bypass_rules() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_signed_json(
            &firewall_bypass_path().unwrap(),
            &serde_json::json!({ "kind": "approved-posture", "schema_version": 1, "rules": [] }),
        )
        .unwrap();

        let err = load_local_firewall_bypass_rules().unwrap_err();

        assert!(
            err.to_string()
                .contains("is not an LPM Firewall bypass rule file"),
            "{err}"
        );
    });
}

#[test]
fn repair_quarantines_a_verified_bypass_file_this_cli_cannot_use() {
    for payload in [
        serde_json::json!({ "kind": "approved-posture", "schema_version": 1, "rules": [] }),
        serde_json::json!({ "kind": "firewall-bypass", "schema_version": 0, "rules": [] }),
        serde_json::json!({ "kind": "firewall-bypass", "schema_version": 1, "rules": [{ "spec": 1 }] }),
    ] {
        let temp = tempdir().unwrap();
        with_test_env(temp.path(), || {
            write_signed_json(&firewall_bypass_path().unwrap(), &payload).unwrap();
            assert!(load_local_firewall_bypass_rules().is_err(), "{payload}");

            let report = repair_security_state().unwrap();

            assert!(
                report
                    .quarantined
                    .iter()
                    .any(|entry| entry.original_path.ends_with("firewall-bypass.json")),
                "{payload}: {report:?}"
            );
            assert!(load_local_firewall_bypass_rules().unwrap().is_empty());
        });
    }
}

#[test]
fn repair_keeps_a_bypass_file_from_a_newer_cli() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_signed_json(
            &firewall_bypass_path().unwrap(),
            &serde_json::json!({ "kind": "firewall-bypass", "schema_version": 2, "rules": [] }),
        )
        .unwrap();

        let report = repair_security_state().unwrap();

        assert!(report.quarantined.is_empty(), "{report:?}");
        assert!(firewall_bypass_file_exists().unwrap());
    });
}

#[test]
fn security_status_for_a_project_lists_only_the_rules_that_apply_there() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("app");
    let other = temp.path().join("other");
    for dir in [&project, &other] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("package.json"), r#"{"name":"app"}"#).unwrap();
    }
    with_test_env(temp.path(), || {
        let project_rule = |dir: &Path, raw: &str| {
            crate::firewall_bypass::FirewallBypassRule::new(
                &crate::firewall_bypass::FirewallBypassSpec::parse(raw).unwrap(),
                crate::firewall_bypass::FirewallBypassScope::Project,
                Some(crate::firewall_bypass::project_policy_root_text(dir).unwrap()),
                false,
                Timestamp::now(),
            )
        };
        with_test_native_auth_result("approve", || {
            add_bypass(
                vec![
                    bypass_rule("everywhere@1.0.0"),
                    project_rule(&project, "here@1.0.0"),
                    project_rule(&other, "elsewhere@1.0.0"),
                ],
                false,
            )
        })
        .unwrap();
        let specs = |status: SecurityStatus| {
            let mut specs: Vec<String> = status
                .firewall_bypass
                .rules
                .into_iter()
                .map(|rule| rule.spec)
                .collect();
            specs.sort();
            specs
        };

        assert_eq!(
            specs(load_security_status(Some(&project), false).unwrap()),
            ["everywhere@1.0.0", "here@1.0.0"]
        );
        assert_eq!(
            specs(load_security_status(None, true).unwrap()),
            ["everywhere@1.0.0"]
        );
    });
}

#[test]
fn security_status_reports_active_firewall_bypass_rules_and_managed_entries() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap();
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
bypass = ["left-pad@^1.0.0"]
bypass-malware = ["evil@1.0.0"]
"#,
        );

        let status = load_security_status(None, true).unwrap();

        assert!(status.firewall_bypass.local_rules_apply);
        assert_eq!(status.firewall_bypass.rules[0].spec, "foldrun@32.8.2");
        assert_eq!(
            status.firewall_bypass.managed_rules,
            vec![
                ManagedFirewallBypass {
                    spec: "left-pad@^1.0.0".into(),
                    covers_malware: false,
                },
                ManagedFirewallBypass {
                    spec: "evil@1.0.0".into(),
                    covers_malware: true,
                },
            ]
        );
    });
}

#[test]
fn managed_bypass_malware_entries_must_name_exact_versions() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
[firewall]
bypass-malware = ["evil"]
"#,
        );

        let err = load_effective_authorized_posture().unwrap_err();

        assert!(
            err.to_string().contains("must name an exact version"),
            "{err}"
        );
    });
}

#[test]
fn security_status_blames_config_only_for_the_policy_groups_its_table_names() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[(
            lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
            "allow",
        )]);
        let config_dir = temp.path().join("lpm-home");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_telemetry = \"warn\"\n",
        )
        .unwrap();

        let status = load_security_status(None, true).unwrap();

        assert!(
            !status
                .active_runtime_overrides
                .iter()
                .any(|entry| entry.control == "[firewall.npm.policies]"),
            "{:?}",
            status.active_runtime_overrides
        );
    });
}

#[test]
fn security_status_lists_no_override_for_a_table_asking_for_the_approved_action() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[(
            lpm_cli_config::npm_firewall_config::LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY,
            "warn",
        )]);
        let config_dir = temp.path().join("lpm-home");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_dependency_script_policy = \"warn\"\nlpm_ai_confirmed_malware = \"warn\"\n",
        )
        .unwrap();

        let status = load_security_status(None, true).unwrap();

        let policies: Vec<&str> = status
            .active_runtime_overrides
            .iter()
            .filter(|entry| entry.control == "[firewall.npm.policies]")
            .map(|entry| entry.value.as_str())
            .collect();
        assert_eq!(policies, ["lpm_ai_confirmed_malware=warn"]);
    });
}

#[test]
fn forced_floor_measures_a_write_against_what_installs_run_not_an_unapproved_table() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let mut config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                "allow",
            )],
        );
        config.table_mut().insert(
            "force-security-floor".to_string(),
            toml::Value::Boolean(true),
        );
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: lpm_common::NpmFirewallPolicyAction::Warn,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let err = crate::security_floor::reject_looser_firewall_policy_write(&config, &requested)
            .unwrap_err();

        assert!(
            err.to_string().contains("lpm_ai_confirmed_malware"),
            "{err}"
        );
    });
}

const MANAGED_LOOSER_SCRIPT_POLICY: &str = "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_dependency_script_policy = \"warn\"\n";

#[test]
fn an_editor_save_that_loosens_the_local_posture_under_a_looser_managed_profile_asks_first() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        write_managed_policy(temp.path(), MANAGED_LOOSER_SCRIPT_POLICY);
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_dependency_script_policy: lpm_common::NpmFirewallPolicyAction::Warn,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let err = with_test_native_auth_result("deny", || {
            authorize_persistent_npm_firewall_policies(&requested, false, "lpm config firewall")
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "security_approval_required", "{err}");
        assert_eq!(
            load_authorized_posture()
                .unwrap()
                .firewall_policy_profile()
                .lpm_ai_dependency_script_policy,
            lpm_common::NpmFirewallPolicyAction::Block
        );
    });
}

#[test]
fn forced_floor_holds_an_editor_save_at_the_local_posture_under_a_looser_managed_profile() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        write_managed_policy(temp.path(), MANAGED_LOOSER_SCRIPT_POLICY);
        let mut config = firewall_policy_global_config("enforce", &[]);
        config.table_mut().insert(
            "force-security-floor".to_string(),
            toml::Value::Boolean(true),
        );
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_dependency_script_policy: lpm_common::NpmFirewallPolicyAction::Warn,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let err = crate::security_floor::reject_looser_firewall_policy_write(&config, &requested)
            .unwrap_err();

        let message = err.to_string();
        assert!(
            message.contains("lpm_ai_dependency_script_policy"),
            "{message}"
        );
        assert!(message.contains("force-security-floor"), "{message}");
        assert!(!message.contains("config.toml"), "{message}");
    });
}

fn forced_floor_config(mode: &str) -> lpm_cli_config::global_config::GlobalConfig {
    let mut config = firewall_policy_global_config(mode, &[]);
    config.table_mut().insert(
        "force-security-floor".to_string(),
        toml::Value::Boolean(true),
    );
    config
}

fn approve_firewall_mode(mode: lpm_cli_config::npm_firewall_config::NpmFirewallMode) {
    persist_authorized_posture(&AuthorizedPosture {
        firewall_mode: mode.as_str().to_string(),
        ..AuthorizedPosture::default()
    })
    .unwrap();
}

#[test]
fn forced_floor_lets_an_editor_save_raise_monitor_to_enforce_with_an_action_monitor_treats_alike() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_firewall_mode(lpm_cli_config::npm_firewall_config::NpmFirewallMode::Monitor);
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_dependency_script_policy: lpm_common::NpmFirewallPolicyAction::Warn,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        crate::security_floor::reject_looser_firewall_policy_write(
            &forced_floor_config("monitor"),
            &requested,
        )
        .unwrap();
    });
}

#[test]
fn forced_floor_lets_an_editor_save_turn_the_firewall_on_with_a_custom_profile() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_telemetry: lpm_common::NpmFirewallPolicyAction::Allow,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        crate::security_floor::reject_looser_firewall_policy_write(
            &forced_floor_config("off"),
            &requested,
        )
        .unwrap();
    });
}

#[test]
fn forced_floor_names_one_action_that_passes_every_floor_an_editor_save_meets() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[(
            lpm_cli_config::npm_firewall_config::LPM_AI_SUSPICIOUS_POLICY_KEY,
            "block",
        )]);
        write_managed_policy(
            temp.path(),
            "[firewall]\nmode = \"enforce\"\n\n[firewall.npm.policies]\nlpm_ai_suspicious = \"warn\"\n",
        );
        let config = forced_floor_config("enforce");

        for requested_action in [
            lpm_common::NpmFirewallPolicyAction::Allow,
            lpm_common::NpmFirewallPolicyAction::Warn,
        ] {
            let requested = lpm_common::NpmFirewallPolicyProfile {
                lpm_ai_suspicious: requested_action,
                ..lpm_common::NpmFirewallPolicyProfile::default()
            };

            let message =
                crate::security_floor::reject_looser_firewall_policy_write(&config, &requested)
                    .unwrap_err()
                    .to_string();

            assert!(
                message.contains("would loosen the `block` LPM CLI enforces for it"),
                "{message}"
            );
            assert!(
                message.contains("Keep it at `block` or stricter"),
                "{message}"
            );
        }
    });
}

/// An editor save under `managed_policy` and `force-security-floor = true` at
/// `config_mode`, loosening telemetry to each of `requested_actions`, is
/// refused by the managed check, which names `refused_group` and records each
/// try.
fn assert_managed_check_refuses_first(
    managed_policy: &str,
    config_mode: &str,
    extra: lpm_common::NpmFirewallPolicyProfile,
    requested_actions: &[lpm_common::NpmFirewallPolicyAction],
    refused_group: &str,
) {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), managed_policy);
        let config = forced_floor_config(config_mode);

        for requested_action in requested_actions {
            let requested = lpm_common::NpmFirewallPolicyProfile {
                lpm_ai_telemetry: *requested_action,
                ..extra
            };

            let message = crate::security_floor::reject_firewall_policy_save(&config, &requested)
                .unwrap_err()
                .to_string();

            assert!(
                message.contains(&format!(
                    "keeps `[firewall.npm.policies].{refused_group}` at `block`"
                )),
                "{message}"
            );
            assert!(!message.contains("force-security-floor"), "{message}");
        }
        assert_eq!(guarded_attempts(), requested_actions.len());
    });
}

#[test]
fn an_editor_save_meets_the_managed_check_before_the_forced_floor() {
    let telemetry_block =
        "[firewall]\nmode = \"{mode}\"\n\n[firewall.npm.policies]\nlpm_ai_telemetry = \"block\"\n";
    let looser = [
        lpm_common::NpmFirewallPolicyAction::Allow,
        lpm_common::NpmFirewallPolicyAction::Warn,
    ];
    // Installs run at monitor, where the managed `block` alone holds the group.
    assert_managed_check_refuses_first(
        &telemetry_block.replace("{mode}", "monitor"),
        "monitor",
        lpm_common::NpmFirewallPolicyProfile::default(),
        &looser,
        "lpm_ai_telemetry",
    );
    // Installs run at enforce, where what they enforce ties the managed floor.
    assert_managed_check_refuses_first(
        &telemetry_block.replace("{mode}", "enforce"),
        "enforce",
        lpm_common::NpmFirewallPolicyProfile::default(),
        &looser,
        "lpm_ai_telemetry",
    );
    // A save that loosens several groups the policy holds is refused on the
    // first, still by the managed check.
    assert_managed_check_refuses_first(
        &telemetry_block.replace("{mode}", "enforce"),
        "enforce",
        lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: lpm_common::NpmFirewallPolicyAction::Warn,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        },
        &[lpm_common::NpmFirewallPolicyAction::Allow],
        "lpm_ai_confirmed_malware",
    );
}

#[test]
fn a_managed_mode_alone_names_the_loosest_action_its_mode_accepts() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "[firewall]\nmode = \"monitor\"\n");
        let config = forced_floor_config("monitor");
        let dependency_scripts = |action| lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_dependency_script_policy: action,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let message = crate::security_floor::reject_firewall_policy_save(
            &config,
            &dependency_scripts(lpm_common::NpmFirewallPolicyAction::Allow),
        )
        .unwrap_err()
        .to_string();

        assert!(
            message.contains("holds the npm firewall at `monitor` mode or stricter"),
            "{message}"
        );
        assert!(
            message.contains(&format!(
                "at `monitor` `[firewall.npm.policies].{}` can't be looser than `warn`",
                lpm_cli_config::npm_firewall_config::LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY
            )),
            "{message}"
        );
        assert!(!message.contains("`block`"), "{message}");
        assert_eq!(guarded_attempts(), 1);
        // Monitor reports `warn` and `block` alike, so the action it names passes.
        crate::security_floor::reject_firewall_policy_save(
            &config,
            &dependency_scripts(lpm_common::NpmFirewallPolicyAction::Warn),
        )
        .unwrap();
        assert_eq!(guarded_attempts(), 1);
    });
}

#[test]
fn forced_floor_refuses_an_editor_save_that_would_sign_a_group_left_loose_by_hand() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let mut config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY,
                "warn",
            )],
        );
        config.table_mut().insert(
            "force-security-floor".to_string(),
            toml::Value::Boolean(true),
        );
        let repairs_another_group = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_dependency_script_policy: lpm_common::NpmFirewallPolicyAction::Warn,
            lpm_ai_agent_control_surface: lpm_common::NpmFirewallPolicyAction::Block,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let err = crate::security_floor::reject_looser_firewall_policy_write(
            &config,
            &repairs_another_group,
        )
        .unwrap_err();

        assert!(
            err.to_string().contains("lpm_ai_dependency_script_policy"),
            "{err}"
        );
    });
}

#[test]
fn forced_floor_measures_a_delete_at_the_mode_installs_run() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_firewall_mode(lpm_cli_config::npm_firewall_config::NpmFirewallMode::Monitor);
        let mut config = firewall_policy_global_config(
            "monitor",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_SUSPICIOUS_POLICY_KEY,
                "block",
            )],
        );
        config.table_mut().insert(
            "force-security-floor".to_string(),
            toml::Value::Boolean(true),
        );
        let after_delete = |action| lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_suspicious: action,
            lpm_ai_telemetry: action,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let reports_as_much = crate::security_floor::reject_looser_firewall_policy_delete(
            &config,
            &after_delete(lpm_common::NpmFirewallPolicyAction::Warn),
        );
        let reports_less = crate::security_floor::reject_looser_firewall_policy_delete(
            &config,
            &after_delete(lpm_common::NpmFirewallPolicyAction::Allow),
        );

        assert!(reports_as_much.is_ok(), "{reports_as_much:?}");
        assert_eq!(reports_less.unwrap_err().error_code(), "security_floor");
    });
}

#[test]
fn forced_floor_judges_a_delete_only_by_the_groups_it_changes() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let mut config = firewall_policy_global_config(
            "enforce",
            &[
                (
                    lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                    "warn",
                ),
                (
                    lpm_cli_config::npm_firewall_config::LPM_AI_DEPENDENCY_SCRIPT_POLICY_KEY,
                    "warn",
                ),
            ],
        );
        config.table_mut().insert(
            "force-security-floor".to_string(),
            toml::Value::Boolean(true),
        );
        let restores_malware = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_dependency_script_policy: lpm_common::NpmFirewallPolicyAction::Warn,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };
        let loosens_scripts = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_confirmed_malware: lpm_common::NpmFirewallPolicyAction::Warn,
            lpm_ai_dependency_script_policy: lpm_common::NpmFirewallPolicyAction::Allow,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let restored =
            crate::security_floor::reject_looser_firewall_policy_delete(&config, &restores_malware);
        let loosened =
            crate::security_floor::reject_looser_firewall_policy_delete(&config, &loosens_scripts)
                .unwrap_err();

        assert!(restored.is_ok(), "{restored:?}");
        assert!(
            loosened
                .to_string()
                .contains("lpm_ai_dependency_script_policy"),
            "{loosened}"
        );
    });
}

#[test]
fn runtime_firewall_reports_a_looser_mode_without_listing_unchanged_policies() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[]);
        let config = firewall_policy_global_config(
            "monitor",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                "block",
            )],
        );

        let err = without_test_native_auth(|| resolve_firewall(&config, &project)).unwrap_err();

        let LpmError::SecurityApprovalRequired(context) = &err else {
            panic!("expected an approval error, got {err}");
        };
        assert!(
            !context.message.contains("[firewall.npm.policies]"),
            "{}",
            context.message
        );
        assert_ne!(
            context.suggested_command.as_deref(),
            Some("lpm config firewall")
        );
    });
}

#[test]
fn tightening_the_approved_profile_restores_defaults_without_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[
            (
                lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                "allow",
            ),
            (
                lpm_cli_config::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY,
                "block",
            ),
        ]);

        without_test_native_auth(|| {
            tighten_persistent_npm_firewall_policies(
                &lpm_common::NpmFirewallPolicyProfile::default(),
                true,
            )
        })
        .unwrap();

        let profile = load_authorized_posture().unwrap().firewall_policy_profile();
        assert_eq!(
            profile.lpm_ai_confirmed_malware,
            lpm_common::NpmFirewallPolicyAction::Block
        );
        assert_eq!(
            profile.lpm_ai_telemetry,
            lpm_common::NpmFirewallPolicyAction::Block,
            "tightening never loosens a stricter approved group"
        );
    });
}

#[test]
fn an_unlock_whose_native_approval_backend_fails_reports_native_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let err = with_test_native_auth_result("error", || {
            unlock_global_scopes_command(
                "cooldown-bypass",
                &[ApprovalScope::CooldownBypass],
                UnlockTtl::from_secs(600).unwrap(),
                false,
                None,
                &[],
            )
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "native_approval");
        assert!(
            err.to_string()
                .contains("test native security approval backend forced an error"),
            "{err}"
        );
    });
}

#[test]
fn a_floor_edit_unlock_does_not_stand_in_for_firewall_bypass_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            unlock_global_scopes_command(
                "floor-edit",
                &[ApprovalScope::FloorEdit],
                UnlockTtl::from_secs(600).unwrap(),
                false,
                None,
                &[],
            )
        })
        .unwrap();

        let err = with_test_native_auth_result("deny", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "security_approval_required");
        assert!(load_local_firewall_bypass_rules().unwrap().is_empty());
    });
}

fn bypass_rule_expiring_in(raw: &str, minutes: i64) -> crate::firewall_bypass::FirewallBypassRule {
    let mut rule = bypass_rule(raw);
    rule.expires_at = Some(Timestamp::now() + time::Duration::minutes(minutes));
    rule
}

#[test]
fn re_adding_a_saved_rule_with_a_sooner_expiry_shortens_it_without_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap();
        let shorter = bypass_rule_expiring_in("foldrun@32.8.2", 30);

        let again = without_test_native_auth(|| add_bypass(vec![shorter.clone()], true)).unwrap();

        assert_eq!(again.narrowed[0].expires_at, shorter.expires_at);
        assert_eq!(
            load_local_firewall_bypass_rules().unwrap()[0].expires_at,
            shorter.expires_at
        );
    });
}

#[test]
fn re_adding_a_saved_rule_for_longer_needs_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let short = bypass_rule_expiring_in("foldrun@32.8.2", 30);
        with_test_native_auth_result("approve", || add_bypass(vec![short.clone()], false)).unwrap();

        let err =
            without_test_native_auth(|| add_bypass(vec![bypass_rule("foldrun@32.8.2")], true))
                .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
        assert_eq!(
            load_local_firewall_bypass_rules().unwrap()[0].expires_at,
            short.expires_at
        );

        let extended = with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap();
        assert_eq!(extended.extended.len(), 1);
        assert_eq!(
            load_local_firewall_bypass_rules().unwrap()[0].expires_at,
            None
        );
    });
}

#[test]
fn re_adding_a_saved_rule_unchanged_reports_the_saved_rule() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let mut saved = bypass_rule("foldrun@32.8.2");
        saved.reason = Some("reviewed the report".to_string());
        with_test_native_auth_result("approve", || add_bypass(vec![saved], false)).unwrap();

        let again =
            without_test_native_auth(|| add_bypass(vec![bypass_rule("foldrun@32.8.2")], true))
                .unwrap();

        assert!(again.added.is_empty() && again.narrowed.is_empty());
        assert_eq!(
            again.unchanged[0].reason.as_deref(),
            Some("reviewed the report")
        );
    });
}

#[test]
fn json_mode_never_prompts_even_where_native_approval_would_pass() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let err = with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], true)
        })
        .unwrap_err();

        assert_eq!(err.error_code(), "security_approval_required");
        assert!(load_local_firewall_bypass_rules().unwrap().is_empty());
    });
}

#[test]
fn a_narrowing_judged_before_a_concurrent_remove_is_not_saved_without_approval() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap();
        let sorted =
            sort_firewall_bypass_requests(vec![bypass_rule_expiring_in("foldrun@32.8.2", 30)])
                .unwrap();
        assert_eq!(sorted.narrowed.len(), 1);
        remove_firewall_bypass_rules(|_| true, "firewall-bypass-cleared").unwrap();

        let commit = commit_firewall_bypass_rules(&[], &sorted.narrowed, "").unwrap();

        assert!(matches!(
            commit,
            FirewallBypassCommit::NeedsApproval(waiting) if waiting.len() == 1
        ));
        assert!(load_local_firewall_bypass_rules().unwrap().is_empty());
    });
}

#[test]
fn a_request_with_a_rule_that_now_needs_approval_saves_nothing() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            add_bypass(
                vec![bypass_rule("foldrun@32.8.2"), bypass_rule("left-pad@1.3.0")],
                false,
            )
        })
        .unwrap();
        let sorted = sort_firewall_bypass_requests(vec![
            bypass_rule_expiring_in("foldrun@32.8.2", 30),
            bypass_rule_expiring_in("left-pad@1.3.0", 30),
        ])
        .unwrap();
        assert_eq!(sorted.narrowed.len(), 2);
        remove_firewall_bypass_rules(
            |rule| rule.spec == "left-pad@1.3.0",
            "firewall-bypass-removed",
        )
        .unwrap();

        let commit = commit_firewall_bypass_rules(&[], &sorted.narrowed, "").unwrap();

        assert!(matches!(commit, FirewallBypassCommit::NeedsApproval(_)));
        let saved = load_local_firewall_bypass_rules().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].expires_at, None);
    });
}

#[test]
fn a_narrowing_judged_before_a_shorter_expiry_never_lengthens_the_rule() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        with_test_native_auth_result("approve", || {
            add_bypass(vec![bypass_rule("foldrun@32.8.2")], false)
        })
        .unwrap();
        let sorted =
            sort_firewall_bypass_requests(vec![bypass_rule_expiring_in("foldrun@32.8.2", 30)])
                .unwrap();
        let shortest = bypass_rule_expiring_in("foldrun@32.8.2", 10);
        commit_firewall_bypass_rules(&[], std::slice::from_ref(&shortest), "").unwrap();

        let commit = commit_firewall_bypass_rules(&[], &sorted.narrowed, "").unwrap();

        assert!(matches!(commit, FirewallBypassCommit::NeedsApproval(_)));
        assert_eq!(
            load_local_firewall_bypass_rules().unwrap()[0].expires_at,
            shortest.expires_at
        );
    });
}

#[test]
fn the_add_preview_never_uses_a_looser_profile_than_installs_may_run() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[(
            lpm_cli_config::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY,
            "allow",
        )]);
        let config = firewall_policy_global_config(
            "enforce",
            &[
                (
                    lpm_cli_config::npm_firewall_config::LPM_AI_CONFIRMED_MALWARE_POLICY_KEY,
                    "allow",
                ),
                (
                    lpm_cli_config::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY,
                    "allow",
                ),
            ],
        );
        let effective = load_effective_authorized_posture().unwrap();

        let profile =
            crate::npm_firewall_runtime::enforced_policy_profile(&config, &effective).unwrap();

        assert_eq!(
            profile.lpm_ai_confirmed_malware,
            lpm_common::NpmFirewallPolicyAction::Block
        );
        assert_eq!(
            profile.lpm_ai_telemetry,
            lpm_common::NpmFirewallPolicyAction::Allow
        );
    });
}

#[cfg(unix)]
#[test]
fn managed_bypass_entries_load_when_the_local_store_cannot_even_be_checked() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: `geteuid` has no preconditions and does not dereference pointers.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "[firewall]\nbypass = [\"agent-tool@1.0.0\"]\n");
        let effective = load_effective_authorized_posture().unwrap();
        let security_dir = security_dir().unwrap();
        std::fs::create_dir_all(&security_dir).unwrap();
        std::fs::set_permissions(&security_dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let rules =
            crate::firewall_bypass::FirewallBypassRules::for_command(&effective, None, true);
        let loaded = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(async {
                let (set, error) = rules.load().await;
                (
                    set.find(
                        "agent-tool",
                        "1.0.0",
                        crate::firewall_bypass::BlockClass::Policy,
                        Timestamp::now(),
                    )
                    .map(|rule| rule.source),
                    error.is_some(),
                )
            });
        std::fs::set_permissions(&security_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(loaded, (Some("managed"), true));
    });
}

#[test]
fn security_status_reports_managed_rules_in_the_bypass_list_shape() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            "[firewall]\nmode = \"enforce\"\nbypass = [\"agent-tool@1.0.0\"]\n",
        );

        let status = serde_json::to_value(load_security_status(None, true).unwrap()).unwrap();

        assert_eq!(
            status["firewall_bypass"]["managed_rules"][0],
            serde_json::json!({
                "spec": "agent-tool@1.0.0",
                "covers_malware": false,
                "source": "managed",
            })
        );
    });
}

#[test]
fn forced_floor_holds_an_approved_group_a_partial_table_leaves_out() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        approve_enforced_firewall(&[(
            lpm_cli_config::npm_firewall_config::LPM_AI_AGENT_CONTROL_SURFACE_POLICY_KEY,
            "block",
        )]);
        let mut config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY,
                "block",
            )],
        );
        config.table_mut().insert(
            "force-security-floor".to_string(),
            toml::Value::Boolean(true),
        );
        let requested = lpm_common::NpmFirewallPolicyProfile {
            lpm_ai_telemetry: lpm_common::NpmFirewallPolicyAction::Block,
            ..lpm_common::NpmFirewallPolicyProfile::default()
        };

        let err = crate::security_floor::reject_looser_firewall_policy_write(&config, &requested)
            .unwrap_err();

        assert!(
            err.to_string().contains("lpm_ai_agent_control_surface"),
            "{err}"
        );
    });
}

#[test]
fn the_bypass_store_keeps_what_a_change_judged_unexpired_at_its_instant() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let (kept, _) = super::firewall_bypass::update_local_firewall_bypass_rules(|rules, now| {
            let mut rule = bypass_rule("foldrun@32.8.2");
            rule.expires_at = now.checked_add(lpm_common::timestamp::Duration::milliseconds(1));
            std::thread::sleep(std::time::Duration::from_millis(5));
            rules.push(rule.clone());
            rule
        })
        .unwrap();

        assert_eq!(load_local_firewall_bypass_rules().unwrap(), vec![kept]);
    });
}

#[test]
fn an_approved_rule_a_concurrent_save_made_a_narrowing_keeps_its_approval_in_the_audit() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        commit_firewall_bypass_rules(&[bypass_rule("foldrun@32.8.2")], [], "approved: first")
            .unwrap();
        let shorter = bypass_rule_expiring_in("foldrun@32.8.2", 30);

        let commit = commit_firewall_bypass_rules(
            std::slice::from_ref(&shorter),
            [],
            "approved: Allow foldrun@32.8.2 past LPM Firewall in every project for 30m",
        )
        .unwrap();

        assert!(matches!(
            commit,
            FirewallBypassCommit::Saved(saved) if saved.narrowed.len() == 1
        ));
        assert_eq!(
            audit_details("firewall-bypass-narrowed"),
            [Some(
                "shortened or annotated LPM Firewall bypass rules; approved: Allow foldrun@32.8.2 past LPM Firewall in every project for 30m"
                    .to_string()
            )]
        );
    });
}

#[test]
fn a_request_whose_expiry_passed_before_the_save_saves_nothing() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let saved = bypass_rule("foldrun@32.8.2");
        with_test_native_auth_result("approve", || add_bypass(vec![saved.clone()], false)).unwrap();
        let mut expired = bypass_rule("left-pad@1.3.0");
        expired.expires_at =
            Timestamp::now().checked_add(lpm_common::timestamp::Duration::seconds(-1));

        let commit = commit_firewall_bypass_rules(std::slice::from_ref(&expired), [], "").unwrap();

        assert!(matches!(commit, FirewallBypassCommit::Expired));
        assert_eq!(load_local_firewall_bypass_rules().unwrap(), vec![saved]);
    });
}

#[test]
fn a_save_writes_nothing_its_check_under_the_store_lock_refuses() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let mut checked_under_lock = false;
        let Err(error) = commit_firewall_bypass_rules_if(
            || {
                checked_under_lock = lpm_common::try_with_exclusive_lock(
                    firewall_bypass_lock_path().unwrap(),
                    || Ok(()),
                )
                .unwrap()
                .is_none();
                Err(LpmError::SecurityFloor("no longer allowed".into()))
            },
            &[bypass_rule("foldrun@32.8.2")],
            [],
            "approved: foldrun",
        ) else {
            panic!("a refused check must save nothing");
        };

        assert_eq!(
            error.to_string(),
            "security floor refused: no longer allowed"
        );
        assert!(
            checked_under_lock,
            "the check must run while the store lock is held"
        );
        assert!(load_local_firewall_bypass_rules().unwrap().is_empty());
    });
}

#[test]
fn a_rule_sharing_an_id_with_a_saved_one_is_judged_a_new_rule() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let saved = bypass_rule("benign@1.0.0");
        with_test_native_auth_result("approve", || add_bypass(vec![saved.clone()], false)).unwrap();
        let mut colliding = bypass_rule_expiring_in("hostile@6.6.6", 30);
        colliding.id = saved.id.clone();
        colliding.covers_malware = true;

        let sorted = sort_firewall_bypass_requests(vec![colliding.clone()]).unwrap();
        let commit = commit_firewall_bypass_rules(&[], &[colliding], "").unwrap();

        assert_eq!(sorted.needs_approval.len(), 1);
        assert!(sorted.narrowed.is_empty());
        assert!(matches!(commit, FirewallBypassCommit::NeedsApproval(_)));
        assert_eq!(load_local_firewall_bypass_rules().unwrap(), vec![saved]);
    });
}

#[test]
fn the_add_preview_keeps_what_installs_may_run_where_the_approved_firewall_is_off() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            firewall_mode: lpm_cli_config::npm_firewall_config::NpmFirewallMode::Off
                .as_str()
                .to_string(),
            firewall_policies: std::collections::BTreeMap::from([(
                lpm_cli_config::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY.to_string(),
                "block".to_string(),
            )]),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        let config = firewall_policy_global_config(
            "enforce",
            &[(
                lpm_cli_config::npm_firewall_config::LPM_AI_TELEMETRY_POLICY_KEY,
                "warn",
            )],
        );
        let effective = load_effective_authorized_posture().unwrap();

        let profile =
            crate::npm_firewall_runtime::enforced_policy_profile(&config, &effective).unwrap();

        assert_eq!(
            profile.lpm_ai_telemetry,
            lpm_common::NpmFirewallPolicyAction::Warn
        );
    });
}

const VERBATIM_WINDOWS_ROOT: &str = r"\\?\C:\work\app";

#[test]
fn a_windows_project_root_is_written_without_the_verbatim_prefix_and_names_both_forms() {
    let root = ProjectRoot::from_resolved(VERBATIM_WINDOWS_ROOT.to_owned(), true);

    assert_eq!(root.as_str(), r"C:\work\app");
    assert!(root.names(r"C:\work\app"));
    assert!(root.names(VERBATIM_WINDOWS_ROOT));
    assert!(!root.names(r"C:\work\other"));
    assert!(!root.names(r"\\?\C:\work\other"));
}

#[cfg(windows)]
#[test]
fn a_project_root_on_windows_names_a_real_directory_as_a_plain_drive_path() {
    let temp = tempdir().unwrap();

    let root = ProjectRoot::of(temp.path());

    assert!(!root.as_str().starts_with(r"\\?\"), "{}", root.as_str());
    assert!(
        root.verbatim()
            .is_some_and(|verbatim| verbatim.starts_with(r"\\?\")),
        "{root:?}"
    );
}

#[test]
fn a_project_root_keeps_its_verbatim_form_where_the_plain_one_would_mean_another_path() {
    for verbatim in [r"\\?\UNC\server\share\app", r"\\?\C:\work\con\app"] {
        let root = ProjectRoot::from_resolved(verbatim.to_owned(), true);
        assert_eq!(root.as_str(), verbatim);
        assert_eq!(root.verbatim(), None, "{verbatim}");
    }
    let elsewhere = ProjectRoot::from_resolved(VERBATIM_WINDOWS_ROOT.to_owned(), false);
    assert_eq!(elsewhere.as_str(), VERBATIM_WINDOWS_ROOT);
}

/// A project in `temp` that trusts esbuild, as a Windows directory resolving
/// to [`VERBATIM_WINDOWS_ROOT`] would be.
fn windows_shaped_project(temp: &Path) -> (PathBuf, lpm_workspace::TrustedDependencies) {
    let project = temp.join("app");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"demo","version":"1.0.0"}"#,
    )
    .unwrap();
    let mut bindings = std::collections::HashMap::new();
    bindings.insert(
        "esbuild@0.25.1".to_string(),
        lpm_workspace::TrustedDependencyBinding {
            integrity: Some("sha512-demo".to_string()),
            script_hash: Some("sha256-demo".to_string()),
            ..Default::default()
        },
    );
    (project, lpm_workspace::TrustedDependencies::Rich(bindings))
}

#[test]
fn a_project_approval_saved_with_the_verbatim_root_still_counts_and_an_unchanged_check_leaves_it() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let (project, trusted) = windows_shaped_project(temp.path());
        super::test_support::resolving_on_windows(&project, VERBATIM_WINDOWS_ROOT, || {
            // Where and how a version that kept the prefix saved the approval.
            let mut approved =
                super::project_state::candidate_project_policy_state(&project, &trusted).unwrap();
            approved.project_root = VERBATIM_WINDOWS_ROOT.to_owned();
            let saved = super::paths::approved_projects_dir().unwrap().join(format!(
                "{}.json",
                hex::encode(Sha256::digest(VERBATIM_WINDOWS_ROOT.as_bytes()))
            ));
            write_signed_json(&saved, &approved).unwrap();
            let before = std::fs::read(&saved).unwrap();

            ensure_project_trust_candidate_authorized(
                &project,
                &trusted,
                true,
                ApprovalSource::ProjectConfig,
            )
            .unwrap();

            assert_eq!(std::fs::read(&saved).unwrap(), before);
            assert_eq!(
                std::fs::read_dir(super::paths::approved_projects_dir().unwrap())
                    .unwrap()
                    .count(),
                1
            );
            let loaded = load_approved_project_policy_state(&project).unwrap();
            assert_eq!(loaded.project_root, r"C:\work\app");
            assert!(loaded.trusted_dependencies.contains_key("esbuild@0.25.1"));
        });
    });
}

#[test]
fn a_project_unlock_granted_under_the_verbatim_root_still_applies_lists_and_revokes() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let (project, _) = windows_shaped_project(temp.path());
        let other = temp.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        super::test_support::resolving_on_windows(&project, VERBATIM_WINDOWS_ROOT, || {
            // How a version that kept the prefix saved the grant.
            let mut grant = super::unlocks::create_unlock_grant_for_scopes(
                &[
                    ApprovalScope::TrustBulkApprove,
                    ApprovalScope::ProvenanceUnverified,
                ],
                &project,
                600,
                None,
                &[],
            );
            grant.project_root = Some(VERBATIM_WINDOWS_ROOT.to_owned());
            super::unlocks::persist_unlock_grant(&grant).unwrap();

            assert!(
                has_active_project_unlock(ApprovalScope::TrustBulkApprove, &project, None, &[])
                    .unwrap()
            );
            assert_eq!(list_active_project_unlocks(&project).unwrap().len(), 1);
            check_runtime_sigstore_posture(&project, lpm_common::EnforceMode::Off).unwrap();
            assert!(list_active_project_unlocks(&other).unwrap().is_empty());

            let revocations = lock_project_scopes_command(
                "trust-bulk-approve",
                &[ApprovalScope::TrustBulkApprove],
                &project,
                &[],
            )
            .unwrap();

            assert_eq!(revocations.len(), 1);
            assert_eq!(revocations[0].project_root.as_deref(), Some(r"C:\work\app"));
            let kept = list_active_project_unlocks(&project).unwrap();
            assert_eq!(kept.len(), 1);
            assert_eq!(kept[0].project_root.as_deref(), Some(r"C:\work\app"));
            assert_eq!(kept[0].scopes, [ApprovalScope::ProvenanceUnverified]);
        });
    });
}

#[test]
fn authorized_posture_preserves_unknown_future_fields_across_round_trip() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let mut posture = AuthorizedPosture::default();
        posture.extra_fields.insert(
            "future_supply_chain_guard".to_string(),
            serde_json::json!({ "mode": "strict", "version": 2 }),
        );
        persist_authorized_posture(&posture).unwrap();

        let reloaded = load_authorized_posture().unwrap();
        assert_eq!(
            reloaded.extra_fields.get("future_supply_chain_guard"),
            Some(&serde_json::json!({ "mode": "strict", "version": 2 }))
        );
    });
}

#[test]
fn auto_switch_enforces_minimum_security_floor_and_requires_explicit_downgrade_unlock() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let empty_global =
            lpm_cli_config::global_config::GlobalConfig::from_table(toml::Table::new());
        let current = lpm_semver::Version::parse("0.92.0").unwrap();
        let compiled_floor = lpm_semver::Version::parse(MIN_AUTO_SWITCH_LPM_VERSION).unwrap();
        assert_eq!(compiled_floor.to_string(), "0.91.0");
        let below_floor = lpm_semver::Version::parse("0.90.0").unwrap();
        let downgrade_above_floor = lpm_semver::Version::parse("0.91.0").unwrap();
        let upgrade = lpm_semver::Version::parse("0.93.0").unwrap();
        assert!(downgrade_above_floor >= compiled_floor);

        // Upgrades above floor succeed without any unlock.
        authorize_package_manager_auto_switch(&upgrade, &current, &empty_global).unwrap();

        // v0.90.0 (below 0.91.0 compiled minimum security floor) is unconditionally refused.
        let floor_err =
            authorize_package_manager_auto_switch(&below_floor, &current, &empty_global)
                .unwrap_err();
        assert!(
            floor_err.to_string().contains("minimum security floor"),
            "err={floor_err}"
        );

        // Downgrade above floor fails without explicit PackageManagerDowngrade unlock.
        let downgrade_err =
            authorize_package_manager_auto_switch(&downgrade_above_floor, &current, &empty_global)
                .unwrap_err();
        match &downgrade_err {
            LpmError::SecurityApprovalRequired(ctx) => {
                assert!(
                    ctx.requested_scopes
                        .contains(&"package-manager-downgrade".to_string()),
                    "requested_scopes={:?}",
                    ctx.requested_scopes
                );
                assert_eq!(
                    ctx.suggested_command.as_deref(),
                    Some("lpm security unlock package-manager-downgrade --global --ttl 10m")
                );
            }
            other => panic!("expected SecurityApprovalRequired, got {other:?}"),
        }

        // DEFAULT_UNLOCK_SCOPES global unlock does NOT authorize downgrades.
        unlock_global_scopes_command(
            "default",
            ApprovalScope::default_unlock_scopes(),
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();
        assert!(
            authorize_package_manager_auto_switch(&downgrade_above_floor, &current, &empty_global)
                .is_err()
        );

        // Explicit PackageManagerDowngrade global unlock authorizes downgrade above floor...
        unlock_global_scopes_command(
            "package-manager-downgrade",
            &[ApprovalScope::PackageManagerDowngrade],
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();
        authorize_package_manager_auto_switch(&downgrade_above_floor, &current, &empty_global)
            .unwrap();

        // ...but NEVER overrides the compiled minimum security floor!
        assert!(
            authorize_package_manager_auto_switch(&below_floor, &current, &empty_global).is_err()
        );

        // force-security-floor = true refuses downgrades even with an active unlock.
        let floor_table: toml::Table = toml::from_str("force-security-floor = true\n").unwrap();
        let force_floor_global =
            lpm_cli_config::global_config::GlobalConfig::from_table(floor_table);
        let force_err = authorize_package_manager_auto_switch(
            &downgrade_above_floor,
            &current,
            &force_floor_global,
        )
        .unwrap_err();
        assert!(
            force_err.to_string().contains("force-security-floor"),
            "err={force_err}"
        );

        // Unknown future posture fields refuse downgrades even with an active unlock.
        let mut future_posture = AuthorizedPosture::default();
        future_posture
            .extra_fields
            .insert("future_control".to_string(), serde_json::json!(true));
        persist_authorized_posture(&future_posture).unwrap();
        let future_err =
            authorize_package_manager_auto_switch(&downgrade_above_floor, &current, &empty_global)
                .unwrap_err();
        assert!(
            future_err.to_string().contains("newer LPM release"),
            "err={future_err}"
        );
        persist_authorized_posture(&AuthorizedPosture::default()).unwrap();

        // Managed policy `min-lpm-version` refuses upgrades below it AND blocks issuing a downgrade unlock.
        write_managed_policy(temp.path(), "min-lpm-version = \"0.95.0\"\n");
        let managed_err =
            authorize_package_manager_auto_switch(&upgrade, &current, &empty_global).unwrap_err();
        assert!(
            managed_err.to_string().contains("min-lpm-version"),
            "err={managed_err}"
        );
        let unlock_blocked = unlock_global_scopes_command(
            "package-manager-downgrade",
            &[ApprovalScope::PackageManagerDowngrade],
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap_err();
        assert!(
            unlock_blocked.to_string().contains("min-lpm-version"),
            "err={unlock_blocked}"
        );
    });
}

#[test]
fn first_tightening_of_release_age_sandbox_and_typosquat_persists_signed_floor() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let posture_path = approved_posture_path().unwrap();
        assert!(!posture_path.exists());

        authorize_persistent_release_age(86_400, true, "lpm config release-age --set 1d").unwrap();
        authorize_persistent_sandbox_mode(
            ResolvedSandboxMode::Strict,
            true,
            "lpm config sandbox --set strict",
        )
        .unwrap();
        authorize_persistent_typosquat_guard(
            lpm_cli_config::typosquat_config::TyposquatGuardSelection::On,
            true,
            "lpm config typosquat --set on",
        )
        .unwrap();

        assert!(
            posture_path.exists(),
            "first tightening must persist approved-posture.json"
        );
        let loaded = load_authorized_posture().unwrap();
        assert_eq!(loaded.minimum_release_age_secs(), 86_400);
        assert_eq!(loaded.sandbox_mode(), ResolvedSandboxMode::Strict);
        assert_eq!(
            loaded.typosquat_guard(),
            lpm_cli_config::typosquat_config::TyposquatGuardSelection::On
        );

        without_test_native_auth(|| {
            let err = authorize_persistent_release_age(0, true, "lpm config release-age --set 0")
                .unwrap_err();
            assert_eq!(err.error_code(), "security_approval_required");

            let err = authorize_persistent_sandbox_mode(
                ResolvedSandboxMode::Default,
                true,
                "lpm config sandbox --set default",
            )
            .unwrap_err();
            assert_eq!(err.error_code(), "security_approval_required");

            let err = authorize_persistent_typosquat_guard(
                lpm_cli_config::typosquat_config::TyposquatGuardSelection::Off,
                true,
                "lpm config typosquat --set off",
            )
            .unwrap_err();
            assert_eq!(err.error_code(), "security_approval_required");
        });
    });
}

#[test]
fn managed_policy_refusal_uses_managed_policy_denied_and_never_blames_force_security_floor() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "[sandbox]\nmode = \"strict\"\n");

        let err = authorize_persistent_sandbox_mode(
            ResolvedSandboxMode::Default,
            true,
            "lpm config sandbox --set default",
        )
        .unwrap_err();
        assert_eq!(err.error_code(), "managed_policy_denied");
        let rendered = err.to_string();
        assert!(
            !rendered.contains("force-security-floor"),
            "managed policy refusal must not mention force-security-floor: {rendered}"
        );
    });
}

#[test]
fn managed_policy_unknown_keys_appear_in_security_status_warnings_with_suggestions() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
minimum-release-age = 86400
script_policy = "deny"

[sandboxx]
mode = "strict"
"#,
        );

        let status = serde_json::to_value(load_security_status(None, true).unwrap()).unwrap();
        let warnings = status["managed_policy"]["warnings"]
            .as_array()
            .expect("managed_policy.warnings must be present for unknown keys");
        assert!(
            warnings.len() >= 3,
            "expected 3 warnings, got: {warnings:?}"
        );

        let find_warning = |key: &str| {
            warnings
                .iter()
                .find(|w| w["key"] == key)
                .unwrap_or_else(|| panic!("missing warning for key `{key}` in {warnings:?}"))
        };
        assert_eq!(
            find_warning("minimum-release-age")["code"],
            "managed_policy_unknown_key"
        );
        assert_eq!(
            find_warning("minimum-release-age")["did_you_mean"],
            "minimum-release-age-secs"
        );
        assert_eq!(
            find_warning("script_policy")["did_you_mean"],
            "script-policy"
        );
        assert_eq!(find_warning("sandboxx")["did_you_mean"], "sandbox");
    });
}

#[test]
fn managed_protection_disable_succeeds_when_policy_contains_unknown_keys() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
minimum-release-age = 86400

[firewall]
mode = "enforce"
"#,
        );

        let report = remove_managed_firewall_protection().unwrap();
        assert_eq!(report.change, ManagedProtectionChange::Disabled);
        assert!(!report.status.active);
    });
}

#[test]
fn unlock_prompt_context_names_action_packages_project_and_duration_with_verb_first() {
    let temp = tempdir().unwrap();
    let project_dir = temp.path().join("my-shop");
    std::fs::create_dir_all(&project_dir).unwrap();

    let project_msg = super::unlocks::build_unlock_prompt_messages(
        "trust-bulk-approve",
        UnlockTargetKind::Project,
        Some(&project_dir),
        &["widget".to_string()],
        Some(600),
    );
    assert_eq!(
        project_msg.native_prompt,
        "Approve trust-bulk-approve for widget in my-shop for 10m?"
    );
    assert!(project_msg.terminal_warning.contains("trust-bulk-approve"));
    assert!(project_msg.terminal_warning.contains("widget"));
    assert!(project_msg.terminal_warning.contains("my-shop"));
    assert!(project_msg.terminal_warning.contains("10m"));

    let unscoped_global = super::unlocks::build_unlock_prompt_messages(
        "trust-bulk-approve",
        UnlockTargetKind::Global,
        None,
        &[],
        Some(600),
    );
    assert_eq!(
        unscoped_global.native_prompt,
        "Approve trust-bulk-approve globally for any package for 10m?"
    );

    let sanitized = super::unlocks::build_unlock_prompt_messages(
        "trust-bulk-approve",
        UnlockTargetKind::Global,
        None,
        &["evil\n\tpkg".to_string()],
        Some(600),
    );
    assert!(!sanitized.native_prompt.contains('\n'));
    assert!(!sanitized.native_prompt.contains('\t'));

    #[cfg(target_os = "macos")]
    assert_eq!(
        super::native_auth::macos_local_auth_reason(&project_msg.native_prompt),
        "approve trust-bulk-approve for widget in my-shop for 10m"
    );
}

#[test]
fn unlock_prompt_strips_ansi_and_bidi_controls_and_lists_all_packages_in_terminal() {
    let temp = tempdir().unwrap();
    let project_dir = temp.path().join("my-shop");
    std::fs::create_dir_all(&project_dir).unwrap();

    let packages = vec![
        "pkg-a".to_string(),
        "pkg-b".to_string(),
        "pkg-c".to_string(),
        "\x1b[31mpkg-d\u{202E}evil\u{200B}\x1b[0m".to_string(),
    ];
    let msgs = super::unlocks::build_unlock_prompt_messages(
        "cooldown-bypass",
        UnlockTargetKind::Project,
        Some(&project_dir),
        &packages,
        Some(600),
    );
    assert!(
        !msgs.terminal_warning.contains('\x1b')
            && !msgs.terminal_warning.contains('\u{202E}')
            && !msgs.terminal_warning.contains('\u{200B}'),
        "terminal warning must strip ANSI and BiDi/ZW controls: {}",
        msgs.terminal_warning
    );
    assert!(
        !msgs.native_prompt.contains('\x1b')
            && !msgs.native_prompt.contains('\u{202E}')
            && !msgs.native_prompt.contains('\u{200B}'),
        "native prompt must strip ANSI and BiDi/ZW controls: {}",
        msgs.native_prompt
    );
    assert!(
        msgs.terminal_warning.contains("pkg-a")
            && msgs.terminal_warning.contains("pkg-b")
            && msgs.terminal_warning.contains("pkg-c")
            && msgs.terminal_warning.contains("pkg-devil"),
        "terminal warning must list every package: {}",
        msgs.terminal_warning
    );
    assert!(
        msgs.native_prompt.contains("(+1 more)"),
        "native dialog prompt must stay concise: {}",
        msgs.native_prompt
    );
}

#[test]
fn looser_managed_policy_never_weakens_stricter_approved_user_floor_in_effective_posture_or_runtime()
 {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        let posture = AuthorizedPosture {
            script_policy: "deny".to_string(),
            minimum_release_age_secs: 7 * 86_400,
            release_age_policy: "strict".to_string(),
            sandbox_mode: "strict".to_string(),
            sandbox_allow_degraded: false,
            sigstore_verify: "deny".to_string(),
            typosquat_guard: "on".to_string(),
            firewall_mode: "enforce".to_string(),
            install_time_source_analysis: true,
            socket_firewall: true,
            trust_policy: "no-downgrade".to_string(),
            block_exotic_subdeps: true,
            ..AuthorizedPosture::default()
        };
        persist_authorized_posture(&posture).unwrap();

        write_managed_policy(
            temp.path(),
            r#"
script-policy = "allow"
minimum-release-age-secs = 86400
release-age-policy = "direct"
typosquat-guard = "off"
install-time-source-analysis = false
trust-policy = "off"
block-exotic-subdeps = false

[sandbox]
mode = "none"
allow-degraded = true

[sigstore]
verify = "off"

[firewall]
mode = "monitor"

[socket]
firewall = false
"#,
        );

        let effective = load_effective_authorized_posture().unwrap();
        assert_eq!(effective.posture.script_policy(), ScriptPolicy::Deny);
        assert_eq!(effective.posture.minimum_release_age_secs(), 7 * 86_400);
        assert_eq!(
            effective.posture.release_age_policy(),
            ReleaseAgePolicy::Strict
        );
        assert_eq!(
            effective.posture.sandbox_mode(),
            ResolvedSandboxMode::Strict
        );
        assert!(!effective.posture.sandbox_allow_degraded());
        assert_eq!(effective.posture.sigstore_verify(), EnforceMode::Deny);
        assert_eq!(
            effective.posture.typosquat_guard(),
            lpm_cli_config::typosquat_config::TyposquatGuardSelection::On
        );
        assert_eq!(
            effective.posture.firewall_mode(),
            lpm_cli_config::npm_firewall_config::NpmFirewallMode::Enforce
        );
        assert!(effective.posture.install_time_source_analysis());
        assert!(effective.posture.socket_firewall());
        assert_eq!(
            effective.posture.trust_policy(),
            lpm_common::TrustPolicyMode::NoDowngrade
        );
        assert!(effective.posture.block_exotic_subdeps());

        assert_eq!(
            effective.sources.minimum_release_age_secs,
            PostureSourceKind::ApprovedStore
        );
        assert_eq!(
            effective.sources.sandbox_mode,
            PostureSourceKind::ApprovedStore
        );
        assert_eq!(
            effective.sources.firewall_mode,
            PostureSourceKind::ApprovedStore
        );

        let intermediate_err = without_test_native_auth(|| {
            authorize_persistent_release_age(2 * 86_400, true, "lpm config release-age --set 2d")
        })
        .unwrap_err();
        assert_eq!(intermediate_err.error_code(), "security_approval_required");

        let below_managed_err = without_test_native_auth(|| {
            authorize_persistent_release_age(43_200, true, "lpm config release-age --set 12h")
        })
        .unwrap_err();
        assert_eq!(below_managed_err.error_code(), "managed_policy_denied");
    });
}

#[test]
fn managed_policy_typosquat_allow_rejects_wildcard_and_flag_shaped_package_names() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        for bad_pkg in [
            "*",
            "--bad",
            "-flag",
            "BadCase",
            ".hidden",
            "_private",
            "@acme/*",
            "node_modules",
            "favicon.ico",
        ] {
            write_managed_policy(
                temp.path(),
                &format!(
                    r#"
typosquat-guard = "on"

[[typosquat.allow]]
package = "{bad_pkg}"
reason = "invalid package should be rejected"
"#
                ),
            );

            let err = load_effective_authorized_posture().unwrap_err();
            assert!(
                err.to_string().contains("valid exact npm package name"),
                "`{bad_pkg}` must be rejected: {err}"
            );
        }
    });
}

#[test]
fn managed_policy_scope_denial_reports_real_enforced_value_and_allows_permissive_managed() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(
            temp.path(),
            r#"
minimum-release-age-secs = 86400
release-age-policy = "direct"

[sandbox]
mode = "strict"
allow-degraded = true
"#,
        );

        let err = unlock_global_scopes_command(
            "sandbox-none",
            &[ApprovalScope::SandboxNone],
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap_err();
        let LpmError::ManagedPolicyDenied(ctx) = err else {
            panic!("expected ManagedPolicyDenied, got {err:?}");
        };
        assert_eq!(ctx.control, "sandbox.mode");
        assert_eq!(ctx.enforced, "strict");
        assert_ne!(ctx.enforced, "managed");

        let allow_degraded_grant = unlock_global_scopes_command(
            "sandbox-allow-degraded",
            &[ApprovalScope::SandboxAllowDegraded],
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            allow_degraded_grant.scopes,
            vec![ApprovalScope::SandboxAllowDegraded]
        );

        let cooldown_window_grant = unlock_global_scopes_command(
            "cooldown-window",
            &[ApprovalScope::CooldownWindow],
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();
        assert_eq!(
            cooldown_window_grant.scopes,
            vec![ApprovalScope::CooldownWindow]
        );
    });
}

#[test]
fn bounded_cooldown_bypass_unlock_allows_intermediate_age_and_rejects_lower_or_zero() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "minimum-release-age-secs = 86400\n");

        let grant = unlock_scopes_command(
            "cooldown-bypass",
            &[ApprovalScope::CooldownBypass],
            &project,
            UnlockTtl::from_secs(600).unwrap(),
            false,
            Some(2 * 86_400),
            &[],
        )
        .unwrap();
        assert_eq!(grant.limits.min_release_age_secs, Some(2 * 86_400));

        assert!(
            has_active_project_unlock(
                ApprovalScope::CooldownBypass,
                &project,
                Some(2 * 86_400),
                &[]
            )
            .unwrap()
        );
        assert!(
            !has_active_project_unlock(ApprovalScope::CooldownBypass, &project, Some(86_400), &[])
                .unwrap()
        );
        assert!(
            !has_active_project_unlock(ApprovalScope::CooldownBypass, &project, Some(0), &[])
                .unwrap()
        );
        assert!(
            !has_active_project_unlock(ApprovalScope::CooldownBypass, &project, None, &[]).unwrap()
        );
    });
}

#[test]
fn managed_sigstore_warn_allows_user_approval_for_warn_and_denies_off_even_with_unlock() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            sigstore_verify: "deny".to_string(),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        write_managed_policy(temp.path(), "[sigstore]\nverify = \"warn\"\n");

        let warn_err = without_test_native_auth(|| {
            ensure_runtime_sigstore_posture(
                &project,
                true,
                EnforceMode::Warn,
                lpm_common::EnforceModeSource::Env,
            )
        })
        .unwrap_err();
        assert_eq!(warn_err.error_code(), "security_approval_required");

        unlock_scopes_command(
            "provenance-unverified",
            &[ApprovalScope::ProvenanceUnverified],
            &project,
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();

        without_test_native_auth(|| {
            ensure_runtime_sigstore_posture(
                &project,
                true,
                EnforceMode::Warn,
                lpm_common::EnforceModeSource::Env,
            )
        })
        .unwrap();

        let off_err = without_test_native_auth(|| {
            ensure_runtime_sigstore_posture(
                &project,
                true,
                EnforceMode::Off,
                lpm_common::EnforceModeSource::Env,
            )
        })
        .unwrap_err();
        assert_eq!(off_err.error_code(), "managed_policy_denied");

        let check_off_err = check_runtime_sigstore_posture(&project, EnforceMode::Off).unwrap_err();
        assert_eq!(check_off_err.error_code(), "managed_policy_denied");
    });
}

#[test]
fn managed_firewall_monitor_allows_user_approval_for_monitor_and_denies_off_even_with_unlock() {
    use lpm_cli_config::npm_firewall_config::NpmFirewallMode;

    let temp = tempdir().unwrap();
    let project = temp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            firewall_mode: "enforce".to_string(),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        write_managed_policy(temp.path(), "[firewall]\nmode = \"monitor\"\n");

        let monitor_err = without_test_native_auth(|| {
            ensure_runtime_npm_firewall_config_authorized(&project, true, NpmFirewallMode::Monitor)
        })
        .unwrap_err();
        assert_eq!(monitor_err.error_code(), "security_approval_required");

        unlock_scopes_command(
            "firewall-disable",
            &[ApprovalScope::FirewallDisable],
            &project,
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();

        without_test_native_auth(|| {
            ensure_runtime_npm_firewall_config_authorized(&project, true, NpmFirewallMode::Monitor)
        })
        .unwrap();

        let off_err = without_test_native_auth(|| {
            ensure_runtime_npm_firewall_config_authorized(&project, true, NpmFirewallMode::Off)
        })
        .unwrap_err();
        assert_eq!(off_err.error_code(), "managed_policy_denied");
    });
}

#[test]
fn managed_strict_release_age_policy_with_active_user_cooldown_blocks_uncovered_persistent_exclusion()
 {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        authorize_persistent_release_age(86_400, true, "lpm config release-age --set 1d").unwrap();
        write_managed_policy(
            temp.path(),
            "release-age-policy = \"strict\"\nminimum-release-age-exclude = [\"@acme/*\"]\n",
        );

        let denied = without_test_native_auth(|| {
            authorize_persistent_release_age_exclusion(
                "evil-pkg",
                true,
                true,
                "lpm config release-age-exclude add evil-pkg",
            )
        })
        .unwrap_err();
        assert_eq!(denied.error_code(), "managed_policy_denied");

        with_test_native_auth_result("approve", || {
            authorize_persistent_release_age_exclusion(
                "@acme/ui",
                true,
                false,
                "lpm config release-age-exclude add @acme/ui",
            )
        })
        .unwrap();
    });
}

#[test]
fn narrower_release_age_exclusion_is_recorded_without_prompting_and_survives_removing_broader_selector()
 {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            minimum_release_age_secs: 86_400,
            minimum_release_age_exclude: vec!["@acme/*".to_string()],
            ..AuthorizedPosture::default()
        })
        .unwrap();

        without_test_native_auth(|| {
            authorize_persistent_release_age_exclusion(
                "@acme/ui",
                true,
                true,
                "lpm config release-age-exclude add @acme/ui",
            )
        })
        .unwrap();

        let stored = load_authorized_posture().unwrap();
        assert!(
            stored
                .minimum_release_age_exclude
                .contains(&"@acme/ui".to_string())
        );

        without_test_native_auth(|| {
            authorize_persistent_release_age_exclusion(
                "@acme/*",
                false,
                true,
                "lpm config release-age-exclude remove @acme/*",
            )
        })
        .unwrap();

        let after_remove = load_authorized_posture().unwrap();
        assert_eq!(
            after_remove.minimum_release_age_exclude,
            vec!["@acme/ui".to_string()]
        );

        // Removing an already-absent selector is a no-op.
        without_test_native_auth(|| {
            authorize_persistent_release_age_exclusion(
                "not-present",
                false,
                true,
                "lpm config release-age-exclude remove not-present",
            )
        })
        .unwrap();
    });
}

#[test]
fn unrelated_posture_tightening_preserves_managed_trust_policy_ignore_after_while_approved_no_downgrade_keeps_strictest()
 {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "trust-policy-ignore-after-secs = 2592000\n");

        // Saving an unrelated setting creates approved-posture.json with default trust_policy = off.
        authorize_persistent_release_age(3600, true, "lpm config release-age --set 1h").unwrap();
        let effective = load_effective_authorized_posture().unwrap();
        assert_eq!(
            effective.posture.trust_policy_ignore_after_secs(),
            Some(2_592_000)
        );
        assert_eq!(
            effective.sources.trust_policy_ignore_after_secs,
            PostureSourceKind::ManagedPolicy
        );

        // Explicitly approving trust-policy = no-downgrade with None (strictest) keeps None.
        authorize_persistent_trust_policy(
            lpm_common::TrustPolicyMode::NoDowngrade,
            None,
            true,
            "lpm config trust-policy --set no-downgrade",
        )
        .unwrap();
        let stricter = load_effective_authorized_posture().unwrap();
        assert_eq!(stricter.posture.trust_policy_ignore_after_secs(), None);
        assert_eq!(
            stricter.sources.trust_policy_ignore_after_secs,
            PostureSourceKind::ApprovedStore
        );

        // An explicit stricter approved window (60d) stays enforced even when trust_policy = off
        // and the managed policy specifies a looser window (30d).
        persist_authorized_posture(&AuthorizedPosture {
            trust_policy: "off".to_string(),
            trust_policy_ignore_after_secs: Some(60 * 86_400),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        let explicit_stricter = load_effective_authorized_posture().unwrap();
        assert_eq!(
            explicit_stricter.posture.trust_policy_ignore_after_secs(),
            Some(60 * 86_400)
        );
        assert_eq!(
            explicit_stricter.sources.trust_policy_ignore_after_secs,
            PostureSourceKind::ApprovedStore
        );
    });
}

#[test]
fn cooldown_bypass_unlock_prompts_display_bounded_and_unrestricted_minimum_release_age() {
    let temp = tempdir().unwrap();
    let project_dir = temp.path().join("my-shop");
    std::fs::create_dir_all(&project_dir).unwrap();

    let bounded = super::unlocks::build_unlock_prompt_messages_with_min_age(
        "cooldown-bypass",
        UnlockTargetKind::Project,
        Some(&project_dir),
        &[],
        Some(600),
        true,
        Some(2 * 86_400),
    );
    let unrestricted = super::unlocks::build_unlock_prompt_messages_with_min_age(
        "cooldown-bypass",
        UnlockTargetKind::Project,
        Some(&project_dir),
        &[],
        Some(600),
        true,
        None,
    );

    assert_ne!(bounded.terminal_warning, unrestricted.terminal_warning);
    assert_ne!(bounded.native_prompt, unrestricted.native_prompt);
    assert!(
        bounded.terminal_warning.contains("min release age 2d")
            && bounded.native_prompt.contains("min release age 2d"),
        "bounded prompt must show approved minimum age: {bounded:?}"
    );
    assert!(
        unrestricted.terminal_warning.contains("0s / unrestricted")
            && unrestricted.native_prompt.contains("0s / unrestricted"),
        "unrestricted prompt must clearly distinguish 0s / unrestricted: {unrestricted:?}"
    );
}

#[test]
fn pending_security_warnings_are_shared_across_threads() {
    let _env_lock = lpm_cli_test_support::test_env::lock_env();
    let _ = super::take_security_warnings();
    std::thread::spawn(|| {
        super::record_security_warning(
            "cross_thread_warning",
            "recorded on worker thread".to_string(),
            true,
        );
    })
    .join()
    .unwrap();
    let drained = super::take_security_warnings();
    assert!(
        drained
            .iter()
            .any(|warning| warning.code == "cross_thread_warning"),
        "expected cross-thread warning to be drained: {drained:?}"
    );
}

#[test]
fn managed_sigstore_warn_blocks_cli_skip_and_drift_waivers_even_with_provenance_unlock() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            sigstore_verify: "deny".to_string(),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        write_managed_policy(temp.path(), "[sigstore]\nverify = \"warn\"\n");

        let skip_before = without_test_native_auth(|| {
            ensure_runtime_sigstore_skip_authorized(&project, true, &[])
        })
        .unwrap_err();
        assert_eq!(skip_before.error_code(), "managed_policy_denied");

        let drift_before = without_test_native_auth(|| {
            ensure_project_unlock(
                ApprovalScope::ProvenanceIgnoreDrift,
                &project,
                true,
                ApprovalSource::CliFlag,
                "waive provenance drift",
                None,
                &[],
            )
        })
        .unwrap_err();
        assert_eq!(drift_before.error_code(), "managed_policy_denied");

        unlock_scopes_command(
            "provenance-unverified",
            &[ApprovalScope::ProvenanceUnverified],
            &project,
            UnlockTtl::from_secs(600).unwrap(),
            false,
            None,
            &[],
        )
        .unwrap();

        without_test_native_auth(|| {
            ensure_runtime_sigstore_posture(
                &project,
                true,
                EnforceMode::Warn,
                lpm_common::EnforceModeSource::Env,
            )
        })
        .unwrap();

        let skip_after = without_test_native_auth(|| {
            ensure_runtime_sigstore_skip_authorized(&project, true, &["demo".to_string()])
        })
        .unwrap_err();
        assert_eq!(skip_after.error_code(), "managed_policy_denied");

        let drift_after = without_test_native_auth(|| {
            ensure_project_unlock(
                ApprovalScope::ProvenanceIgnoreDrift,
                &project,
                true,
                ApprovalSource::CliFlag,
                "waive provenance drift",
                None,
                &[],
            )
        })
        .unwrap_err();
        assert_eq!(drift_after.error_code(), "managed_policy_denied");
    });
}

#[test]
fn managed_firewall_monitor_with_matching_policy_profile_requires_user_approval_instead_of_managed_denial()
 {
    use lpm_cli_config::npm_firewall_config::NpmFirewallMode;
    use lpm_common::{NpmFirewallPolicyAction, NpmFirewallPolicyProfile};

    let temp = tempdir().unwrap();
    let project = temp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        persist_authorized_posture(&AuthorizedPosture {
            firewall_mode: "monitor".to_string(),
            firewall_policies: std::collections::BTreeMap::from([(
                "lpm_ai_telemetry".to_string(),
                "warn".to_string(),
            )]),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        write_managed_policy(
            temp.path(),
            "[firewall]\nmode = \"monitor\"\n[firewall.npm.policies]\nlpm_ai_telemetry = \"allow\"\n",
        );
        let effective = load_effective_authorized_posture().unwrap();
        let mode_request = lpm_cli_config::npm_firewall_config::NpmFirewallModeRequest::from_env(
            NpmFirewallMode::Monitor,
        );
        let requested_profile = NpmFirewallPolicyProfile {
            lpm_ai_telemetry: NpmFirewallPolicyAction::Allow,
            ..NpmFirewallPolicyProfile::default()
        };

        let err = without_test_native_auth(|| {
            ensure_runtime_npm_firewall_config_authorized_with_effective(
                &effective,
                &project,
                true,
                Some(mode_request),
                Some(&requested_profile),
            )
        })
        .unwrap_err();
        assert_eq!(err.error_code(), "security_approval_required");
    });
}

#[test]
fn unsigned_tightening_posture_persist_records_security_floor_unsigned_when_no_store_exists() {
    let temp = tempdir().unwrap();
    let policy_path = temp.path().join("managed-security-policy.toml");
    std::fs::write(&policy_path, "allow-file-key-storage = false\n").unwrap();
    let lpm_home = temp.path().join("lpm-home");
    std::fs::create_dir_all(&lpm_home).unwrap();

    let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
        ("LPM_HOME", Some(lpm_home.as_os_str().to_owned())),
        (SECURITY_DIR_ENV, Some(temp.path().as_os_str().to_owned())),
        (
            SECURITY_POLICY_PATH_ENV,
            Some(policy_path.as_os_str().to_owned()),
        ),
        (TEST_SECRET_ENV, None),
        ("LPM_FORCE_FILE_VAULT", None),
        ("LPM_KEY_STORAGE", Some(std::ffi::OsString::from("file"))),
    ]);

    let _ = super::take_security_warnings();
    super::posture::persist_authorized_posture_for_tightening(
        &AuthorizedPosture {
            minimum_release_age_secs: 86_400,
            ..AuthorizedPosture::default()
        },
        true,
    )
    .unwrap();
    let warnings = super::take_security_warnings();
    assert!(
        warnings
            .iter()
            .any(|warning| warning.code == "security_floor_unsigned"),
        "expected security_floor_unsigned warning when no approved store file exists yet: {warnings:?}"
    );
}

#[test]
fn security_status_surfaces_trust_policy_across_default_user_approved_and_managed_sources() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    with_test_env(temp.path(), || {
        // Default: off / default.
        let status_default = load_security_status(Some(&project), false).unwrap();
        assert_eq!(status_default.trust_policy.mode, "off");
        assert_eq!(status_default.trust_policy.source, "default");

        // User config ~/.lpm/config.toml sets no-downgrade without approved store.
        let lpm_home = std::env::var_os("LPM_HOME").map(PathBuf::from).unwrap();
        std::fs::create_dir_all(&lpm_home).unwrap();
        std::fs::write(
            lpm_home.join("config.toml"),
            "trust-policy = \"no-downgrade\"\n",
        )
        .unwrap();
        let status_user = load_security_status(Some(&project), false).unwrap();
        assert_eq!(status_user.trust_policy.mode, "no-downgrade");
        assert_eq!(status_user.trust_policy.source, "user");

        // Approved store sets no-downgrade -> source becomes approved.
        persist_authorized_posture(&AuthorizedPosture {
            trust_policy: "no-downgrade".to_string(),
            ..AuthorizedPosture::default()
        })
        .unwrap();
        let status_approved = load_security_status(Some(&project), false).unwrap();
        assert_eq!(status_approved.trust_policy.mode, "no-downgrade");
        assert_eq!(status_approved.trust_policy.source, "approved");

        // Managed policy sets no-downgrade -> source becomes managed.
        write_managed_policy(temp.path(), "trust-policy = \"no-downgrade\"\n");
        let status_managed = load_security_status(Some(&project), false).unwrap();
        assert_eq!(status_managed.trust_policy.mode, "no-downgrade");
        assert_eq!(status_managed.trust_policy.source, "managed");
    });
}

#[test]
fn runtime_cli_approval_honors_unrestricted_cooldown_unlock_and_rejects_narrowed_or_managed() {
    let temp = tempdir().unwrap();
    let project = temp.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    // 1. Narrowed cooldown unlock (min_release_age_secs = 3600) must NOT satisfy unrestricted --allow-new.
    with_test_env(temp.path(), || {
        unlock_scopes_command(
            "cooldown-bypass",
            &[ApprovalScope::CooldownBypass],
            &project,
            UnlockTtl::from_secs(600).unwrap(),
            true,
            Some(3600),
            &[],
        )
        .unwrap();
    });
    {
        let _unattended = test_support::test_env_answering(temp.path(), None);
        let err = approve_project_runtime_override(
            ApprovalScope::CooldownBypass,
            &project,
            true,
            ApprovalSource::CliFlag,
            "This install bypasses the minimum release age for this project.",
            &[],
        )
        .expect_err("narrowed cooldown unlock must not satisfy unrestricted --allow-new");
        assert_eq!(err.error_code(), "security_approval_required");
    }

    // 2. Unrestricted cooldown unlock (min_release_age_secs = None) satisfies headless --allow-new.
    with_test_env(temp.path(), || {
        unlock_scopes_command(
            "cooldown-bypass",
            &[ApprovalScope::CooldownBypass],
            &project,
            UnlockTtl::from_secs(600).unwrap(),
            true,
            None,
            &[],
        )
        .unwrap();
    });
    {
        let _unattended = test_support::test_env_answering(temp.path(), None);
        approve_project_runtime_override(
            ApprovalScope::CooldownBypass,
            &project,
            true,
            ApprovalSource::CliFlag,
            "This install bypasses the minimum release age for this project.",
            &[],
        )
        .expect("active unrestricted cooldown-bypass unlock must satisfy headless --allow-new");
    }

    // 3. Managed policy must still win even when an active unlock exists.
    {
        let _unattended = test_support::test_env_answering(temp.path(), None);
        write_managed_policy(temp.path(), "minimum-release-age-secs = 86400\n");
        let err = approve_project_runtime_override(
            ApprovalScope::CooldownBypass,
            &project,
            true,
            ApprovalSource::CliFlag,
            "This install bypasses the minimum release age for this project.",
            &[],
        )
        .expect_err("managed policy must still deny even with active cooldown-bypass unlock");
        assert_eq!(err.error_code(), "managed_policy_denied");
    }
}

#[test]
fn managed_package_import_method_enforces_floor_and_rejects_weaker_requests() {
    let temp = tempdir().unwrap();
    with_test_env(temp.path(), || {
        write_managed_policy(temp.path(), "package-import-method = \"clone\"\n");
        let effective = load_effective_authorized_posture_readonly().unwrap();
        let managed = effective.managed_policy.as_ref().unwrap();
        assert!(
            managed
                .enforced_controls
                .iter()
                .any(|c| c == lpm_common::PACKAGE_IMPORT_METHOD_KEY),
            "enforced_controls must list package-import-method: {:?}",
            managed.enforced_controls
        );
        assert!(
            managed.warnings.is_empty(),
            "package-import-method must not trigger unknown key warnings: {:?}",
            managed.warnings
        );
        assert_eq!(
            effective.managed_floors.package_import_method,
            Some(lpm_common::PackageImportMethod::Clone)
        );

        let err_auto = enforce_managed_package_import_method(
            &effective,
            lpm_common::PackageImportMethod::Auto,
            "lpm.toml",
        )
        .unwrap_err();
        assert_eq!(err_auto.error_code(), "managed_policy_denied");

        let err_hardlink = enforce_managed_package_import_method(
            &effective,
            lpm_common::PackageImportMethod::Hardlink,
            lpm_common::ENV_PACKAGE_IMPORT_METHOD,
        )
        .unwrap_err();
        assert_eq!(err_hardlink.error_code(), "managed_policy_denied");

        enforce_managed_package_import_method(
            &effective,
            lpm_common::PackageImportMethod::Clone,
            "lpm.toml",
        )
        .expect("matching managed floor must be allowed");
        enforce_managed_package_import_method(
            &effective,
            lpm_common::PackageImportMethod::Copy,
            "lpm.toml",
        )
        .expect("tightening past managed floor must be allowed");
    });
}
