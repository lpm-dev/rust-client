use super::prelude::*;
use crate::lpm_skills_config::{
    SECURITY_PROVIDER_SETTING, SecurityProvider, security_provider, write_security_provider,
};
use crate::socket_config::{FIREWALL_SETTING, firewall_configured, read_firewall, write_firewall};
use console::Term;

pub(in crate::commands::config) const INTEGRATIONS_GUIDED_MENU_LABEL: &str = "Integrations";
const SOCKET_EDITOR_PROMPT: &str = "Socket.dev";
const SOCKET_EDITOR_HELP: &str = "Use ↑/↓ to move, ←/→ to change, Enter to save, Esc to cancel.";
const MISSING_TOKEN_WARNING: &str = "Socket.dev checks need a Socket.dev token: run `lpm login --socket`, or set SOCKET_CLI_API_TOKEN";

/// The user's Socket.dev settings: the firewall in `[socket]` and the
/// dependency-skills check in `[skills]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::commands::config) struct SocketSettings {
    pub(in crate::commands::config) firewall: bool,
    pub(in crate::commands::config) skills_check: bool,
}

/// The integrations the guided editor configures, one at a time.
pub(in crate::commands::config) async fn run_integrations_menu(
    config_path: &std::path::Path,
) -> Result<(), LpmError> {
    let socket = read_socket_settings(config_path)?;
    let project =
        super::vercel::read_project_cache(&std::env::current_dir().map_err(LpmError::Io)?)?;
    let choice: &str = cliclack::select(INTEGRATIONS_GUIDED_MENU_LABEL)
        .item("socket", "Socket.dev", format_socket_settings(socket))
        .item(
            "vercel",
            "Vercel Remote Cache",
            super::vercel::format_project_cache(&project),
        )
        .item("back", "Back", "return to the settings")
        .interact()
        .map_err(prompt_err)?;
    match choice {
        "socket" => run_socket_wizard(config_path, None, false).await,
        "vercel" => super::vercel::run_vercel_wizard(None, false).await,
        _ => Ok(()),
    }
}

/// `lpm config socket`: the Socket.dev settings editor.
pub(in crate::commands::config) async fn run_socket_wizard(
    config_path: &std::path::Path,
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    let scripted = format!(
        "use `lpm config set {FIREWALL_SETTING} true|false` or `lpm config set {SECURITY_PROVIDER_SETTING} socket|none` for scripts"
    );
    if set.is_some() {
        return Err(LpmError::Config(format!(
            "lpm config socket is an interactive editor; {scripted}"
        )));
    }
    if json_output || !std::io::stdin().is_terminal() {
        return Err(LpmError::Config(format!(
            "lpm config socket requires a TTY; {scripted}"
        )));
    }
    let initial = read_socket_settings(config_path)?;
    let mut term = Term::stderr();
    let toggles = super::editor::run_toggles(
        &mut term,
        SOCKET_EDITOR_PROMPT,
        SOCKET_EDITOR_HELP,
        toggles(initial),
    )
    .map_err(prompt_err)?;
    let selected = SocketSettings {
        firewall: toggles[0].enabled,
        skills_check: toggles[1].enabled,
    };
    save_socket_settings(config_path, initial, selected, "lpm config socket").await?;
    install_ui::done("Saved Socket.dev settings");
    if (selected.firewall || selected.skills_check)
        && !lpm_auth::resolve_socket_credential().is_some()
    {
        install_ui::warn(MISSING_TOKEN_WARNING);
    }
    Ok(())
}

/// Saves what changed from `initial` to `selected`. Turning the firewall off
/// where the approved posture keeps it on needs approval first.
async fn save_socket_settings(
    config_path: &std::path::Path,
    initial: SocketSettings,
    selected: SocketSettings,
    command_hint: &str,
) -> Result<(), LpmError> {
    if selected == initial {
        return Ok(());
    }
    update_config(config_path, |config| {
        if selected.firewall != initial.firewall {
            crate::security_floor::reject_looser_socket_firewall_write(config, selected.firewall)?;
            crate::security_approval::authorize_persistent_socket_firewall(
                selected.firewall,
                false,
                command_hint,
            )?;
            write_firewall(config.table_mut(), selected.firewall)?;
        }
        if selected.skills_check != initial.skills_check {
            write_security_provider(
                config.table_mut(),
                if selected.skills_check {
                    SecurityProvider::Socket
                } else {
                    SecurityProvider::None
                },
            )?;
        }
        Ok(((), true))
    })
    .await
}

/// `lpm config set socket.firewall <true|false>`.
pub(in crate::commands::config) async fn persist_socket_firewall(
    config_path: &std::path::Path,
    value: &str,
    json_output: bool,
) -> Result<bool, LpmError> {
    let enabled = parse_config_bool(value)
        .map_err(|message| LpmError::Config(format!("`{FIREWALL_SETTING}` {message}")))?;
    update_config(config_path, |config| {
        crate::security_floor::reject_looser_socket_firewall_write(config, enabled)?;
        crate::security_approval::authorize_persistent_socket_firewall(
            enabled,
            json_output,
            &format!("lpm config set {FIREWALL_SETTING} {enabled}"),
        )?;
        write_firewall(config.table_mut(), enabled)?;
        Ok(((), true))
    })
    .await?;
    if enabled && !json_output && !lpm_auth::resolve_socket_credential().is_some() {
        install_ui::warn(MISSING_TOKEN_WARNING);
    }
    Ok(enabled)
}

/// The settings as installs see them: an unset firewall is the one the
/// approved posture or a managed policy keeps.
pub(in crate::commands::config) fn read_socket_settings(
    config_path: &std::path::Path,
) -> Result<SocketSettings, LpmError> {
    let global = GlobalConfig::from_value(read_config(config_path)?)?;
    let configured = read_firewall(&global)?;
    let firewall = if firewall_configured(&global) {
        configured
    } else {
        crate::security_approval::load_effective_authorized_posture()?
            .posture
            .socket_firewall()
    };
    Ok(SocketSettings {
        firewall,
        skills_check: security_provider(&global)? == SecurityProvider::Socket,
    })
}

pub(in crate::commands::config) fn format_socket_settings(settings: SocketSettings) -> String {
    format!(
        "Socket.dev firewall={}, skills check={}",
        format_bool_enabled(settings.firewall),
        format_bool_enabled(settings.skills_check)
    )
}

fn toggles(settings: SocketSettings) -> Vec<super::editor::Toggle> {
    vec![
        super::editor::Toggle {
            title: "Socket.dev registry firewall",
            detail: "Check npm packages with Socket.dev before installing them, and stop when your Socket.dev security policy blocks one (needs `lpm login --socket`).",
            enabled: settings.firewall,
        },
        super::editor::Toggle {
            title: "Socket.dev security check",
            detail: "Before linking the skills of npm and other dependencies, check their packages with Socket.dev (needs `lpm login --socket`).",
            enabled: settings.skills_check,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isolated_home() -> (tempfile::TempDir, crate::test_env::ScopedEnv) {
        let home = tempfile::tempdir().unwrap();
        let env = crate::security_approval::test_support::test_env(home.path());
        (home, env)
    }

    #[test]
    fn the_editor_frame_shows_both_socket_dev_settings() {
        let frame = super::super::editor::format_toggle_frame(
            SOCKET_EDITOR_PROMPT,
            SOCKET_EDITOR_HELP,
            &toggles(SocketSettings {
                firewall: true,
                skills_check: false,
            }),
            0,
        );
        let plain = console::strip_ansi_codes(&frame);

        assert!(plain.contains("Socket.dev"));
        assert!(plain.contains("Socket.dev registry firewall"));
        assert!(plain.contains("Socket.dev security check"));
        assert!(plain.contains("lpm login --socket"));
        assert!(plain.contains("● Enabled"));
        assert!(plain.contains("● Disabled"));
    }

    #[tokio::test]
    async fn saving_writes_only_the_settings_that_changed() {
        let (home, _env) = isolated_home();
        let path = home.path().join("config.toml");
        std::fs::write(&path, "registry = \"https://example.test\"\n").unwrap();
        let initial = read_socket_settings(&path).unwrap();
        assert_eq!(
            initial,
            SocketSettings {
                firewall: false,
                skills_check: false
            }
        );

        save_socket_settings(
            &path,
            initial,
            SocketSettings {
                firewall: false,
                skills_check: true,
            },
            "test",
        )
        .await
        .unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("security-provider = \"socket\""),
            "{written}"
        );
        assert!(!written.contains("[socket]"), "{written}");
        assert!(written.contains("registry = \"https://example.test\""));
    }

    #[tokio::test]
    async fn turning_the_firewall_on_saves_it_and_raises_the_approved_posture() {
        let (home, _env) = isolated_home();
        let path = home.path().join("config.toml");
        std::fs::write(&path, "").unwrap();

        assert!(persist_socket_firewall(&path, "true", true).await.unwrap());

        assert!(read_socket_settings(&path).unwrap().firewall);
        assert!(
            crate::security_approval::load_effective_authorized_posture()
                .unwrap()
                .posture
                .socket_firewall()
        );
    }

    #[tokio::test]
    async fn turning_the_firewall_off_where_the_posture_keeps_it_on_needs_approval() {
        use crate::security_approval::test_support::test_env_answering;

        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("config.toml");
        std::fs::write(&path, "").unwrap();
        let approving = test_env_answering(home.path(), Some("approve"));
        persist_socket_firewall(&path, "true", true).await.unwrap();
        drop(approving);

        let unattended = test_env_answering(home.path(), None);
        let error = persist_socket_firewall(&path, "false", true)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, LpmError::SecurityApprovalRequired(approval)
                if approval.requested_scopes == ["socket-firewall-disable"]),
            "{error:?}"
        );
        assert!(read_socket_settings(&path).unwrap().firewall);
        drop(unattended);

        let _approving = test_env_answering(home.path(), Some("approve"));
        assert!(
            !persist_socket_firewall(&path, "false", false)
                .await
                .unwrap()
        );
        assert!(!read_socket_settings(&path).unwrap().firewall);
        assert!(
            !crate::security_approval::load_effective_authorized_posture()
                .unwrap()
                .posture
                .socket_firewall()
        );
    }

    #[tokio::test]
    async fn an_unreadable_value_is_refused_before_anything_is_written() {
        let (home, _env) = isolated_home();
        let path = home.path().join("config.toml");
        std::fs::write(&path, "").unwrap();

        assert!(persist_socket_firewall(&path, "maybe", true).await.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
    }

    #[test]
    fn an_unset_firewall_shows_the_value_the_posture_or_managed_policy_keeps() {
        let (home, _env) = isolated_home();
        let path = home.path().join("config.toml");
        std::fs::write(&path, "").unwrap();
        assert!(!read_socket_settings(&path).unwrap().firewall);

        std::fs::write(
            home.path().join("managed-security-policy.toml"),
            "[socket]\nfirewall = true\n",
        )
        .unwrap();
        assert!(read_socket_settings(&path).unwrap().firewall);

        std::fs::remove_file(home.path().join("managed-security-policy.toml")).unwrap();
        crate::security_approval::persist_authorized_posture(
            &crate::security_approval::AuthorizedPosture {
                socket_firewall: true,
                ..crate::security_approval::AuthorizedPosture::default()
            },
        )
        .unwrap();
        assert!(read_socket_settings(&path).unwrap().firewall);

        std::fs::write(&path, "[socket]\nfirewall = false\n").unwrap();
        assert!(!read_socket_settings(&path).unwrap().firewall);
    }

    #[test]
    fn a_malformed_socket_table_is_an_error_not_the_posture_value() {
        let (home, _env) = isolated_home();
        let path = home.path().join("config.toml");
        std::fs::write(&path, "socket = true\n").unwrap();

        assert!(matches!(
            read_socket_settings(&path),
            Err(LpmError::Config(_))
        ));
    }

    #[test]
    fn the_summary_names_both_settings() {
        assert_eq!(
            format_socket_settings(SocketSettings {
                firewall: true,
                skills_check: false
            }),
            "Socket.dev firewall=enabled, skills check=disabled"
        );
    }
}
