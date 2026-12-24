//! `lpm config vercel`: Vercel Remote Cache for the project in the current
//! directory, and the Vercel login behind it.

use super::prelude::*;
use lpm_runner::lpm_json::RemoteCacheProvider;
use std::path::Path;

const VERCEL_EDITOR_PROMPT: &str = "Vercel Remote Cache";
const SCRIPTED: &str = "set remoteCache.provider to \"vercel\" in lpm.json, and run `lpm login --vercel` or set TURBO_TOKEN";

/// What the project's lpm.json says of Vercel Remote Cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::commands::config) enum ProjectCache {
    NotAProject,
    Off,
    On { team: Option<String> },
}

pub(in crate::commands::config) fn read_project_cache(
    dir: &Path,
) -> Result<ProjectCache, LpmError> {
    if !dir.join("package.json").is_file() && !dir.join("lpm.json").is_file() {
        return Ok(ProjectCache::NotAProject);
    }
    let config = lpm_runner::lpm_json::read_lpm_json(dir)
        .map_err(|error| LpmError::ProjectFile(format!("failed to read lpm.json: {error}")))?;
    Ok(match config.and_then(|config| config.remote_cache) {
        Some(remote) if remote.enabled && remote.provider == RemoteCacheProvider::Vercel => {
            ProjectCache::On { team: remote.team }
        }
        _ => ProjectCache::Off,
    })
}

pub(in crate::commands::config) fn format_project_cache(project: &ProjectCache) -> String {
    match project {
        ProjectCache::NotAProject => "not in a project".into(),
        ProjectCache::Off => "this project: off".into(),
        ProjectCache::On { team: Some(team) } => format!("this project: on, team {team}"),
        ProjectCache::On { team: None } => "this project: on".into(),
    }
}

/// Turns Vercel Remote Cache on in the project's lpm.json, naming `team`
/// (none for a token scoped to one team), or off when `on` is None. Turning
/// it on drops `remoteCache.url`, which only the `lpm` provider reads; turning
/// it off keeps the provider and team for next time. Returns whether
/// lpm.json changed.
pub(in crate::commands::config) fn write_project_cache(
    dir: &Path,
    on: Option<Option<&str>>,
) -> Result<bool, LpmError> {
    lpm_common::update_lpm_json(dir, |root, _| {
        let remote = root
            .entry("remoteCache".to_string())
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
        let Some(remote) = remote.as_object_mut() else {
            return Err("remoteCache in lpm.json isn't an object".to_string());
        };
        let before = remote.clone();
        match on {
            Some(team) => {
                remote.insert("enabled".into(), serde_json::Value::Bool(true));
                remote.insert(
                    "provider".into(),
                    serde_json::Value::String(RemoteCacheProvider::Vercel.as_str().into()),
                );
                match team {
                    Some(team) => {
                        remote.insert("team".into(), serde_json::Value::String(team.into()));
                    }
                    None => {
                        remote.remove("team");
                    }
                }
                remote.remove("url");
            }
            None => {
                remote.insert("enabled".into(), serde_json::Value::Bool(false));
            }
        }
        Ok(if *remote == before {
            lpm_common::LpmJsonMutation::Unchanged(false)
        } else {
            lpm_common::LpmJsonMutation::Changed(true)
        })
    })
    .map(lpm_common::LpmJsonMutation::into_inner)
    .map_err(|error| LpmError::ProjectFile(format!("failed to update lpm.json: {error}")))
}

/// The Integrations menu's hint for the current directory. An lpm.json it
/// can't read shows here, and fails only once this item is chosen, so the
/// other integrations stay reachable.
pub(in crate::commands::config) fn project_cache_summary() -> String {
    match std::env::current_dir() {
        Ok(dir) => project_cache_summary_in(&dir),
        Err(_) => "the current directory can't be read".into(),
    }
}

fn project_cache_summary_in(dir: &Path) -> String {
    match read_project_cache(dir) {
        Ok(project) => format_project_cache(&project),
        Err(_) => "lpm.json can't be read".into(),
    }
}

/// Where the Vercel credential remote cache requests would send comes from.
fn login_summary() -> String {
    for variable in ["TURBO_TOKEN", "VERCEL_ARTIFACTS_TOKEN"] {
        if std::env::var(variable).is_ok_and(|value| !value.trim().is_empty()) {
            return format!("{variable} is set");
        }
    }
    match crate::vercel::stored_login() {
        Ok(Some((login, _))) => login.describe(),
        Ok(None) => "not logged in".into(),
        Err(error) => error,
    }
}

/// `lpm config vercel`: the Vercel Remote Cache editor.
pub(in crate::commands::config) async fn run_vercel_wizard(
    set: Option<&str>,
    json_output: bool,
) -> Result<(), LpmError> {
    if set.is_some() {
        return Err(LpmError::Config(format!(
            "lpm config vercel is an interactive editor; for scripts, {SCRIPTED}"
        )));
    }
    if json_output || !std::io::stdin().is_terminal() {
        return Err(LpmError::Config(format!(
            "lpm config vercel requires a TTY; for scripts, {SCRIPTED}"
        )));
    }
    let dir = std::env::current_dir().map_err(LpmError::Io)?;
    let project = read_project_cache(&dir)?;
    let stored = crate::vercel::stored_login().ok().flatten().is_some();
    let mut select = cliclack::select(VERCEL_EDITOR_PROMPT);
    match &project {
        ProjectCache::NotAProject => {}
        ProjectCache::Off => {
            select = select.item("use", "Use Vercel Remote Cache in this project", "off now");
        }
        ProjectCache::On { .. } => {
            select = select.item(
                "stop",
                "Stop using Vercel Remote Cache in this project",
                format_project_cache(&project),
            );
        }
    }
    select = if stored {
        select.item("logout", "Log out of Vercel", login_summary())
    } else {
        select.item("login", "Log in to Vercel", login_summary())
    };
    let choice: &str = select
        .item("back", "Back", "return to the settings")
        .interact()
        .map_err(prompt_err)?;
    match choice {
        "use" => {
            let suggested = crate::vercel::stored_login()
                .ok()
                .flatten()
                .and_then(|(login, _)| login.account().team.clone())
                .map(|team| team.slug)
                .unwrap_or_default();
            let team: String = cliclack::input("Vercel team slug or ID")
                .placeholder("empty for a token scoped to one team")
                .default_input(&suggested)
                .required(false)
                .interact()
                .map_err(prompt_err)?;
            let team = team.trim();
            write_project_cache(&dir, Some((!team.is_empty()).then_some(team)))?;
            install_ui::done("Vercel Remote Cache is on for this project");
            if login_summary() == "not logged in" {
                install_ui::warn(
                    "Vercel Remote Cache needs a Vercel token: run `lpm login --vercel`, or set TURBO_TOKEN",
                );
            }
            Ok(())
        }
        "stop" => {
            write_project_cache(&dir, None)?;
            install_ui::done("Vercel Remote Cache is off for this project");
            Ok(())
        }
        "login" => crate::commands::third_party_login::run_vercel(None, false).await,
        "logout" => {
            crate::commands::logout::revoke_and_clear_vercel_login(false)
                .await
                .map_err(LpmError::CredentialStorage)?;
            install_ui::done("Logged out from Vercel");
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(lpm_json: Option<&str>) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), r#"{"name":"app"}"#).unwrap();
        if let Some(lpm_json) = lpm_json {
            std::fs::write(dir.path().join("lpm.json"), lpm_json).unwrap();
        }
        dir
    }

    fn lpm_json(dir: &tempfile::TempDir) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("lpm.json")).unwrap())
            .unwrap()
    }

    #[test]
    fn turning_vercel_on_names_the_team_and_drops_the_lpm_only_url() {
        let dir = project(Some(
            r#"{ "remoteCache": { "url": "https://cache.example", "readOnly": true }, "tasks": {} }"#,
        ));

        assert!(write_project_cache(dir.path(), Some(Some("acme"))).unwrap());

        assert_eq!(
            lpm_json(&dir)["remoteCache"],
            serde_json::json!({ "enabled": true, "provider": "vercel", "team": "acme", "readOnly": true })
        );
        assert_eq!(lpm_json(&dir)["tasks"], serde_json::json!({}));
        assert_eq!(
            read_project_cache(dir.path()).unwrap(),
            ProjectCache::On {
                team: Some("acme".into())
            }
        );
        assert!(!write_project_cache(dir.path(), Some(Some("acme"))).unwrap());
    }

    #[test]
    fn turning_vercel_off_keeps_its_provider_and_team_for_next_time() {
        let dir = project(Some(
            r#"{ "remoteCache": { "enabled": true, "provider": "vercel", "team": "acme" } }"#,
        ));

        assert!(write_project_cache(dir.path(), None).unwrap());

        assert_eq!(
            lpm_json(&dir)["remoteCache"],
            serde_json::json!({ "enabled": false, "provider": "vercel", "team": "acme" })
        );
        assert_eq!(read_project_cache(dir.path()).unwrap(), ProjectCache::Off);
    }

    #[test]
    fn a_team_scoped_token_needs_no_team_in_lpm_json() {
        let dir = project(None);

        write_project_cache(dir.path(), Some(None)).unwrap();

        assert_eq!(
            lpm_json(&dir)["remoteCache"],
            serde_json::json!({ "enabled": true, "provider": "vercel" })
        );
        assert_eq!(
            format_project_cache(&read_project_cache(dir.path()).unwrap()),
            "this project: on"
        );
    }

    #[test]
    fn a_directory_without_package_json_or_lpm_json_is_not_a_project() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            read_project_cache(dir.path()).unwrap(),
            ProjectCache::NotAProject
        );
        assert_eq!(
            format_project_cache(&ProjectCache::NotAProject),
            "not in a project"
        );
    }

    #[test]
    fn an_lpm_json_that_cant_be_read_is_a_hint_not_a_menu_failure() {
        let dir = project(Some("{ not json"));

        assert_eq!(
            project_cache_summary_in(dir.path()),
            "lpm.json can't be read"
        );
        assert_eq!(
            project_cache_summary_in(project(None).path()),
            "this project: off"
        );
    }

    #[test]
    fn a_remote_cache_that_isnt_an_object_is_left_alone() {
        let dir = project(Some(r#"{ "remoteCache": true }"#));

        let error = write_project_cache(dir.path(), Some(None)).unwrap_err();

        assert!(
            error
                .to_string()
                .contains("remoteCache in lpm.json isn't an object"),
            "{error}"
        );
        assert_eq!(lpm_json(&dir)["remoteCache"], serde_json::json!(true));
    }
}
