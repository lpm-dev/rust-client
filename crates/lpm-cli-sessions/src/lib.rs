//! `lpm sessions`: the running `lpm dev` sessions, in the macOS menu bar or
//! the terminal.

use lpm_cli_ui::install_ui;
use lpm_common::{LpmError, LpmRoot};
use lpm_sessions::{CacheBadge, LanAccess, SessionState, SessionView, Snapshot};
use serde_json::{Value, json};

/// Version of the `lpm sessions` JSON documents.
pub const SESSIONS_SCHEMA_VERSION: u32 = 1;

/// What `lpm sessions` was asked to do.
pub enum Request<'a> {
    /// `lpm sessions`: the menu on a macOS desktop, the list elsewhere.
    Default,
    List,
    Open(&'a str),
    Quit,
}

pub fn run(request: Request<'_>, json: bool) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    match request {
        Request::Default if !json && menu::belongs_on_this_desktop() => menu::show(&root),
        Request::Default | Request::List => list(&root, json),
        Request::Open(id) => open(&root, id, json),
        Request::Quit => quit(&root, json),
    }
}

/// The menu process `lpm sessions` starts. Returns its exit code.
#[cfg(target_os = "macos")]
pub fn run_menu_process() -> i32 {
    lpm_sessions::menu::run_child()
}

#[cfg(not(target_os = "macos"))]
pub fn run_menu_process() -> i32 {
    eprintln!("The Sessions menu runs only on macOS. Run `lpm sessions list`.");
    1
}

fn list(root: &LpmRoot, json: bool) -> Result<(), LpmError> {
    let snapshot =
        lpm_sessions::snapshot_and_prune(root, &mut lpm_sessions::LabelCache::default())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&snapshot_json(&snapshot)).map_err(LpmError::from)?
        );
    } else {
        print_snapshot(&snapshot);
    }
    Ok(())
}

fn open(root: &LpmRoot, selector: &str, json: bool) -> Result<(), LpmError> {
    let (session, url) = lpm_sessions::open::resolve(root, selector)?;
    if !desktop::can_open_browser() {
        return Err(LpmError::Sessions(format!(
            "there is no desktop here to open a browser in; open {url} on this computer"
        )));
    }
    lpm_common::browser::open(&url).map_err(|error| {
        LpmError::Sessions(format!("could not open {url} in a browser: {error}"))
    })?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": SESSIONS_SCHEMA_VERSION,
                "success": true,
                "command": "sessions open",
                "id": session.id.as_ref().map(|id| id.as_str()),
                "generation": session.generation,
                "url": url,
            }))
            .map_err(LpmError::from)?
        );
    } else {
        install_ui::done_untrusted(&format!("Opened {url}"));
    }
    Ok(())
}

fn quit(root: &LpmRoot, json: bool) -> Result<(), LpmError> {
    let was_open = menu::quit(root)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": SESSIONS_SCHEMA_VERSION,
                "success": true,
                "command": "sessions quit",
                "was_open": was_open,
            }))
            .map_err(LpmError::from)?
        );
    } else if was_open {
        install_ui::done("Closed the Sessions menu. Dev servers keep running.");
    } else {
        install_ui::done("The Sessions menu is not open.");
    }
    Ok(())
}

/// Whether this process can show a browser to the person running it.
pub(crate) mod desktop {
    /// A macOS process outside a graphical login (over SSH, from a daemon)
    /// would open the browser on someone else's screen or nowhere, unless
    /// `BROWSER` names the command to use.
    #[cfg(target_os = "macos")]
    pub(crate) fn can_open_browser() -> bool {
        std::env::var_os("BROWSER").is_some_and(|browser| !browser.is_empty())
            || graphical_login_session()
    }

    #[cfg(not(target_os = "macos"))]
    pub(crate) fn can_open_browser() -> bool {
        true
    }

    /// Whether the process runs in a login session with access to the
    /// window server, as the Security framework reports it.
    #[cfg(target_os = "macos")]
    pub(crate) fn graphical_login_session() -> bool {
        const CALLER_SECURITY_SESSION: u32 = u32::MAX;
        const SESSION_HAS_GRAPHIC_ACCESS: u32 = 0x0010;
        #[link(name = "Security", kind = "framework")]
        unsafe extern "C" {
            fn SessionGetInfo(session: u32, session_id: *mut u32, attributes: *mut u32) -> i32;
        }
        let mut session_id = 0u32;
        let mut attributes = 0u32;
        // SAFETY: both out-pointers refer to writable locals, and the
        // caller's own session is always a valid argument.
        let status =
            unsafe { SessionGetInfo(CALLER_SECURITY_SESSION, &mut session_id, &mut attributes) };
        status == 0 && attributes & SESSION_HAS_GRAPHIC_ACCESS != 0
    }
}

/// The Sessions menu's lifetime, as far as the terminal commands need it.
pub(crate) mod menu {
    use super::*;

    /// Whether `lpm sessions` should open the menu rather than print the
    /// list: an interactive terminal in a graphical macOS login, not CI or
    /// SSH, with output going to the terminal.
    #[cfg(target_os = "macos")]
    pub(crate) fn belongs_on_this_desktop() -> bool {
        use std::io::IsTerminal as _;

        let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
        std::io::stdout().is_terminal()
            && ![
                "CI",
                "GITHUB_ACTIONS",
                "SSH_CONNECTION",
                "SSH_CLIENT",
                "SSH_TTY",
            ]
            .into_iter()
            .any(set)
            && super::desktop::graphical_login_session()
    }

    #[cfg(not(target_os = "macos"))]
    pub(crate) fn belongs_on_this_desktop() -> bool {
        false
    }

    /// Shows the running menu, or starts one and waits until its icon is
    /// in the menu bar.
    #[cfg(target_os = "macos")]
    pub(crate) fn show(root: &LpmRoot) -> Result<(), LpmError> {
        match lpm_sessions::menu::launch_or_reveal(root) {
            Ok(lpm_sessions::menu::LaunchOutcome::Started) => {
                install_ui::done("LPM Sessions is in the menu bar.");
                Ok(())
            }
            Ok(lpm_sessions::menu::LaunchOutcome::Revealed) => {
                install_ui::done("LPM Sessions was already in the menu bar; it is open now.");
                Ok(())
            }
            Err(LpmError::Sessions(reason)) => Err(LpmError::Sessions(format!(
                "{reason}. Run `lpm sessions list` to see the sessions in the terminal."
            ))),
            Err(error) => Err(error),
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub(crate) fn show(root: &LpmRoot) -> Result<(), LpmError> {
        super::list(root, false)
    }

    /// Asks the menu for `root` to close. `false` when none was open.
    #[cfg(target_os = "macos")]
    pub(crate) fn quit(root: &LpmRoot) -> Result<bool, LpmError> {
        lpm_sessions::menu::quit(root)
    }

    #[cfg(not(target_os = "macos"))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches the macOS implementation, which can fail"
    )]
    pub(crate) fn quit(_root: &LpmRoot) -> Result<bool, LpmError> {
        Ok(false)
    }
}

fn snapshot_json(snapshot: &Snapshot) -> Value {
    let sessions: Vec<Value> = snapshot.sessions.iter().map(session_json).collect();
    let discovery = &snapshot.discovery;
    json!({
        "schema_version": SESSIONS_SCHEMA_VERSION,
        "success": true,
        "command": "sessions list",
        "count": sessions.len(),
        "sessions": sessions,
        "discovery": {
            "status": if discovery.complete() { "complete" } else { "partial" },
            "listener_scan": if discovery.listener_scan_complete { "complete" } else { "incomplete" },
            "truncated": discovery.truncated,
            "skipped_records": discovery.skipped_records,
            "unreadable_entries": discovery.unreadable_entries,
        },
    })
}

fn session_json(session: &SessionView) -> Value {
    json!({
        "id": session.id.as_ref().map(|id| id.as_str()),
        "short_id": session.short_id(),
        "generation": session.generation,
        "title": session.title(),
        "project": {
            "name": session.project.name,
            "branch": match &session.project.branch {
                Some(lpm_sessions::BranchLabel::Branch(name)) => Some(name.as_str()),
                _ => None,
            },
            "detached_at": match &session.project.branch {
                Some(lpm_sessions::BranchLabel::Detached(commit)) => Some(commit.as_str()),
                _ => None,
            },
            "worktree": session.project.worktree,
            "folder": session.project.folder,
            "path": session.project_dir.display().to_string(),
        },
        "service": session.service,
        "script": session.script,
        "state": session.state.as_str(),
        "readiness": session.readiness.map(|readiness| match readiness {
            lpm_runner::dev_session::ReadinessEvidence::Listener => "listener",
            lpm_runner::dev_session::ReadinessEvidence::ReadinessCheck => "readiness_check",
            lpm_runner::dev_session::ReadinessEvidence::Unknown => "unknown",
        }),
        "started_at_ms": session.started_at_ms,
        "ready_at_ms": session.ready_at_ms,
        "preview": session.preview.as_ref().map(|preview| json!({
            "url": preview.url,
            "listening": preview.listening,
        })),
        "proxy_hosts": session.proxy_hosts,
        "environment": session.environment,
        "exposure": {
            "lan": session.lan.map(|lan| match lan {
                LanAccess::Lpm { scheme, port } => json!({
                    "source": "lpm",
                    "scheme": scheme.as_str(),
                    "port": port,
                }),
                LanAccess::Server => json!({ "source": "server" }),
            }),
            "tunnel": session.tunnel.as_ref().map(|tunnel| json!({
                "domain": tunnel.domain,
                "access": match tunnel.access {
                    lpm_runner::dev_session::TunnelAccess::Protected => "protected",
                    lpm_runner::dev_session::TunnelAccess::Public => "public",
                    lpm_runner::dev_session::TunnelAccess::Unknown => "unknown",
                },
            })),
        },
        "task_cache": session.cache.as_ref().map(cache_json),
        "actions": session.actions().iter().map(|action| action.as_str()).collect::<Vec<_>>(),
    })
}

fn cache_json(badge: &CacheBadge) -> Value {
    let reason = match badge {
        CacheBadge::ReadOnly { reason, .. } => Some(match reason {
            lpm_sessions::ReadOnlyReason::Configuration => "configuration",
            lpm_sessions::ReadOnlyReason::Credential => "credential",
        }),
        CacheBadge::Unverified { reason, .. } => Some(match reason {
            lpm_sessions::UnverifiedReason::NeverChecked => "never_checked",
            lpm_sessions::UnverifiedReason::Expired => "expired",
            lpm_sessions::UnverifiedReason::CredentialExpired => "credential_expired",
            lpm_sessions::UnverifiedReason::CheckFailed => "check_failed",
            lpm_sessions::UnverifiedReason::ServiceDisabled => "service_disabled",
            lpm_sessions::UnverifiedReason::InvalidConfiguration => "invalid_configuration",
        }),
        _ => None,
    };
    json!({
        "badge": badge.as_str(),
        "provider": badge.provider(),
        "reason": reason,
        "checked_at_ms": badge.checked_at_ms(),
    })
}

fn print_snapshot(snapshot: &Snapshot) {
    let header = snapshot.summary();
    println!(
        "{}",
        install_ui::terminal_line!(
            "{} {}",
            install_ui::section("LPM Sessions"),
            install_ui::dim(&header)
        )
    );
    if snapshot.sessions.is_empty() {
        println!();
        if snapshot.discovery.complete() {
            println!(
                "{}",
                install_ui::terminal_line!(
                    "  No sessions are running. Start a server with {} or a script such as {} and it appears here.",
                    install_ui::cyan("lpm dev"),
                    install_ui::cyan("lpm start")
                )
            );
        } else {
            println!(
                "{}",
                install_ui::terminal_line!(
                    "  No session could be listed. The note below says why."
                )
            );
        }
    }
    for (session, shows_cache) in snapshot.sessions.iter().zip(snapshot.cache_badge_rows()) {
        println!();
        print_session(session, shows_cache);
    }
    if !snapshot.discovery.complete() {
        println!();
        install_ui::warn_untrusted(&partial_discovery_note(snapshot));
    }
}

fn print_session(session: &SessionView, shows_cache: bool) {
    let id = session.short_id().unwrap_or("no id");
    let title = match (&session.service, &session.script) {
        (Some(service), Some(script)) => format!("{} · {service} · {script}", session.title()),
        (Some(label), None) | (None, Some(label)) => format!("{} · {label}", session.title()),
        (None, None) => session.title(),
    };
    println!(
        "{}",
        install_ui::terminal_line!("  {}  {}", install_ui::bold(&title), install_ui::dim(id))
    );
    let state = match session.state {
        SessionState::Ready => install_ui::status_ok(session.state.label()),
        SessionState::NotListening | SessionState::Unverified => {
            install_ui::yellow(session.state.label())
        }
    };
    let address = session.address_line();
    let badges = badges(session, shows_cache).join(" · ");
    if badges.is_empty() {
        println!(
            "{}",
            install_ui::terminal_line!("    {}  {}", state, install_ui::url(&address))
        );
    } else {
        println!(
            "{}",
            install_ui::terminal_line!(
                "    {}  {}  {}",
                state,
                install_ui::url(&address),
                install_ui::dim(&badges)
            )
        );
    }
    println!(
        "{}",
        install_ui::terminal_line!(
            "    {}",
            install_ui::dim(&session.project_dir.display().to_string())
        )
    );
}

/// The short labels beside a session, exposure first: public reach is never
/// dropped, and a cache problem outranks a routine cache label.
pub(crate) fn badges(session: &SessionView, shows_cache: bool) -> Vec<String> {
    let mut badges = Vec::with_capacity(3);
    if let Some(tunnel) = &session.tunnel {
        let reach = match tunnel.access {
            lpm_runner::dev_session::TunnelAccess::Protected => "Protected",
            lpm_runner::dev_session::TunnelAccess::Public => "Public",
            lpm_runner::dev_session::TunnelAccess::Unknown => "Tunnel",
        };
        badges.push(format!(
            "{reach} {}",
            tunnel.domain.as_deref().unwrap_or("(domain unreadable)")
        ));
    }
    if session.lan.is_some() {
        badges.push("LAN".to_string());
    }
    if let Some(cache) = session.cache.as_ref().filter(|_| shows_cache) {
        badges.push(cache.label().to_string());
    }
    badges
}

fn partial_discovery_note(snapshot: &Snapshot) -> String {
    let discovery = &snapshot.discovery;
    let mut reasons = Vec::with_capacity(4);
    if !discovery.listener_scan_complete {
        reasons.push("the listener table could not be read in time".to_string());
    }
    if discovery.truncated {
        reasons.push("there are more session records than one scan reads".to_string());
    }
    if discovery.skipped_records > 0 {
        reasons.push(format!(
            "{} session record(s) could not be read",
            discovery.skipped_records
        ));
    }
    if discovery.unreadable_entries > 0 {
        reasons.push(format!(
            "{} folder entr(ies) could not be listed",
            discovery.unreadable_entries
        ));
    }
    format!("The list may be incomplete: {}.", reasons.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_common::LocalScheme;
    use lpm_runner::dev_session::{DevSessionId, ReadinessEvidence, TunnelAccess};
    use lpm_sessions::{BranchLabel, Preview, ProjectLabel, ReadOnlyReason, Tunnel};
    use std::path::PathBuf;

    fn session(id: char, branch: BranchLabel) -> SessionView {
        SessionView {
            id: DevSessionId::try_from(id.to_string().repeat(32)).ok(),
            generation: Some(3),
            project_dir: PathBuf::from("/code/shop"),
            project: ProjectLabel {
                name: "shop".to_string(),
                branch: Some(branch),
                folder: "shop".to_string(),
                worktree: true,
            },
            show_folder: false,
            distinct_folder: None,
            service: Some("web".to_string()),
            script: None,
            state: SessionState::Ready,
            readiness: Some(ReadinessEvidence::ReadinessCheck),
            started_at_ms: Some(1_000),
            ready_at_ms: Some(2_000),
            preview: Some(Preview {
                url: "https://localhost:9443/".to_string(),
                host: "localhost".to_string(),
                scheme: LocalScheme::Https,
                port: 9443,
                base_path: "/".to_string(),
                listening: true,
                listeners: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
                owners: vec![10, 20],
            }),
            proxy_hosts: vec!["shop.localhost".to_string()],
            environment: Some("development".to_string()),
            lan: None,
            tunnel: None,
            cache: None,
        }
    }

    #[test]
    fn every_exposure_and_cache_state_keeps_its_json_shape() {
        let mut served = session('a', BranchLabel::Branch("main".to_string()));
        served.lan = Some(LanAccess::Lpm {
            scheme: LocalScheme::Https,
            port: 9444,
        });
        served.tunnel = Some(Tunnel {
            domain: Some("shop.lpm.fyi".to_string()),
            access: TunnelAccess::Protected,
        });
        served.cache = Some(CacheBadge::ReadOnly {
            provider: "Vercel".to_string(),
            reason: ReadOnlyReason::Configuration,
            checked_at_ms: 1_500,
        });
        let mut open = session('b', BranchLabel::Detached("abc1234".to_string()));
        open.lan = Some(LanAccess::Server);
        open.tunnel = Some(Tunnel {
            domain: None,
            access: TunnelAccess::Public,
        });
        open.cache = Some(CacheBadge::WriteOnly {
            provider: "GitHub Actions".to_string(),
            checked_at_ms: 1_500,
        });

        insta::assert_json_snapshot!(
            "sessions_json_exposure_and_cache_states",
            vec![session_json(&served), session_json(&open)]
        );
    }

    #[test]
    fn each_unverified_cache_reason_has_its_own_json_name() {
        use lpm_sessions::UnverifiedReason;
        for (reason, name) in [
            (UnverifiedReason::NeverChecked, "never_checked"),
            (UnverifiedReason::Expired, "expired"),
            (UnverifiedReason::CredentialExpired, "credential_expired"),
            (UnverifiedReason::CheckFailed, "check_failed"),
            (UnverifiedReason::ServiceDisabled, "service_disabled"),
            (
                UnverifiedReason::InvalidConfiguration,
                "invalid_configuration",
            ),
        ] {
            let badge = CacheBadge::Unverified {
                provider: Some("LPM.dev".to_string()),
                reason,
                last_checked_at_ms: Some(1_500),
            };

            let json = cache_json(&badge);

            assert_eq!(json["badge"], "unverified");
            assert_eq!(json["reason"], name);
            assert_eq!(json["checked_at_ms"], 1_500);
        }
    }
}
