//! `lpm sessions`: the running `lpm dev` sessions, in the macOS menu bar or
//! the terminal.

use lpm_cli_ui::install_ui;
use lpm_common::{LpmError, LpmRoot};
use lpm_runner::dev_session::worktree_scope_root;
use lpm_sessions::{CacheBadge, LanAccess, SessionState, SessionView, Snapshot};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Version of the `lpm sessions` JSON documents.
pub const SESSIONS_SCHEMA_VERSION: u32 = 1;

const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const MAX_WAIT_TIMEOUT_SECS: u64 = 86_400;

/// Options for `lpm sessions wait`.
#[derive(Debug, Clone, Copy)]
pub struct WaitOptions<'a> {
    pub worktree: bool,
    pub all: bool,
    pub service: Option<&'a str>,
    pub session: Option<&'a str>,
    pub timeout_secs: u64,
}

/// Action for `lpm sessions autostart`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutostartAction {
    Status,
    On,
    Off,
}

/// What `lpm sessions` was asked to do.
pub enum Request<'a> {
    /// `lpm sessions`: the menu on a macOS desktop, the list elsewhere.
    Default,
    List {
        worktree: bool,
    },
    Wait(WaitOptions<'a>),
    Open(&'a str),
    Start,
    Autostart {
        action: AutostartAction,
        start: bool,
        if_unset: bool,
    },
    Quit,
}

pub fn run(request: Request<'_>, json: bool) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    match request {
        Request::Default if !json && menu::belongs_on_this_desktop() => menu::show(&root),
        Request::Default => list(&root, false, json),
        Request::List { worktree } => list(&root, worktree, json),
        Request::Wait(options) => wait(&root, options, json),
        Request::Open(id) => open(&root, id, json),
        Request::Start => start(&root, json),
        Request::Autostart {
            action,
            start,
            if_unset,
        } => autostart(&root, action, start, if_unset, json),
        Request::Quit => quit(&root, json),
    }
}

/// Refreshes the LaunchAgent executable path (if autostart is enabled) and
/// hands over a running menu bar process to the newly installed binary after a
/// successful, applied `lpm self-update`.
///
/// Best-effort: never fails the already-succeeded self-update.
#[cfg(target_os = "macos")]
pub fn refresh_after_self_update(
    installed_executable: Option<&Path>,
    exe_before_update: Option<&Path>,
    json: bool,
) {
    let Ok(root) = LpmRoot::from_env() else {
        return;
    };
    let Some(new_exe) = resolve_post_update_executable(installed_executable, exe_before_update)
    else {
        return;
    };
    let _ = lpm_sessions::menu::autostart::refresh_if_enabled(&root, Some(&new_exe));
    // When invoked by the menu bar's own Update button, let the menu receive
    // our JSON response and trigger its own detached relaunch safely.
    if std::env::var_os(lpm_sessions::update::SELF_UPDATE_FROM_MENU_ENV).is_some_and(|v| v == "1") {
        return;
    }
    if !desktop::graphical_login_session() {
        return;
    }
    match lpm_sessions::menu::hand_over_if_running(&root, &new_exe) {
        Ok(lpm_sessions::menu::HandOverOutcome::DeferredActiveTunnels(count)) if !json => {
            let noun = if count == 1 { "tunnel" } else { "tunnels" };
            eprintln!(
                "    {}",
                install_ui::dim(&format!(
                    "Sessions menu kept running ({count} active {noun}); run `lpm sessions` when ready to switch to the new version."
                ))
            );
        }
        Ok(lpm_sessions::menu::HandOverOutcome::DeferredUnknownTunnels) if !json => {
            eprintln!(
                "    {}",
                install_ui::dim(
                    "Sessions menu kept running because idle tunnels could not be confirmed; run `lpm sessions` when ready to switch to the new version."
                )
            );
        }
        Err(_) if !json => {
            eprintln!(
                "    {}",
                install_ui::dim(
                    "Could not restart the Sessions menu automatically; run `lpm sessions` to reopen it."
                )
            );
        }
        _ => {}
    }
}

#[cfg(not(target_os = "macos"))]
pub fn refresh_after_self_update(
    _installed_executable: Option<&Path>,
    _exe_before_update: Option<&Path>,
    _json: bool,
) {
}

#[cfg(target_os = "macos")]
fn resolve_post_update_executable(
    installed_executable: Option<&Path>,
    exe_before_update: Option<&Path>,
) -> Option<PathBuf> {
    // 1. Prefer the verified replacement path returned directly by the updater,
    //    provided it resolves to a native Mach-O `lpm`/`lpm-rs` binary (never a
    //    `#!/usr/bin/env node` wrapper shim or `volta-shim`, which fail under
    //    launchd's minimal PATH).
    if let Some(installed) = installed_executable
        && let Ok(canonical) = std::fs::canonicalize(installed)
        && lpm_sessions::is_safe_executable_file(&canonical)
        && lpm_sessions::is_native_lpm_binary(&canonical)
    {
        return Some(canonical);
    }
    // 2. Fall back only to the launcher path captured before the upgrade
    //    (never guessing an unrelated standalone bundle under LPM_HOME).
    if let Some(before) = exe_before_update
        && let Ok(canonical) = std::fs::canonicalize(before)
        && lpm_sessions::is_safe_executable_file(&canonical)
        && lpm_sessions::is_native_lpm_binary(&canonical)
    {
        return Some(canonical);
    }
    None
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

fn list(root: &LpmRoot, worktree: bool, json: bool) -> Result<(), LpmError> {
    let worktree_root = worktree
        .then(|| std::env::current_dir().map(|cwd| worktree_scope_root(&cwd)))
        .transpose()
        .map_err(LpmError::Io)?;
    let mut snapshot =
        lpm_sessions::snapshot_and_prune(root, &mut lpm_sessions::LabelCache::default())?;
    if let Some(ref scope_root) = worktree_root {
        filter_snapshot_to_worktree(&mut snapshot, scope_root);
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&snapshot_json(&snapshot, worktree_root.as_deref()))
                .map_err(LpmError::from)?
        );
    } else {
        print_snapshot(&snapshot, worktree_root.as_deref());
    }
    Ok(())
}

fn resolved_session_worktree_root(
    session: &SessionView,
    scope_cache: &mut HashMap<PathBuf, PathBuf>,
) -> PathBuf {
    if let Some(root) = &session.worktree_root {
        return root.clone();
    }
    if let Some(cached) = scope_cache.get(&session.project_dir) {
        return cached.clone();
    }
    let resolved = worktree_scope_root(&session.project_dir);
    // Cache only live canonicalizable directories so a transiently missing
    // worktree path is re-evaluated if it is recreated during a long wait.
    if std::fs::canonicalize(&session.project_dir).is_ok() {
        scope_cache.insert(session.project_dir.clone(), resolved.clone());
    }
    resolved
}

fn filter_snapshot_to_worktree(snapshot: &mut Snapshot, scope_root: &Path) {
    let mut scope_cache = HashMap::new();
    snapshot
        .sessions
        .retain(|session| resolved_session_worktree_root(session, &mut scope_cache) == scope_root);
    lpm_sessions::recompute_titles(snapshot);
}

fn sanitize_selector_echo(raw: &str) -> String {
    let cleaned = lpm_sessions::sanitize_label(raw);
    let mut out: String = cleaned.chars().take(40).collect();
    if cleaned.chars().count() > 40 {
        out.push('…');
    }
    out
}

fn validate_session_selector(raw: &str) -> Result<String, LpmError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() < lpm_sessions::open::MIN_ID_PREFIX
        || normalized.len() > 32
        || !normalized.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let echo = sanitize_selector_echo(raw);
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!(
                "`{echo}` is not a valid session ID; give between {} and 32 hexadecimal characters",
                lpm_sessions::open::MIN_ID_PREFIX
            ),
        });
    }
    Ok(normalized)
}

fn session_matches_service(session: &SessionView, service: &str) -> bool {
    session.service.as_deref() == Some(service)
        || session.services.iter().any(|ep| ep.name == service)
}

fn session_is_ready_for_service(session: &SessionView, service: Option<&str>) -> bool {
    match service {
        None => {
            session.state == SessionState::Ready
                && session.preview.as_ref().is_none_or(|p| p.listening)
        }
        Some(name) => {
            if let Some(ep) = session.services.iter().find(|ep| ep.name == name) {
                ep.ready
            } else {
                session.state == SessionState::Ready
                    && session.service.as_deref() == Some(name)
                    && session.preview.as_ref().is_none_or(|p| p.listening)
            }
        }
    }
}

enum WaitPollOutcome {
    Ready(usize),
    Waiting {
        matched_states: Vec<String>,
        discovery_incomplete: bool,
        ignored_passive_count: usize,
        running_sessions_summary: Option<String>,
    },
}

fn evaluate_wait_snapshot(
    snapshot: &Snapshot,
    scope_root: Option<&Path>,
    service: Option<&str>,
    session_prefix: Option<&str>,
    scope_cache: &mut HashMap<PathBuf, PathBuf>,
) -> Result<WaitPollOutcome, LpmError> {
    let mut ignored_passive_count = 0usize;
    let mut matched: Vec<(usize, &SessionView)> = if let Some(prefix) = session_prefix {
        let id_matched: Vec<(usize, &SessionView)> = snapshot
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, session)| {
                session
                    .id
                    .as_ref()
                    .is_some_and(|id| id.as_str().starts_with(prefix))
            })
            .collect();

        if id_matched.len() > 1 {
            let first_id = id_matched[0].1.id.as_ref().map(|id| id.as_str());
            if let Some(full_id) = first_id
                && id_matched
                    .iter()
                    .all(|(_, s)| s.id.as_ref().map(|id| id.as_str()) == Some(full_id))
            {
                return Err(LpmError::Ambiguous(format!(
                    "more than one session record carries the ID `{full_id}`"
                )));
            }
            const MAX_SHOWN: usize = 5;
            let ids: Vec<String> = id_matched
                .iter()
                .take(MAX_SHOWN)
                .filter_map(|(_, s)| {
                    s.id.as_ref()
                        .map(|id| id.as_str().chars().take(12).collect::<String>())
                })
                .collect();
            let more = id_matched.len().saturating_sub(MAX_SHOWN);
            let shown = if more > 0 {
                format!("{}, and {more} more", ids.join(", "))
            } else {
                ids.join(", ")
            };
            return Err(LpmError::Ambiguous(format!(
                "`{prefix}` matches {} sessions ({shown}); give more of the ID",
                id_matched.len()
            )));
        }
        if id_matched.len() == 1 && prefix.len() < 32 {
            if snapshot.discovery.unreadable_entries > 0 || snapshot.discovery.truncated {
                return Err(LpmError::Ambiguous(format!(
                    "`{prefix}` could match an unreadable or unlisted session; give the full session ID"
                )));
            }
            if snapshot.discovery.skipped_records > 0 {
                return Ok(WaitPollOutcome::Waiting {
                    matched_states: vec!["unproven_prefix".to_string()],
                    discovery_incomplete: true,
                    ignored_passive_count: 0,
                    running_sessions_summary: None,
                });
            }
        }

        id_matched
            .into_iter()
            .filter(|(_, session)| {
                if let Some(svc) = service
                    && !session_matches_service(session, svc)
                {
                    return false;
                }
                if let Some(root) = scope_root
                    && resolved_session_worktree_root(session, scope_cache) != root
                {
                    return false;
                }
                true
            })
            .collect()
    } else {
        snapshot
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, session)| {
                if let Some(svc) = service
                    && !session_matches_service(session, svc)
                {
                    return false;
                }
                if let Some(root) = scope_root
                    && resolved_session_worktree_root(session, scope_cache) != root
                {
                    return false;
                }
                if session.is_passive_script {
                    ignored_passive_count += 1;
                    return false;
                }
                true
            })
            .collect()
    };

    let running_sessions_summary = if matched.is_empty() && service.is_some() {
        let in_scope: Vec<&SessionView> = snapshot
            .sessions
            .iter()
            .filter(|session| {
                if let Some(prefix) = session_prefix
                    && !session
                        .id
                        .as_ref()
                        .is_some_and(|id| id.as_str().starts_with(prefix))
                {
                    return false;
                }
                if let Some(root) = scope_root
                    && resolved_session_worktree_root(session, scope_cache) != root
                {
                    return false;
                }
                session_prefix.is_some() || !session.is_passive_script
            })
            .collect();
        if in_scope.is_empty() {
            None
        } else {
            let details: Vec<String> = in_scope
                .iter()
                .map(|s| {
                    let id = s.id.as_ref().map_or_else(
                        || s.title(),
                        |id| id.as_str().chars().take(8).collect::<String>(),
                    );
                    if s.services.is_empty() {
                        format!("running session `{id}` has no named port-backed services")
                    } else {
                        let names: Vec<&str> =
                            s.services.iter().map(|ep| ep.name.as_str()).collect();
                        format!("running session `{id}` has services: {}", names.join(", "))
                    }
                })
                .collect();
            Some(details.join("; "))
        }
    } else {
        None
    };

    matched.sort_by(|(_, a), (_, b)| {
        b.ready_at_ms
            .cmp(&a.ready_at_ms)
            .then_with(|| b.started_at_ms.cmp(&a.started_at_ms))
            .then_with(|| {
                a.id.as_ref()
                    .map(|id| id.as_str())
                    .cmp(&b.id.as_ref().map(|id| id.as_str()))
            })
    });

    if let Some((idx, _)) = matched
        .iter()
        .copied()
        .find(|(_, session)| session_is_ready_for_service(session, service))
    {
        return Ok(WaitPollOutcome::Ready(idx));
    }

    let matched_states: Vec<String> = matched
        .into_iter()
        .map(|(_, s)| {
            if let Some(svc) = service
                && let Some(ep) = s.services.iter().find(|ep| ep.name == svc)
                && !ep.ready
            {
                format!("service:{svc}=not_ready")
            } else if s.state == SessionState::Ready
                && s.preview.as_ref().is_some_and(|p| !p.listening)
            {
                "preview_not_listening".to_string()
            } else {
                s.state.as_str().to_string()
            }
        })
        .collect();

    Ok(WaitPollOutcome::Waiting {
        matched_states,
        discovery_incomplete: !snapshot.discovery.complete(),
        ignored_passive_count,
        running_sessions_summary,
    })
}

#[expect(clippy::too_many_arguments)]
fn format_wait_timeout(
    timeout_secs: u64,
    worktree_root: Option<&Path>,
    service: Option<&str>,
    session_prefix: Option<&str>,
    last_matched_states: &[String],
    discovery_incomplete: bool,
    ignored_passive_count: usize,
    running_sessions_summary: Option<&str>,
) -> String {
    let mut filters = Vec::new();
    if let Some(root) = worktree_root {
        filters.push(format!("worktree `{}`", root.display()));
    }
    if let Some(svc) = service {
        filters.push(format!("service `{svc}`"));
    }
    if let Some(prefix) = session_prefix {
        filters.push(format!("session `{prefix}`"));
    }
    let scope = if filters.is_empty() {
        "any running dev session".to_string()
    } else {
        filters.join(", ")
    };
    let mut state_note = if last_matched_states.is_empty() {
        if let Some(summary) = running_sessions_summary {
            format!("service was not found ({summary})")
        } else if ignored_passive_count > 0 {
            format!(
                "no native `lpm dev` session was found ({ignored_passive_count} passive script session(s) were ignored; pass `--session <id>` to wait on a script session)"
            )
        } else {
            "no matching session was found".to_string()
        }
    } else {
        format!(
            "matching session(s) remained not ready (state: {})",
            last_matched_states.join(", ")
        )
    };
    if discovery_incomplete {
        state_note.push_str(
            "; session discovery was incomplete (some records were unreadable or truncated)",
        );
    }
    format!("timed out after {timeout_secs}s waiting for {scope}: {state_note}")
}

fn wait(root: &LpmRoot, options: WaitOptions<'_>, json: bool) -> Result<(), LpmError> {
    if options.timeout_secs > MAX_WAIT_TIMEOUT_SECS {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: format!("`--timeout` must be between 0 and {MAX_WAIT_TIMEOUT_SECS} seconds"),
        });
    }
    let service = match options.service {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(LpmError::Usage {
                    kind: lpm_common::UsageKind::InvalidValue,
                    message: "`--service` cannot be empty".to_string(),
                });
            }
            Some(trimmed)
        }
        None => None,
    };
    let session_prefix = options.session.map(validate_session_selector).transpose()?;
    let scope_to_worktree = options.worktree || (!options.all && session_prefix.is_none());
    let worktree_root: Option<PathBuf> = scope_to_worktree
        .then(|| std::env::current_dir().map(|cwd| worktree_scope_root(&cwd)))
        .transpose()
        .map_err(LpmError::Io)?;

    let started = Instant::now();
    let deadline = started
        .checked_add(Duration::from_secs(options.timeout_secs))
        .ok_or_else(|| LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: "`--timeout` exceeds supported timer range".to_string(),
        })?;
    let mut labels = lpm_sessions::LabelCache::default();
    let mut scope_cache: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut first_poll = true;
    let mut last_waiting: (Vec<String>, bool, usize, Option<String>) = (Vec::new(), false, 0, None);

    loop {
        let (observation, snapshot) =
            lpm_sessions::observe_fast(root, session_prefix.as_deref(), first_poll)?;
        first_poll = false;

        match evaluate_wait_snapshot(
            &snapshot,
            worktree_root.as_deref(),
            service,
            session_prefix.as_deref(),
            &mut scope_cache,
        )? {
            WaitPollOutcome::Ready(ready_idx) => {
                // Revalidate worktree scope for records without a launch-time
                // `worktree_root` in case a directory moved during a long wait.
                let ready_session = &snapshot.sessions[ready_idx];
                if let Some(ref expected_wt) = worktree_root
                    && ready_session.worktree_root.is_none()
                    && worktree_scope_root(&ready_session.project_dir) != *expected_wt
                {
                    scope_cache.remove(&ready_session.project_dir);
                    if Instant::now() >= deadline {
                        return Err(LpmError::SessionsWaitTimeout(format_wait_timeout(
                            options.timeout_secs,
                            worktree_root.as_deref(),
                            service,
                            session_prefix.as_deref(),
                            &last_waiting.0,
                            last_waiting.1,
                            last_waiting.2,
                            last_waiting.3.as_deref(),
                        )));
                    }
                    continue;
                }
                let mut hydrated = lpm_sessions::hydrate_snapshot_from_observation(
                    root,
                    &observation,
                    &mut labels,
                );
                let session = if let Some(ref wt) = worktree_root {
                    let mut filter_cache = HashMap::new();
                    let mut surviving_idx: Option<usize> = None;
                    let mut out_idx = 0usize;
                    let mut orig_idx = 0usize;
                    hydrated.sessions.retain(|s| {
                        let keep =
                            resolved_session_worktree_root(s, &mut filter_cache) == wt.as_path();
                        if keep {
                            if orig_idx == ready_idx {
                                surviving_idx = Some(out_idx);
                            }
                            out_idx += 1;
                        }
                        orig_idx += 1;
                        keep
                    });
                    lpm_sessions::recompute_titles(&mut hydrated);
                    let idx = surviving_idx.ok_or_else(|| {
                        LpmError::Sessions("matched session disappeared during hydration".into())
                    })?;
                    hydrated.sessions.swap_remove(idx)
                } else {
                    hydrated.sessions.swap_remove(ready_idx)
                };
                let waited_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                if json {
                    let mut doc = json!({
                        "schema_version": SESSIONS_SCHEMA_VERSION,
                        "success": true,
                        "command": "sessions wait",
                        "waited_ms": waited_ms,
                        "session": session_json(&session),
                    });
                    if let Some(ref root_dir) = worktree_root {
                        doc["worktree_root"] = json!(root_dir.display().to_string());
                    }
                    if let Some(svc) = service {
                        doc["service"] = json!(svc);
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&doc).map_err(LpmError::from)?
                    );
                } else {
                    let target_url = service
                        .and_then(|svc| session.services.iter().find(|ep| ep.name == svc))
                        .map_or_else(|| session.address_line(), |ep| ep.url.clone());
                    install_ui::done_untrusted(&format!(
                        "Ready: {} ({target_url})",
                        session.title()
                    ));
                }
                return Ok(());
            }
            WaitPollOutcome::Waiting {
                matched_states,
                discovery_incomplete,
                ignored_passive_count,
                running_sessions_summary,
            } => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(LpmError::SessionsWaitTimeout(format_wait_timeout(
                        options.timeout_secs,
                        worktree_root.as_deref(),
                        service,
                        session_prefix.as_deref(),
                        &matched_states,
                        discovery_incomplete,
                        ignored_passive_count,
                        running_sessions_summary.as_deref(),
                    )));
                }
                last_waiting = (
                    matched_states,
                    discovery_incomplete,
                    ignored_passive_count,
                    running_sessions_summary,
                );
                std::thread::sleep(WAIT_POLL_INTERVAL.min(deadline.saturating_duration_since(now)));
            }
        }
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum StartStatus {
    #[cfg_attr(all(not(target_os = "macos"), not(test)), expect(dead_code))]
    Started,
    #[cfg_attr(all(not(target_os = "macos"), not(test)), expect(dead_code))]
    AlreadyRunning,
    #[cfg_attr(all(not(target_os = "macos"), not(test)), expect(dead_code))]
    Restarted,
    #[cfg_attr(all(not(target_os = "macos"), not(test)), expect(dead_code))]
    DeferredActiveTunnels(u32),
    #[cfg_attr(all(not(target_os = "macos"), not(test)), expect(dead_code))]
    DeferredUnknownTunnels,
    #[cfg_attr(all(not(target_os = "macos"), not(test)), expect(dead_code))]
    SkippedNonDesktop,
    #[cfg_attr(all(target_os = "macos", not(test)), expect(dead_code))]
    Unsupported,
}

impl StartStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::AlreadyRunning => "already_running",
            Self::Restarted => "restarted",
            Self::DeferredActiveTunnels(_) => "deferred_active_tunnels",
            Self::DeferredUnknownTunnels => "deferred_unknown_tunnels",
            Self::SkippedNonDesktop => "skipped_non_desktop",
            Self::Unsupported => "unsupported",
        }
    }

    fn active_tunnels(&self) -> Option<u32> {
        match self {
            Self::DeferredActiveTunnels(count) => Some(*count),
            _ => None,
        }
    }
}

fn start_json_envelope(status: &StartStatus) -> Value {
    let mut doc = json!({
        "schema_version": SESSIONS_SCHEMA_VERSION,
        "success": true,
        "command": "sessions start",
        "status": status.as_str(),
    });
    if let Some(count) = status.active_tunnels() {
        doc["active_tunnels"] = json!(count);
    }
    doc
}

#[cfg_attr(not(target_os = "macos"), expect(clippy::unnecessary_wraps))]
fn start_menu_quiet(root: &LpmRoot) -> Result<StartStatus, LpmError> {
    #[cfg(target_os = "macos")]
    {
        if !desktop::graphical_login_session() {
            return Ok(StartStatus::SkippedNonDesktop);
        }
        let outcome = lpm_sessions::menu::start_quiet(root)?;
        Ok(match outcome {
            lpm_sessions::menu::StartOutcome::Started => StartStatus::Started,
            lpm_sessions::menu::StartOutcome::AlreadyRunning => StartStatus::AlreadyRunning,
            lpm_sessions::menu::StartOutcome::Restarted => StartStatus::Restarted,
            lpm_sessions::menu::StartOutcome::DeferredActiveTunnels(count) => {
                StartStatus::DeferredActiveTunnels(count)
            }
            lpm_sessions::menu::StartOutcome::DeferredUnknownTunnels => {
                StartStatus::DeferredUnknownTunnels
            }
        })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = root;
        Ok(StartStatus::Unsupported)
    }
}

fn start(root: &LpmRoot, json: bool) -> Result<(), LpmError> {
    let status = start_menu_quiet(root)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&start_json_envelope(&status)).map_err(LpmError::from)?
        );
        return Ok(());
    }
    match status {
        StartStatus::Started => install_ui::done("LPM Sessions is in the menu bar."),
        StartStatus::AlreadyRunning => {
            install_ui::done("LPM Sessions is already running in the menu bar.");
        }
        StartStatus::Restarted => {
            install_ui::done("LPM Sessions was updated in the menu bar.");
        }
        StartStatus::DeferredActiveTunnels(count) => {
            let noun = if count == 1 { "tunnel" } else { "tunnels" };
            install_ui::done_untrusted(&format!(
                "LPM Sessions kept running ({count} active {noun}). Run `lpm sessions` when ready to switch to the new version."
            ));
        }
        StartStatus::DeferredUnknownTunnels => {
            install_ui::done(
                "LPM Sessions kept running because idle tunnels could not be confirmed. Run `lpm sessions` when ready to switch to the new version.",
            );
        }
        StartStatus::SkippedNonDesktop => {
            install_ui::done(
                "Skipped starting the Sessions menu: no macOS graphical login session.",
            );
        }
        StartStatus::Unsupported => {
            install_ui::done("The Sessions menu runs only on macOS. Run `lpm sessions list`.");
        }
    }
    Ok(())
}

fn autostart(
    root: &LpmRoot,
    action: AutostartAction,
    also_start: bool,
    if_unset: bool,
    json: bool,
) -> Result<(), LpmError> {
    if also_start && action != AutostartAction::On {
        return Err(LpmError::Sessions(
            "`--start` can only be used with `lpm sessions autostart on`".to_string(),
        ));
    }
    if if_unset && action != AutostartAction::On {
        return Err(LpmError::Sessions(
            "`--if-unset` can only be used with `lpm sessions autostart on`".to_string(),
        ));
    }

    let action_name = match action {
        AutostartAction::Status => "status",
        AutostartAction::On => "on",
        AutostartAction::Off => "off",
    };

    #[cfg(target_os = "macos")]
    {
        let (status, was_opted_out) = match action {
            AutostartAction::Status => (lpm_sessions::menu::autostart::status(root)?, false),
            AutostartAction::On if if_unset => {
                match lpm_sessions::menu::autostart::enable_if_unset(root, None)? {
                    lpm_sessions::menu::autostart::EnableIfUnsetOutcome::Enabled(s) => (s, false),
                    lpm_sessions::menu::autostart::EnableIfUnsetOutcome::OptedOut(s) => (s, true),
                }
            }
            AutostartAction::On => (lpm_sessions::menu::autostart::enable(root, None)?, false),
            AutostartAction::Off => (lpm_sessions::menu::autostart::disable(root)?, false),
        };
        let menu_status: Option<(&'static str, Option<u32>, Option<String>)> = if was_opted_out {
            // Even when autostart is opted out, quietly hand over a menu the
            // user already started by hand (never starting a new one).
            if also_start
                && desktop::graphical_login_session()
                && let Ok(exe) = lpm_sessions::resolve_live_executable(Some(root))
                && let Err(_) = lpm_sessions::menu::hand_over_if_running(root, &exe)
                && !json
            {
                eprintln!(
                    "    {}",
                    install_ui::dim(
                        "Could not restart the running Sessions menu automatically; run `lpm sessions` to reopen it."
                    )
                );
            }
            Some(("opted_out", None, None))
        } else if also_start {
            match start_menu_quiet(root) {
                Ok(s) => Some((s.as_str(), s.active_tunnels(), None)),
                Err(error) => Some(("start_failed", None, Some(error.to_string()))),
            }
        } else {
            None
        };

        if json {
            let mut doc = json!({
                "schema_version": SESSIONS_SCHEMA_VERSION,
                "success": true,
                "command": "sessions autostart",
                "action": action_name,
                "supported": true,
                "enabled": status.enabled,
                "plist_present": status.plist_present,
                "executable_exists": status.executable_exists,
                "disabled_in_launchd": status.disabled_in_launchd,
                "opted_out": status.opted_out,
                "label": status.label,
                "plist_path": status.plist_path.display().to_string(),
                "executable": status.executable.as_ref().map(|p| p.display().to_string()),
            });
            if let Some((menu_str, active_tunnels, start_error)) = &menu_status {
                doc["menu_status"] = json!(menu_str);
                if let Some(count) = active_tunnels {
                    doc["active_tunnels"] = json!(count);
                }
                if let Some(err) = start_error {
                    doc["start_error"] = json!(err);
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&doc).map_err(LpmError::from)?
            );
            return Ok(());
        }

        match action {
            AutostartAction::Status => {
                if status.enabled {
                    install_ui::done_untrusted(&format!(
                        "Start at login is enabled ({}).",
                        status.plist_path.display()
                    ));
                } else if status.plist_present && !status.executable_exists {
                    install_ui::done(
                        "Start at login plist points to a missing executable. Run `lpm sessions autostart on` to repair it.",
                    );
                } else if status.plist_present && status.disabled_in_launchd {
                    install_ui::done(
                        "Start at login is disabled in macOS launchd. Run `lpm sessions autostart on` to re-enable it.",
                    );
                } else {
                    install_ui::done(
                        "Start at login is disabled. Run `lpm sessions autostart on` to enable it.",
                    );
                }
            }
            AutostartAction::On => {
                match menu_status.as_ref().map(|(s, c, e)| (*s, *c, e.as_deref())) {
                    Some(("opted_out", _, _)) => {
                        install_ui::done(
                            "Start at login remains disabled (previously opted out). Run `lpm sessions autostart on` to re-enable it.",
                        );
                    }
                    Some(("started" | "restarted" | "already_running", _, _)) => {
                        install_ui::done(
                            "LPM Sessions is in the menu bar and set to start at login. Disable anytime with `lpm sessions autostart off`.",
                        );
                    }
                    Some(("deferred_active_tunnels", Some(count), _)) => {
                        let noun = if count == 1 { "tunnel" } else { "tunnels" };
                        install_ui::done_untrusted(&format!(
                            "Start at login is enabled. Existing menu kept running ({count} active {noun}); run `lpm sessions` when ready to switch versions."
                        ));
                    }
                    Some(("deferred_unknown_tunnels", _, _)) => {
                        install_ui::done(
                            "Start at login is enabled. Existing menu kept running because idle tunnels could not be confirmed; run `lpm sessions` when ready to switch versions.",
                        );
                    }
                    Some(("start_failed", _, Some(err))) => {
                        install_ui::done_untrusted(&format!(
                            "Start at login is enabled, but the menu bar could not start now ({err}). Run `lpm sessions` to open it, or `lpm sessions autostart off` to disable."
                        ));
                    }
                    Some(("skipped_non_desktop", _, _)) | Some(_) => {
                        install_ui::done(
                            "Start at login is enabled. LPM Sessions will appear in the menu bar at your next desktop login.",
                        );
                    }
                    None => {
                        install_ui::done(
                            "Start at login is enabled for LPM Sessions. Disable anytime with `lpm sessions autostart off`.",
                        );
                    }
                }
            }
            AutostartAction::Off => {
                install_ui::done(
                    "Start at login is disabled for LPM Sessions. Re-enable anytime with `lpm sessions autostart on`.",
                );
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = root;
        if action == AutostartAction::On {
            return Err(LpmError::Sessions(
                "Start at login is only supported on macOS.".to_string(),
            ));
        }
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "schema_version": SESSIONS_SCHEMA_VERSION,
                    "success": true,
                    "command": "sessions autostart",
                    "action": action_name,
                    "supported": false,
                    "enabled": false,
                    "plist_present": false,
                    "executable_exists": false,
                    "disabled_in_launchd": false,
                    "opted_out": false,
                    "label": Value::Null,
                    "plist_path": Value::Null,
                    "executable": Value::Null,
                }))
                .map_err(LpmError::from)?
            );
        } else {
            install_ui::done("Start at login is only supported on macOS.");
        }
        Ok(())
    }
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
        super::list(root, false, false)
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

fn snapshot_json(snapshot: &Snapshot, worktree_root: Option<&Path>) -> Value {
    let sessions: Vec<Value> = snapshot.sessions.iter().map(session_json).collect();
    let discovery = &snapshot.discovery;
    let mut doc = json!({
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
    });
    if let Some(root_dir) = worktree_root {
        doc["worktree_root"] = json!(root_dir.display().to_string());
    }
    doc
}

fn session_json(session: &SessionView) -> Value {
    let mut doc = json!({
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
    });
    if !session.services.is_empty() {
        doc["services"] = json!(
            session
                .services
                .iter()
                .map(|svc| json!({
                    "name": svc.name,
                    "url": svc.url,
                    "port": svc.port,
                    "ready": svc.ready,
                    "primary": svc.primary,
                }))
                .collect::<Vec<_>>()
        );
    }
    doc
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

fn print_snapshot(snapshot: &Snapshot, worktree_root: Option<&Path>) {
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
            if worktree_root.is_some() {
                println!(
                    "{}",
                    install_ui::terminal_line!(
                        "  No sessions are running in this worktree. Start a server with {} and it appears here.",
                        install_ui::cyan("lpm dev")
                    )
                );
            } else {
                println!(
                    "{}",
                    install_ui::terminal_line!(
                        "  No sessions are running. Start a server with {} or a script such as {} and it appears here.",
                        install_ui::cyan("lpm dev"),
                        install_ui::cyan("lpm start")
                    )
                );
            }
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
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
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
            log_file: None,
            lpm_pid: 10,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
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

    #[test]
    fn wait_snapshot_evaluator_matches_service_and_detects_ambiguous_prefix() {
        let mut s1 = session('a', BranchLabel::Branch("main".to_string()));
        s1.services = vec![
            lpm_sessions::ServiceView {
                name: "web".to_string(),
                url: "http://localhost:3000/".to_string(),
                port: 3000,
                ready: true,
                primary: true,
            },
            lpm_sessions::ServiceView {
                name: "api".to_string(),
                url: "http://localhost:4000/".to_string(),
                port: 4000,
                ready: true,
                primary: false,
            },
        ];
        let mut s2 = session('a', BranchLabel::Branch("feat".to_string()));
        s2.id = DevSessionId::try_from("aaaa1111222233334444555566667777".to_string()).ok();
        let snap = Snapshot {
            sessions: vec![s1, s2],
            inactive: Vec::new(),
            discovery: lpm_sessions::Discovery::default(),
            observed_at_ms: 0,
        };

        let mut cache = HashMap::new();
        let found = evaluate_wait_snapshot(&snap, None, Some("api"), None, &mut cache).unwrap();
        assert!(matches!(
            found,
            WaitPollOutcome::Ready(idx) if snap.sessions[idx].services.len() == 2
        ));

        let err = evaluate_wait_snapshot(&snap, None, None, Some("aaaa"), &mut cache);
        assert!(matches!(err, Err(LpmError::Ambiguous(_))));

        // Unreadable entries fail fast on short prefixes, matching `open::find`.
        let mut incomplete_snap = Snapshot {
            sessions: vec![snap.sessions[0].clone()],
            inactive: Vec::new(),
            discovery: lpm_sessions::Discovery {
                unreadable_entries: 1,
                ..lpm_sessions::Discovery::default()
            },
            observed_at_ms: 0,
        };
        let unproven =
            evaluate_wait_snapshot(&incomplete_snap, None, None, Some("aaaa"), &mut cache);
        assert!(matches!(unproven, Err(LpmError::Ambiguous(_))));

        // Passive scripts are excluded from unqualified waits via `is_passive_script`
        // even when `script` sanitized to `None`.
        incomplete_snap.discovery.unreadable_entries = 0;
        incomplete_snap.sessions[0].is_passive_script = true;
        let waiting =
            evaluate_wait_snapshot(&incomplete_snap, None, None, None, &mut cache).unwrap();
        assert!(matches!(
            waiting,
            WaitPollOutcome::Waiting {
                ignored_passive_count: 1,
                ..
            }
        ));
    }

    #[test]
    fn sessions_start_json_envelopes_keep_stable_contract() {
        let envelopes = vec![
            start_json_envelope(&StartStatus::Started),
            start_json_envelope(&StartStatus::AlreadyRunning),
            start_json_envelope(&StartStatus::Restarted),
            start_json_envelope(&StartStatus::DeferredActiveTunnels(2)),
            start_json_envelope(&StartStatus::DeferredUnknownTunnels),
            start_json_envelope(&StartStatus::SkippedNonDesktop),
            start_json_envelope(&StartStatus::Unsupported),
        ];
        insta::assert_json_snapshot!("sessions_start_json_envelopes", envelopes);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolve_post_update_executable_prefers_verified_and_pre_update_over_stale_bundle() {
        use std::os::unix::fs::PermissionsExt as _;

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let temp_path = std::env::temp_dir().join(format!(
            "lpm-post-update-exe-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_path).unwrap();
        let _guard = TempDirGuard(temp_path.clone());

        let home = temp_path.join(".lpm");
        let stale_bundle = home.join("libexec/LPM CLI.app/Contents/MacOS/lpm-rs");
        let brew_bin = temp_path.join("homebrew/bin/lpm");
        let verified_standalone = temp_path.join("verified/lpm-rs");
        let pnpm_shim = temp_path.join("pnpm/bin/lpm");
        let volta_shim = temp_path.join("volta/bin/volta-shim");

        // 64-bit little-endian Mach-O header for genuine native binary fixtures.
        let macho_bytes = b"\xCF\xFA\xED\xFE\x0C\x00\x00\x01";
        for path in [&stale_bundle, &brew_bin, &verified_standalone, &volta_shim] {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, macho_bytes).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::create_dir_all(pnpm_shim.parent().unwrap()).unwrap();
        std::fs::write(&pnpm_shim, b"#!/usr/bin/env node\nconsole.log('lpm');\n").unwrap();
        std::fs::set_permissions(&pnpm_shim, std::fs::Permissions::from_mode(0o755)).unwrap();

        // When updater gives a verified native replacement binary, use it directly.
        assert_eq!(
            resolve_post_update_executable(Some(&verified_standalone), Some(&brew_bin)),
            Some(std::fs::canonicalize(&verified_standalone).unwrap())
        );

        // A verified script shim (pnpm/bun/npm --ignore-scripts) or a renamed
        // multiplexer (volta-shim) must NEVER be selected for LaunchAgent/handover.
        assert_eq!(resolve_post_update_executable(Some(&pnpm_shim), None), None);
        assert_eq!(
            resolve_post_update_executable(Some(&volta_shim), None),
            None
        );

        // For package-manager updates (installed_executable = None), prefer
        // exe_before_update and NEVER hijack to the leftover stale bundle.
        assert_eq!(
            resolve_post_update_executable(None, Some(&brew_bin)),
            Some(std::fs::canonicalize(&brew_bin).unwrap())
        );

        // If neither verified nor pre-update path exists, skip handover instead
        // of falling back to an unrelated leftover bundle.
        std::fs::remove_file(&brew_bin).unwrap();
        assert_eq!(resolve_post_update_executable(None, Some(&brew_bin)), None);
    }

    #[test]
    fn wait_timeout_for_unknown_service_names_running_session_and_available_services() {
        let mut s1 = session('a', BranchLabel::Branch("main".to_string()));
        s1.services = vec![lpm_sessions::ServiceView {
            name: "web".to_string(),
            url: "http://127.0.0.1:3000/".to_string(),
            port: 3000,
            ready: true,
            primary: true,
        }];
        let snapshot = Snapshot {
            sessions: vec![s1],
            inactive: Vec::new(),
            discovery: lpm_sessions::Discovery::default(),
            observed_at_ms: 0,
        };
        let mut scope_cache = HashMap::new();
        let outcome =
            evaluate_wait_snapshot(&snapshot, None, Some("wbe"), None, &mut scope_cache).unwrap();
        let WaitPollOutcome::Waiting {
            matched_states,
            discovery_incomplete,
            ignored_passive_count,
            running_sessions_summary,
        } = outcome
        else {
            panic!("expected Waiting outcome for unknown service");
        };
        let message = format_wait_timeout(
            1,
            None,
            Some("wbe"),
            None,
            &matched_states,
            discovery_incomplete,
            ignored_passive_count,
            running_sessions_summary.as_deref(),
        );
        assert!(
            !message.contains("no matching session was found"),
            "timeout must not claim no session is running when one is active: {message}"
        );
        assert!(
            message.contains("web"),
            "timeout should list available services from the running session: {message}"
        );
    }
}
