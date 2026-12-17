//! End-to-end workflow tests for Level-3 PostgreSQL credential brokering,
//! session lifecycle (open, renew, PG-only resume across real `BrokerCore`
//! Agent restart with preserved `lpms_` tokens, revocation refusal, close),
//! shared process-scoped sessions, `env_broker.*` error mapping, and banners.

#[cfg(unix)]
use std::collections::BTreeSet;
use std::collections::{BTreeMap, HashMap};
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use lpm_broker_protocol::{BrokerError, BrokerErrorCode};
use lpm_broker_protocol::{EnvironmentClass, OpenedSession, PgStandinGrant, SessionId};
#[cfg(unix)]
use lpm_common::{
    ENV_BROKER_CREDENTIAL_HELD, ENV_BROKER_HELPER_INCOMPATIBLE, ENV_BROKER_LOCAL_NETWORK_DENIED,
    ENV_BROKER_PORTS_EXHAUSTED, ENV_BROKER_SCOPE_DENIED, LpmError,
};
use lpm_env_companion::brokered::PgConnectionMode;
#[cfg(unix)]
use lpm_env_companion::protection::{BrokeredKeyEntry, BrokeredMirror, EffectiveBrokered};
use lpm_runner::broker_session::collect_broker_banners;
#[cfg(unix)]
use lpm_runner::broker_session::{
    BrokerPolicy, BrokerRuntimeGuard, open_broker_session_if_needed, probe_pg_ports_not_listening,
};
use zeroize::Zeroizing;

#[cfg(unix)]
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(unix)]
fn sample_pg_mirror() -> EffectiveBrokered {
    let mut env_entries = BTreeMap::new();
    env_entries.insert(
        "DATABASE_URL".to_owned(),
        BrokeredKeyEntry {
            binding_id: "pg-primary".to_owned(),
            generation: 1,
            kind: "postgresql".to_owned(),
            label: "db.example.internal:5432".to_owned(),
            hidden_form: "postgresql://app_user:••••@db.example.internal:5432/app".to_owned(),
            placeholder_shape: "postgresql://app_user:lpms_...@127.0.0.1:<port>/app".to_owned(),
        },
    );
    let mut envs = BTreeMap::new();
    envs.insert("development".to_owned(), env_entries);
    EffectiveBrokered::Mirror(BrokeredMirror(envs))
}

fn sample_pg_opened(session_id: &str, local_port: u16, expires_at_ms: u64) -> OpenedSession {
    let token = format!("lpms_{}", "A".repeat(43));
    let standin_url =
        format!("postgresql://app_user:{token}@127.0.0.1:{local_port}/app?sslmode=disable");
    let mut standin_env = BTreeMap::new();
    standin_env.insert("DATABASE_URL".to_owned(), Zeroizing::new(standin_url));
    OpenedSession {
        session_id: SessionId::new(session_id).unwrap(),
        vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
        environment: "development".to_owned(),
        environment_class: EnvironmentClass::Development,
        bindings_generation: 1,
        expires_at_ms,
        pg_grants: vec![PgStandinGrant {
            binding_id: "pg-primary".to_owned(),
            env_key: "DATABASE_URL".to_owned(),
            local_port,
            session_token: Zeroizing::new(token),
            standin_env,
            connection_mode: PgConnectionMode::Direct,
            target_label: "db.example.internal:5432".to_owned(),
            warnings: Vec::new(),
        }],
        http_proxy: None,
        preload_enabled: true,
    }
}

#[cfg(unix)]
struct BrokerSocketEnvGuard {
    previous: Option<std::ffi::OsString>,
}

#[cfg(unix)]
impl BrokerSocketEnvGuard {
    fn set(path: &std::path::Path) -> Self {
        let previous = std::env::var_os(lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV);
        // SAFETY: Serialized by `ENV_LOCK` within this integration test binary.
        unsafe {
            std::env::set_var(lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV, path);
        }
        Self { previous }
    }
}

#[cfg(unix)]
impl Drop for BrokerSocketEnvGuard {
    fn drop(&mut self) {
        // SAFETY: Serialized by `ENV_LOCK` within this integration test binary.
        unsafe {
            match &self.previous {
                Some(v) => std::env::set_var(lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV, v),
                None => std::env::remove_var(lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV),
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn pg_broker_session_opens_injects_standin_masks_session_token_and_closes_on_drop() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent.sock");

    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    let opened = sample_pg_opened("ses_pg_open_0001", 23580, now_unix_ms() + 3_600_000);
    let token = opened.pg_grants[0].session_token.as_str().to_owned();
    state.level3_queued_opens.push_back(opened);

    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let _sock_guard = BrokerSocketEnvGuard::set(&sock);

    let brokered = sample_pg_mirror();
    let guard = BrokerRuntimeGuard::open_for_layers(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        None,
        Some("lpm dev"),
        Some("prisma migrate dev"),
        &[],
        &[],
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .expect("open PG broker session");

    let db_url = guard
        .trusted_env()
        .iter()
        .find(|(k, _)| k == "DATABASE_URL")
        .map(|(_, v)| v.as_str())
        .expect("DATABASE_URL stand-in must be in trusted_env");
    assert!(
        db_url.starts_with("postgresql://app_user:lpms_") && db_url.contains("127.0.0.1:23580"),
        "unexpected PG stand-in URL: {db_url}"
    );

    // Ephemeral `lpms_` session token must be masked as `[lpm-session]` while guard is active.
    let masked = lpm_common::secret_mask::mask_active_string(format!("DATABASE_URL={db_url}"));
    assert!(
        !masked.contains(&token) && masked.contains("[lpm-session]"),
        "PG session token must mask to [lpm-session]: {masked}"
    );

    assert_eq!(
        guard.session().unwrap().current_session_id().as_str(),
        "ses_pg_open_0001"
    );
    drop(guard);

    let st = agent.state();
    let st = st.lock().unwrap();
    assert_eq!(st.level3_open_requests.len(), 1);
    assert_eq!(st.level3_close_requests.len(), 1);
    assert_eq!(
        st.level3_close_requests[0].session_id.as_str(),
        "ses_pg_open_0001"
    );
}

/// Real `BrokerCore`-backed Agent harness proving PostgreSQL-only resume across
/// an actual Agent restart preserves BOTH port AND `lpms_` session token (so a
/// running child's existing `DATABASE_URL` keeps authenticating) AND that an
/// explicitly revoked session returns `SessionEnded` and is NEVER resumed.
#[cfg(unix)]
#[test]
fn pg_resume_against_real_broker_core_preserves_session_token_and_refuses_revoked_resume() {
    use lpm_broker_core::BrokerCore;
    use lpm_broker_core::sessions::{ResolvedPgBinding, SessionApprovalMode, SessionOpenMetadata};
    use lpm_broker_protocol::{
        AgentCapabilities, BrokerWireRequest, BrokerWireResponse, CloseSessionResponse,
        HelloResponse, OpenSessionResponse, PROTOCOL_VERSION, SessionEndReason, decode_frame,
        encode_frame,
    };
    use lpm_env_companion::brokered::{
        PgCredentialMode, PgProvider, PgUpstreamAuth, PgUpstreamTrust, PgUrlSyntax,
        PostgresqlBinding,
    };
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("real-core-agent.sock");

    let core = Arc::new(Mutex::new(BrokerCore::new()));
    let open_count = Arc::new(AtomicUsize::new(0));
    let renew_count = Arc::new(AtomicUsize::new(0));
    let last_resumed_token: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let force_short_expiry = Arc::new(AtomicBool::new(true));
    let stop = Arc::new(AtomicBool::new(false));

    let listener = UnixListener::bind(&sock).expect("bind real-core test socket");
    listener
        .set_nonblocking(true)
        .expect("set_nonblocking on test listener");

    let pg_binding = ResolvedPgBinding {
        binding_id: "pg-primary".to_owned(),
        env_key: "DATABASE_URL".to_owned(),
        binding: PostgresqlBinding {
            host: "db.example.internal".to_owned(),
            port: 5432,
            unix_socket_path: None,
            database: "app".to_owned(),
            user: "app_user".to_owned(),
            provider: PgProvider::Generic,
            mode: PgConnectionMode::Direct,
            url_syntax: PgUrlSyntax::Uri,
            kept_params: BTreeMap::new(),
            upstream_auth: PgUpstreamAuth::Scram,
            require_channel_binding: false,
            require_auth: None,
            plaintext_loopback: false,
            allow_local_vm_bridge_plaintext: false,
            trust: PgUpstreamTrust::BundledRoots {},
            server_version_major: None,
            readability: None,
            credential_mode: PgCredentialMode::Static,
            routing_options: None,
            discrete_keys: None,
        },
        upstream_password: Zeroizing::new(b"upstream-real-pg-pw".to_vec()),
        max_connections: Some(8),
        lifetime_secs: None,
        initial_scram_plus_pin: false,
    };

    let core_bg = Arc::clone(&core);
    let open_count_bg = Arc::clone(&open_count);
    let renew_count_bg = Arc::clone(&renew_count);
    let last_token_bg = Arc::clone(&last_resumed_token);
    let short_exp_bg = Arc::clone(&force_short_expiry);
    let stop_bg = Arc::clone(&stop);

    let srv = std::thread::spawn(move || {
        let meta = SessionOpenMetadata {
            desktop_session_id: "501-aqua".to_owned(),
            app_label: "Terminal".to_owned(),
            agent_qualifier: None,
            window_id: None,
            approval_mode: SessionApprovalMode::ApprovalOff,
            bindings_generation: 1,
            sensitive_environments: BTreeSet::new(),
            preload_enabled: true,
        };
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let core_conn = Arc::clone(&core_bg);
                    let open_count_conn = Arc::clone(&open_count_bg);
                    let renew_count_conn = Arc::clone(&renew_count_bg);
                    let last_token_conn = Arc::clone(&last_token_bg);
                    let short_exp_conn = Arc::clone(&short_exp_bg);
                    let pg_conn = pg_binding.clone();
                    let meta_conn = meta.clone();
                    std::thread::spawn(move || {
                        loop {
                            let req: BrokerWireRequest = match decode_frame(&mut stream) {
                                Ok(r) => r,
                                Err(_) => break,
                            };
                            let resp = match req {
                                BrokerWireRequest::Hello(_) => {
                                    BrokerWireResponse::Hello(HelloResponse {
                                        ok: true,
                                        protocol_version: PROTOCOL_VERSION,
                                        min_cli_protocol: PROTOCOL_VERSION,
                                        agent_version: "0.90.0-real-core".to_owned(),
                                        capabilities: AgentCapabilities {
                                            keychain_proxy: true,
                                            locked_screen_cache: true,
                                            level3_sessions: true,
                                        },
                                        error: None,
                                        detail: None,
                                    })
                                }
                                BrokerWireRequest::OpenSession(open_req) => {
                                    open_count_conn.fetch_add(1, Ordering::SeqCst);
                                    let now = now_unix_ms();
                                    let mut c = core_conn.lock().unwrap();
                                    match c.open_session(
                                        &open_req,
                                        &meta_conn,
                                        std::slice::from_ref(&pg_conn),
                                        &[],
                                        None,
                                        now,
                                    ) {
                                        Ok(mut prepared) => {
                                            if open_req.resume_session_id.is_some() {
                                                *last_token_conn.lock().unwrap() = Some(
                                                    prepared.relay_grant.pg_bindings[0]
                                                        .session_token
                                                        .as_str()
                                                        .to_owned(),
                                                );
                                            }
                                            if short_exp_conn.load(Ordering::Acquire) {
                                                prepared.opened.expires_at_ms = now + 750;
                                            }
                                            BrokerWireResponse::OpenSession(Box::new(
                                                OpenSessionResponse {
                                                    ok: true,
                                                    session: Some(prepared.opened),
                                                    error: None,
                                                },
                                            ))
                                        }
                                        Err(err) => BrokerWireResponse::OpenSession(Box::new(
                                            OpenSessionResponse {
                                                ok: false,
                                                session: None,
                                                error: Some(err),
                                            },
                                        )),
                                    }
                                }
                                BrokerWireRequest::RenewSession(renew_req) => {
                                    renew_count_conn.fetch_add(1, Ordering::SeqCst);
                                    let now = now_unix_ms();
                                    let mut c = core_conn.lock().unwrap();
                                    let mut r =
                                        c.sessions.renew_session(&renew_req.session_id, now);
                                    if r.ok && short_exp_conn.load(Ordering::Acquire) {
                                        r.expires_at_ms = Some(now + 750);
                                    }
                                    BrokerWireResponse::RenewSession(r)
                                }
                                BrokerWireRequest::SessionStatus(status_req) => {
                                    let now = now_unix_ms();
                                    let mut c = core_conn.lock().unwrap();
                                    BrokerWireResponse::SessionStatus(
                                        c.sessions.session_status(&status_req.session_id, now),
                                    )
                                }
                                BrokerWireRequest::CloseSession(close_req) => {
                                    let now = now_unix_ms();
                                    let mut c = core_conn.lock().unwrap();
                                    let (r, _) = c.sessions.close_session(
                                        &close_req.session_id,
                                        false,
                                        close_req.cancel_queries,
                                        SessionEndReason::Closed,
                                        now,
                                    );
                                    BrokerWireResponse::CloseSession(r)
                                }
                                _ => BrokerWireResponse::CloseSession(CloseSessionResponse {
                                    ok: false,
                                    existed: false,
                                    error: Some(BrokerError::default_for(
                                        BrokerErrorCode::OperationForbidden,
                                    )),
                                }),
                            };
                            if encode_frame(&mut stream, &resp).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let _sock_guard = BrokerSocketEnvGuard::set(&sock);
    let brokered = sample_pg_mirror();
    let guard = BrokerRuntimeGuard::open_for_layers(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        None,
        Some("lpm dev"),
        None,
        &[],
        &[],
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .expect("open PG session against real BrokerCore");

    let orig_sid = guard.session().unwrap().current_session_id();
    let orig_port = guard.session().unwrap().opened().pg_grants[0].local_port;
    let orig_token = guard.session().unwrap().opened().pg_grants[0]
        .session_token
        .as_str()
        .to_owned();
    assert!(probe_pg_ports_not_listening(&[orig_port]));

    // Simulate a REAL Agent restart: export persistent state (deadlines +
    // tombstones) and replace BrokerCore with a brand-new empty instance!
    {
        let mut c = core.lock().unwrap();
        let exported = c.sessions.export_persistent_state();
        let mut restarted = BrokerCore::new();
        restarted.sessions.import_persistent_state(exported);
        *c = restarted;
    }

    // Wait for CLI renewal loop to hit real BrokerCore `SessionNotFound`, probe
    // port quiet, and resume transparently with the SAME port and SAME `lpms_` token.
    let mut resumed_sid = None;
    for _ in 0..60 {
        let cur = guard.session().unwrap().current_session_id();
        if cur != orig_sid {
            resumed_sid = Some(cur);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let resumed_sid = resumed_sid.expect("PG session must resume against real BrokerCore");
    assert_eq!(open_count.load(Ordering::SeqCst), 2);
    assert_eq!(
        last_resumed_token.lock().unwrap().as_deref(),
        Some(orig_token.as_str()),
        "resumed Relay PG grant MUST preserve the child's existing lpms_ token"
    );

    // Now revoke the resumed session in REAL BrokerCore and prove the CLI
    // renewal loop hits `SessionEnded` and NEVER attempts to resume it!
    let renews_before_revoke = renew_count.load(Ordering::SeqCst);
    {
        let mut c = core.lock().unwrap();
        let revokes = c.sessions.revoke_sessions_for_vault(None, now_unix_ms());
        assert_eq!(revokes.len(), 1);
        assert_eq!(revokes[0].session_id, resumed_sid);
    }

    let mut saw_post_revoke_renew = false;
    for _ in 0..60 {
        if renew_count.load(Ordering::SeqCst) > renews_before_revoke {
            saw_post_revoke_renew = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        saw_post_revoke_renew,
        "CLI renewal loop must observe revoke"
    );
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(
        open_count.load(Ordering::SeqCst),
        2,
        "CLI MUST NOT attempt to resume a revoked session after SessionEnded"
    );

    drop(guard);
    stop.store(true, Ordering::Release);
    let _ = srv.join();
}

/// Verifies:
/// 1. Long multi-line script bodies are NEVER sent as `OpenSessionRequest.command_label`
///    (short safe label passes `OpenSessionRequest::validate()`).
/// 2. Parallel callers in the same process for `(vault_id, environment)` share
///    ONE broker session and close it ONLY when the last guard drops.
/// 3. `vaultEnv` excluding every brokered key (`allowed_binding_ids: Some(&[])`)
///    never opens a session.
#[cfg(unix)]
#[test]
fn broker_session_sanitizes_command_label_shares_process_session_and_honors_vault_env_subset() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-share.sock");

    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    state.level3_queued_opens.push_back(sample_pg_opened(
        "ses_shared_0001",
        23581,
        now_unix_ms() + 3_600_000,
    ));

    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let _sock_guard = BrokerSocketEnvGuard::set(&sock);
    let brokered = sample_pg_mirror();

    // 1. Empty allowed_binding_ids (vaultEnv filtered out all brokered keys) opens no session.
    let empty_guard = BrokerRuntimeGuard::open_for_layers(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        Some(&[]),
        Some("lpm task lint"),
        None,
        &[],
        &[],
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .expect("empty binding subset succeeds without opening session");
    assert!(empty_guard.session().is_none());

    // 2. Oversized multi-line label is sanitized before sending so OpenSessionRequest::validate passes.
    let huge_label = format!("lpm run build\n{}", "x".repeat(400));
    let guard_a = BrokerRuntimeGuard::open_for_layers(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        None,
        Some(&huge_label),
        Some("prisma migrate dev"),
        &[],
        &[],
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .expect("oversized multi-line command_label must be sanitized cleanly");

    // 3. Second concurrent task in the same process reuses the exact same session (1 OpenSession total!).
    let guard_b = BrokerRuntimeGuard::open_for_layers(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        None,
        Some("lpm task test"),
        None,
        &[],
        &[],
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .expect("second concurrent caller should share the live process session");

    assert_eq!(
        guard_a.session().unwrap().current_session_id(),
        guard_b.session().unwrap().current_session_id()
    );
    {
        let st_arc = agent.state();
        let st = st_arc.lock().unwrap();
        assert_eq!(st.level3_open_requests.len(), 1);
        let sent_label = st.level3_open_requests[0]
            .command_label
            .as_deref()
            .unwrap_or("");
        assert!(sent_label.len() <= 128);
        assert!(!sent_label.chars().any(char::is_control));
    }

    // Dropping the first guard keeps the shared session open for the second guard.
    drop(guard_a);
    {
        let st_arc = agent.state();
        let st = st_arc.lock().unwrap();
        assert_eq!(st.level3_close_requests.len(), 0);
    }

    // Dropping the last guard closes the shared session cleanly.
    drop(guard_b);
    {
        let st_arc = agent.state();
        let st = st_arc.lock().unwrap();
        assert_eq!(st.level3_close_requests.len(), 1);
    }
}

#[cfg(unix)]
#[test]
fn parallel_threads_opening_same_broker_session_coalesce_to_one_open_rpc() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-singleflight.sock");

    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    for i in 0..4 {
        state.level3_queued_opens.push_back(sample_pg_opened(
            &format!("ses_singleflight_{i:04}"),
            23590 + i as u16,
            now_unix_ms() + 3_600_000,
        ));
    }

    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let _sock_guard = BrokerSocketEnvGuard::set(&sock);
    let brokered = Arc::new(sample_pg_mirror());
    let root = tmp.path().to_path_buf();
    let barrier = Arc::new(std::sync::Barrier::new(4));

    let mut handles = Vec::new();
    for idx in 0..4 {
        let barrier = Arc::clone(&barrier);
        let brokered = Arc::clone(&brokered);
        let root = root.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            BrokerRuntimeGuard::open_for_layers(
                &root,
                "development",
                "development",
                Some("0123456789abcdef0123456789abcdef"),
                &brokered,
                None,
                Some(&format!("lpm task worker-{idx}")),
                None,
                &[],
                &[],
                &HashMap::new(),
                BrokerPolicy::Open,
            )
            .expect("concurrent worker must open or share broker session")
        }));
    }

    let mut guards: Vec<BrokerRuntimeGuard> = handles
        .into_iter()
        .map(|h| h.join().expect("worker thread panicked"))
        .collect();

    let first_id = guards[0]
        .session()
        .expect("first guard must hold session")
        .current_session_id();
    for g in &guards[1..] {
        assert_eq!(
            g.session()
                .expect("shared guard must hold session")
                .current_session_id(),
            first_id,
            "all 4 concurrent callers must share the exact same SessionId"
        );
    }

    {
        let st_arc = agent.state();
        let st = st_arc.lock().unwrap();
        assert_eq!(
            st.level3_open_requests.len(),
            1,
            "single-flight cache must coalesce 4 concurrent opens into 1 OpenSession RPC"
        );
    }

    let last_guard = guards.pop().unwrap();
    drop(guards);
    {
        let st_arc = agent.state();
        let st = st_arc.lock().unwrap();
        assert_eq!(st.level3_close_requests.len(), 0);
    }
    drop(last_guard);
    {
        let st_arc = agent.state();
        let st = st_arc.lock().unwrap();
        assert_eq!(st.level3_close_requests.len(), 1);
    }
}

#[cfg(unix)]
#[test]
fn parallel_threads_coalesce_failed_broker_open_into_single_rpc() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-singleflight-fail.sock");

    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    state.prompt_delay = Duration::from_millis(80);
    state.level3_open_fault = Some(BrokerError::default_for(BrokerErrorCode::CredentialHeld));

    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let _sock_guard = BrokerSocketEnvGuard::set(&sock);
    let brokered = Arc::new(sample_pg_mirror());
    let root = tmp.path().to_path_buf();
    let barrier = Arc::new(std::sync::Barrier::new(4));

    let mut handles = Vec::new();
    for idx in 0..4 {
        let barrier = Arc::clone(&barrier);
        let brokered = Arc::clone(&brokered);
        let root = root.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            BrokerRuntimeGuard::open_for_layers(
                &root,
                "development",
                "development",
                Some("0123456789abcdef0123456789abcdef"),
                &brokered,
                None,
                Some(&format!("lpm task worker-{idx}")),
                None,
                &[],
                &[],
                &HashMap::new(),
                BrokerPolicy::Open,
            )
            .err()
            .expect("all concurrent callers must receive the coalesced failure")
        }));
    }

    for h in handles {
        let err = h.join().expect("worker thread panicked");
        match err {
            LpmError::EnvBroker(ctx) => assert_eq!(ctx.code, ENV_BROKER_CREDENTIAL_HELD),
            other => panic!("expected EnvBroker(credential_held), got {other:?}"),
        }
    }

    let st_arc = agent.state();
    let st = st_arc.lock().unwrap();
    assert_eq!(
        st.level3_open_requests.len(),
        1,
        "failed single-flight open must coalesce all 4 concurrent callers into 1 OpenSession RPC"
    );
}

#[cfg(unix)]
#[test]
fn broker_session_errors_surface_exact_env_broker_codes_without_secrets() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-errors.sock");

    let brokered = sample_pg_mirror();

    // 1. FailClosed mirror refuses before touching the Agent.
    let fail_closed = EffectiveBrokered::FailClosed {
        reason: "corrupted brokered mirror".to_owned(),
    };
    let err = open_broker_session_if_needed(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &fail_closed,
        None,
        Some("lpm run dev"),
        None,
        &[],
        None,
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .err()
    .expect("FailClosed mirror must refuse");
    match err {
        LpmError::EnvBroker(ctx) => assert_eq!(ctx.code, ENV_BROKER_SCOPE_DENIED),
        other => panic!("expected LpmError::EnvBroker, got {other:?}"),
    }

    // 2. Agent without level3_sessions returns env_broker.helper_incompatible.
    let state = lpm_broker_client::fake_agent::FakeAgentState::default();
    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let _sock_guard = BrokerSocketEnvGuard::set(&sock);

    let err = open_broker_session_if_needed(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        None,
        Some("lpm run dev"),
        None,
        &[],
        None,
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .err()
    .expect("Agent without level3_sessions must fail closed");
    match err {
        LpmError::EnvBroker(ctx) => assert_eq!(ctx.code, ENV_BROKER_HELPER_INCOMPATIBLE),
        other => panic!("expected EnvBroker(helper_incompatible), got {other:?}"),
    }

    // 3. Protocol error codes map 1-to-1: PortsExhausted, CredentialHeld, LocalNetworkDenied.
    for (proto_code, expected_code) in [
        (BrokerErrorCode::PortsExhausted, ENV_BROKER_PORTS_EXHAUSTED),
        (BrokerErrorCode::CredentialHeld, ENV_BROKER_CREDENTIAL_HELD),
        (
            BrokerErrorCode::LocalNetworkDenied,
            ENV_BROKER_LOCAL_NETWORK_DENIED,
        ),
    ] {
        {
            let st_arc = agent.state();
            let mut st = st_arc.lock().unwrap();
            st.level3_sessions_enabled = true;
            st.level3_open_fault = Some(BrokerError::default_for(proto_code));
        }
        let err = open_broker_session_if_needed(
            tmp.path(),
            "development",
            "development",
            Some("0123456789abcdef0123456789abcdef"),
            &brokered,
            None,
            Some("lpm run dev"),
            None,
            &[],
            None,
            &HashMap::new(),
            BrokerPolicy::Open,
        )
        .err()
        .expect("fault must surface EnvBroker error");
        match err {
            LpmError::EnvBroker(ctx) => {
                assert_eq!(ctx.code, expected_code);
                assert_eq!(ctx.stage.as_deref(), Some("broker_session"));
            }
            other => panic!("expected EnvBroker({expected_code}), got {other:?}"),
        }
    }
}

#[cfg(unix)]
#[test]
fn broker_policy_omit_never_opens_a_session() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-policy.sock");
    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let _sock_guard = BrokerSocketEnvGuard::set(&sock);

    let brokered = sample_pg_mirror();
    let res = open_broker_session_if_needed(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        None,
        Some("lpm env print"),
        None,
        &[],
        None,
        &HashMap::new(),
        BrokerPolicy::Omit,
    )
    .unwrap();
    assert!(res.is_none());
    let st_arc = agent.state();
    let st = st_arc.lock().unwrap();
    assert!(st.level3_open_requests.is_empty());
}

#[test]
fn broker_banners_announce_transaction_pooler_migrations_and_docker_compose_loopback_hint() {
    let mut opened = sample_pg_opened("ses_pg_banner_0001", 23585, now_unix_ms() + 3_600_000);
    opened.pg_grants[0].connection_mode = PgConnectionMode::TransactionPooler;
    opened.pg_grants[0].target_label = "aws-0-us-east-1.pooler.supabase.com:6543".to_owned();
    opened.pg_grants[0]
        .warnings
        .push("CREATEROLE: LPM checks for new logins after every run".to_owned());

    let mig_banners =
        collect_broker_banners(&opened, None, &HashMap::new(), Some("prisma migrate dev"));
    assert!(
        mig_banners
            .iter()
            .any(|b| b.contains("CREATEROLE: LPM checks for new logins"))
    );
    assert!(mig_banners.iter().any(|b| {
        b.contains("DATABASE_URL")
            && b.contains("transaction pooler")
            && b.contains("migrations need DIRECT_URL")
    }));

    let docker_banners =
        collect_broker_banners(&opened, None, &HashMap::new(), Some("docker compose up -d"));
    assert!(
        docker_banners
            .iter()
            .any(|b| b.contains("host.docker.internal"))
    );
}
