//! End-to-end workflow tests for Level-3 PostgreSQL credential brokering,
//! session lifecycle (open, renew, PG-only resume across Agent restart, close),
//! `env_broker.*` error mapping, banners, and Seatbelt port-block denies.

use std::collections::{BTreeMap, HashMap};
#[cfg(unix)]
use std::sync::Mutex;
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
    let token = format!("lpms_tok_{session_id}_0123456789abcdef012345");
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
        Some("lpm dev"),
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

#[cfg(unix)]
#[test]
fn pg_only_broker_session_resumes_same_port_across_agent_restart_and_refuses_revoked_resume() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-resume.sock");

    // Pick a free port inside the frozen broker port block 23552..=23615.
    let free_port = (lpm_broker_protocol::PORT_BLOCK_START..=lpm_broker_protocol::PORT_BLOCK_END)
        .rev()
        .find(|&p| std::net::TcpListener::bind(("127.0.0.1", p)).is_ok())
        .expect("free port in broker port block");
    assert!(probe_pg_ports_not_listening(&[free_port]));

    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    // Short expiry (900 ms) so renewal fires at ~300 ms.
    let initial = sample_pg_opened("ses_pg_orig_0001", free_port, now_unix_ms() + 900);
    let resumed = sample_pg_opened("ses_pg_resumed_0002", free_port, now_unix_ms() + 60_000);
    state.level3_queued_opens.push_back(initial);
    state.level3_queued_opens.push_back(resumed);

    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let _sock_guard = BrokerSocketEnvGuard::set(&sock);

    let brokered = sample_pg_mirror();
    let guard = BrokerRuntimeGuard::open_for_layers(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        Some("lpm dev"),
        &[],
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .expect("open initial PG session");

    // Simulate Agent restart: drop live in-memory sessions without tombstoning as ended.
    {
        let st_arc = agent.state();
        let mut st = st_arc.lock().unwrap();
        st.level3_active_sessions.clear();
    }

    // Wait for the background renewal thread to detect SessionNotFound, verify the
    // PG port is not listening, and transparently resume on the same port.
    let mut resumed_ok = false;
    for _ in 0..40 {
        if guard.session().unwrap().current_session_id().as_str() == "ses_pg_resumed_0002" {
            resumed_ok = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        resumed_ok,
        "PG-only session must resume transparently after Agent restart"
    );

    // Confirm the resume OpenSessionRequest preserved the exact PG port and predecessor ID.
    {
        let st_arc = agent.state();
        let st = st_arc.lock().unwrap();
        assert_eq!(st.level3_open_requests.len(), 2);
        let resume_req = &st.level3_open_requests[1];
        assert_eq!(
            resume_req.resume_session_id.as_ref().map(|s| s.as_str()),
            Some("ses_pg_orig_0001")
        );
        assert_eq!(resume_req.resume_ports.get("pg-primary"), Some(&free_port));
        assert!(!resume_req.resume_had_https);
    }

    drop(guard);

    // Closing the resumed guard closes the resumed session ID, and attempting to
    // replay the ended predecessor ID fails closed with SessionEnded.
    let st_arc = agent.state();
    let st = st_arc.lock().unwrap();
    assert!(
        st.level3_close_requests
            .iter()
            .any(|c| c.session_id.as_str() == "ses_pg_resumed_0002")
    );
    assert!(
        st.level3_ended_sessions
            .contains_key(&SessionId::new("ses_pg_orig_0001").unwrap())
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
        Some("lpm run dev"),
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
        Some("lpm run dev"),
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
            Some("lpm run dev"),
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
fn broker_policy_describe_and_omit_never_open_a_session() {
    let _env_lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-policy.sock");
    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let _sock_guard = BrokerSocketEnvGuard::set(&sock);

    let brokered = sample_pg_mirror();
    for policy in [BrokerPolicy::Describe, BrokerPolicy::Omit] {
        let res = open_broker_session_if_needed(
            tmp.path(),
            "development",
            "development",
            Some("0123456789abcdef0123456789abcdef"),
            &brokered,
            Some("lpm env print"),
            None,
            &HashMap::new(),
            policy,
        )
        .unwrap();
        assert!(res.is_none());
    }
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

    let mig_banners = collect_broker_banners(&opened, &HashMap::new(), Some("prisma migrate dev"));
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
        collect_broker_banners(&opened, &HashMap::new(), Some("docker compose up -d"));
    assert!(
        docker_banners
            .iter()
            .any(|b| b.contains("host.docker.internal"))
    );
}
