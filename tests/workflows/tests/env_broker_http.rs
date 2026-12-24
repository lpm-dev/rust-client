//! End-to-end workflow tests for Level-3 HTTPS API key brokering:
//! - `0700` per-run directory creation, cached base CA bundle + ~1 KiB session CA
//!   append, Node preload script, trusted proxy/CA env injection, and cleanup on exit
//! - Live end-to-end substitution & response scrubbing through real
//!   `lpm-broker-core` + real `lpm-http-broker` + real `node` process running
//!   `lpm-proxy-preload.cjs` (including `new https.Agent()`, `{ agent: false }`,
//!   WebSocket `Upgrade: websocket` CONNECT tunneling, `UNDICI-EHPA` warning
//!   suppression, and old Node graceful disable)
//! - HTTPS non-resumable policy across Agent restart
//! - Nested `lpm` `LPM_SESSION_PROXY` bypass for LPM's own registry traffic
//! - Per-key SDK base-URL host-mismatch warnings without leaking credentials

use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::net::SocketAddr;
#[cfg(unix)]
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use lpm_broker_core::BrokerCore;
#[cfg(unix)]
use lpm_broker_core::sessions::{ResolvedHttpBinding, SessionApprovalMode, SessionOpenMetadata};
#[cfg(unix)]
use lpm_broker_protocol::{HomeScope, OpenSessionRequest, RequestMode};
#[cfg(unix)]
use lpm_env_companion::brokered::{
    HttpBinding, HttpPathPolicy, HttpPlaceholderKind, HttpPlacement, HttpUpstreamTrust,
    PlaceholderCharset,
};
#[cfg(unix)]
use lpm_env_companion::protection::{BrokeredKeyEntry, BrokeredMirror, EffectiveBrokered};
#[cfg(unix)]
use lpm_runner::broker_session::{
    BrokerPolicy, BrokerRuntimeGuard, broker_preload_script, create_per_run_broker_dir,
    merge_trusted_node_options, write_session_https_files,
};
use lpm_runner::broker_session::{
    build_effective_no_proxy_with_locals, collect_base_url_warnings_by_key,
};
#[cfg(unix)]
use zeroize::Zeroizing;

#[cfg(unix)]
static ENV_LOCK: Mutex<()> = Mutex::new(());

#[cfg(unix)]
type UpgradeHandles = Arc<Mutex<Vec<tokio::task::JoinHandle<Result<(), hyper::Error>>>>>;

#[cfg(unix)]
fn spawn_ws_upgrade_drain(req: hyper::Request<hyper::body::Incoming>, handles: &UpgradeHandles) {
    use hyper_util::rt::TokioIo;

    let on_upgrade = hyper::upgrade::on(req);
    let handle = tokio::spawn(async move {
        let upgraded = on_upgrade.await?;
        let mut upgraded = TokioIo::new(upgraded);
        // Hold the upgraded TLS stream open until the client tears it down so
        // the mock upstream never closes the socket before Node reads 101.
        // Client teardown via `sock.destroy()` can surface as UnexpectedEof/Reset,
        // which is expected once the upgrade succeeds.
        let _ = tokio::io::copy(&mut upgraded, &mut tokio::io::sink()).await;
        Ok(())
    });
    handles.lock().unwrap().push(handle);
}

#[cfg(unix)]
async fn assert_ws_upgrades_completed(handles: &UpgradeHandles, expected_count: usize) {
    let drained: Vec<_> = {
        let mut guard = handles.lock().unwrap();
        std::mem::take(&mut *guard)
    };
    assert_eq!(
        drained.len(),
        expected_count,
        "expected {expected_count} WebSocket upgrade handle(s)"
    );
    for handle in drained {
        let upgrade_result = tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("WebSocket upgrade drain task timed out before peer closed stream")
            .expect("WebSocket upgrade drain task panicked");
        upgrade_result.expect("mock upstream HTTP/1.1 WebSocket upgrade must complete cleanly");
    }
}

#[cfg(unix)]
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(unix)]
fn sample_http_mirror() -> EffectiveBrokered {
    let mut env_entries = BTreeMap::new();
    env_entries.insert(
        "STRIPE_SECRET_KEY".to_owned(),
        BrokeredKeyEntry {
            binding_id: "stripe-api".to_owned(),
            generation: 1,
            kind: "http".to_owned(),
            label: "api.stripe.test".to_owned(),
            hidden_form: "sk_live_••••".to_owned(),
            placeholder_shape: "sk_test_lpm...".to_owned(),
        },
    );
    let mut envs = BTreeMap::new();
    envs.insert("development".to_owned(), env_entries);
    EffectiveBrokered::Mirror(BrokeredMirror(envs))
}

#[cfg(unix)]
struct EnvVarsGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

#[cfg(unix)]
impl EnvVarsGuard {
    fn set(pairs: &[(&'static str, Option<&str>)]) -> Self {
        let mut saved = Vec::with_capacity(pairs.len());
        for &(k, v) in pairs {
            saved.push((k, std::env::var_os(k)));
            // SAFETY: Serialized by `ENV_LOCK` within this integration test binary.
            unsafe {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
        Self { saved }
    }
}

#[cfg(unix)]
impl Drop for EnvVarsGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..).rev() {
            // SAFETY: Serialized by `ENV_LOCK` within this integration test binary.
            unsafe {
                match prev {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }
}

#[cfg(unix)]
fn make_broker_core_http_open(
    host: &str,
    real_secret: &[u8],
    trust: HttpUpstreamTrust,
    now_ms: u64,
    lifetime_secs: u64,
) -> lpm_broker_core::sessions::PreparedSessionOpen {
    let mut core = BrokerCore::new();
    let req = OpenSessionRequest {
        home: HomeScope {
            home_digest: "a".repeat(64),
            credential_scope: None,
        },
        vault_id: "0123456789abcdef0123456789abcdef".to_owned(),
        environment: "development".to_owned(),
        project_root: None,
        command_label: Some("lpm run test".to_owned()),
        binding_ids: None,
        requested_lifetime_secs: Some(lifetime_secs),
        resume_ports: BTreeMap::new(),
        resume_pg_tokens: BTreeMap::new(),
        resume_session_id: None,
        resume_had_https: false,
        mode: RequestMode::Normal,
    };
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
    let binding = ResolvedHttpBinding {
        binding_id: "stripe-api".to_owned(),
        env_key: "STRIPE_SECRET_KEY".to_owned(),
        binding: HttpBinding {
            hosts: vec![host.to_owned()],
            placements: vec![HttpPlacement::AuthorizationBearer {}],
            path_policy: HttpPathPolicy::DenyList { denied: vec![] },
            preset_id: None,
            placeholder: HttpPlaceholderKind::Prefixed {
                prefix: "sk_test_".to_owned(),
                charset: PlaceholderCharset::Alphanumeric,
                length: 32,
            },
            upstream_trust: trust,
            redact_response_fields: vec![],
            is_admin_class: false,
        },
        real_secret: Zeroizing::new(real_secret.to_vec()),
        lifetime_secs: None,
    };
    core.open_session(&req, &meta, &[], &[binding], None, now_ms)
        .expect("BrokerCore open_session")
}

#[cfg(unix)]
#[test]
fn https_broker_session_materializes_0700_run_dir_ca_bundle_preload_proxy_env_and_cleans_up_on_drop()
 {
    let _env_lock = ENV_LOCK.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-http.sock");

    let prepared = make_broker_core_http_open(
        "api.stripe.test",
        b"sk_live_real_secret_0123456789abcdef",
        HttpUpstreamTrust::BundledRoots {},
        now_unix_ms(),
        3600,
    );
    let proxy_token = prepared
        .opened
        .http_proxy
        .as_ref()
        .unwrap()
        .proxy_token
        .as_str()
        .to_owned();
    let standin = prepared
        .opened
        .http_proxy
        .as_ref()
        .unwrap()
        .standins
        .get("STRIPE_SECRET_KEY")
        .unwrap()
        .clone();

    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    state.level3_queued_opens.push_back(prepared.opened);

    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let sock_str = sock.to_string_lossy().into_owned();
    let _env_guard = EnvVarsGuard::set(&[
        (
            lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV,
            Some(&sock_str),
        ),
        ("NO_PROXY", Some("*,*.stripe.test,internal.corp")),
        ("HTTPS_PROXY", Some("http://corp.proxy.local:8080")),
        ("LPM_SESSION_PROXY", None),
        ("NODE_OPTIONS", Some("--require=/tmp/untrusted-parent.cjs")),
    ]);

    let brokered = sample_http_mirror();
    let local_domains = vec!["api.app.test".to_owned()];
    let guard = BrokerRuntimeGuard::open_for_layers(
        tmp.path(),
        "development",
        "development",
        Some("0123456789abcdef0123456789abcdef"),
        &brokered,
        None,
        Some("lpm dev"),
        None,
        &local_domains,
        &[],
        &HashMap::new(),
        BrokerPolicy::Open,
    )
    .expect("open HTTPS broker session");

    let env_map: HashMap<&str, &str> = guard
        .trusted_env()
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    assert_eq!(env_map.get("STRIPE_SECRET_KEY"), Some(&standin.as_str()));
    assert_eq!(env_map.get("NODE_USE_ENV_PROXY"), Some(&"1"));
    assert_eq!(
        env_map.get("LPM_SESSION_PROXY"),
        Some(&"http://corp.proxy.local:8080")
    );
    assert_eq!(env_map.get("HTTPS_PROXY"), env_map.get("https_proxy"));
    assert_eq!(env_map.get("NO_PROXY"), env_map.get("no_proxy"));

    let no_proxy = env_map.get("NO_PROXY").unwrap();
    assert!(!no_proxy.contains("stripe.test"), "NO_PROXY={no_proxy}");
    assert!(!no_proxy.split(',').any(|p| p == "*"));
    assert!(no_proxy.contains("internal.corp"));
    assert!(no_proxy.contains("127.0.0.1"));
    assert!(no_proxy.contains(".localhost"));
    assert!(no_proxy.contains("api.app.test"));
    assert!(!no_proxy.contains(".lpm.local"));

    let node_options = env_map.get("NODE_OPTIONS").unwrap();
    assert!(
        !node_options.contains("--disable-warning"),
        "NODE_OPTIONS must not include --disable-warning (breaks Node < 20.11): {node_options}"
    );
    assert!(node_options.contains("lpm-proxy-preload.cjs"));
    assert!(
        !node_options.contains("untrusted-parent.cjs"),
        "inherited NODE_OPTIONS must never enter trusted NODE_OPTIONS"
    );

    let run_dir = guard.session().unwrap().run_dir().unwrap().to_path_buf();
    assert!(run_dir.is_dir());
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&run_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    // Replacing CA bundle contains Mozilla roots + session CA; additive contains session CA.
    for var in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
    ] {
        let p = env_map.get(var).unwrap();
        let content = fs::read_to_string(p).unwrap();
        assert!(content.matches("-----BEGIN CERTIFICATE-----").count() > 20);
    }
    for var in ["NODE_EXTRA_CA_CERTS", "DENO_CERT"] {
        let p = env_map.get(var).unwrap();
        let content = fs::read_to_string(p).unwrap();
        assert!(content.contains("-----BEGIN CERTIFICATE-----"));
    }

    // Proxy token masks as `[lpm-session]`, while the format-preserving stand-in stays unmasked.
    let masked =
        lpm_common::secret_mask::mask_active_string(format!("proxy={proxy_token} key={standin}"));
    assert!(!masked.contains(&proxy_token));
    assert!(masked.contains("[lpm-session]"));
    assert!(
        masked.contains(&standin),
        "stand-in placeholder must stay visible (not masked): {masked}"
    );

    drop(guard);
    assert!(
        !run_dir.exists(),
        "per-run 0700 directory must be deleted when session closes"
    );
    let st_arc = agent.state();
    let st = st_arc.lock().unwrap();
    assert_eq!(st.level3_close_requests.len(), 1);
}

#[cfg(unix)]
#[test]
fn https_broker_session_never_silently_resumes_across_agent_restart() {
    let _env_lock = ENV_LOCK.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("agent-http-no-resume.sock");

    let mut prepared = make_broker_core_http_open(
        "api.stripe.test",
        b"sk_live_real_secret_0123456789abcdef",
        HttpUpstreamTrust::BundledRoots {},
        now_unix_ms(),
        60,
    );
    // Force quick renewal (~300 ms).
    prepared.opened.expires_at_ms = now_unix_ms() + 900;

    let mut state = lpm_broker_client::fake_agent::FakeAgentState::default();
    state.level3_sessions_enabled = true;
    state.level3_queued_opens.push_back(prepared.opened);

    let agent = lpm_broker_client::fake_agent::FakeBrokerAgent::start(sock.clone(), state).unwrap();
    let sock_str = sock.to_string_lossy().into_owned();
    let _env_guard = EnvVarsGuard::set(&[(
        lpm_broker_client::ACCEPTANCE_BROKER_SOCKET_ENV,
        Some(&sock_str),
    )]);

    let brokered = sample_http_mirror();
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
    .expect("open HTTPS session");

    // Simulate Agent restart: drop live sessions.
    {
        let st_arc = agent.state();
        let mut st = st_arc.lock().unwrap();
        st.level3_active_sessions.clear();
    }

    // Wait for renewal attempt to hit SessionNotFound.
    let mut saw_renew = false;
    for _ in 0..30 {
        {
            let st_arc = agent.state();
            let st = st_arc.lock().unwrap();
            if !st.level3_renew_requests.is_empty() {
                saw_renew = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        saw_renew,
        "renewal loop should have probed the restarted Agent"
    );
    std::thread::sleep(Duration::from_millis(150));

    // HTTPS sessions MUST NOT attempt silent resume (still only the original 1 open_session).
    {
        let st_arc = agent.state();
        let st = st_arc.lock().unwrap();
        assert_eq!(
            st.level3_open_requests.len(),
            1,
            "HTTPS session must never silently resume after Agent restart"
        );
    }

    drop(guard);
}

#[test]
fn base_url_mismatch_warning_flags_unbound_sdk_host_per_key_without_leaking_credentials() {
    let child_vars = HashMap::from([
        (
            "OPENAI_BASE_URL".to_owned(),
            "https://alice:topsecretpw@api.stripe.com/v1/chat?token=leak".to_owned(),
        ),
        (
            "STRIPE_API_BASE".to_owned(),
            "https://api.stripe.com/v1".to_owned(),
        ),
    ]);
    let hosts_by_key = BTreeMap::from([
        (
            "OPENAI_API_KEY".to_owned(),
            BTreeSet::from(["api.openai.com".to_owned()]),
        ),
        (
            "STRIPE_SECRET_KEY".to_owned(),
            BTreeSet::from(["api.stripe.com".to_owned()]),
        ),
    ]);

    let warnings = collect_base_url_warnings_by_key(&child_vars, &hosts_by_key);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("OPENAI_BASE_URL"));
    assert!(warnings[0].contains("api.stripe.com"));
    assert!(!warnings[0].contains("alice"));
    assert!(!warnings[0].contains("topsecretpw"));
    assert!(!warnings[0].contains("leak"));
}

#[test]
fn no_proxy_wildcard_whitespace_and_suffix_stripping_covers_all_bound_host_shapes() {
    let bound = vec![
        "api.openai.com".to_owned(),
        "sub.internal.example".to_owned(),
    ];
    let locals = vec!["api.app.test".to_owned()];
    let out = build_effective_no_proxy_with_locals(
        Some(
            "*,*.openai.com,.internal.example,api.openai.com:443,api.openai.com:*,*openai.com https://sub.internal.example/v1 keep.example.org",
        ),
        &bound,
        &locals,
    );
    assert!(!out.contains("openai.com"), "NO_PROXY={out}");
    assert!(!out.contains("internal.example"), "NO_PROXY={out}");
    assert!(!out.split(',').any(|p| p == "*"));
    assert!(out.contains("keep.example.org"));
    assert!(out.contains("127.0.0.1"));
    assert!(out.contains(".localhost"));
    assert!(out.contains("api.app.test"));
    assert!(!out.contains(".lpm.local"));
}

#[cfg(unix)]
#[tokio::test]
async fn nested_lpm_http_client_honors_lpm_session_proxy_and_bypasses_child_session_proxy() {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper::service::service_fn;
    use hyper::{Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let io = TokioIo::new(stream);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(|_req| async {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"nested-ok")))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        }
    });

    let client = {
        let _env_lock = ENV_LOCK.lock().unwrap();
        let _env_guard = EnvVarsGuard::set(&[
            // Unreachable loopback broker proxy port: if reqwest used it, the request would fail.
            ("HTTPS_PROXY", Some("http://lpm:tok@127.0.0.1:23614")),
            ("HTTP_PROXY", Some("http://lpm:tok@127.0.0.1:23614")),
            (
                lpm_http::LPM_SESSION_PROXY_ENV,
                Some(lpm_http::LPM_SESSION_PROXY_DIRECT),
            ),
        ]);
        lpm_http::client_builder().build().unwrap()
    };

    let body = client
        .get(format!("http://{addr}/ping"))
        .send()
        .await
        .expect("nested lpm client must bypass session proxy when LPM_SESSION_PROXY=direct")
        .text()
        .await
        .unwrap();
    assert_eq!(body, "nested-ok");
    srv.abort();
}

/// Live end-to-end test: real `BrokerCore` CA + real `HttpBrokerServer` +
/// real local TLS upstream + real `node` process running `lpm-proxy-preload.cjs`
/// exercising:
/// 1. `new https.Agent()` secret substitution & response scrubbing
/// 2. `{ agent: false }` non-WS `https.request` routed through `LpmProxyAgent`
/// 3. `Upgrade: websocket` `https.request` tunneled cleanly through `CONNECT`
///    (zero plaintext leak before `CONNECT`, real secret injected upstream)
/// 4. `UNDICI-EHPA` warning suppressed inside preload (no `--disable-warning` in `NODE_OPTIONS`)
/// 5. Simulated Node 18.20.8 preload graceful-disable (exits 0 with stderr notice)
#[cfg(unix)]
#[tokio::test]
async fn https_broker_end_to_end_node_preload_substitutes_real_secret_ws_connect_and_scrubs_response()
 {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper::service::service_fn;
    use hyper::{Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use lpm_http_broker::ca::SessionCaMaterial;
    use lpm_http_broker::proxy::{
        HttpBindingGrant, HttpBrokerConfig, HttpBrokerServer, HttpSessionSpec,
    };
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    // Require local Node >= 22.21 / 24.5; skip cleanly on minimal builders without Node.
    let node_ver = std::process::Command::new("node").arg("-v").output();
    let Ok(node_out) = node_ver else {
        return;
    };
    if !node_out.status.success() {
        return;
    }
    let ver_str = String::from_utf8_lossy(&node_out.stdout);
    let ver_parts: Vec<u32> = ver_str
        .trim()
        .trim_start_matches('v')
        .split('.')
        .filter_map(|p| p.parse().ok())
        .collect();
    let supported_node = match ver_parts.as_slice() {
        [22, minor, ..] => *minor >= 21,
        [24, minor, ..] => *minor >= 5,
        [major, ..] => *major >= 25,
        _ => false,
    };
    if !supported_node {
        return;
    }

    // 1. Start a real fake TLS upstream for `api.stripe.test` that checks for the real secret
    //    and echoes it back in the response body (to verify response scrubbing!).
    let real_secret = "sk_live_upstream_canary_0123456789abcdef";
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let upstream_ca = ca_params.self_signed(&ca_key).unwrap();
    let upstream_ca_pem = upstream_ca.pem();

    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["api.stripe.test".to_owned()]).unwrap();
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf_cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr: SocketAddr = upstream_listener.local_addr().unwrap();

    type ObservedRequest = (String, String, Option<String>);
    let observed_requests: Arc<Mutex<Vec<ObservedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_bg = Arc::clone(&observed_requests);
    let upgrade_handles: UpgradeHandles = Arc::new(Mutex::new(Vec::new()));
    let upgrade_handles_bg = Arc::clone(&upgrade_handles);
    let upstream_task = tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_listener.accept().await {
            let acceptor = acceptor.clone();
            let observed = Arc::clone(&observed_bg);
            let upgrade_handles = Arc::clone(&upgrade_handles_bg);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            let observed = Arc::clone(&observed);
                            let upgrade_handles = Arc::clone(&upgrade_handles);
                            async move {
                                let path = req.uri().path().to_owned();
                                let auth = req
                                    .headers()
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                let upgrade = req
                                    .headers()
                                    .get("upgrade")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                let ws_key = req
                                    .headers()
                                    .get("sec-websocket-key")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned);
                                observed
                                    .lock()
                                    .unwrap()
                                    .push((path, auth.clone(), upgrade.clone()));
                                if auth == format!("Bearer {real_secret}") {
                                    if upgrade
                                        .as_deref()
                                        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
                                        && let Some(key) = ws_key
                                    {
                                        let accept =
                                            tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                                                key.as_bytes(),
                                            );
                                        spawn_ws_upgrade_drain(req, &upgrade_handles);
                                        return Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(StatusCode::SWITCHING_PROTOCOLS)
                                                .header("upgrade", "websocket")
                                                .header("connection", "Upgrade")
                                                .header("sec-websocket-accept", accept)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        );
                                    }
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(format!(
                                                r#"{{"ok":true,"echo":"{real_secret}"}}"#
                                            ))))
                                            .unwrap(),
                                    )
                                } else {
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::UNAUTHORIZED)
                                            .body(Full::new(Bytes::from_static(b"unauthorized")))
                                            .unwrap(),
                                    )
                                }
                            }
                        }),
                    )
                    .with_upgrades()
                    .await;
            });
        }
    });

    // 2. Generate a real BrokerCore session grant + ephemeral 2-level CA.
    let now_ms = now_unix_ms();
    let prepared = make_broker_core_http_open(
        "api.stripe.test",
        real_secret.as_bytes(),
        HttpUpstreamTrust::CustomCa {
            ca_pem: upstream_ca_pem.clone(),
        },
        now_ms,
        3600,
    );
    let relay_http = prepared.relay_grant.http_session.as_ref().unwrap();
    let opened_http = prepared.opened.http_proxy.as_ref().unwrap();
    let standin = opened_http
        .standins
        .get("STRIPE_SECRET_KEY")
        .unwrap()
        .clone();

    let inter_der = decode_single_pem(&relay_http.ca_material.intermediate_cert_pem);
    let ca_mat = SessionCaMaterial {
        root_cert_pem: relay_http.ca_material.root_cert_pem.clone(),
        intermediate_cert_der: inter_der,
        intermediate_key_der: relay_http.ca_material.intermediate_key_der.clone(),
        permitted_hosts: vec!["api.stripe.test".to_owned()],
        not_before_unix: (now_ms / 1000) as i64 - 60,
        not_after_unix: (now_ms / 1000) as i64 + 3600,
    };

    // 3. Start a real HttpBrokerServer with test dial override pointing `api.stripe.test`
    //    to our local fake TLS upstream!
    let cfg = HttpBrokerConfig {
        upstream_dial_override: Some(Arc::new(move |host: &str, _port: u16| {
            (host == "api.stripe.test").then_some(upstream_addr)
        })),
        ..Default::default()
    };
    let server = HttpBrokerServer::start(cfg)
        .await
        .expect("start HttpBrokerServer");
    let broker_port = server.listen_addr().port();
    server
        .add_session(HttpSessionSpec {
            session_id: prepared.opened.session_id.as_str().to_owned(),
            proxy_token: Some(relay_http.proxy_token.clone()),
            lifetime: Duration::from_secs(3600),
            ca_material: Some(ca_mat),
            bindings: vec![HttpBindingGrant {
                env_key: "STRIPE_SECRET_KEY".to_owned(),
                binding: relay_http.bindings[0].binding.clone(),
                real_secret: relay_http.bindings[0].real_secret.clone(),
                standin: Some(standin.clone()),
            }],
            chained_proxy: None,
        })
        .expect("add HTTP broker session");

    // 4. Materialize real 0700 per-run files (CA bundles + lpm-proxy-preload.cjs).
    let tmp = tempfile::tempdir().unwrap();
    let run_dir = create_per_run_broker_dir(tmp.path()).unwrap();
    let files = write_session_https_files(
        &run_dir,
        tmp.path(),
        &opened_http.root_cert_pem,
        true,
        &HashMap::new(),
    )
    .unwrap();
    let preload_path = files.preload_path.expect("preload written");
    let extra_ca = files
        .ca_env_vars
        .iter()
        .find(|(k, _)| k == "NODE_EXTRA_CA_CERTS")
        .unwrap()
        .1
        .clone();

    let proxy_url = format!(
        "http://lpm:{}@127.0.0.1:{broker_port}",
        opened_http.proxy_token.as_str()
    );
    let node_options = merge_trusted_node_options(None, &preload_path);
    assert!(!node_options.contains("--disable-warning"));

    // 5. Run a REAL Node.js script exercising:
    //    (a) `new https.Agent()`, (b) `{ agent: false }`, and (c) `Upgrade: websocket` CONNECT!
    let js_script = r#"
const https = require("node:https");

function doReq(urlOrOpts, opts) {
  return new Promise((resolve, reject) => {
    const cb = (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => (body += chunk));
      res.on("end", () => {
        if (res.socket) res.socket.destroy();
        resolve({ status: res.statusCode, body });
      });
    };
    const req =
      opts !== undefined
        ? https.request(urlOrOpts, opts, cb)
        : https.request(urlOrOpts, cb);
    req.on("error", reject);
    req.end();
  });
}

function doWsUpgrade(opts) {
  return new Promise((resolve, reject) => {
    const req = https.request(opts, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => (body += chunk));
      res.on("end", () => {
        if (res.socket) res.socket.destroy();
        resolve({ status: res.statusCode, body });
      });
    });
    req.on("upgrade", (res, sock) => {
      sock.destroy();
      resolve({ status: res.statusCode, body: "upgraded" });
    });
    req.on("error", reject);
    req.end();
  });
}

(async () => {
  const auth = "Bearer " + process.env.STRIPE_SECRET_KEY;
  const r1 = await doReq("https://api.stripe.test/v1/charges", {
    agent: new https.Agent({ keepAlive: false }),
    headers: { Authorization: auth },
  });
  const r2 = await doReq("https://api.stripe.test/v1/agent-false", {
    agent: false,
    headers: { Authorization: auth },
  });
  const r3 = await doWsUpgrade({
    hostname: "api.stripe.test",
    port: 443,
    path: "/v1/ws-upgrade",
    // Exact `ws` 6-8 request shape: supplies `createConnection` without an `agent`.
    createConnection() {
      throw new Error("ws createConnection must be replaced by LPM proxy tunnel");
    },
    headers: {
      Authorization: auth,
      Upgrade: "websocket",
      Connection: "Upgrade",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
      "Sec-WebSocket-Version": "13",
    },
  });
  console.log(JSON.stringify({ r1, r2, r3 }));
  process.exit(0);
})().catch((err) => {
  console.error(err);
  process.exit(2);
});
"#;
    let proxy_url_clone = proxy_url.clone();
    let extra_ca_clone = extra_ca.clone();
    let node_options_clone = node_options.clone();
    let standin_clone = standin.clone();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .arg("-e")
            .arg(js_script)
            .env("HTTPS_PROXY", &proxy_url_clone)
            .env("https_proxy", &proxy_url_clone)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("NODE_USE_ENV_PROXY", "1")
            .env("NODE_EXTRA_CA_CERTS", &extra_ca_clone)
            .env("NODE_OPTIONS", &node_options_clone)
            .env("STRIPE_SECRET_KEY", &standin_clone)
            .output()
            .expect("spawn node")
    })
    .await
    .unwrap();

    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "node script failed: stdout={} stderr={stderr_str}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        !stderr_str.contains("UNDICI-EHPA"),
        "UNDICI-EHPA experimental warning must be suppressed by preload: {stderr_str}"
    );

    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse node JSON output");
    for key in ["r1", "r2"] {
        assert_eq!(parsed[key]["status"], 200, "case {key} failed: {parsed}");
        let body = parsed[key]["body"].as_str().unwrap();
        assert!(
            !body.contains(real_secret),
            "real secret MUST be scrubbed from {key} response body: {body}"
        );
    }
    assert_eq!(
        parsed["r3"]["status"], 101,
        "WebSocket upgrade through CONNECT must return 101 Switching Protocols: {parsed}"
    );

    {
        let seen = observed_requests.lock().unwrap();
        assert_eq!(
            seen.len(),
            3,
            "all 3 requests must reach upstream: {seen:?}"
        );
        for (path, auth, _) in seen.iter() {
            assert_eq!(
                auth,
                &format!("Bearer {real_secret}"),
                "upstream must receive substituted secret for {path}"
            );
        }
        assert!(
            seen.iter()
                .any(|(path, _, upg)| path == "/v1/ws-upgrade"
                    && upg.as_deref() == Some("websocket")),
            "WebSocket upgrade request must arrive cleanly through CONNECT tunnel: {seen:?}"
        );
    }

    // 6. Verify simulated Node 18.20.8 gracefully disables preload without crashing.
    let preload_str = preload_path.to_string_lossy().into_owned();
    let old_node_out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .arg("-e")
            .arg(format!(
                "Object.defineProperty(process.versions, 'node', {{ value: '18.20.8' }}); \
                 require({:?}); console.log('old-node-ok');",
                preload_str
            ))
            .env_remove("NODE_OPTIONS")
            .output()
            .expect("spawn simulated old node")
    })
    .await
    .unwrap();
    assert!(old_node_out.status.success());
    assert!(String::from_utf8_lossy(&old_node_out.stdout).contains("old-node-ok"));
    assert!(
        String::from_utf8_lossy(&old_node_out.stderr)
            .contains("LPM HTTPS credential proxy preload is disabled")
    );

    // Preload script must only use `node:` builtins.
    assert!(!broker_preload_script().contains("require('http')"));
    assert!(!broker_preload_script().contains("require(\"http\")"));

    server.shutdown().await;
    assert_ws_upgrades_completed(&upgrade_handles, 1).await;
    upstream_task.abort();
    let _ = fs::remove_dir_all(&run_dir);
}

#[cfg(unix)]
#[tokio::test]
async fn https_broker_node_preload_verifies_ip_literal_ws_tls_certificate_against_ip_san() {
    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper::service::service_fn;
    use hyper::{Response, StatusCode};
    use hyper_util::rt::TokioIo;
    use std::net::IpAddr;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    let node_ver = std::process::Command::new("node").arg("-v").output();
    let Ok(node_out) = node_ver else {
        return;
    };
    if !node_out.status.success() {
        return;
    }
    let ver_str = String::from_utf8_lossy(&node_out.stdout);
    let ver_parts: Vec<u32> = ver_str
        .trim()
        .trim_start_matches('v')
        .split('.')
        .filter_map(|p| p.parse().ok())
        .collect();
    let supported_node = match ver_parts.as_slice() {
        [22, minor, ..] => *minor >= 21,
        [24, minor, ..] => *minor >= 5,
        [major, ..] => *major >= 25,
        _ => false,
    };
    if !supported_node {
        return;
    }

    // Build a root CA + leaf cert whose ONLY SAN is IP 192.0.2.10 (RFC 5737).
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "LPM IP Test Root CA");
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let mut leaf_params = rcgen::CertificateParams::default();
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "192.0.2.10");
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V4(
            std::net::Ipv4Addr::new(192, 0, 2, 10),
        )));
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf_cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    let upgrade_handles: UpgradeHandles = Arc::new(Mutex::new(Vec::new()));
    let upgrade_handles_bg = Arc::clone(&upgrade_handles);
    let upstream_task = tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_listener.accept().await {
            let acceptor = acceptor.clone();
            let upgrade_handles = Arc::clone(&upgrade_handles_bg);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            let upgrade_handles = Arc::clone(&upgrade_handles);
                            async move {
                                let ws_key = req
                                    .headers()
                                    .get("sec-websocket-key")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("");
                                let accept =
                                    tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                                        ws_key.as_bytes(),
                                    );
                                spawn_ws_upgrade_drain(req, &upgrade_handles);
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::SWITCHING_PROTOCOLS)
                                        .header("upgrade", "websocket")
                                        .header("connection", "Upgrade")
                                        .header("sec-websocket-accept", accept)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .with_upgrades()
                    .await;
            });
        }
    });

    // Blind CONNECT tunnel proxy forwarding any CONNECT target to our local IP-SAN TLS upstream.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = proxy_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let Ok(n) = client.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let Ok(mut upstream) = TcpStream::connect(upstream_addr).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let preload_path = tmp.path().join("lpm-proxy-preload.cjs");
    let ca_path = tmp.path().join("ip-ca.pem");
    fs::write(&preload_path, broker_preload_script()).unwrap();
    fs::write(&ca_path, ca_pem).unwrap();

    let node_options = merge_trusted_node_options(None, &preload_path);
    let proxy_url = format!("http://127.0.0.1:{}", proxy_addr.port());

    let js_script = r#"
const https = require("node:https");

function doWs(hostname) {
  return new Promise((resolve) => {
    const req = https.request({
      hostname,
      port: 443,
      path: "/ws",
      createConnection() {
        throw new Error("ws createConnection must be replaced");
      },
      headers: {
        Upgrade: "websocket",
        Connection: "Upgrade",
        "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version": "13",
      },
    });
    let errInfo = null;
    req.on("upgrade", (res, sock) => {
      sock.destroy();
      resolve({ ok: true, status: res.statusCode });
    });
    req.on("error", (err) => {
      errInfo = { ok: false, code: err.code || "", message: String(err.message || err) };
    });
    req.on("close", () => {
      if (errInfo) {
        resolve(Object.assign(errInfo, { closed: true }));
      }
    });
    req.end();
  });
}

(async () => {
  const matched = await doWs("192.0.2.10");
  const mismatched = await doWs("192.0.2.11");
  console.log(JSON.stringify({ matched, mismatched }));
  process.exit(0);
})();
"#;

    let ca_str = ca_path.to_string_lossy().into_owned();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .arg("-e")
            .arg(js_script)
            .env("HTTPS_PROXY", &proxy_url)
            .env("NO_PROXY", "127.0.0.1,localhost,[::1]:8080")
            .env("NODE_USE_ENV_PROXY", "1")
            .env("NODE_EXTRA_CA_CERTS", &ca_str)
            .env("NODE_OPTIONS", &node_options)
            .output()
            .expect("spawn node for IP-literal TLS check")
    })
    .await
    .unwrap();

    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "node IP-literal check failed: stdout={} stderr={stderr_str}",
        String::from_utf8_lossy(&output.stdout),
    );
    assert!(
        !stderr_str.contains("DEP0123"),
        "IP-literal TLS upgrade must not emit DEP0123: {stderr_str}"
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse JSON output");
    assert_eq!(
        parsed["matched"]["ok"], true,
        "matching IP SAN 192.0.2.10 must upgrade cleanly: {parsed}"
    );
    assert_eq!(parsed["matched"]["status"], 101);
    assert_eq!(
        parsed["mismatched"]["ok"], false,
        "wrong IP 192.0.2.11 must be rejected: {parsed}"
    );
    assert_eq!(
        parsed["mismatched"]["code"], "ERR_TLS_CERT_ALTNAME_INVALID",
        "wrong IP must fail certificate SAN check: {parsed}"
    );
    assert_eq!(
        parsed["mismatched"]["closed"], true,
        "failed TLS handshake must emit close after error: {parsed}"
    );

    assert_ws_upgrades_completed(&upgrade_handles, 1).await;
    proxy_task.abort();
    upstream_task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn https_broker_node_preload_cancels_and_times_out_stalled_ws_tls_handshake() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsAcceptor;

    let node_ver = std::process::Command::new("node").arg("-v").output();
    let Ok(node_out) = node_ver else {
        return;
    };
    if !node_out.status.success() {
        return;
    }
    let ver_str = String::from_utf8_lossy(&node_out.stdout);
    let ver_parts: Vec<u32> = ver_str
        .trim()
        .trim_start_matches('v')
        .split('.')
        .filter_map(|p| p.parse().ok())
        .collect();
    let supported_node = match ver_parts.as_slice() {
        [22, minor, ..] => *minor >= 21,
        [24, minor, ..] => *minor >= 5,
        [major, ..] => *major >= 25,
        _ => false,
    };
    if !supported_node {
        return;
    }

    // Build a root CA + leaf cert for `stalled-upgrade.example.test` so TLS
    // completes cleanly and then stalls waiting for the HTTP 101 upgrade.
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "LPM Stalled Test Root CA");
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["stalled-upgrade.example.test".to_owned()]).unwrap();
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf_cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    // Upstream 1: accepts TCP and stalls during TLS negotiation.
    let stalled_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_tls_addr = stalled_tls_listener.local_addr().unwrap();
    let stalled_tls_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stalled_tls_listener.accept().await {
            held.push(stream);
        }
    });

    // Upstream 2: completes TLS handshake and then stalls without replying HTTP 101.
    let stalled_upgrade_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_upgrade_addr = stalled_upgrade_listener.local_addr().unwrap();
    let stalled_upgrade_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stalled_upgrade_listener.accept().await {
            if let Ok(mut tls_stream) = acceptor.accept(stream).await {
                let mut buf = [0u8; 256];
                let _ = tls_stream.read(&mut buf).await;
                held.push(tls_stream);
            }
        }
    });

    // Routing CONNECT proxy:
    // - `stalled-connect.example.test` -> stalls before sending 200 Connection Established
    // - `stalled-upgrade.example.test` -> tunnels to Upstream 2 (TLS ok, HTTP 101 stalls)
    // - anything else -> tunnels to Upstream 1 (TLS handshake stalls)
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy_task = tokio::spawn(async move {
        while let Ok((mut client, _)) = proxy_listener.accept().await {
            tokio::spawn(async move {
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    let Ok(n) = client.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    req_buf.extend_from_slice(&chunk[..n]);
                    if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&req_buf);
                if head.contains("stalled-connect.example.test") {
                    // Hold CONNECT open until the client tears down the socket.
                    let _ = client.read(&mut chunk).await;
                    return;
                }
                let target_addr = if head.contains("stalled-upgrade.example.test") {
                    stalled_upgrade_addr
                } else {
                    stalled_tls_addr
                };
                let Ok(mut upstream) = TcpStream::connect(target_addr).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let preload_path = tmp.path().join("lpm-proxy-preload.cjs");
    let ca_path = tmp.path().join("stalled-ca.pem");
    fs::write(&preload_path, broker_preload_script()).unwrap();
    fs::write(&ca_path, ca_pem).unwrap();

    let node_options = merge_trusted_node_options(None, &preload_path);
    let proxy_url = format!("http://127.0.0.1:{}", proxy_addr.port());
    let ca_str = ca_path.to_string_lossy().into_owned();

    let js_script = r#"
const https = require("node:https");

function makeWsReq(hostname, extraOpts) {
  return https.request(Object.assign({
    hostname,
    port: 443,
    path: "/ws",
    createConnection() {
      throw new Error("ws createConnection must be replaced");
    },
    headers: {
      Upgrade: "websocket",
      Connection: "Upgrade",
      "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
      "Sec-WebSocket-Version": "13",
    },
  }, extraOpts || {}));
}

function testDestroy(hostname) {
  return new Promise((resolve) => {
    const start = Date.now();
    const req = makeWsReq(hostname);
    let errCode = null;
    let errMsg = null;
    let closed = false;
    const watchdog = setTimeout(() => {
      resolve({ watchdog: true, errCode, errMsg, closed, elapsed: Date.now() - start });
    }, 2000);
    req.on("error", (err) => {
      errCode = err.code || "";
      errMsg = String(err.message || err);
    });
    req.on("close", () => {
      closed = true;
      clearTimeout(watchdog);
      resolve({ watchdog: false, errCode, errMsg, closed, elapsed: Date.now() - start });
    });
    req.end();
    setTimeout(() => req.destroy(new Error("caller-cancelled")), 50);
  });
}

function testAbortSignal() {
  return new Promise((resolve) => {
    const ac = new AbortController();
    const req = makeWsReq("stalled-tls.example.test", { signal: ac.signal });
    let errCode = null;
    let closed = false;
    const watchdog = setTimeout(() => {
      resolve({ watchdog: true, errCode, closed });
    }, 2000);
    req.on("error", (err) => {
      errCode = err.code || "";
    });
    req.on("close", () => {
      closed = true;
      clearTimeout(watchdog);
      resolve({ watchdog: false, errCode, closed });
    });
    req.end();
    setTimeout(() => ac.abort(), 50);
  });
}

function testSetTimeout() {
  return new Promise((resolve) => {
    const req = makeWsReq("stalled-tls.example.test");
    let timedOut = false;
    let closed = false;
    const watchdog = setTimeout(() => {
      resolve({ watchdog: true, timedOut, closed });
    }, 2000);
    req.setTimeout(50, () => {
      timedOut = true;
      req.destroy();
    });
    req.on("error", () => {});
    req.on("close", () => {
      closed = true;
      clearTimeout(watchdog);
      resolve({ watchdog: false, timedOut, closed });
    });
    req.end();
  });
}

function testOversizedTimeoutClamped() {
  return new Promise((resolve) => {
    const req = makeWsReq("stalled-tls.example.test");
    let timedOut = false;
    let closed = false;
    req.setTimeout(2147483648, () => {
      timedOut = true;
      req.destroy();
    });
    req.on("error", () => {});
    req.on("close", () => {
      closed = true;
      resolve({ timedOut, closed });
    });
    req.end();
    setTimeout(() => {
      if (!closed) req.destroy();
    }, 100);
  });
}

function testOptsTimeoutPostTls() {
  return new Promise((resolve) => {
    const req = makeWsReq("stalled-upgrade.example.test", { timeout: 80 });
    let timedOut = false;
    let closed = false;
    const watchdog = setTimeout(() => {
      req.destroy();
      resolve({ watchdog: true, timedOut, closed });
    }, 2000);
    req.on("timeout", () => {
      timedOut = true;
      req.destroy();
    });
    req.on("error", () => {});
    req.on("close", () => {
      closed = true;
      clearTimeout(watchdog);
      resolve({ watchdog: false, timedOut, closed });
    });
    req.end();
  });
}

(async () => {
  const destroyConnectRes = await testDestroy("stalled-connect.example.test");
  const destroyTlsRes = await testDestroy("stalled-tls.example.test");
  const abortRes = await testAbortSignal();
  const setTimeoutRes = await testSetTimeout();
  const oversizedRes = await testOversizedTimeoutClamped();
  const postTlsTimeoutRes = await testOptsTimeoutPostTls();
  console.log(JSON.stringify({
    destroyConnectRes,
    destroyTlsRes,
    abortRes,
    setTimeoutRes,
    oversizedRes,
    postTlsTimeoutRes,
  }));
})();
"#;

    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .arg("-e")
            .arg(js_script)
            .env("HTTPS_PROXY", &proxy_url)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("NODE_USE_ENV_PROXY", "1")
            .env("NODE_EXTRA_CA_CERTS", &ca_str)
            .env("NODE_OPTIONS", &node_options)
            .output()
            .expect("spawn node for stalled TLS cancel/timeout check")
    })
    .await
    .unwrap();

    proxy_task.abort();
    stalled_tls_task.abort();
    stalled_upgrade_task.abort();

    let stderr_str = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "node stalled TLS cancel/timeout script failed: stdout={} stderr={stderr_str}",
        String::from_utf8_lossy(&output.stdout),
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse JSON output");
    assert_eq!(
        parsed["destroyConnectRes"]["watchdog"], false,
        "req.destroy() must interrupt stalled CONNECT promptly: {parsed}"
    );
    assert_eq!(parsed["destroyConnectRes"]["closed"], true);
    assert_eq!(parsed["destroyConnectRes"]["errMsg"], "caller-cancelled");

    assert_eq!(
        parsed["destroyTlsRes"]["watchdog"], false,
        "req.destroy() must interrupt stalled TLS handshake promptly: {parsed}"
    );
    assert_eq!(parsed["destroyTlsRes"]["closed"], true);
    assert_eq!(parsed["destroyTlsRes"]["errMsg"], "caller-cancelled");

    assert_eq!(
        parsed["abortRes"]["watchdog"], false,
        "AbortSignal must interrupt stalled TLS handshake promptly: {parsed}"
    );
    assert_eq!(parsed["abortRes"]["errCode"], "ABORT_ERR");
    assert_eq!(parsed["abortRes"]["closed"], true);

    assert_eq!(
        parsed["setTimeoutRes"]["watchdog"], false,
        "req.setTimeout() must interrupt stalled TLS handshake promptly: {parsed}"
    );
    assert_eq!(parsed["setTimeoutRes"]["timedOut"], true);
    assert_eq!(parsed["setTimeoutRes"]["closed"], true);

    assert_eq!(
        parsed["oversizedRes"]["timedOut"], false,
        "oversized timeout 2147483648 must clamp instead of firing in 1ms: {parsed}"
    );
    assert_eq!(parsed["oversizedRes"]["closed"], true);

    assert_eq!(
        parsed["postTlsTimeoutRes"]["watchdog"], false,
        "opts.timeout must continue working after TLS handoff while waiting for 101: {parsed}"
    );
    assert_eq!(parsed["postTlsTimeoutRes"]["timedOut"], true);
    assert_eq!(parsed["postTlsTimeoutRes"]["closed"], true);
}

#[cfg(unix)]
fn decode_single_pem(pem: &str) -> Vec<u8> {
    use base64::Engine as _;
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .expect("decode PEM")
}
