//! End-to-end workflow tests for Level-3 HTTPS API key brokering:
//! - `0700` per-run directory creation, cached base CA bundle + ~1 KiB session CA
//!   append, Node preload script, trusted proxy/CA env injection, and cleanup on exit
//! - Live end-to-end substitution & response scrubbing through real
//!   `lpm-broker-core` + real `lpm-http-broker` + real `node` process running
//!   `lpm-proxy-preload.cjs` against a local TLS upstream
//! - HTTPS non-resumable policy across Agent restart
//! - Nested `lpm` `LPM_SESSION_PROXY` bypass for LPM's own registry traffic
//! - SDK base-URL host-mismatch warnings without leaking credentials

#[cfg(unix)]
use std::collections::BTreeMap;
use std::collections::{BTreeSet, HashMap};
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
    BROKER_PRELOAD_SCRIPT, BrokerPolicy, BrokerRuntimeGuard, create_per_run_broker_dir,
    merge_trusted_node_options, write_session_https_files,
};
use lpm_runner::broker_session::{build_effective_no_proxy, collect_base_url_warnings};
#[cfg(unix)]
use zeroize::Zeroizing;

#[cfg(unix)]
static ENV_LOCK: Mutex<()> = Mutex::new(());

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
        ("NODE_OPTIONS", Some("--require=/tmp/untrusted-parent.cjs")),
    ]);

    let brokered = sample_http_mirror();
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
    assert!(no_proxy.contains(".lpm.local"));

    let node_options = env_map.get("NODE_OPTIONS").unwrap();
    assert!(node_options.contains("--disable-warning=UNDICI-EHPA"));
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
        Some("lpm dev"),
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
fn base_url_mismatch_warning_flags_unbound_sdk_host_without_leaking_credentials() {
    let child_vars = HashMap::from([
        (
            "OPENAI_BASE_URL".to_owned(),
            "https://alice:topsecretpw@custom.gateway.example/v1/chat?token=leak".to_owned(),
        ),
        (
            "STRIPE_API_BASE".to_owned(),
            "https://api.stripe.com/v1".to_owned(),
        ),
    ]);
    let bound_hosts = vec!["api.openai.com".to_owned(), "api.stripe.com".to_owned()];
    let bound_keys = BTreeSet::from(["OPENAI_API_KEY".to_owned(), "STRIPE_SECRET_KEY".to_owned()]);

    let warnings = collect_base_url_warnings(&child_vars, &bound_hosts, &bound_keys);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("OPENAI_BASE_URL"));
    assert!(warnings[0].contains("custom.gateway.example"));
    assert!(!warnings[0].contains("alice"));
    assert!(!warnings[0].contains("topsecretpw"));
    assert!(!warnings[0].contains("leak"));
}

#[test]
fn no_proxy_wildcard_and_suffix_stripping_covers_all_bound_host_shapes() {
    let bound = vec![
        "api.openai.com".to_owned(),
        "sub.internal.example".to_owned(),
    ];
    let out = build_effective_no_proxy(
        Some("*,*.openai.com,.internal.example,api.openai.com:443,keep.example.org"),
        &bound,
    );
    assert!(!out.contains("openai.com"));
    assert!(!out.contains("internal.example"));
    assert!(!out.split(',').any(|p| p == "*"));
    assert!(out.contains("keep.example.org"));
    assert!(out.contains("127.0.0.1"));
    assert!(out.contains(".lpm.local"));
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
/// real local TLS upstream + real `node` process running `lpm-proxy-preload.cjs`.
#[cfg(unix)]
#[tokio::test]
async fn https_broker_end_to_end_node_preload_substitutes_real_secret_and_scrubs_response() {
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

    let observed_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_auth_bg = Arc::clone(&observed_auth);
    let upstream_task = tokio::spawn(async move {
        while let Ok((stream, _)) = upstream_listener.accept().await {
            let acceptor = acceptor.clone();
            let observed = Arc::clone(&observed_auth_bg);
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
                            async move {
                                let auth = req
                                    .headers()
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                observed.lock().unwrap().push(auth.clone());
                                if auth == format!("Bearer {real_secret}") {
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

    // 5. Run a REAL Node.js script with `new https.Agent()` sending the stand-in key!
    let js_script = r#"
const https = require("node:https");
const agent = new https.Agent({ keepAlive: false });
const req = https.request(
  "https://api.stripe.test/v1/charges",
  {
    agent,
    headers: { Authorization: "Bearer " + process.env.STRIPE_SECRET_KEY },
  },
  (res) => {
    let body = "";
    res.setEncoding("utf8");
    res.on("data", (chunk) => (body += chunk));
    res.on("end", () => {
      console.log(JSON.stringify({ status: res.statusCode, body }));
    });
  }
);
req.on("error", (err) => {
  console.error(err);
  process.exit(2);
});
req.end();
"#;
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new("node")
            .arg("-e")
            .arg(js_script)
            .env("HTTPS_PROXY", &proxy_url)
            .env("https_proxy", &proxy_url)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("NODE_USE_ENV_PROXY", "1")
            .env("NODE_EXTRA_CA_CERTS", &extra_ca)
            .env("NODE_OPTIONS", &node_options)
            .env("STRIPE_SECRET_KEY", &standin)
            .output()
            .expect("spawn node")
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "node script failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse node JSON output");
    assert_eq!(parsed["status"], 200);
    let body = parsed["body"].as_str().unwrap();
    assert!(
        !body.contains(real_secret),
        "real secret MUST be scrubbed from response body: {body}"
    );

    {
        let seen = observed_auth.lock().unwrap();
        assert_eq!(
            seen.as_slice(),
            &[format!("Bearer {real_secret}")],
            "upstream must receive real substituted secret"
        );
    }

    // Preload script must only use `node:` builtins.
    assert!(!BROKER_PRELOAD_SCRIPT.contains("require('http')"));
    assert!(!BROKER_PRELOAD_SCRIPT.contains("require(\"http\")"));

    server.shutdown().await;
    upstream_task.abort();
    let _ = fs::remove_dir_all(&run_dir);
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
