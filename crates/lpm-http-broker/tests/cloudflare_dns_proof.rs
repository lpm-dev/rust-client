//! Deterministic read-only Cloudflare DNS workflow proof through `lpm-http-broker`.
//!
//! Proves end-to-end that a `GET`-only path allow-list on
//! `/client/v4/zones/<zone_id>/dns_records` for `api.cloudflare.com`:
//! - injects the real Bearer token only for allowed `GET` requests (including
//!   via real `curl` and supported Node `fetch` subprocesses),
//! - keeps the real token completely out of child environments and responses,
//! - refuses `POST`, `PATCH`, `DELETE`, wrong-zone paths, and `_method` /
//!   `X-HTTP-Method-Override` smuggling, and
//! - leaves non-brokerable clients with only the random stand-in.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use lpm_env_companion::brokered::{
    HttpBinding, HttpPathPolicy, HttpPathRule, HttpPlaceholderKind, HttpPlacement,
    HttpUpstreamTrust, PlaceholderCharset,
};
use lpm_http_broker::ca::parse_pem_certificates;
use lpm_http_broker::{HttpBindingGrant, HttpBrokerConfig, HttpBrokerServer, HttpSessionSpec};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

const ALLOWED_ZONE_ID: &str = "zone_demo_01";
const OTHER_ZONE_ID: &str = "zone_other_99";
const REAL_CF_TOKEN: &str = "cf_real_dns_ro_token_CANARY_9876543210";

struct FakeUpstreamCa {
    ca_pem: String,
    issuer: Issuer<'static, KeyPair>,
}

impl FakeUpstreamCa {
    fn new() -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Cloudflare Proof Test CA");
        params.distinguished_name = dn;
        let cert = params.self_signed(&key).unwrap();
        let ca_pem = cert.pem();
        let issuer = Issuer::new(params, key);
        Self { ca_pem, issuer }
    }

    fn server_config(&self, hosts: &[&str]) -> Arc<ServerConfig> {
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::NoCa;
        params.subject_alt_names = hosts
            .iter()
            .map(|h| SanType::DnsName((*h).to_owned().try_into().unwrap()))
            .collect();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = params.signed_by(&leaf_key, &self.issuer).unwrap();

        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    }
}

fn client_tls_for_pem(ca_pem: &str) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let ders = parse_pem_certificates(ca_pem).unwrap();
    roots.add_parsable_certificates(ders);
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

async fn spawn_fake_cloudflare_upstream(
    server_cfg: Arc<ServerConfig>,
    hits: Arc<AtomicUsize>,
    expected_token: String,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&hits);
            let expected_token = expected_token.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let expected_token = expected_token.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let method = req.method().clone();
                        let path = req.uri().path().to_owned();
                        let auth = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let authorized = auth == format!("Bearer {expected_token}");
                        let resp = if !authorized {
                            Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(
                                    r#"{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}"#,
                                )))
                                .unwrap()
                        } else if method == Method::GET
                            && path == format!("/client/v4/zones/{ALLOWED_ZONE_ID}/dns_records")
                        {
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(
                                    r#"{"success":true,"result":[{"id":"rec_1","type":"A","name":"app.example.com","content":"198.51.100.10"}]}"#,
                                )))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(
                                    r#"{"success":false,"errors":[{"code":7003,"message":"Route not found"}]}"#,
                                )))
                                .unwrap()
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    addr
}

async fn send_proxied_h1(
    proxy_addr: SocketAddr,
    proxy_token: &str,
    ca_pem: &str,
    method: Method,
    path_and_query: &str,
    bearer_token: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let auth = STANDARD.encode(format!("lpm:{proxy_token}"));
    let connect = format!(
        "CONNECT api.cloudflare.com:443 HTTP/1.1\r\nHost: api.cloudflare.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    tcp.write_all(connect.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
    }
    assert!(
        String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200 "),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&buf)
    );

    let connector = TlsConnector::from(client_tls_for_pem(ca_pem));
    let tls = connector
        .connect(ServerName::try_from("api.cloudflare.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_builder = Request::builder()
        .method(method)
        .uri(path_and_query)
        .header(HOST, "api.cloudflare.com")
        .header(AUTHORIZATION, format!("Bearer {bearer_token}"));
    for (k, v) in extra_headers {
        req_builder = req_builder.header(*k, *v);
    }
    let req = req_builder.body(Full::new(Bytes::new())).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

fn node_supports_env_proxy() -> bool {
    let Ok(output) = Command::new("node").arg("--version").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let trimmed = raw.trim().trim_start_matches('v');
    let mut parts = trimmed.split('.');
    let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    major >= 25 || (major == 24 && minor >= 5) || (major == 22 && minor >= 21)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cloudflare_dns_readonly_proof_enforces_get_zone_allowlist_and_hides_token() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let up_addr = spawn_fake_cloudflare_upstream(
        fake_ca.server_config(&["api.cloudflare.com"]),
        Arc::clone(&hits),
        REAL_CF_TOKEN.to_owned(),
    )
    .await;

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.cloudflare.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();
    let proxy_addr = server.listen_addr();

    let session = server
        .add_session(HttpSessionSpec {
            session_id: "cf-dns-ro-proof".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "CLOUDFLARE_API_TOKEN".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.cloudflare.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::AllowList {
                        allowed: vec![HttpPathRule {
                            methods: vec!["GET".to_owned()],
                            path_prefix: format!("/client/v4/zones/{ALLOWED_ZONE_ID}/dns_records"),
                            exact: false,
                        }],
                    },
                    preset_id: Some("cloudflare".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 40,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(REAL_CF_TOKEN.as_bytes().to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(300),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let standin = session
        .standins
        .get("CLOUDFLARE_API_TOKEN")
        .expect("standin generated")
        .as_str();
    assert_ne!(standin, REAL_CF_TOKEN);
    assert!(!standin.contains("CANARY"));

    // 1. Allowed GET to configured zone DNS records succeeds via broker token injection.
    let allowed_path = format!("/client/v4/zones/{ALLOWED_ZONE_ID}/dns_records");
    let (status, body) = send_proxied_h1(
        proxy_addr,
        session.proxy_token.as_str(),
        &session.root_cert_pem,
        Method::GET,
        &allowed_path,
        standin,
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "GET dns_records failed: {body}");
    assert!(body.contains("app.example.com"));
    assert!(!body.contains(REAL_CF_TOKEN));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Negative matrix: POST / PATCH / DELETE on same zone, GET on different zone,
    //    and `_method` / `X-HTTP-Method-Override` smuggling are all refused BEFORE hitting upstream.
    let hits_before_negatives = hits.load(Ordering::SeqCst);

    for (method, path, extra, expect_strict_403) in [
        (Method::POST, allowed_path.as_str(), &[][..], true),
        (
            Method::PATCH,
            "/client/v4/zones/zone_demo_01/dns_records/rec_1",
            &[][..],
            true,
        ),
        (
            Method::DELETE,
            "/client/v4/zones/zone_demo_01/dns_records/rec_1",
            &[][..],
            true,
        ),
        (
            Method::GET,
            "/client/v4/zones/zone_other_99/dns_records",
            &[][..],
            true,
        ),
        (Method::HEAD, allowed_path.as_str(), &[][..], true),
        (
            Method::GET,
            "/client/v4/zones/zone_demo_01/dns_records/../../../user/tokens",
            &[][..],
            false,
        ),
        (
            Method::GET,
            "/client/v4/zones/zone_demo_01/dns_records/%2e%2e/%2e%2e/user/tokens",
            &[][..],
            false,
        ),
        (
            Method::GET,
            "/client/v4/zones/zone_demo_01/dns_records_x",
            &[][..],
            true,
        ),
    ] {
        let (code, err_body) = send_proxied_h1(
            proxy_addr,
            session.proxy_token.as_str(),
            &session.root_cert_pem,
            method.clone(),
            path,
            standin,
            extra,
        )
        .await;
        if expect_strict_403 {
            assert_eq!(
                code,
                StatusCode::FORBIDDEN,
                "expected 403 for {method} {path}, got {code}: {err_body}"
            );
        } else {
            assert!(
                code == StatusCode::FORBIDDEN || code == StatusCode::BAD_REQUEST,
                "expected 400 or 403 for {method} {path}, got {code}: {err_body}"
            );
        }
        assert!(!err_body.contains(REAL_CF_TOKEN));
    }

    for (path, extra) in [
        (
            format!("/client/v4/zones/{ALLOWED_ZONE_ID}/dns_records?_method=DELETE"),
            vec![],
        ),
        (
            allowed_path.clone(),
            vec![("X-HTTP-Method-Override", "DELETE")],
        ),
    ] {
        let (code, err_body) = send_proxied_h1(
            proxy_addr,
            session.proxy_token.as_str(),
            &session.root_cert_pem,
            Method::GET,
            &path,
            standin,
            &extra,
        )
        .await;
        assert_eq!(
            code,
            StatusCode::BAD_REQUEST,
            "expected 400 method override refusal for {path}, got {code}: {err_body}"
        );
        assert!(err_body.contains("credential_method_override_refused"));
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_negatives,
        "none of the refused mutations/wrong-zone/override/path-traversal requests may reach upstream"
    );

    // 3. Non-brokerable client connecting directly to upstream with child env receives ONLY the
    //    random stand-in (rejected 401 by upstream), never the real token.
    {
        let tcp = TcpStream::connect(up_addr).await.unwrap();
        let connector = TlsConnector::from(client_tls_for_pem(&fake_ca.ca_pem));
        let tls = connector
            .connect(ServerName::try_from("api.cloudflare.com").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri(&allowed_path)
            .header(HOST, "api.cloudflare.com")
            .header(AUTHORIZATION, format!("Bearer {standin}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "non-brokerable direct client must fail auth because child only holds random stand-in"
        );
    }

    // 4. Real `curl` subprocess against the broker proxy with public CLOUDFLARE_ZONE_ID.
    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let proof_dir = TempDirGuard(std::env::temp_dir().join(format!(
        "lpm-cf-proof-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    )));
    std::fs::create_dir_all(&proof_dir.0).expect("create temp proof dir");
    let ca_path = proof_dir.0.join("ca.pem");
    let sink_path = proof_dir.0.join("curl-body.out");
    std::fs::write(&ca_path, &session.root_cert_pem).unwrap();
    let proxy_url = format!("http://lpm:{}@{proxy_addr}", session.proxy_token.as_str());
    let wrong_proxy_url = format!("http://lpm:wrong-token@{proxy_addr}");

    let scrub_proxy_env = |cmd: &mut Command| {
        for var in [
            "http_proxy",
            "HTTP_PROXY",
            "https_proxy",
            "HTTPS_PROXY",
            "all_proxy",
            "ALL_PROXY",
            "no_proxy",
            "NO_PROXY",
        ] {
            cmd.env_remove(var);
        }
    };

    let mut curl_cmd = Command::new("curl");
    scrub_proxy_env(&mut curl_cmd);
    curl_cmd
        .args([
            "-q",
            "-sS",
            "--max-time",
            "10",
            "--fail-with-body",
            "-H",
            &format!("Authorization: Bearer {standin}"),
            &format!("https://api.cloudflare.com/client/v4/zones/{ALLOWED_ZONE_ID}/dns_records"),
        ])
        .env("HTTPS_PROXY", &proxy_url)
        .env("CURL_CA_BUNDLE", &ca_path)
        .env("CLOUDFLARE_ZONE_ID", ALLOWED_ZONE_ID)
        .env("CLOUDFLARE_API_TOKEN", standin);
    let hits_before_curl = hits.load(Ordering::SeqCst);
    if let Ok(curl_out) = curl_cmd.output() {
        assert!(
            curl_out.status.success(),
            "curl via broker failed: stdout={} stderr={}",
            String::from_utf8_lossy(&curl_out.stdout),
            String::from_utf8_lossy(&curl_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&curl_out.stdout);
        assert!(stdout.contains("app.example.com"));
        assert!(!stdout.contains(REAL_CF_TOKEN));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            hits_before_curl + 1,
            "curl must have incremented the fake local upstream hit count by exactly 1"
        );
    }

    // 5. Real Node `fetch` subprocess when supported Node (>= 22.21 / >= 24.5 / >= 25) is installed.
    if node_supports_env_proxy() {
        let hits_before_node = hits.load(Ordering::SeqCst);
        let mut node_cmd = Command::new("node");
        scrub_proxy_env(&mut node_cmd);
        let node_out = node_cmd
            .args([
                "-e",
                r#"
                const url = `https://api.cloudflare.com/client/v4/zones/${process.env.CLOUDFLARE_ZONE_ID}/dns_records`;
                fetch(url, { headers: { Authorization: `Bearer ${process.env.CLOUDFLARE_API_TOKEN}` }, signal: AbortSignal.timeout(10000) })
                  .then(async (r) => {
                    const text = await r.text();
                    if (!r.ok) { console.error(r.status, text); process.exit(1); }
                    console.log(text);
                  })
                  .catch((e) => { console.error(e); process.exit(1); });
                "#,
            ])
            .env("NODE_USE_ENV_PROXY", "1")
            .env("HTTPS_PROXY", &proxy_url)
            .env("NODE_EXTRA_CA_CERTS", &ca_path)
            .env("CLOUDFLARE_ZONE_ID", ALLOWED_ZONE_ID)
            .env("CLOUDFLARE_API_TOKEN", standin)
            .output()
            .expect("spawn node");
        assert!(
            node_out.status.success(),
            "node fetch via broker failed: stdout={} stderr={}",
            String::from_utf8_lossy(&node_out.stdout),
            String::from_utf8_lossy(&node_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&node_out.stdout);
        assert!(stdout.contains("app.example.com"));
        assert!(!stdout.contains(REAL_CF_TOKEN));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            hits_before_node + 1,
            "node fetch must have hit the fake local upstream exactly once via broker"
        );
    }

    // 6. Wrong zone and wrong proxy token via `curl` must fail before hitting upstream.
    let hits_before_curl_neg = hits.load(Ordering::SeqCst);
    let mut curl_wrong = Command::new("curl");
    scrub_proxy_env(&mut curl_wrong);
    curl_wrong
        .args([
            "-q",
            "-sS",
            "--max-time",
            "10",
            "-o",
            sink_path.to_str().unwrap(),
            "-w",
            "%{http_code}",
            "-H",
            &format!("Authorization: Bearer {standin}"),
            &format!("https://api.cloudflare.com/client/v4/zones/{OTHER_ZONE_ID}/dns_records"),
        ])
        .env("HTTPS_PROXY", &proxy_url)
        .env("CURL_CA_BUNDLE", &ca_path);
    if let Ok(out) = curl_wrong.output() {
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "403");
    }

    let mut curl_bad_proxy = Command::new("curl");
    scrub_proxy_env(&mut curl_bad_proxy);
    curl_bad_proxy
        .args([
            "-q",
            "-sS",
            "--max-time",
            "10",
            "-o",
            sink_path.to_str().unwrap(),
            "-H",
            &format!("Authorization: Bearer {standin}"),
            &format!("https://api.cloudflare.com/client/v4/zones/{ALLOWED_ZONE_ID}/dns_records"),
        ])
        .env("HTTPS_PROXY", &wrong_proxy_url)
        .env("CURL_CA_BUNDLE", &ca_path);
    if let Ok(out) = curl_bad_proxy.output() {
        assert!(!out.status.success(), "wrong proxy token must be rejected");
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_curl_neg,
        "wrong zone and wrong proxy token must never reach upstream"
    );

    server.shutdown().await;
}
