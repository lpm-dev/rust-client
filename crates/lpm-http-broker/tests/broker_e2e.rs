//! End-to-end tests for `lpm-http-broker` against deterministic in-process
//! fake-TLS upstreams (HTTP/1.1, HTTP/2, SSE, gRPC trailers, WebSockets,
//! compressed gzip/deflate/br/zstd, mTLS upstream, and chained corporate proxy).

use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::{SinkExt, StreamExt};
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, ETAG, HOST, LOCATION,
    SET_COOKIE, TE,
};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body::Frame;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use lpm_env_companion::brokered::{
    HttpBinding, HttpPathPolicy, HttpPathRule, HttpPlaceholderKind, HttpPlacement,
    HttpUpstreamTrust, PlaceholderCharset,
};
use lpm_http_broker::ca::parse_pem_certificates;
use lpm_http_broker::decode::DecoderBudget;
use lpm_http_broker::{
    ChainedUpstreamProxy, HttpBindingGrant, HttpBrokerConfig, HttpBrokerServer, HttpSessionSpec,
    SessionOutcome,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tungstenite::Message;
use zeroize::Zeroizing;

/// Test CA + leaf generator for fake upstream TLS servers.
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
        dn.push(DnType::CommonName, "Fake Upstream Test Root CA");
        params.distinguished_name = dn;
        let cert = params.self_signed(&key).unwrap();
        let ca_pem = cert.pem();
        let issuer = Issuer::new(params, key);
        Self { ca_pem, issuer }
    }

    fn server_config(
        &self,
        hosts: &[&str],
        alpn: &[&[u8]],
        require_mtls: bool,
    ) -> Arc<ServerConfig> {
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
        let builder = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap();
        let mut cfg = if require_mtls {
            let mut roots = RootCertStore::empty();
            let ca_ders = parse_pem_certificates(&self.ca_pem).unwrap();
            roots.add_parsable_certificates(ca_ders);
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(aws_lc_rs::default_provider()),
            )
            .build()
            .unwrap();
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    vec![CertificateDer::from(leaf_cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
                )
                .unwrap()
        } else {
            builder
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(leaf_cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
                )
                .unwrap()
        };
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(cfg)
    }
}

fn client_tls_for_pem(ca_pem: &str, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    let ders = parse_pem_certificates(ca_pem).unwrap();
    roots.add_parsable_certificates(ders);
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

async fn open_connect_tunnel(
    proxy_addr: SocketAddr,
    token: &str,
    target: &str,
) -> (TcpStream, u16, String) {
    let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
    let auth = STANDARD.encode(format!("lpm:{token}"));
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = tcp.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF on CONNECT response");
        resp.extend_from_slice(&tmp[..n]);
        if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&resp[..pos]).to_string();
            let code: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
            return (tcp, code, head);
        }
    }
}

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

fn make_box_body(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

struct ReceiverStream(mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>);

impl futures_util::Stream for ReceiverStream {
    type Item = Result<Frame<Bytes>, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// Spawns a flexible fake TLS upstream supporting HTTP/1.1 & HTTP/2, SSE,
/// gRPC trailers, compression (gzip, br lgwin 22/24, zstd, chained), and echoes.
async fn spawn_fake_http_upstream(
    server_cfg: Arc<ServerConfig>,
    upstream_hits: Arc<AtomicUsize>,
    real_secret_echo: String,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&upstream_hits);
            let secret = real_secret_echo.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    let secret = secret.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let path = req.uri().path().to_owned();
                        let auth = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let ae = req
                            .headers()
                            .get(ACCEPT_ENCODING)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let te = req
                            .headers()
                            .get(TE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();

                        let method_str = req.method().as_str().to_owned();
                        let range_hdr = req
                            .headers()
                            .get("range")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("none")
                            .to_owned();
                        let if_range_hdr = req
                            .headers()
                            .get("if-range")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("none")
                            .to_owned();

                        let resp = match path.as_str() {
                            "/v1/echo" => {
                                let body = format!(
                                    "{{\"auth\":\"{auth}\",\"ae\":\"{ae}\",\"te\":\"{te}\",\"leaked\":\"{secret}\"}}"
                                );
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/json")
                                    .header(ETAG, "\"strong-tag\"")
                                    .header(SET_COOKIE, format!("sid={secret}; HttpOnly"))
                                    .header(LOCATION, format!("https://api.openai.com/?k={secret}"))
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/v1/gzip" => {
                                let raw = format!("gzipped payload leaking {secret} end");
                                let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
                                gz.write_all(raw.as_bytes()).unwrap();
                                let compressed = gz.finish().unwrap();
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_ENCODING, "gzip")
                                    .header(ETAG, "\"gz-tag\"")
                                    .body(make_box_body(compressed))
                                    .unwrap()
                            }
                            "/v1/br22" => {
                                let raw = format!("brotli22 payload leaking {secret} end");
                                let mut br = Vec::new();
                                {
                                    let mut enc =
                                        brotli::CompressorWriter::new(&mut br, 4096, 4, 22);
                                    enc.write_all(raw.as_bytes()).unwrap();
                                }
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_ENCODING, "br")
                                    .body(make_box_body(br))
                                    .unwrap()
                            }
                            "/v1/br24" => {
                                let raw = b"brotli24 must be rejected with 502";
                                let mut br = Vec::new();
                                {
                                    let mut enc =
                                        brotli::CompressorWriter::new(&mut br, 4096, 4, 24);
                                    enc.write_all(raw).unwrap();
                                }
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_ENCODING, "br")
                                    .body(make_box_body(br))
                                    .unwrap()
                            }
                            "/v1/zstd" => {
                                let raw = format!("zstd payload leaking {secret} end");
                                let z = zstd::stream::encode_all(raw.as_bytes(), 3).unwrap();
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_ENCODING, "zstd")
                                    .body(make_box_body(z))
                                    .unwrap()
                            }
                            "/v1/chained-enc" => Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_ENCODING, "gzip, br")
                                .body(make_box_body("nope"))
                                .unwrap(),
                            "/v1/head-check" => Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_ENCODING, "gzip")
                                .header("x-leaked", secret)
                                .body(make_box_body(Bytes::new()))
                                .unwrap(),
                            "/v1/sse" => {
                                let (tx, rx) = mpsc::channel(8);
                                let sec = secret.clone();
                                tokio::spawn(async move {
                                    let _ = tx
                                        .send(Ok(Frame::data(Bytes::from_static(
                                            b"data: first-event\n\n",
                                        ))))
                                        .await;
                                    // Split the secret across two delayed SSE chunks.
                                    let mid = sec.len() / 2;
                                    let c1 = format!("data: {}", &sec[..mid]);
                                    let c2 = format!("{}\n\n", &sec[mid..]);
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                    let _ = tx.send(Ok(Frame::data(Bytes::from(c1)))).await;
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                    let _ = tx.send(Ok(Frame::data(Bytes::from(c2)))).await;
                                    // Keep SSE open for revoke test if requested.
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                });
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/event-stream")
                                    .body(BodyExt::boxed(StreamBody::new(ReceiverStream(rx))))
                                    .unwrap()
                            }
                            "/v1/grpc" => {
                                let (tx, rx) = mpsc::channel(4);
                                let sec = secret.clone();
                                let te_hdr = te;
                                let grpc_ae = req
                                    .headers()
                                    .get("grpc-accept-encoding")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                tokio::spawn(async move {
                                    let _ = tx
                                        .send(Ok(Frame::data(Bytes::from(format!(
                                            "grpc-body te={te_hdr} gae={grpc_ae}"
                                        )))))
                                        .await;
                                    let mut tr = HeaderMap::new();
                                    tr.insert("grpc-status", "0".parse().unwrap());
                                    tr.insert(
                                        "grpc-message",
                                        format!("err {sec}").parse().unwrap(),
                                    );
                                    let _ = tx.send(Ok(Frame::trailers(tr))).await;
                                });
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/grpc")
                                    .body(BodyExt::boxed(StreamBody::new(ReceiverStream(rx))))
                                    .unwrap()
                            }
                            "/v1/slow" => {
                                tokio::time::sleep(Duration::from_millis(350)).await;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(make_box_body("slow-ok"))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/Messages.json" => {
                                let body = r#"{"sid":"SM1","auth_token":"real_twilio_auth_token_secret","friendly_name":"prod"}"#;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/Ndjson.json" => {
                                let body = "{\"auth_token\":\"s1\"}\n{\"auth_token\":\"s2\"}\n";
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/json")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/Jsonp.js" => {
                                let body = r#"cb({"auth_token":"leaked_jsonp_secret"})"#;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/javascript")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/Stream.ndjson" => {
                                let body = "{\"id\":1,\"auth_token\":\"ndjson_tok_1\"}\n{\"id\":2,\"auth_token\":\"ndjson_tok_2\"}\n";
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/x-ndjson")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/Events.sse" => {
                                let body = ": heartbeat\n\ndata: {\"event\":\"ready\",\"auth_token\":\"sse_tok_1\"}\n\ndata: [DONE]\n\n";
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/event-stream")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/Recording.mp3" => {
                                let mut raw = vec![0xffu8, 0xfb, 0x90, 0x00, 0x11, 0x22];
                                raw.extend_from_slice(secret.as_bytes());
                                raw.extend_from_slice(&[0x33, 0x44]);
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "audio/mpeg")
                                    .body(make_box_body(raw))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/OctetJson.bin" => {
                                let body = r#"{"sid":"SM1","auth_token":"octet_leaked_token"}"#;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/octet-stream")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/FakeAudioJson.mp3" => {
                                let body = r#"{"sid":"SM1","auth_token":"fake_audio_token"}"#;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "audio/mpeg")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/PrettySse.sse" => {
                                let body = "{\n  \"auth_token\": \"pretty_sse_leaked\"\n}\n";
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/event-stream")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/CrBomSse.sse" => {
                                let mut raw = Vec::new();
                                raw.extend_from_slice(b"\xEF\xBB\xBF");
                                raw.extend_from_slice(
                                    b"event: ready\rdata: {\"auth_token\":\"cr_bom_secret\"}\r\r",
                                );
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "text/event-stream")
                                    .body(make_box_body(raw))
                                    .unwrap()
                            }
                            "/2010-04-01/Accounts/AC1/BadStream.ndjson" => {
                                let body = "{\"ok\":1}\nnot-json-at-all\n";
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/x-ndjson")
                                    .body(make_box_body(body))
                                    .unwrap()
                            }
                            "/v1/ws-reject" => {
                                let raw = format!(
                                    r#"{{"auth_token":"leaked_ws_auth_token","raw":"{secret}"}}"#
                                );
                                let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
                                gz.write_all(raw.as_bytes()).unwrap();
                                let compressed = gz.finish().unwrap();
                                Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .header(CONTENT_TYPE, "application/json")
                                    .header(CONTENT_ENCODING, "gzip")
                                    .body(make_box_body(compressed))
                                    .unwrap()
                            }
                            "/v1/check-method-and-range" => Response::builder()
                                .status(StatusCode::OK)
                                .body(make_box_body(format!(
                                    "method={method_str} range={range_hdr} if_range={if_range_hdr}"
                                )))
                                .unwrap(),
                            "/v1/upload" => {
                                let _ = req.into_body().collect().await;
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(make_box_body("uploaded"))
                                    .unwrap()
                            }
                            _ => Response::builder()
                                .status(StatusCode::OK)
                                .body(make_box_body(format!("path={path} auth={auth}")))
                                .unwrap(),
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    }
                });
                if is_h2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    addr
}

#[tokio::test]
async fn listener_refuses_origin_form_missing_token_wrong_token_and_local_targets() {
    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        ..Default::default()
    })
    .await
    .unwrap();
    let addr = server.listen_addr();

    // 1. Origin-form request -> 405
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 405 "));
    }

    // 2. Missing Proxy-Authorization -> 407
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 407 "));
    }

    // 3. Unknown token -> 407
    let (_, code, _) = open_connect_tunnel(addr, "0000", "api.openai.com:443").await;
    assert_eq!(code, 407);

    // Register a valid session, then test local CONNECT targets -> 403.
    let fake_ca = FakeUpstreamCa::new();
    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "s1".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_openai_9A8B7C6D5E4F3G2H".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    for target in [
        "127.0.0.1:443",
        "localhost:443",
        "[::1]:443",
        "169.254.169.254:443",
        "0.0.0.0:443",
        "foo.localhost:443",
        "2130706433:443",
    ] {
        let (_, code, _) = open_connect_tunnel(addr, sess.proxy_token.as_str(), target).await;
        assert_eq!(code, 403, "expected 403 for CONNECT {target}");
    }

    server.shutdown().await;
}

#[tokio::test]
async fn h1_h2_compression_scrubbing_grpc_trailers_redaction_and_smuggling_e2e() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let real_openai = "real_openai_9Q8W7E6R5T4Y3U2I";
    let real_twilio = "real_twilio_1A2S3D4F5G6H7J8K";

    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(
            &["api.openai.com", "api.twilio.com"],
            &[b"h2", b"http/1.1"],
            false,
        ),
        Arc::clone(&hits),
        real_openai.to_owned(),
    )
    .await;

    let dial_override = Arc::new(move |host: &str, _port: u16| match host {
        "api.openai.com" | "api.twilio.com" => Some(up_addr),
        _ => None,
    });

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(dial_override),
        ..Default::default()
    })
    .await
    .unwrap();

    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "e2e-main".to_owned(),
            bindings: vec![
                HttpBindingGrant {
                    env_key: "OPENAI_API_KEY".to_owned(),
                    binding: HttpBinding {
                        hosts: vec!["api.openai.com".to_owned()],
                        placements: vec![HttpPlacement::AuthorizationBearer {}],
                        path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                        preset_id: Some("openai".to_owned()),
                        placeholder: HttpPlaceholderKind::SameClassRandom {
                            charset: PlaceholderCharset::Alphanumeric,
                            length: 32,
                        },
                        upstream_trust: HttpUpstreamTrust::CustomCa {
                            ca_pem: fake_ca.ca_pem.clone(),
                        },
                        redact_response_fields: vec![],
                        is_admin_class: false,
                    },
                    real_secret: Zeroizing::new(real_openai.as_bytes().to_vec()),
                    standin: None,
                },
                HttpBindingGrant {
                    env_key: "TWILIO_API_SECRET".to_owned(),
                    binding: HttpBinding {
                        hosts: vec!["api.twilio.com".to_owned()],
                        placements: vec![HttpPlacement::BasicPassword {
                            username: Some("SK1234567890".to_owned()),
                        }],
                        path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                        preset_id: Some("twilio".to_owned()),
                        placeholder: HttpPlaceholderKind::SameClassRandom {
                            charset: PlaceholderCharset::Alphanumeric,
                            length: 32,
                        },
                        upstream_trust: HttpUpstreamTrust::CustomCa {
                            ca_pem: fake_ca.ca_pem.clone(),
                        },
                        redact_response_fields: vec![],
                        is_admin_class: false,
                    },
                    real_secret: Zeroizing::new(real_twilio.as_bytes().to_vec()),
                    standin: None,
                },
            ],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let openai_standin = sess.standins["OPENAI_API_KEY"].clone();
    let twilio_standin = sess.standins["TWILIO_API_SECRET"].clone();

    // Connect over HTTP/2 through proxy trusting ONLY session root CA.
    let (tcp, code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code, 200);
    let tls_cfg = client_tls_for_pem(&sess.root_cert_pem, &[b"h2", b"http/1.1"]);
    let tls = TlsConnector::from(tls_cfg)
        .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. Valid request: substituted upstream, Accept-Encoding rewritten, headers & body scrubbed, strong ETag weakened.
    let req = Request::builder()
        .method(Method::GET)
        .uri("https://api.openai.com/v1/echo")
        .header(AUTHORIZATION, format!("Bearer {openai_standin}"))
        .header(ACCEPT_ENCODING, "br, zstd, gzip")
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(ETAG).unwrap(), "W/\"strong-tag\"");
    assert_eq!(
        resp.headers().get(SET_COOKIE).unwrap(),
        "sid=[redacted]; HttpOnly"
    );
    assert_eq!(
        resp.headers().get(LOCATION).unwrap(),
        "https://api.openai.com/?k=[redacted]"
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let body_str = std::str::from_utf8(&body).unwrap();
    assert!(
        !body_str.contains(real_openai),
        "real secret leaked in body!"
    );
    assert!(body_str.contains("[redacted]"));
    assert!(body_str.contains("\"ae\":\"gzip, deflate\""));

    // 2. Gzip, Brotli lgwin 22, and Zstd decoded & scrubbed; Brotli lgwin 24 & chained encoding -> 502!
    for path in ["/v1/gzip", "/v1/br22", "/v1/zstd"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("https://api.openai.com{path}"))
            .header(AUTHORIZATION, format!("Bearer {openai_standin}"))
            .body(make_box_body(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "failed on {path}");
        assert!(resp.headers().get(CONTENT_ENCODING).is_none());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(!text.contains(real_openai), "secret leaked in {path}");
        assert!(text.contains("[redacted]"), "expected redaction in {path}");
    }

    for bad_path in ["/v1/br24", "/v1/chained-enc"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("https://api.openai.com{bad_path}"))
            .header(AUTHORIZATION, format!("Bearer {openai_standin}"))
            .body(make_box_body(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "expected clean 502 before headers on {bad_path}"
        );
    }

    // 3. HEAD response: NOT decoded (Content-Encoding preserved), headers scrubbed.
    let req = Request::builder()
        .method(Method::HEAD)
        .uri("https://api.openai.com/v1/head-check")
        .header(AUTHORIZATION, format!("Bearer {openai_standin}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-leaked").unwrap(), "[redacted]");

    // 4. gRPC request: `TE: trailers` forwarded, `grpc-accept-encoding` forced to `identity`, and trailers scrubbed.
    let req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/grpc")
        .header(AUTHORIZATION, format!("Bearer {openai_standin}"))
        .header(TE, "trailers")
        .header("grpc-accept-encoding", "gzip, deflate")
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected
        .trailers()
        .expect("gRPC trailers must be forwarded")
        .clone();
    assert_eq!(
        collected.to_bytes().as_ref(),
        b"grpc-body te=trailers gae=identity"
    );
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    assert_eq!(trailers.get("grpc-message").unwrap(), "err [redacted]");

    // 5. Minting refusal, mixed double-encoding, encoded `_method`, and body stand-in checks:
    //    upstream hit count must NOT increase!
    let hits_before = hits.load(Ordering::SeqCst);
    for (method, path, body_bytes, expected_status, expected_code) in [
        (
            Method::POST,
            "/V1/Organization//Admin_Api_Keys;x=1.json",
            Bytes::new(),
            StatusCode::FORBIDDEN,
            "credential_path_mismatch",
        ),
        (
            Method::GET,
            "/v1/models/%252e%252e/admin_api_keys",
            Bytes::new(),
            StatusCode::BAD_REQUEST,
            "credential_path_rejected",
        ),
        (
            Method::POST,
            "/v1/organization%25%32%66admin_api_keys",
            Bytes::new(),
            StatusCode::BAD_REQUEST,
            "credential_path_rejected",
        ),
        (
            Method::GET,
            "/v1/%25%32%65%25%32%65/organization/admin_api_keys",
            Bytes::new(),
            StatusCode::BAD_REQUEST,
            "credential_path_rejected",
        ),
        (
            Method::GET,
            "/v1/models?%5Fmethod=POST",
            Bytes::new(),
            StatusCode::BAD_REQUEST,
            "credential_method_override_refused",
        ),
        (
            Method::POST,
            "/v1/chat/completions",
            Bytes::from(format!(r#"{{"leak":"{openai_standin}"}}"#)),
            StatusCode::FORBIDDEN,
            "credential_placement_mismatch",
        ),
        (
            Method::POST,
            "/v1/chat/completions",
            Bytes::from(format!(r#"{{"leak":"{twilio_standin}"}}"#)),
            StatusCode::FORBIDDEN,
            "credential_endpoint_mismatch",
        ),
    ] {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("https://api.openai.com{path}"));
        if body_bytes.is_empty() {
            builder = builder.header(AUTHORIZATION, format!("Bearer {openai_standin}"));
        }
        let req = builder.body(make_box_body(body_bytes)).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), expected_status, "path {path}");
        let b = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(
            std::str::from_utf8(&b).unwrap().contains(expected_code),
            "expected {expected_code} for {path}, got {}",
            String::from_utf8_lossy(&b)
        );
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before,
        "refused requests must never reach upstream"
    );

    // 6. Bound host CONNECT on non-443 port must be refused with 403.
    let (_, non443_code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:8443",
    )
    .await;
    assert_eq!(non443_code, 403);

    // 7. Twilio account read is refused (XML & JSON), deeper sub-resource succeeds with
    //    JSON `auth_token` redaction, and malformed NDJSON fails closed with 502.
    let (tw_tcp, tw_code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.twilio.com:443",
    )
    .await;
    assert_eq!(tw_code, 200);
    let tw_tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"http/1.1"]))
        .connect(ServerName::try_from("api.twilio.com").unwrap(), tw_tcp)
        .await
        .unwrap();
    let (mut tw_sender, tw_conn) = hyper::client::conn::http1::handshake(TokioIo::new(tw_tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = tw_conn.await;
    });
    let basic = STANDARD.encode(format!("SK1234567890:{twilio_standin}"));

    // Single-account read (both XML and JSON) must be refused with 403.
    for acc_path in [
        "/2010-04-01/Accounts/AC1",
        "/2010-04-01/Accounts/AC1.xml",
        "/2010-04-01/Accounts/AC1.json",
    ] {
        let acc_req = Request::builder()
            .method(Method::GET)
            .uri(acc_path)
            .header(HOST, "api.twilio.com")
            .header(AUTHORIZATION, format!("Basic {basic}"))
            .body(make_box_body(Bytes::new()))
            .unwrap();
        let acc_resp = tw_sender.send_request(acc_req).await.unwrap();
        assert_eq!(
            acc_resp.status(),
            StatusCode::FORBIDDEN,
            "Twilio account read {acc_path} must be refused"
        );
    }

    // Deeper sub-resource passes and redacts `auth_token` in JSON.
    let tw_req = Request::builder()
        .method(Method::POST)
        .uri("/2010-04-01/Accounts/AC1/Messages.json")
        .header(HOST, "api.twilio.com")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let tw_resp = tw_sender.send_request(tw_req).await.unwrap();
    assert_eq!(tw_resp.status(), StatusCode::OK);
    let tw_body = tw_resp.into_body().collect().await.unwrap().to_bytes();
    let tw_json: serde_json::Value = serde_json::from_slice(&tw_body).unwrap();
    assert_eq!(tw_json["sid"], "SM1");
    assert_eq!(tw_json["auth_token"], "[redacted]");

    // Malformed / NDJSON on a redaction-required host must fail closed with 502.
    let ndjson_req = Request::builder()
        .method(Method::GET)
        .uri("/2010-04-01/Accounts/AC1/Ndjson.json")
        .header(HOST, "api.twilio.com")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let ndjson_resp = tw_sender.send_request(ndjson_req).await.unwrap();
    assert_eq!(ndjson_resp.status(), StatusCode::BAD_GATEWAY);

    // Verify session log has zero secret leakage and recorded observed hosts + usage.
    let log = server.session_log("e2e-main").unwrap();
    let log_json = serde_json::to_string(&log.entries).unwrap();
    assert!(!log_json.contains(real_openai));
    assert!(!log_json.contains(real_twilio));
    assert!(log.observed_hosts.contains_key("api.openai.com"));
    assert!(
        log.binding_usage
            .get("OPENAI_API_KEY")
            .copied()
            .unwrap_or(0)
            >= 5
    );

    server.shutdown().await;
}

#[tokio::test]
async fn sse_streams_unbuffered_and_revoke_closes_within_100ms() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let real_secret = "real_sse_secret_8Z7Y6X5W4V3U2T";
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"http/1.1"], false),
        hits,
        real_secret.to_owned(),
    )
    .await;

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.openai.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();

    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "sse-sess".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(real_secret.as_bytes().to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let (tcp, code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code, 200);
    let tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"http/1.1"]))
        .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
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
        .uri("/v1/sse")
        .header(HOST, "api.openai.com")
        .header(
            AUTHORIZATION,
            format!("Bearer {}", sess.standins["OPENAI_API_KEY"]),
        )
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();

    // First SSE event arrives unbuffered immediately.
    let f1 = tokio::time::timeout(Duration::from_millis(500), body.frame())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(f1.into_data().unwrap().as_ref(), b"data: first-event\n\n");

    // Second event had the secret split across chunks -> arrives scrubbed.
    let mut combined = Vec::new();
    while !combined.ends_with(b"\n\n") {
        let frame = tokio::time::timeout(Duration::from_millis(500), body.frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        combined.extend_from_slice(&frame.into_data().unwrap());
    }
    let text = std::str::from_utf8(&combined).unwrap();
    assert!(!text.contains(real_secret));
    assert!(text.contains("[redacted]"));

    // Revoke session while SSE stream is open: must complete <= 100 ms and close stream.
    let t0 = Instant::now();
    let _ = server.revoke_session("sse-sess").await;
    assert!(
        t0.elapsed() <= Duration::from_millis(100),
        "revoke exceeded 100 ms budget: {:?}",
        t0.elapsed()
    );
    let after = tokio::time::timeout(Duration::from_millis(200), body.frame())
        .await
        .expect("stream must terminate promptly after revoke");
    assert!(after.is_none() || after.unwrap().is_err());

    // Revoked token is immediately rejected with 407.
    let (_, code_after, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code_after, 407);

    server.shutdown().await;
}

#[tokio::test]
async fn websocket_phoenix_substitution_extension_stripping_scrubbing_and_revoke() {
    let fake_ca = FakeUpstreamCa::new();
    let real_sb = "sb_secret_realvalue_9Q8W7E6R5T4Y";

    // Fake TLS WebSocket upstream checking query substitution & stripped Sec-WebSocket-Extensions.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let up_acceptor =
        TlsAcceptor::from(fake_ca.server_config(&["proj.supabase.co"], &[b"http/1.1"], false));
    let real_for_up = real_sb.to_owned();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = up_acceptor.accept(tcp).await.unwrap();
        let expected_key = real_for_up.clone();
        let ws = tokio_tungstenite::accept_hdr_async(
            tls,
            move |req: &tungstenite::handshake::server::Request,
                  resp: tungstenite::handshake::server::Response| {
                // Verify permessage-deflate / extensions were stripped.
                assert!(req.headers().get("sec-websocket-extensions").is_none());
                // Verify query:apikey was substituted with real secret.
                let q = req.uri().query().unwrap_or("");
                assert!(
                    q.contains(&expected_key),
                    "expected real key in WS query, got {q}"
                );
                Ok(resp)
            },
        )
        .await
        .unwrap();
        let (mut sink, mut stream) = ws.split();
        while let Some(Ok(msg)) = stream.next().await {
            if let Message::Text(t) = msg {
                // Echo back whatever upstream received (triggers server->client scrubbing!).
                let reply = format!("echo:{t}");
                let _ = sink.send(Message::Text(reply.into())).await;
            }
        }
    });

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "proj.supabase.co").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();

    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "ws-sess".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "SUPABASE_SERVICE_ROLE_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["proj.supabase.co".to_owned()],
                    placements: vec![
                        HttpPlacement::QueryParam {
                            name: "apikey".to_owned(),
                            path_prefix: Some("/realtime/v1/".to_owned()),
                        },
                        HttpPlacement::WebsocketJsonField {
                            path_prefix: "/realtime/v1/".to_owned(),
                            events: vec!["phx_join".to_owned(), "access_token".to_owned()],
                            field_path: vec!["payload".to_owned(), "access_token".to_owned()],
                        },
                    ],
                    path_policy: HttpPathPolicy::DenyList {
                        denied: vec![HttpPathRule {
                            methods: vec![],
                            path_prefix: "/functions/v1".to_owned(),
                            exact: false,
                        }],
                    },
                    preset_id: Some("supabase".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(real_sb.as_bytes().to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let standin = sess.standins["SUPABASE_SERVICE_ROLE_KEY"].clone();
    let (tcp, code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "proj.supabase.co:443",
    )
    .await;
    assert_eq!(code, 200);
    let tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"http/1.1"]))
        .connect(ServerName::try_from("proj.supabase.co").unwrap(), tcp)
        .await
        .unwrap();

    let mut ws_req = tungstenite::client::IntoClientRequest::into_client_request(format!(
        "wss://proj.supabase.co/realtime/v1/websocket?apikey={standin}&vsn=2.0.0"
    ))
    .unwrap();
    ws_req.headers_mut().insert(
        "sec-websocket-extensions",
        "permessage-deflate".parse().unwrap(),
    );

    let (mut client_ws, _) = tokio_tungstenite::client_async(ws_req, tls).await.unwrap();

    // Send Phoenix v2 access_token frame carrying stand-in; upstream echoes back real key,
    // which proxy MUST scrub to `[redacted]`.
    let frame =
        format!(r#"["1","2","realtime:public","access_token",{{"access_token":"{standin}"}}]"#);
    client_ws.send(Message::Text(frame.into())).await.unwrap();
    let reply = client_ws
        .next()
        .await
        .unwrap()
        .unwrap()
        .into_text()
        .unwrap();
    assert!(!reply.contains(real_sb), "real key leaked in WS echo!");
    assert!(
        reply.contains("[redacted]"),
        "expected [redacted] in WS echo, got {reply}"
    );

    // Revoke must close the live WebSocket within 100 ms.
    let t0 = Instant::now();
    let _ = server.revoke_session("ws-sess").await;
    assert!(t0.elapsed() <= Duration::from_millis(100));

    server.shutdown().await;
}

#[tokio::test]
async fn client_hello_fingerprint_passthrough_and_known_good_protection_e2e() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"http/1.1"], false),
        Arc::clone(&hits),
        "real_secret_unused".to_owned(),
    )
    .await;

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.openai.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();

    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "fp-sess".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_fp_key_1234567890123456".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    // Client that trusts ONLY fake_ca (rejects session CA, simulating Go < 1.27 / custom root).
    let non_trusting_tls = client_tls_for_pem(&fake_ca.ca_pem, &[b"http/1.1"]);

    // 1st attempt: fails TLS handshake against session CA; proxy records fingerprint failure.
    {
        let (tcp, code, _) = open_connect_tunnel(
            server.listen_addr(),
            sess.proxy_token.as_str(),
            "api.openai.com:443",
        )
        .await;
        assert_eq!(code, 200);
        let res = TlsConnector::from(Arc::clone(&non_trusting_tls))
            .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
            .await;
        assert!(
            res.is_err(),
            "first attempt must reject untrusted session CA"
        );
    }

    // Small pause for server task to record failure.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let snap = server.session_log("fp-sess").unwrap();
    assert_eq!(snap.passthrough_failures.len(), 1);
    assert_eq!(
        snap.passthrough_failures[0].affected_keys,
        vec!["OPENAI_API_KEY".to_owned()]
    );

    // 2nd attempt with the SAME ClientHello fingerprint: passes through undecrypted directly
    // to upstream (which presents `fake_ca`'s cert -> succeeds!).
    {
        let (tcp, code, _) = open_connect_tunnel(
            server.listen_addr(),
            sess.proxy_token.as_str(),
            "api.openai.com:443",
        )
        .await;
        assert_eq!(code, 200);
        let tls = TlsConnector::from(Arc::clone(&non_trusting_tls))
            .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
            .await
            .expect("second attempt must pass through undecrypted to upstream");
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("/v1/ping")
            .header(HOST, "api.openai.com")
            .body(make_box_body(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        drop(sender);
        let _ = tokio::time::timeout(Duration::from_millis(200), conn_task).await;
    }

    tokio::time::sleep(Duration::from_millis(30)).await;
    let snap2 = server.session_log("fp-sess").unwrap();
    assert!(
        snap2
            .entries
            .iter()
            .any(|e| e.outcome == SessionOutcome::Passthrough),
        "expected Passthrough entry in session log"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn chained_corporate_proxy_dials_before_connect_200_and_relays_status() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"http/1.1"], false),
        hits,
        "real_chain_secret_1234567890".to_owned(),
    )
    .await;

    // Minimal corporate CONNECT proxy on 127.0.0.1 requiring `Basic Y29ycDpwYXNz`.
    let corp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let corp_addr = corp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = corp_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let n = client.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if !req.contains("Proxy-Authorization: Basic Y29ycDpwYXNz") {
                    let _ = client
                        .write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Corp\"\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    return;
                }
                let mut up = TcpStream::connect(up_addr).await.unwrap();
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
            });
        }
    });

    // 1. Wrong corporate proxy creds -> corporate 407 relayed BEFORE 200!
    let server_bad_chain = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        chained_proxy: Some(ChainedUpstreamProxy {
            host: "127.0.0.1".to_owned(),
            port: corp_addr.port(),
            proxy_authorization: Some(Zeroizing::new("Basic wrong".to_owned())),
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    let s1 = server_bad_chain
        .add_session(HttpSessionSpec {
            session_id: "c1".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_chain_secret_1234567890".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();
    let (_, code, head) = open_connect_tunnel(
        server_bad_chain.listen_addr(),
        s1.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code, 407);
    assert!(head.contains("Corp"));
    server_bad_chain.shutdown().await;

    // 2. Valid corporate proxy creds -> end-to-end substitution works through chain!
    let server_good_chain = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        chained_proxy: Some(ChainedUpstreamProxy {
            host: "127.0.0.1".to_owned(),
            port: corp_addr.port(),
            proxy_authorization: Some(Zeroizing::new("Basic Y29ycDpwYXNz".to_owned())),
        }),
        ..Default::default()
    })
    .await
    .unwrap();
    let s2 = server_good_chain
        .add_session(HttpSessionSpec {
            session_id: "c2".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_chain_secret_1234567890".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();
    let (tcp, code2, _) = open_connect_tunnel(
        server_good_chain.listen_addr(),
        s2.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code2, 200);
    let tls = TlsConnector::from(client_tls_for_pem(&s2.root_cert_pem, &[b"http/1.1"]))
        .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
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
        .uri("/v1/echo")
        .header(HOST, "api.openai.com")
        .header(
            AUTHORIZATION,
            format!("Bearer {}", s2.standins["OPENAI_API_KEY"]),
        )
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&body).unwrap().contains("[redacted]"));
    server_good_chain.shutdown().await;
}

#[tokio::test]
async fn shared_http_server_isolates_per_session_chained_proxy_and_credentials() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"http/1.1"], false),
        hits,
        "real_shared_chain_secret_1234".to_owned(),
    )
    .await;

    let corp_hits = Arc::new(AtomicUsize::new(0));
    let corp_hits_bg = Arc::clone(&corp_hits);
    let corp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let corp_addr = corp_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut client, _)) = corp_listener.accept().await else {
                break;
            };
            let counter = Arc::clone(&corp_hits_bg);
            tokio::spawn(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let n = client.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if !req.contains("Proxy-Authorization: Basic Y29ycDpwYXNz") {
                    let _ = client
                        .write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Corp\"\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                    return;
                }
                let mut up = TcpStream::connect(up_addr).await.unwrap();
                let _ = client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
            });
        }
    });

    // ONE shared server with no server-wide chained proxy; direct sessions route
    // straight to upstream while chained sessions use their own proxy + credentials.
    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        chained_proxy: None,
        upstream_dial_override: Some(Arc::new(move |host, port| {
            (host == "api.openai.com" && port == 443).then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();

    let make_spec = |sid: &str, chain: Option<ChainedUpstreamProxy>| HttpSessionSpec {
        session_id: sid.to_owned(),
        bindings: vec![HttpBindingGrant {
            env_key: "OPENAI_API_KEY".to_owned(),
            binding: HttpBinding {
                hosts: vec!["api.openai.com".to_owned()],
                placements: vec![HttpPlacement::AuthorizationBearer {}],
                path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                preset_id: Some("openai".to_owned()),
                placeholder: HttpPlaceholderKind::SameClassRandom {
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 32,
                },
                upstream_trust: HttpUpstreamTrust::CustomCa {
                    ca_pem: fake_ca.ca_pem.clone(),
                },
                redact_response_fields: vec![],
                is_admin_class: false,
            },
            real_secret: Zeroizing::new(b"real_shared_chain_secret_1234".to_vec()),
            standin: None,
        }],
        lifetime: Duration::from_secs(3600),
        proxy_token: None,
        ca_material: None,
        chained_proxy: chain,
    };

    let s_direct = server.add_session(make_spec("direct-1", None)).unwrap();
    let s_bad_chain = server
        .add_session(make_spec(
            "chain-bad-1",
            Some(ChainedUpstreamProxy {
                host: "127.0.0.1".to_owned(),
                port: corp_addr.port(),
                proxy_authorization: Some(Zeroizing::new("Basic wrong".to_owned())),
            }),
        ))
        .unwrap();
    let s_good_chain = server
        .add_session(make_spec(
            "chain-good-1",
            Some(ChainedUpstreamProxy {
                host: "127.0.0.1".to_owned(),
                port: corp_addr.port(),
                proxy_authorization: Some(Zeroizing::new("Basic Y29ycDpwYXNz".to_owned())),
            }),
        ))
        .unwrap();

    // Direct session succeeds without touching the corporate proxy.
    let (_, code_direct, _) = open_connect_tunnel(
        server.listen_addr(),
        s_direct.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code_direct, 200);
    assert_eq!(corp_hits.load(Ordering::SeqCst), 0);

    // Good-chain session routes through corporate proxy with its own credentials.
    let (_, code_good, _) = open_connect_tunnel(
        server.listen_addr(),
        s_good_chain.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code_good, 200);
    assert_eq!(corp_hits.load(Ordering::SeqCst), 1);

    // Bad-chain session on the SAME port gets 407 and never inherits s_good_chain's credentials.
    let (_, code_bad, head_bad) = open_connect_tunnel(
        server.listen_addr(),
        s_bad_chain.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code_bad, 407);
    assert!(head_bad.contains("Corp"));
    assert_eq!(corp_hits.load(Ordering::SeqCst), 2);

    server.shutdown().await;
}

#[tokio::test]
async fn upstream_requiring_mtls_fails_safe_with_clear_error_code() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"http/1.1"], true),
        hits,
        "unused".to_owned(),
    )
    .await;

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.openai.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();
    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "mtls".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_mtls_key_12345678901234".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let (tcp, code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code, 200);
    let tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"http/1.1"]))
        .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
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
        .uri("/v1/models")
        .header(HOST, "api.openai.com")
        .header(
            AUTHORIZATION,
            format!("Bearer {}", sess.standins["OPENAI_API_KEY"]),
        )
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.contains("upstream_mtls_required") || text.contains("upstream_request_failed"),
        "expected fail-safe 502 error body, got {text}"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn heavy_decoder_budget_exhaustion_fails_fast_with_502() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"http/1.1"], false),
        hits,
        "real_budget_secret_12345678".to_owned(),
    )
    .await;

    // Zero-slot budget forces immediate fail-fast 502 for br/zstd while gzip still works.
    let zero_budget = Arc::new(DecoderBudget::new(0, 0));
    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        decoder_budget: zero_budget,
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.openai.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();
    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "budget".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_budget_secret_12345678".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let (tcp, code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code, 200);
    let tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"http/1.1"]))
        .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let t0 = Instant::now();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v1/br22")
        .header(HOST, "api.openai.com")
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "must fail fast, not wait"
    );

    // Gzip still succeeds even when heavy br/zstd budget is 0.
    let req_gz = Request::builder()
        .method(Method::GET)
        .uri("/v1/gzip")
        .header(HOST, "api.openai.com")
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp_gz = sender.send_request(req_gz).await.unwrap();
    assert_eq!(resp_gz.status(), StatusCode::OK);

    server.shutdown().await;
}

#[test]
fn mixed_10_key_scrubber_preserves_zero_leaks_and_high_throughput() {
    let mut forms = Vec::new();
    let mut keys = HashMap::new();
    for i in 0..10 {
        // Mix prefixed and prefix-less hex/UUID/base64-like secrets.
        let secret = if i % 2 == 0 {
            format!("prefix{i}_9Q8W7E6R5T4Y3U2I1O0P{i}")
        } else {
            format!("{i:08x}-4abc-8def-9012-{i:012x}")
        };
        forms.push(Zeroizing::new(secret.as_bytes().to_vec()));
        keys.insert(i, secret);
    }
    let scrubber = Arc::new(lpm_http_broker::ResponseScrubber::new(forms));
    let chunk = b"{\"choices\":[{\"delta\":{\"content\":\"normal streaming text payload\"}}]}\n"
        .repeat(1024);
    let mut stream = scrubber.stream();
    let mut out = Vec::with_capacity(chunk.len());
    let mut total_bytes = 0usize;
    for i in 0..128 {
        out.clear();
        if i == 64 {
            let mut with_leak = chunk.clone();
            with_leak.extend_from_slice(keys[&5].as_bytes());
            stream.push(&with_leak, &mut out);
            assert!(
                !out.windows(keys[&5].len())
                    .any(|w| w == keys[&5].as_bytes())
            );
            total_bytes += with_leak.len();
        } else {
            stream.push(&chunk, &mut out);
            total_bytes += chunk.len();
        }
    }
    out.clear();
    stream.finish(&mut out);
    assert!(total_bytes > 8 * 1024 * 1024);
    assert!(stream.any_redacted());
}

#[tokio::test]
async fn idle_timeout_never_cuts_off_in_flight_slow_requests() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"h2", b"http/1.1"], false),
        hits,
        "real_slow_secret_1234567890".to_owned(),
    )
    .await;

    // 150 ms idle timeout vs 350 ms upstream response delay: must succeed!
    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        idle_timeout: Duration::from_millis(150),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.openai.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();
    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "slow-sess".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_slow_secret_1234567890".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let (tcp, code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code, 200);
    let tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"h2"]))
        .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri("https://api.openai.com/v1/slow")
        .header(
            AUTHORIZATION,
            format!("Bearer {}", sess.standins["OPENAI_API_KEY"]),
        )
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let resp = sender
        .send_request(req)
        .await
        .expect("in-flight slow request must not be cut off");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"slow-ok");

    server.shutdown().await;
}

#[tokio::test]
async fn max_connections_cap_holds_for_active_connect_tunnels() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"http/1.1"], false),
        hits,
        "real_cap_secret_1234567890".to_owned(),
    )
    .await;

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        max_connections: 2,
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.openai.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();
    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "cap-sess".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_cap_secret_1234567890".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    // Open 2 live tunnels and hold them open.
    let (t1, c1, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    let (t2, c2, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(c1, 200);
    assert_eq!(c2, 200);

    // 3rd simultaneous connection must be dropped immediately while t1 & t2 remain open.
    let mut t3 = TcpStream::connect(server.listen_addr()).await.unwrap();
    let auth = STANDARD.encode(format!("lpm:{}", sess.proxy_token.as_str()));
    let _ = t3
        .write_all(
            format!(
                "CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_millis(500), t3.read(&mut buf))
        .await
        .expect("3rd connection must close promptly when cap is reached")
        .unwrap_or(0);
    assert_eq!(
        n, 0,
        "3rd connection must be closed when max_connections=2 is full"
    );

    drop((t1, t2));
    server.shutdown().await;
}

#[tokio::test]
async fn websocket_upgrade_refuses_non_get_method_bypass_and_sanitizes_non_101_responses() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let real_twilio = "real_twilio_ws_secret_9Z8Y7X6W";
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.twilio.com"], &[b"http/1.1"], false),
        Arc::clone(&hits),
        real_twilio.to_owned(),
    )
    .await;

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.twilio.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();

    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "ws-sec-sess".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "TWILIO_API_SECRET".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.twilio.com".to_owned()],
                    placements: vec![HttpPlacement::BasicPassword {
                        username: Some("SK1234567890".to_owned()),
                    }],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("twilio".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(real_twilio.as_bytes().to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let standin = sess.standins["TWILIO_API_SECRET"].clone();
    let basic = STANDARD.encode(format!("SK1234567890:{standin}"));

    // 1. Non-GET (`DELETE`) carrying WebSocket upgrade headers must NOT be converted
    //    into an upstream `GET` handshake (which would bypass Clerk's GET-only deny
    //    rule on `/v1/instance/organization_settings`); upstream must see `DELETE`.
    let fake_ca2 = FakeUpstreamCa::new();
    let up_addr2 = spawn_fake_http_upstream(
        fake_ca2.server_config(&["api.clerk.com"], &[b"http/1.1"], false),
        Arc::new(AtomicUsize::new(0)),
        "real_clerk_secret_112233445566".to_owned(),
    )
    .await;
    let server2 = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.clerk.com").then_some(up_addr2)
        })),
        ..Default::default()
    })
    .await
    .unwrap();
    let sess2 = server2
        .add_session(HttpSessionSpec {
            session_id: "clerk-ws-method".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "CLERK_SECRET_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.clerk.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("clerk".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca2.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(b"real_clerk_secret_112233445566".to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    {
        let (tcp, code, _) = open_connect_tunnel(
            server2.listen_addr(),
            sess2.proxy_token.as_str(),
            "api.clerk.com:443",
        )
        .await;
        assert_eq!(code, 200);
        let tls = TlsConnector::from(client_tls_for_pem(&sess2.root_cert_pem, &[b"http/1.1"]))
            .connect(ServerName::try_from("api.clerk.com").unwrap(), tcp)
            .await
            .unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method(Method::DELETE)
            .uri("/v1/check-method-and-range")
            .header(HOST, "api.clerk.com")
            .header(
                AUTHORIZATION,
                format!("Bearer {}", sess2.standins["CLERK_SECRET_KEY"]),
            )
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(make_box_body(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(
            text.starts_with("method=DELETE "),
            "non-GET request with WS headers must NOT be rewritten to GET; got {text}"
        );

        // 1b. GET WebSocket upgrade carrying a non-zero Content-Length is refused with 400.
        let body_ws_req = Request::builder()
            .method(Method::GET)
            .uri("/v1/ws-reject")
            .header(HOST, "api.clerk.com")
            .header(
                AUTHORIZATION,
                format!("Bearer {}", sess2.standins["CLERK_SECRET_KEY"]),
            )
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .header("content-length", "5")
            .body(make_box_body("hello"))
            .unwrap();
        let body_ws_resp = sender.send_request(body_ws_req).await.unwrap();
        assert_eq!(body_ws_resp.status(), StatusCode::BAD_REQUEST);
        let _ = body_ws_resp.into_body().collect().await.unwrap();

        // 1c. Failed GET WebSocket upgrade on a non-redacted host (non-101 upstream reply
        //     with gzipped secret) must return a safe synthesized JSON error with NO raw
        //     upstream body and NO Content-Encoding header.
        let rej_req = Request::builder()
            .method(Method::GET)
            .uri("/v1/ws-reject")
            .header(HOST, "api.clerk.com")
            .header(
                AUTHORIZATION,
                format!("Bearer {}", sess2.standins["CLERK_SECRET_KEY"]),
            )
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(make_box_body(Bytes::new()))
            .unwrap();
        let rej_resp = sender.send_request(rej_req).await.unwrap();
        assert_eq!(rej_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(
            rej_resp.headers().get(CONTENT_ENCODING).is_none(),
            "synthesized WS rejection must not forward upstream Content-Encoding"
        );
        let rej_body = rej_resp.into_body().collect().await.unwrap().to_bytes();
        let rej_text = std::str::from_utf8(&rej_body).unwrap();
        assert!(rej_text.contains("upstream_ws_rejected"));
        assert!(!rej_text.contains("real_clerk_secret_112233445566"));
        assert!(!rej_text.contains("leaked_ws_auth_token"));
    }

    // 2. WebSocket upgrades on hosts requiring response field redaction (`api.twilio.com`)
    //    are refused fail-closed with 403 before dialing upstream.
    {
        let (tcp, code, _) = open_connect_tunnel(
            server.listen_addr(),
            sess.proxy_token.as_str(),
            "api.twilio.com:443",
        )
        .await;
        assert_eq!(code, 200);
        let tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"http/1.1"]))
            .connect(ServerName::try_from("api.twilio.com").unwrap(), tcp)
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
            .uri("/v1/ws-reject")
            .header(HOST, "api.twilio.com")
            .header(AUTHORIZATION, format!("Basic {basic}"))
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(make_box_body(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("websocket_not_allowed_on_redacted_host"));
    }

    server.shutdown().await;
    server2.shutdown().await;
}

#[tokio::test]
async fn redaction_required_host_fails_closed_on_jsonp_and_handles_concurrent_redactions() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let real_twilio = "real_twilio_jsonp_secret_1A2B3C";
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.twilio.com"], &[b"h2", b"http/1.1"], false),
        Arc::clone(&hits),
        real_twilio.to_owned(),
    )
    .await;

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.twilio.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();

    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "redact-sess".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "TWILIO_API_SECRET".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.twilio.com".to_owned()],
                    placements: vec![HttpPlacement::BasicPassword {
                        username: Some("SK1234567890".to_owned()),
                    }],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("twilio".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(real_twilio.as_bytes().to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let standin = sess.standins["TWILIO_API_SECRET"].clone();
    let basic = STANDARD.encode(format!("SK1234567890:{standin}"));

    let (tcp, code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.twilio.com:443",
    )
    .await;
    assert_eq!(code, 200);
    let tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"h2"]))
        .connect(ServerName::try_from("api.twilio.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. JSONP (`Content-Type: application/javascript`) on a redaction-required host
    //    must fail closed with 502 instead of bypassing JSON redaction.
    let jsonp_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/Jsonp.js")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let jsonp_resp = sender.send_request(jsonp_req).await.unwrap();
    assert_eq!(jsonp_resp.status(), StatusCode::BAD_GATEWAY);
    let jsonp_body = jsonp_resp.into_body().collect().await.unwrap().to_bytes();
    let jsonp_text = std::str::from_utf8(&jsonp_body).unwrap();
    assert!(jsonp_text.contains("response_redaction_failed"));
    assert!(!jsonp_text.contains("leaked_jsonp_secret"));

    // 1b. NDJSON (`application/x-ndjson`) on a redaction-required host streams
    //     line-by-line with every line's `auth_token` redacted.
    let nd_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/Stream.ndjson")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let nd_resp = sender.send_request(nd_req).await.unwrap();
    assert_eq!(nd_resp.status(), StatusCode::OK);
    let nd_body = nd_resp.into_body().collect().await.unwrap().to_bytes();
    let nd_text = std::str::from_utf8(&nd_body).unwrap();
    assert!(!nd_text.contains("ndjson_tok_1"));
    assert!(!nd_text.contains("ndjson_tok_2"));
    assert_eq!(nd_text.matches("[redacted]").count(), 2);

    // 1c. SSE (`text/event-stream`) on a redaction-required host redacts JSON `data:`
    //     lines while keeping comments and non-JSON `data: [DONE]` intact.
    let sse_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/Events.sse")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let sse_resp = sender.send_request(sse_req).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    let sse_body = sse_resp.into_body().collect().await.unwrap().to_bytes();
    let sse_text = std::str::from_utf8(&sse_body).unwrap();
    assert!(!sse_text.contains("sse_tok_1"));
    assert!(sse_text.contains("[redacted]"));
    assert!(sse_text.contains("data: [DONE]"));
    assert!(sse_text.contains(": heartbeat"));

    // 1d. True binary media (`audio/mpeg`) on a redaction-required host streams
    //     through the byte scrubber instead of failing JSON parse.
    let bin_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/Recording.mp3")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let bin_resp = sender.send_request(bin_req).await.unwrap();
    assert_eq!(bin_resp.status(), StatusCode::OK);
    let bin_body = bin_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(bin_body.starts_with(&[0xff, 0xfb, 0x90, 0x00, 0x11, 0x22]));
    assert!(
        !bin_body
            .windows(real_twilio.len())
            .any(|w| w == real_twilio.as_bytes())
    );

    // 1e. JSON labeled `application/octet-stream` is still field-redacted (never raw).
    let oct_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/OctetJson.bin")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let oct_resp = sender.send_request(oct_req).await.unwrap();
    assert_eq!(oct_resp.status(), StatusCode::OK);
    let oct_body = oct_resp.into_body().collect().await.unwrap().to_bytes();
    let oct_text = std::str::from_utf8(&oct_body).unwrap();
    assert!(!oct_text.contains("octet_leaked_token"));
    assert!(oct_text.contains("[redacted]"));

    // 1f. JSON disguised as `audio/mpeg` fails closed on the first-byte JSON sniff guard.
    let fake_audio_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/FakeAudioJson.mp3")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let fake_audio_failed = match sender.send_request(fake_audio_req).await {
        Err(_) => true,
        Ok(resp) => resp.into_body().collect().await.is_err(),
    };
    assert!(
        fake_audio_failed,
        "JSON disguised as audio/mpeg must abort fail-closed"
    );

    // 1g. Pretty-printed JSON labeled `text/event-stream` fails closed (non-SSE lines rejected).
    let pretty_sse_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/PrettySse.sse")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let pretty_sse_failed = match sender.send_request(pretty_sse_req).await {
        Err(_) => true,
        Ok(resp) => resp.into_body().collect().await.is_err(),
    };
    assert!(
        pretty_sse_failed,
        "pretty-printed JSON labeled text/event-stream must abort fail-closed"
    );

    // 1h. Leading UTF-8 BOM + bare `\r` SSE stream redacts `auth_token`.
    let cr_sse_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/CrBomSse.sse")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let cr_sse_resp = sender.send_request(cr_sse_req).await.unwrap();
    assert_eq!(cr_sse_resp.status(), StatusCode::OK);
    let cr_sse_body = cr_sse_resp.into_body().collect().await.unwrap().to_bytes();
    let cr_sse_text = std::str::from_utf8(&cr_sse_body).unwrap();
    assert!(!cr_sse_text.contains("cr_bom_secret"));
    assert!(cr_sse_text.contains("[redacted]"));

    // 1i. Malformed NDJSON line aborts the stream fail-closed.
    let bad_nd_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/BadStream.ndjson")
        .header(AUTHORIZATION, format!("Basic {basic}"))
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let bad_nd_failed = match sender.send_request(bad_nd_req).await {
        Err(_) => true,
        Ok(resp) => resp.into_body().collect().await.is_err(),
    };
    assert!(
        bad_nd_failed,
        "malformed NDJSON line must abort stream fail-closed"
    );

    // 2. 8 concurrent JSON redactions on the same host all succeed with 200 and
    //    redacted `auth_token`.
    let mut futs = Vec::new();
    for _ in 0..8 {
        let mut s = sender.clone();
        let auth = format!("Basic {basic}");
        futs.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("https://api.twilio.com/2010-04-01/Accounts/AC1/Messages.json")
                .header(AUTHORIZATION, auth)
                .body(make_box_body(Bytes::new()))
                .unwrap();
            let resp = s.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let b = resp.into_body().collect().await.unwrap().to_bytes();
            let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(v["auth_token"], "[redacted]");
        }));
    }
    for f in futs {
        f.await.unwrap();
    }

    server.shutdown().await;
}

#[tokio::test]
async fn streaming_body_standin_past_256kib_returns_403_and_strips_range_and_form_override() {
    let fake_ca = FakeUpstreamCa::new();
    let hits = Arc::new(AtomicUsize::new(0));
    let real_openai = "real_openai_stream_9A8B7C6D5E4F";
    let up_addr = spawn_fake_http_upstream(
        fake_ca.server_config(&["api.openai.com"], &[b"h2", b"http/1.1"], false),
        Arc::clone(&hits),
        real_openai.to_owned(),
    )
    .await;

    let server = HttpBrokerServer::start(HttpBrokerConfig {
        bind_port: Some(0),
        upstream_dial_override: Some(Arc::new(move |host, _| {
            (host == "api.openai.com").then_some(up_addr)
        })),
        ..Default::default()
    })
    .await
    .unwrap();

    // Pre-supplied stand-in shorter than 16 bytes or overlapping real secret is rejected.
    let short_err = server.add_session(HttpSessionSpec {
        session_id: "bad-standin".to_owned(),
        bindings: vec![HttpBindingGrant {
            env_key: "OPENAI_API_KEY".to_owned(),
            binding: HttpBinding {
                hosts: vec!["api.openai.com".to_owned()],
                placements: vec![HttpPlacement::AuthorizationBearer {}],
                path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                preset_id: Some("openai".to_owned()),
                placeholder: HttpPlaceholderKind::SameClassRandom {
                    charset: PlaceholderCharset::Alphanumeric,
                    length: 32,
                },
                upstream_trust: HttpUpstreamTrust::CustomCa {
                    ca_pem: fake_ca.ca_pem.clone(),
                },
                redact_response_fields: vec![],
                is_admin_class: false,
            },
            real_secret: Zeroizing::new(real_openai.as_bytes().to_vec()),
            standin: Some("short_tok".to_owned()),
        }],
        lifetime: Duration::from_secs(3600),
        proxy_token: None,
        ca_material: None,
        chained_proxy: None,
    });
    assert!(short_err.is_err());

    let sess = server
        .add_session(HttpSessionSpec {
            session_id: "stream-body-sess".to_owned(),
            bindings: vec![HttpBindingGrant {
                env_key: "OPENAI_API_KEY".to_owned(),
                binding: HttpBinding {
                    hosts: vec!["api.openai.com".to_owned()],
                    placements: vec![HttpPlacement::AuthorizationBearer {}],
                    path_policy: HttpPathPolicy::DenyList { denied: vec![] },
                    preset_id: Some("openai".to_owned()),
                    placeholder: HttpPlaceholderKind::SameClassRandom {
                        charset: PlaceholderCharset::Alphanumeric,
                        length: 32,
                    },
                    upstream_trust: HttpUpstreamTrust::CustomCa {
                        ca_pem: fake_ca.ca_pem.clone(),
                    },
                    redact_response_fields: vec![],
                    is_admin_class: false,
                },
                real_secret: Zeroizing::new(real_openai.as_bytes().to_vec()),
                standin: None,
            }],
            lifetime: Duration::from_secs(3600),
            proxy_token: None,
            ca_material: None,
            chained_proxy: None,
        })
        .unwrap();

    let standin = sess.standins["OPENAI_API_KEY"].clone();

    let (tcp, code, _) = open_connect_tunnel(
        server.listen_addr(),
        sess.proxy_token.as_str(),
        "api.openai.com:443",
    )
    .await;
    assert_eq!(code, 200);
    let tls = TlsConnector::from(client_tls_for_pem(&sess.root_cert_pem, &[b"h2"]))
        .connect(ServerName::try_from("api.openai.com").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. Range and If-Range headers are stripped on bound hosts.
    let range_req = Request::builder()
        .method(Method::GET)
        .uri("https://api.openai.com/v1/check-method-and-range")
        .header(AUTHORIZATION, format!("Bearer {standin}"))
        .header("range", "bytes=0-10")
        .header("if-range", "\"etag\"")
        .body(make_box_body(Bytes::new()))
        .unwrap();
    let range_resp = sender.send_request(range_req).await.unwrap();
    assert_eq!(range_resp.status(), StatusCode::OK);
    let range_body = range_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        std::str::from_utf8(&range_body).unwrap(),
        "method=GET range=none if_range=none"
    );

    // 2. Form body `_method=DELETE` on authenticated request is refused with 400.
    let hits_before_form = hits.load(Ordering::SeqCst);
    let form_req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/upload")
        .header(AUTHORIZATION, format!("Bearer {standin}"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(make_box_body("foo=1&_method=DELETE"))
        .unwrap();
    let form_resp = sender.send_request(form_req).await.unwrap();
    assert_eq!(form_resp.status(), StatusCode::BAD_REQUEST);
    let form_body = form_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&form_body)
            .unwrap()
            .contains("credential_method_override_refused")
    );
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_form);

    // 2b. Duplicate, comma-joined, non-ASCII, or space-suffixed Content-Type headers
    //     on authenticated requests are refused with 400 credential_method_override_refused
    //     without touching upstream.
    let dup_ct_req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/upload")
        .header(AUTHORIZATION, format!("Bearer {standin}"))
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(make_box_body("_method=DELETE"))
        .unwrap();
    let dup_ct_resp = sender.send_request(dup_ct_req).await.unwrap();
    assert_eq!(dup_ct_resp.status(), StatusCode::BAD_REQUEST);
    let dup_ct_body = dup_ct_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&dup_ct_body)
            .unwrap()
            .contains("credential_method_override_refused")
    );
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_form);

    let obs_ct_req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/upload")
        .header(AUTHORIZATION, format!("Bearer {standin}"))
        .header(
            CONTENT_TYPE,
            http::header::HeaderValue::from_bytes(b"multipart/form-data; boundary=abc; x=\xff")
                .unwrap(),
        )
        .body(make_box_body(
            "--abc\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--abc--",
        ))
        .unwrap();
    let obs_ct_resp = sender.send_request(obs_ct_req).await.unwrap();
    assert_eq!(obs_ct_resp.status(), StatusCode::BAD_REQUEST);
    let obs_ct_body = obs_ct_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&obs_ct_body)
            .unwrap()
            .contains("credential_method_override_refused")
    );
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_form);

    let comma_ct_req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/upload")
        .header(AUTHORIZATION, format!("Bearer {standin}"))
        .header(
            CONTENT_TYPE,
            "text/plain, multipart/form-data; boundary=abc",
        )
        .body(make_box_body(
            "--abc\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--abc--",
        ))
        .unwrap();
    let comma_ct_resp = sender.send_request(comma_ct_req).await.unwrap();
    assert_eq!(comma_ct_resp.status(), StatusCode::BAD_REQUEST);
    let comma_ct_body = comma_ct_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(
        std::str::from_utf8(&comma_ct_body)
            .unwrap()
            .contains("credential_method_override_refused")
    );
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_form);

    let space_ct_req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/upload")
        .header(AUTHORIZATION, format!("Bearer {standin}"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded x")
        .body(make_box_body("a=1&_method=DELETE"))
        .unwrap();
    let space_ct_resp = sender.send_request(space_ct_req).await.unwrap();
    assert_eq!(space_ct_resp.status(), StatusCode::BAD_REQUEST);
    let space_ct_body = space_ct_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(
        std::str::from_utf8(&space_ct_body)
            .unwrap()
            .contains("credential_method_override_refused")
    );
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_form);

    // 2c. Streamed authenticated form body > 256 KiB with `_method=DELETE` past 256 KiB
    //     is refused with 400 credential_method_override_refused, while splitting
    //     `payment_method=card` across frames succeeds without false positive.
    let (ok_tx, ok_rx) = mpsc::channel(8);
    tokio::spawn(async move {
        for _ in 0..7 {
            let _ = ok_tx
                .send(Ok(Frame::data(Bytes::from(vec![b'x'; 40 * 1024]))))
                .await;
        }
        let _ = ok_tx
            .send(Ok(Frame::data(Bytes::from_static(b"&payment"))))
            .await;
        let _ = ok_tx
            .send(Ok(Frame::data(Bytes::from_static(b"_method=card"))))
            .await;
    });
    let ok_form_req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/upload")
        .header(AUTHORIZATION, format!("Bearer {standin}"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(BodyExt::boxed(StreamBody::new(ReceiverStream(ok_rx))))
        .unwrap();
    let ok_form_resp = sender.send_request(ok_form_req).await.unwrap();
    assert_eq!(ok_form_resp.status(), StatusCode::OK);
    let _ = ok_form_resp.into_body().collect().await.unwrap();

    // 2d. Streamed authenticated multipart bodies > 256 KiB with padded spaces,
    //     form feeds (`\x0c`), folded CRLF lines, or split `name` | `*=utf-8'...'`
    //     across frames are refused with 400, while splitting `name="_method` | `ology"`
    //     succeeds with 200 without false positive.
    for (label, f1_bytes, f2_bytes, expected_status) in [
        (
            "spaces split",
            [
                b"\r\n--abc\r\nContent-Disposition: form-data; name=".as_slice(),
                &[b' '; 130],
            ]
            .concat(),
            [
                &[b' '; 10],
                b"\"_method\"\r\n\r\nDELETE\r\n--abc--".as_slice(),
            ]
            .concat(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "form feed split",
            [
                b"\r\n--abc\r\nContent-Disposition: form-data; name=".as_slice(),
                &[0x0c; 130],
            ]
            .concat(),
            [
                &[0x0c; 10],
                b"\"_method\"\r\n\r\nDELETE\r\n--abc--".as_slice(),
            ]
            .concat(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "folded CRLF lines split",
            [
                b"\r\n--abc\r\nContent-Disposition: form-data; name=".as_slice(),
                &b"\r\n ".repeat(45),
            ]
            .concat(),
            [
                &b"\r\n ".repeat(3),
                b"\"_method\"\r\n\r\nDELETE\r\n--abc--".as_slice(),
            ]
            .concat(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "split right after name for rfc2231",
            b"\r\n--abc\r\nContent-Disposition: form-data; name".to_vec(),
            [
                b"*=utf-8'".as_slice(),
                &[b'a'; 115],
                b"'%5F%6D%65%74%68%6F%64\r\n\r\nDELETE\r\n--abc--".as_slice(),
            ]
            .concat(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "benign split inside _methodology",
            b"\r\n--abc\r\nContent-Disposition: form-data; name=\"_method".to_vec(),
            b"ology\"\r\n\r\nbenign\r\n--abc--".to_vec(),
            StatusCode::OK,
        ),
    ] {
        let (mp_tx, mp_rx) = mpsc::channel(8);
        tokio::spawn(async move {
            for _ in 0..7 {
                let _ = mp_tx
                    .send(Ok(Frame::data(Bytes::from(vec![b'x'; 40 * 1024]))))
                    .await;
            }
            let _ = mp_tx.send(Ok(Frame::data(Bytes::from(f1_bytes)))).await;
            tokio::task::yield_now().await;
            let _ = mp_tx.send(Ok(Frame::data(Bytes::from(f2_bytes)))).await;
        });
        let big_mp_req = Request::builder()
            .method(Method::POST)
            .uri("https://api.openai.com/v1/upload")
            .header(AUTHORIZATION, format!("Bearer {standin}"))
            .header(CONTENT_TYPE, "multipart/form-data; boundary=abc")
            .body(BodyExt::boxed(StreamBody::new(ReceiverStream(mp_rx))))
            .unwrap();
        let big_mp_resp = sender.send_request(big_mp_req).await.unwrap();
        assert_eq!(
            big_mp_resp.status(),
            expected_status,
            "unexpected status for streamed multipart case: {label}"
        );
        let big_mp_body = big_mp_resp.into_body().collect().await.unwrap().to_bytes();
        if expected_status == StatusCode::BAD_REQUEST {
            assert!(
                std::str::from_utf8(&big_mp_body)
                    .unwrap()
                    .contains("credential_method_override_refused"),
                "expected credential_method_override_refused for case: {label}"
            );
        }
    }
    let (ftx, frx) = mpsc::channel(8);
    tokio::spawn(async move {
        for _ in 0..7 {
            let _ = ftx
                .send(Ok(Frame::data(Bytes::from(vec![b'x'; 40 * 1024]))))
                .await;
        }
        let _ = ftx
            .send(Ok(Frame::data(Bytes::from_static(b"&_method=DELETE"))))
            .await;
    });
    let big_form_req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/upload")
        .header(AUTHORIZATION, format!("Bearer {standin}"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(BodyExt::boxed(StreamBody::new(ReceiverStream(frx))))
        .unwrap();
    let big_form_resp = sender.send_request(big_form_req).await.unwrap();
    assert_eq!(big_form_resp.status(), StatusCode::BAD_REQUEST);
    let big_form_body = big_form_resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(
        std::str::from_utf8(&big_form_body)
            .unwrap()
            .contains("credential_method_override_refused")
    );

    // 3. Stand-in appearing past 256 KiB and split across two streamed chunks must
    //    return `403 credential_placement_mismatch` (not 502).
    let (tx, rx) = mpsc::channel(8);
    let standin_clone = standin.clone();
    tokio::spawn(async move {
        // Send 280 KiB of clean filler first (exceeds 256 KiB pre-buffer).
        for _ in 0..7 {
            let _ = tx
                .send(Ok(Frame::data(Bytes::from(vec![b'A'; 40 * 1024]))))
                .await;
        }
        // Split the stand-in right across two chunks so seam scanning is exercised.
        let mid = standin_clone.len() / 2;
        let mut c1 = vec![b'B'; 128];
        c1.extend_from_slice(&standin_clone.as_bytes()[..mid]);
        let mut c2 = standin_clone.as_bytes()[mid..].to_vec();
        c2.extend_from_slice(&[b'C'; 128]);
        let _ = tx.send(Ok(Frame::data(Bytes::from(c1)))).await;
        let _ = tx.send(Ok(Frame::data(Bytes::from(c2)))).await;
    });

    let stream_req = Request::builder()
        .method(Method::POST)
        .uri("https://api.openai.com/v1/upload")
        .body(BodyExt::boxed(StreamBody::new(ReceiverStream(rx))))
        .unwrap();
    let stream_resp = sender.send_request(stream_req).await.unwrap();
    assert_eq!(
        stream_resp.status(),
        StatusCode::FORBIDDEN,
        "stand-in past 256 KiB must return 403, not 502"
    );
    let stream_body = stream_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&stream_body)
            .unwrap()
            .contains("credential_placement_mismatch")
    );

    server.shutdown().await;
}
