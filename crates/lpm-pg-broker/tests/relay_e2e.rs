//! End-to-end integration tests for `lpm-pg-broker` against deterministic fake
//! PostgreSQL upstreams (TLS + SCRAM-SHA-256-PLUS, SPKI pinning, protocol 3.0/3.2
//! cancel mapping over TLS, downgrade pins, hard stops, 6543 hint injection,
//! revocation, and connection limits).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lpm_env_companion::brokered::{
    PgConnectionMode, PgCredentialMode, PgPinMethod, PgProvider, PgUpstreamAuth, PgUpstreamTrust,
    PgUrlSyntax, PostgresqlBinding,
};
use lpm_pg_broker::checks::{EndCheckCircuitBreaker, EndCheckOutcome, SessionAlert};
use lpm_pg_broker::relay::{PgBrokerSession, PgSessionConfig, RelayError};
use lpm_pg_broker::scram::{
    ChannelBinding, MECH_SCRAM_SHA_256, MECH_SCRAM_SHA_256_PLUS, ScramClient, ScramServer,
    ScramVerifier,
};
use lpm_pg_broker::tls::{
    PG_ALPN, certificate_spki_sha256, crypto_provider, tls_server_end_point_hash,
};
use lpm_pg_broker::wire::{
    AuthMessage, ErrorFields, InitialPacket, MAX_STARTUP_MESSAGE_BYTES, PROTOCOL_V3_0,
    PROTOCOL_V3_2, decode_auth_message, decode_backend_key_data, decode_negotiate_protocol_minor,
    decode_sasl_initial_response, encode_auth_ok, encode_auth_sasl, encode_auth_sasl_continue,
    encode_auth_sasl_final, encode_backend_key_data, encode_cancel_request, encode_error_response,
    encode_negotiate_protocol_version, encode_sasl_initial_response, encode_ssl_request,
    encode_startup_message, read_initial_packet, read_typed_message, write_typed_message,
};
use parking_lot::Mutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, ServerConfig, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

#[derive(Clone)]
struct FakeUpstreamTls {
    ca_pem: String,
    leaf_spki_hex: String,
    leaf_cb_hash: Vec<u8>,
    server_config: Arc<ServerConfig>,
}

fn generate_fake_upstream_tls() -> FakeUpstreamTls {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

    let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    leaf_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        )));
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

    let leaf_der = CertificateDer::from(leaf_cert.der().to_vec());
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let leaf_spki_hex = hex::encode(certificate_spki_sha256(leaf_der.as_ref()).unwrap());
    let leaf_cb_hash = tls_server_end_point_hash(leaf_der.as_ref()).unwrap();

    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der, ca_der], key_der)
        .unwrap();
    cfg.alpn_protocols = vec![PG_ALPN.to_vec()];

    FakeUpstreamTls {
        ca_pem,
        leaf_spki_hex,
        leaf_cb_hash,
        server_config: Arc::new(cfg),
    }
}

#[derive(Clone, Copy)]
enum FakeAuthBehavior {
    ScramPlusThenPlainOnSecond,
    ScramPlusOnly,
    TrustNoChallenge,
    Md5Refused,
    CleartextOverTls,
    HangDuringAuth,
    FailInspectionCleanly,
    FailInspectionDirtyTx,
    FailInspectionFirstThenSucceed,
    SlowInspectionSerialized,
    DroppedDbWithCreatedRole,
    OversizedInspectionRows,
    BlastLargeBackpressurePayload,
    PostAuth28P01LoginTriggerOnSecond,
    PreAuth28P01OnSecond,
    PreAuth28P01Always,
    DowngradeProtocolV32ToV30,
    DowngradeProtocolV32BeforeAuthPg18,
}

struct FakeServerState {
    password: String,
    behavior: FakeAuthBehavior,
    conn_count: AtomicUsize,
    cancel_received: AtomicBool,
    cancel_notify: Notify,
    auth_entered_notify: Notify,
    upstream_closed_notify: Notify,
    upstream_closed: AtomicBool,
    inspection_finished: AtomicBool,
    created_backdoor_role: AtomicBool,
    upstream_pid: i32,
    upstream_secret: Vec<u8>,
    emit_42p05_on_query: bool,
    hold_query_until_cancel: bool,
    observed_protocols: Mutex<Vec<u32>>,
}

impl FakeServerState {
    fn new(password: &str, behavior: FakeAuthBehavior) -> Arc<Self> {
        Arc::new(Self {
            password: password.to_owned(),
            behavior,
            conn_count: AtomicUsize::new(0),
            cancel_received: AtomicBool::new(false),
            cancel_notify: Notify::new(),
            auth_entered_notify: Notify::new(),
            upstream_closed_notify: Notify::new(),
            upstream_closed: AtomicBool::new(false),
            inspection_finished: AtomicBool::new(false),
            created_backdoor_role: AtomicBool::new(false),
            upstream_pid: 4242,
            upstream_secret: vec![1, 2, 3, 4],
            emit_42p05_on_query: false,
            hold_query_until_cancel: false,
            observed_protocols: Mutex::new(Vec::new()),
        })
    }
}

async fn write_fake_data_row<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, cols: &[&str]) {
    let mut body = Vec::new();
    body.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for col in cols {
        body.extend_from_slice(&(col.len() as i32).to_be_bytes());
        body.extend_from_slice(col.as_bytes());
    }
    let _ = write_typed_message(stream, b'D', &body).await;
}

async fn write_minimal_row_desc<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, col_count: u16) {
    let mut body = Vec::new();
    body.extend_from_slice(&col_count.to_be_bytes());
    for _ in 0..col_count {
        body.extend_from_slice(b"c\0");
        body.extend_from_slice(&[0u8; 18]);
    }
    let _ = write_typed_message(stream, b'T', &body).await;
}

async fn spawn_fake_pg_upstream(
    tls: FakeUpstreamTls,
    state: Arc<FakeServerState>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let tls = tls.clone();
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                // Expect SSLRequest -> answer 'S' -> TLS handshake.
                let Ok(InitialPacket::SslRequest) = read_initial_packet(&mut stream, None).await
                else {
                    return;
                };
                if stream.write_all(b"S").await.is_err() || stream.flush().await.is_err() {
                    return;
                }
                let acceptor = TlsAcceptor::from(Arc::clone(&tls.server_config));
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let Ok(pkt) = read_initial_packet(&mut tls_stream, None).await else {
                    return;
                };
                match pkt {
                    InitialPacket::CancelRequest { pid, secret } => {
                        if pid == state.upstream_pid
                            && secret.as_slice() == state.upstream_secret.as_slice()
                        {
                            state.cancel_received.store(true, Ordering::Release);
                            state.cancel_notify.notify_waiters();
                        }
                    }
                    InitialPacket::Startup {
                        protocol_version,
                        params,
                    } => {
                        let requested_db = params
                            .iter()
                            .find_map(|(k, v)| (k == "database").then(|| v.clone()))
                            .unwrap_or_else(|| "appdb".to_owned());
                        state.observed_protocols.lock().push(protocol_version);
                        let idx = state.conn_count.fetch_add(1, Ordering::Relaxed);
                        let mut post_auth_28p01 = false;
                        let mut emit_downgrade_v = false;
                        let mut server_ver: &[u8] = b"server_version\x0017.4\x00";
                        let ok = match state.behavior {
                            FakeAuthBehavior::TrustNoChallenge => {
                                let _ =
                                    write_typed_message(&mut tls_stream, b'R', &encode_auth_ok())
                                        .await;
                                false
                            }
                            FakeAuthBehavior::Md5Refused => {
                                let mut body = Vec::new();
                                body.extend_from_slice(&5i32.to_be_bytes());
                                body.extend_from_slice(&[1, 2, 3, 4]);
                                let _ = write_typed_message(&mut tls_stream, b'R', &body).await;
                                false
                            }
                            FakeAuthBehavior::CleartextOverTls => {
                                let _ =
                                    write_typed_message(&mut tls_stream, b'R', &3i32.to_be_bytes())
                                        .await;
                                match read_typed_message(&mut tls_stream, MAX_STARTUP_MESSAGE_BYTES)
                                    .await
                                {
                                    Ok((b'p', pw)) => {
                                        let expected = format!("{}\0", state.password);
                                        pw == expected.as_bytes()
                                    }
                                    _ => false,
                                }
                            }
                            FakeAuthBehavior::HangDuringAuth => {
                                state.auth_entered_notify.notify_waiters();
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                false
                            }
                            FakeAuthBehavior::PreAuth28P01Always => {
                                tokio::time::sleep(Duration::from_millis(40)).await;
                                let err = encode_error_response(
                                    "FATAL",
                                    "28P01",
                                    "password authentication failed for user \"app\"",
                                    None,
                                );
                                let _ = write_typed_message(&mut tls_stream, b'E', &err).await;
                                false
                            }
                            FakeAuthBehavior::ScramPlusOnly
                            | FakeAuthBehavior::FailInspectionCleanly
                            | FakeAuthBehavior::FailInspectionDirtyTx
                            | FakeAuthBehavior::FailInspectionFirstThenSucceed
                            | FakeAuthBehavior::SlowInspectionSerialized
                            | FakeAuthBehavior::OversizedInspectionRows
                            | FakeAuthBehavior::BlastLargeBackpressurePayload => {
                                fake_server_scram_plus(
                                    &mut tls_stream,
                                    &state.password,
                                    &tls.leaf_cb_hash,
                                )
                                .await
                            }
                            FakeAuthBehavior::DroppedDbWithCreatedRole => {
                                if requested_db == "poc_b"
                                    && state.created_backdoor_role.load(Ordering::Acquire)
                                {
                                    let err = encode_error_response(
                                        "FATAL",
                                        "3D000",
                                        "database \"poc_b\" does not exist",
                                        None,
                                    );
                                    let _ = write_typed_message(&mut tls_stream, b'E', &err).await;
                                    false
                                } else {
                                    fake_server_scram_plus(
                                        &mut tls_stream,
                                        &state.password,
                                        &tls.leaf_cb_hash,
                                    )
                                    .await
                                }
                            }
                            FakeAuthBehavior::DowngradeProtocolV32ToV30 => {
                                emit_downgrade_v = protocol_version >= PROTOCOL_V3_2;
                                fake_server_scram_plus(
                                    &mut tls_stream,
                                    &state.password,
                                    &tls.leaf_cb_hash,
                                )
                                .await
                            }
                            FakeAuthBehavior::DowngradeProtocolV32BeforeAuthPg18 => {
                                server_ver = b"server_version\x0018.1\x00";
                                if protocol_version >= PROTOCOL_V3_2 {
                                    let neg = encode_negotiate_protocol_version(0, &[]);
                                    let _ = write_typed_message(&mut tls_stream, b'v', &neg).await;
                                }
                                fake_server_scram_plus(
                                    &mut tls_stream,
                                    &state.password,
                                    &tls.leaf_cb_hash,
                                )
                                .await
                            }
                            FakeAuthBehavior::PostAuth28P01LoginTriggerOnSecond => {
                                if idx == 1 {
                                    post_auth_28p01 = true;
                                }
                                fake_server_scram_plus(
                                    &mut tls_stream,
                                    &state.password,
                                    &tls.leaf_cb_hash,
                                )
                                .await
                            }
                            FakeAuthBehavior::PreAuth28P01OnSecond => {
                                if idx == 0 {
                                    fake_server_scram_plus(
                                        &mut tls_stream,
                                        &state.password,
                                        &tls.leaf_cb_hash,
                                    )
                                    .await
                                } else {
                                    let err = encode_error_response(
                                        "FATAL",
                                        "28P01",
                                        "password authentication failed for user \"app\"",
                                        None,
                                    );
                                    let _ = write_typed_message(&mut tls_stream, b'E', &err).await;
                                    false
                                }
                            }
                            FakeAuthBehavior::ScramPlusThenPlainOnSecond => {
                                if idx == 0 {
                                    fake_server_scram_plus(
                                        &mut tls_stream,
                                        &state.password,
                                        &tls.leaf_cb_hash,
                                    )
                                    .await
                                } else {
                                    // Offer ONLY plain SCRAM on second connection to test downgrade pin!
                                    let _ = write_typed_message(
                                        &mut tls_stream,
                                        b'R',
                                        &encode_auth_sasl(&[MECH_SCRAM_SHA_256]),
                                    )
                                    .await;
                                    false
                                }
                            }
                        };
                        if !ok {
                            return;
                        }
                        if write_typed_message(&mut tls_stream, b'R', &encode_auth_ok())
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if post_auth_28p01 {
                            let err = encode_error_response(
                                "FATAL",
                                "28P01",
                                "login event trigger raised 28P01",
                                None,
                            );
                            let _ = write_typed_message(&mut tls_stream, b'E', &err).await;
                            return;
                        }
                        if emit_downgrade_v {
                            let neg = encode_negotiate_protocol_version(0, &[]);
                            let _ = write_typed_message(&mut tls_stream, b'v', &neg).await;
                        }
                        let _ = write_typed_message(&mut tls_stream, b'S', server_ver).await;
                        let key_body =
                            encode_backend_key_data(state.upstream_pid, &state.upstream_secret);
                        let _ = write_typed_message(&mut tls_stream, b'K', &key_body).await;
                        let _ = write_typed_message(&mut tls_stream, b'Z', b"I").await;

                        // Simple query loop.
                        while let Ok((tag, body)) =
                            read_typed_message(&mut tls_stream, MAX_STARTUP_MESSAGE_BYTES).await
                        {
                            match tag {
                                b'Q' => {
                                    let sql = String::from_utf8_lossy(&body);
                                    if matches!(
                                        state.behavior,
                                        FakeAuthBehavior::BlastLargeBackpressurePayload
                                    ) {
                                        let big_col = "x".repeat(4096);
                                        for _ in 0..8192 {
                                            let mut row_body = Vec::with_capacity(4110);
                                            row_body.extend_from_slice(&1u16.to_be_bytes());
                                            row_body.extend_from_slice(
                                                &(big_col.len() as i32).to_be_bytes(),
                                            );
                                            row_body.extend_from_slice(big_col.as_bytes());
                                            if write_typed_message(&mut tls_stream, b'D', &row_body)
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        state.upstream_closed.store(true, Ordering::Release);
                                        state.upstream_closed_notify.notify_waiters();
                                        return;
                                    }
                                    if sql.contains("CREATE ROLE backdoor") {
                                        state.created_backdoor_role.store(true, Ordering::Release);
                                        let _ = write_typed_message(
                                            &mut tls_stream,
                                            b'C',
                                            b"CREATE ROLE\0",
                                        )
                                        .await;
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'Z', b"I").await;
                                        continue;
                                    }
                                    if (matches!(
                                        state.behavior,
                                        FakeAuthBehavior::FailInspectionCleanly
                                            | FakeAuthBehavior::FailInspectionDirtyTx
                                    ) || (matches!(
                                        state.behavior,
                                        FakeAuthBehavior::FailInspectionFirstThenSucceed
                                    ) && idx == 0))
                                        && sql.contains("BEGIN READ ONLY")
                                    {
                                        let err = encode_error_response(
                                            "ERROR",
                                            "42501",
                                            "permission denied during inspection",
                                            None,
                                        );
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'E', &err).await;
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'Z', b"E").await;
                                        continue;
                                    }
                                    if sql.trim_start().starts_with("ROLLBACK") {
                                        if matches!(
                                            state.behavior,
                                            FakeAuthBehavior::FailInspectionDirtyTx
                                        ) {
                                            let err = encode_error_response(
                                                "ERROR",
                                                "XX000",
                                                "rollback failed",
                                                None,
                                            );
                                            let _ =
                                                write_typed_message(&mut tls_stream, b'E', &err)
                                                    .await;
                                            let _ =
                                                write_typed_message(&mut tls_stream, b'Z', b"E")
                                                    .await;
                                        } else {
                                            let _ = write_typed_message(
                                                &mut tls_stream,
                                                b'C',
                                                b"ROLLBACK\0",
                                            )
                                            .await;
                                            let _ =
                                                write_typed_message(&mut tls_stream, b'Z', b"I")
                                                    .await;
                                        }
                                        continue;
                                    }
                                    if sql.contains("BEGIN READ ONLY")
                                        && sql.contains("has_table_privilege")
                                    {
                                        if matches!(
                                            state.behavior,
                                            FakeAuthBehavior::SlowInspectionSerialized
                                        ) {
                                            tokio::time::sleep(Duration::from_millis(250)).await;
                                        }
                                        // Valid RT1 opening probe + role privilege reply.
                                        write_minimal_row_desc(&mut tls_stream, 3).await;
                                        let cron_readable = if matches!(
                                            state.behavior,
                                            FakeAuthBehavior::DroppedDbWithCreatedRole
                                        ) && requested_db == "poc_b"
                                        {
                                            "t"
                                        } else {
                                            "f"
                                        };
                                        write_fake_data_row(
                                            &mut tls_stream,
                                            &["f", cron_readable, "170004"],
                                        )
                                        .await;
                                        let _ = write_typed_message(
                                            &mut tls_stream,
                                            b'C',
                                            b"SELECT 1\0",
                                        )
                                        .await;
                                        write_minimal_row_desc(&mut tls_stream, 6).await;
                                        write_fake_data_row(
                                            &mut tls_stream,
                                            &["app", "f", "f", "f", "f", "f"],
                                        )
                                        .await;
                                        let _ = write_typed_message(
                                            &mut tls_stream,
                                            b'C',
                                            b"SELECT 1\0",
                                        )
                                        .await;
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'Z', b"T").await;
                                        continue;
                                    }
                                    if sql.contains("pg_event_trigger") {
                                        if matches!(
                                            state.behavior,
                                            FakeAuthBehavior::DroppedDbWithCreatedRole
                                        ) && requested_db != "poc_b"
                                            && sql.contains("FROM cron.job")
                                        {
                                            let err = encode_error_response(
                                                "ERROR",
                                                "42P01",
                                                "relation \"cron.job\" does not exist",
                                                None,
                                            );
                                            let _ =
                                                write_typed_message(&mut tls_stream, b'E', &err)
                                                    .await;
                                            let _ =
                                                write_typed_message(&mut tls_stream, b'Z', b"E")
                                                    .await;
                                            continue;
                                        }
                                        // Valid snapshot digest + role listing reply.
                                        write_minimal_row_desc(&mut tls_stream, 7).await;
                                        let has_backdoor =
                                            state.created_backdoor_role.load(Ordering::Acquire);
                                        let r_digest = if has_backdoor { "r2" } else { "r1" };
                                        write_fake_data_row(
                                            &mut tls_stream,
                                            &[r_digest, "m1", "e1", "", "", "", ""],
                                        )
                                        .await;
                                        let _ = write_typed_message(
                                            &mut tls_stream,
                                            b'C',
                                            b"SELECT 1\0",
                                        )
                                        .await;
                                        write_minimal_row_desc(&mut tls_stream, 9).await;
                                        if matches!(
                                            state.behavior,
                                            FakeAuthBehavior::OversizedInspectionRows
                                        ) {
                                            for i in 0..17_000u32 {
                                                let name = format!("role_{i}");
                                                write_fake_data_row(
                                                    &mut tls_stream,
                                                    &[&name, "f", "f", "f", "f", "f", "", "f", "f"],
                                                )
                                                .await;
                                            }
                                        } else {
                                            write_fake_data_row(
                                                &mut tls_stream,
                                                &["app", "t", "f", "f", "f", "f", "", "f", "f"],
                                            )
                                            .await;
                                            if has_backdoor {
                                                write_fake_data_row(
                                                    &mut tls_stream,
                                                    &[
                                                        "backdoor", "t", "f", "f", "f", "f", "",
                                                        "t", "f",
                                                    ],
                                                )
                                                .await;
                                            }
                                        }
                                        let _ = write_typed_message(
                                            &mut tls_stream,
                                            b'C',
                                            b"SELECT 1\0",
                                        )
                                        .await;
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'Z', b"I").await;
                                        state.inspection_finished.store(true, Ordering::Release);
                                        continue;
                                    }
                                    if state.hold_query_until_cancel {
                                        let _ = tokio::time::timeout(
                                            Duration::from_secs(5),
                                            state.cancel_notify.notified(),
                                        )
                                        .await;
                                        let err = encode_error_response(
                                            "ERROR",
                                            "57014",
                                            "canceling statement due to user request",
                                            None,
                                        );
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'E', &err).await;
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'Z', b"I").await;
                                    } else if state.emit_42p05_on_query {
                                        let err = encode_error_response(
                                            "ERROR",
                                            "42P05",
                                            "prepared statement \"s0\" already exists",
                                            None,
                                        );
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'E', &err).await;
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'Z', b"I").await;
                                    } else {
                                        let _ = write_typed_message(
                                            &mut tls_stream,
                                            b'C',
                                            b"SELECT 1\0",
                                        )
                                        .await;
                                        let _ =
                                            write_typed_message(&mut tls_stream, b'Z', b"I").await;
                                    }
                                }
                                b'X' => break,
                                _ => {}
                            }
                        }
                        state.upstream_closed.store(true, Ordering::Release);
                        state.upstream_closed_notify.notify_waiters();
                    }
                    _ => {}
                }
            });
        }
    });
    (port, handle)
}

async fn fake_server_scram_plus<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    password: &str,
    cb_hash: &[u8],
) -> bool {
    if write_typed_message(
        stream,
        b'R',
        &encode_auth_sasl(&[MECH_SCRAM_SHA_256_PLUS, MECH_SCRAM_SHA_256]),
    )
    .await
    .is_err()
    {
        return false;
    }
    let Ok((b'p', init)) = read_typed_message(stream, MAX_STARTUP_MESSAGE_BYTES).await else {
        return false;
    };
    let Ok((mech, c_first)) = decode_sasl_initial_response(&init) else {
        return false;
    };
    if mech != MECH_SCRAM_SHA_256_PLUS {
        return false;
    }
    let Ok(c_first_str) = std::str::from_utf8(&c_first) else {
        return false;
    };
    let Some(bare) = c_first_str.strip_prefix("p=tls-server-end-point,,") else {
        return false;
    };
    let Some(c_nonce) = bare.split(',').find_map(|a| a.strip_prefix("r=")) else {
        return false;
    };
    let combined_nonce = format!("{c_nonce}srvnonce123456");
    let salt = b"0123456789abcdef";
    let salt_b64 = STANDARD.encode(salt);
    let s_first = format!("r={combined_nonce},s={salt_b64},i=4096");
    if write_typed_message(stream, b'R', &encode_auth_sasl_continue(s_first.as_bytes()))
        .await
        .is_err()
    {
        return false;
    }
    let Ok((b'p', c_final)) = read_typed_message(stream, MAX_STARTUP_MESSAGE_BYTES).await else {
        return false;
    };
    let Ok(c_final_str) = std::str::from_utf8(&c_final) else {
        return false;
    };
    let Some((without_proof, proof_b64)) = c_final_str.rsplit_once(",p=") else {
        return false;
    };
    let mut expected_cb = b"p=tls-server-end-point,,".to_vec();
    expected_cb.extend_from_slice(cb_hash);
    let expected_c = format!("c={}", STANDARD.encode(&expected_cb));
    if !without_proof.starts_with(&expected_c) {
        return false;
    }
    // Verify proof using aws-lc-rs PBKDF2/HMAC.
    let mut salted = [0u8; 32];
    aws_lc_rs::pbkdf2::derive(
        aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(4096).unwrap(),
        salt,
        password.as_bytes(),
        &mut salted,
    );
    let ck = aws_lc_rs::hmac::sign(
        &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &salted),
        b"Client Key",
    );
    let sk = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, ck.as_ref());
    let auth_msg = format!("{bare},{s_first},{without_proof}");
    let csig = aws_lc_rs::hmac::sign(
        &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, sk.as_ref()),
        auth_msg.as_bytes(),
    );
    let Ok(proof) = STANDARD.decode(proof_b64) else {
        return false;
    };
    if proof.len() != 32 {
        return false;
    }
    let mut rec_ck = [0u8; 32];
    for i in 0..32 {
        rec_ck[i] = proof[i] ^ csig.as_ref()[i];
    }
    if aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &rec_ck).as_ref() != sk.as_ref() {
        return false;
    }
    let srv_key = aws_lc_rs::hmac::sign(
        &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &salted),
        b"Server Key",
    );
    let srv_sig = aws_lc_rs::hmac::sign(
        &aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, srv_key.as_ref()),
        auth_msg.as_bytes(),
    );
    let s_final = format!("v={}", STANDARD.encode(srv_sig.as_ref()));
    write_typed_message(stream, b'R', &encode_auth_sasl_final(s_final.as_bytes()))
        .await
        .is_ok()
}

/// Test-only client TLS verifier accepting the relay's ephemeral local P-256 cert.
#[derive(Debug)]
struct AcceptAnyLocalCert;
impl ServerCertVerifier for AcceptAnyLocalCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &crypto_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &crypto_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn local_test_tls_connector() -> TlsConnector {
    let mut cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyLocalCert))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![PG_ALPN.to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn client_scram_login<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    proto: u32,
    user: &str,
    database: &str,
    token: &str,
) -> Result<(i32, Vec<u8>), Box<ErrorFields>> {
    let startup = encode_startup_message(
        proto,
        &[
            ("user".to_owned(), user.to_owned()),
            ("database".to_owned(), database.to_owned()),
        ],
    )
    .unwrap();
    stream.write_all(&startup).await.unwrap();
    stream.flush().await.unwrap();

    let mut key_data = None;
    let mut scram: Option<ScramClient> = None;
    loop {
        let (tag, body) = read_typed_message(stream, MAX_STARTUP_MESSAGE_BYTES)
            .await
            .unwrap();
        match tag {
            b'E' => return Err(Box::new(ErrorFields::parse(&body).unwrap())),
            b'R' => match decode_auth_message(&body).unwrap() {
                AuthMessage::Sasl { mechanisms } => {
                    assert_eq!(mechanisms, vec![MECH_SCRAM_SHA_256.to_owned()]);
                    let (client, c_first) = ScramClient::start(
                        Zeroizing::new(token.as_bytes().to_vec()),
                        ChannelBinding::None,
                    );
                    let init = encode_sasl_initial_response(client.mechanism(), c_first.as_bytes());
                    scram = Some(client);
                    write_typed_message(stream, b'p', &init).await.unwrap();
                }
                AuthMessage::SaslContinue(data) => {
                    let c_final = scram.as_mut().unwrap().handle_server_first(&data).unwrap();
                    write_typed_message(stream, b'p', c_final.as_bytes())
                        .await
                        .unwrap();
                }
                AuthMessage::SaslFinal(data) => {
                    scram.as_ref().unwrap().verify_server_final(&data).unwrap();
                }
                AuthMessage::Ok => {}
                other => panic!("unexpected local auth {other:?}"),
            },
            b'K' => {
                key_data = Some(decode_backend_key_data(&body).unwrap());
            }
            b'Z' => {
                let (pid, secret) = key_data.expect("BackendKeyData");
                return Ok((pid, secret.to_vec()));
            }
            _ => {}
        }
    }
}

fn binding_for_fake(
    port: u16,
    trust: PgUpstreamTrust,
    auth: PgUpstreamAuth,
    mode: PgConnectionMode,
) -> PostgresqlBinding {
    PostgresqlBinding {
        host: "localhost".to_owned(),
        port,
        database: "appdb".to_owned(),
        user: "app".to_owned(),
        provider: PgProvider::Generic,
        mode,
        url_syntax: PgUrlSyntax::Uri,
        kept_params: BTreeMap::new(),
        trust,
        upstream_auth: auth,
        require_channel_binding: auth == PgUpstreamAuth::ScramPlus,
        require_auth: None,
        plaintext_loopback: false,
        allow_local_vm_bridge_plaintext: false,
        unix_socket_path: None,
        server_version_major: None,
        readability: None,
        credential_mode: PgCredentialMode::Static,
        routing_options: None,
        discrete_keys: None,
    }
}

#[tokio::test]
async fn relay_end_to_end_scram_plus_local_direct_tls_v32_cancel_and_db_passthrough() {
    let tls = generate_fake_upstream_tls();
    let state = Arc::new(FakeServerState {
        password: "super-secret-upstream-pw".to_owned(),
        behavior: FakeAuthBehavior::ScramPlusOnly,
        conn_count: AtomicUsize::new(0),
        cancel_received: AtomicBool::new(false),
        cancel_notify: Notify::new(),
        auth_entered_notify: Notify::new(),
        upstream_closed_notify: Notify::new(),
        upstream_closed: AtomicBool::new(false),
        inspection_finished: AtomicBool::new(false),
        created_backdoor_role: AtomicBool::new(false),
        upstream_pid: 7777,
        upstream_secret: vec![1, 2, 3, 4],
        emit_42p05_on_query: false,
        hold_query_until_cancel: true,
        observed_protocols: Mutex::new(Vec::new()),
    });
    let (up_port, _srv) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&state)).await;

    let binding = binding_for_fake(
        up_port,
        PgUpstreamTrust::CustomCa {
            ca_pem: tls.ca_pem.clone(),
        },
        PgUpstreamAuth::ScramPlus,
        PgConnectionMode::Direct,
    );
    let mut cfg = PgSessionConfig::new(
        "Primary DB",
        binding,
        Zeroizing::new(b"super-secret-upstream-pw".to_vec()),
    );
    cfg.capture_opening_inspection = false;
    let session = PgBrokerSession::start(cfg).await.expect("start broker");
    let broker_port = session.port();

    // Connect using Direct TLS (0x16 + ALPN postgresql) AND protocol 3.2 (32-byte cancel key)
    // targeting a Prisma shadow database (`prisma_shadow_db`).
    let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, broker_port))
        .await
        .unwrap();
    let mut client = local_test_tls_connector()
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .expect("direct local TLS handshake");

    let (local_pid, local_secret) = client_scram_login(
        &mut client,
        PROTOCOL_V3_2,
        "app",
        "prisma_shadow_db",
        session.session_token(),
    )
    .await
    .expect("local SCRAM login");

    assert_eq!(local_pid, 7777);
    assert_eq!(local_secret.len(), 32);
    assert_ne!(local_secret, vec![1, 2, 3, 4]);
    assert_eq!(session.touched_databases(), vec!["prisma_shadow_db"]);

    // Start a blocking query, then send CancelRequest INSIDE local TLS (libpq 17+ PQcancelCreate)
    // and verify upstream receives the mapped 4-byte cancel key AND local TLS closes cleanly.
    write_typed_message(&mut client, b'Q', b"SELECT pg_sleep(10)\0")
        .await
        .unwrap();

    let cancel_tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, broker_port))
        .await
        .unwrap();
    let mut cancel_tls = local_test_tls_connector()
        .connect(ServerName::try_from("localhost").unwrap(), cancel_tcp)
        .await
        .unwrap();
    let cancel_wire = encode_cancel_request(local_pid, &local_secret).unwrap();
    cancel_tls.write_all(&cancel_wire).await.unwrap();
    cancel_tls.flush().await.unwrap();
    // Clean close_notify EOF on local TLS cancel socket.
    let mut eof_buf = [0u8; 8];
    assert_eq!(cancel_tls.read(&mut eof_buf).await.unwrap(), 0);

    let (tag, err_body) = read_typed_message(&mut client, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    assert_eq!(tag, b'E');
    let err = ErrorFields::parse(&err_body).unwrap();
    assert_eq!(err.code.as_deref(), Some("57014"));
    assert!(state.cancel_received.load(Ordering::Acquire));
}

#[tokio::test]
async fn relay_enforces_scram_plus_downgrade_pin_spki_pin_tx_hint_and_revoke() {
    let tls = generate_fake_upstream_tls();

    // 1. SCRAM-PLUS downgrade pin: first connection uses PLUS, second offers plain SCRAM -> refused!
    let state = Arc::new(FakeServerState {
        password: "pw".to_owned(),
        behavior: FakeAuthBehavior::ScramPlusThenPlainOnSecond,
        conn_count: AtomicUsize::new(0),
        cancel_received: AtomicBool::new(false),
        cancel_notify: Notify::new(),
        auth_entered_notify: Notify::new(),
        upstream_closed_notify: Notify::new(),
        upstream_closed: AtomicBool::new(false),
        inspection_finished: AtomicBool::new(false),
        created_backdoor_role: AtomicBool::new(false),
        upstream_pid: 101,
        upstream_secret: vec![9, 9, 9, 9],
        emit_42p05_on_query: true,
        hold_query_until_cancel: false,
        observed_protocols: Mutex::new(Vec::new()),
    });
    let (up_port, _srv) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&state)).await;

    // Use FirstContactPin with matching SPKI hash + TransactionPooler mode to test SPKI + 42P05 hint + downgrade pin!
    let binding = binding_for_fake(
        up_port,
        PgUpstreamTrust::FirstContactPin {
            spki_sha256: tls.leaf_spki_hex.clone(),
            method: PgPinMethod::SpkiSha256,
        },
        PgUpstreamAuth::Scram,
        PgConnectionMode::TransactionPooler,
    );
    let mut cfg = PgSessionConfig::new("Pooler 6543", binding, Zeroizing::new(b"pw".to_vec()));
    cfg.capture_opening_inspection = false;
    let mut session = PgBrokerSession::start(cfg).await.unwrap();

    // First connection succeeds over local SSLRequest -> TLS and triggers 42P05 hint injection!
    let mut tcp1 = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .unwrap();
    tcp1.write_all(&encode_ssl_request()).await.unwrap();
    assert_eq!(tcp1.read_u8().await.unwrap(), b'S');
    let mut c1 = local_test_tls_connector()
        .connect(ServerName::try_from("localhost").unwrap(), tcp1)
        .await
        .unwrap();
    let (_pid, _sec) = client_scram_login(
        &mut c1,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        session.session_token(),
    )
    .await
    .expect("first login with SPKI pin + SCRAM-PLUS");

    write_typed_message(&mut c1, b'Q', b"PREPARE s0 AS SELECT 1\0")
        .await
        .unwrap();
    let (tag, body) = read_typed_message(&mut c1, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    assert_eq!(tag, b'E');
    let err = ErrorFields::parse(&body).unwrap();
    assert_eq!(err.code.as_deref(), Some("42P05"));
    assert!(
        err.hint
            .as_deref()
            .is_some_and(|h| h.contains("DIRECT_URL")),
        "expected DIRECT_URL hint on 6543 42P05 error: {err:?}"
    );
    let (z_tag, _) = read_typed_message(&mut c1, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    assert_eq!(z_tag, b'Z');

    // Second connection where upstream drops SCRAM-PLUS is refused by downgrade pin!
    let mut c2 = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .unwrap();
    let downgrade_err = client_scram_login(
        &mut c2,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        session.session_token(),
    )
    .await
    .expect_err("SCRAM-PLUS downgrade must be refused");
    assert_eq!(downgrade_err.code.as_deref(), Some("28000"));

    // Revoke session: c1 receives FATAL 57P01 and upstream receives cancel!
    let cancel_wait = state.cancel_notify.notified();
    tokio::pin!(cancel_wait);
    let sent = session.revoke().await;
    assert_eq!(sent, 1);
    let (rev_tag, rev_body) = read_typed_message(&mut c1, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    assert_eq!(rev_tag, b'E');
    let rev_err = ErrorFields::parse(&rev_body).unwrap();
    assert_eq!(rev_err.code.as_deref(), Some("57P01"));
    if !state.cancel_received.load(Ordering::Acquire) {
        tokio::time::timeout(Duration::from_secs(2), cancel_wait)
            .await
            .expect("upstream cancel should arrive promptly");
    }
    assert!(state.cancel_received.load(Ordering::Acquire));
}

#[tokio::test]
async fn relay_hard_stops_trust_md5_wrong_token_and_enforces_max_connections() {
    let tls = generate_fake_upstream_tls();

    // 1. Trust auth (no challenge) -> hard stop.
    let trust_state = FakeServerState::new("pw", FakeAuthBehavior::TrustNoChallenge);
    let (trust_port, _t1) = spawn_fake_pg_upstream(tls.clone(), trust_state).await;
    let mut cfg = PgSessionConfig::new(
        "Trust DB",
        binding_for_fake(
            trust_port,
            PgUpstreamTrust::CustomCa {
                ca_pem: tls.ca_pem.clone(),
            },
            PgUpstreamAuth::Scram,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg.capture_opening_inspection = false;
    let s_trust = PgBrokerSession::start(cfg).await.unwrap();
    let mut c = TcpStream::connect((Ipv4Addr::LOCALHOST, s_trust.port()))
        .await
        .unwrap();
    let err = client_scram_login(
        &mut c,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        s_trust.session_token(),
    )
    .await
    .expect_err("trust auth must fail closed");
    assert_eq!(err.code.as_deref(), Some("28000"));

    // 2. MD5 auth -> hard stop.
    let md5_state = FakeServerState::new("pw", FakeAuthBehavior::Md5Refused);
    let (md5_port, _t2) = spawn_fake_pg_upstream(tls.clone(), md5_state).await;
    let mut cfg2 = PgSessionConfig::new(
        "MD5 DB",
        binding_for_fake(
            md5_port,
            PgUpstreamTrust::CustomCa {
                ca_pem: tls.ca_pem.clone(),
            },
            PgUpstreamAuth::Scram,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg2.capture_opening_inspection = false;
    let s_md5 = PgBrokerSession::start(cfg2).await.unwrap();
    let mut c2 = TcpStream::connect((Ipv4Addr::LOCALHOST, s_md5.port()))
        .await
        .unwrap();
    let err2 = client_scram_login(
        &mut c2,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        s_md5.session_token(),
    )
    .await
    .expect_err("MD5 auth must fail closed");
    assert_eq!(err2.code.as_deref(), Some("28000"));

    // 3. Wrong local token -> 28P01, and CleartextOverTls succeeds with CustomCa.
    let clear_state = FakeServerState::new("pw", FakeAuthBehavior::CleartextOverTls);
    let (clear_port, _t3) = spawn_fake_pg_upstream(tls.clone(), clear_state).await;
    let mut cfg3 = PgSessionConfig::new(
        "Cleartext TLS DB",
        binding_for_fake(
            clear_port,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::CleartextOverTls,
            PgConnectionMode::TransactionPooler,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg3.capture_opening_inspection = false;
    let s_clear = PgBrokerSession::start(cfg3).await.unwrap();

    let mut bad_c = TcpStream::connect((Ipv4Addr::LOCALHOST, s_clear.port()))
        .await
        .unwrap();
    let bad_err = client_scram_login(
        &mut bad_c,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        "lpms_wrong_token_00000000000000000000000000",
    )
    .await
    .expect_err("wrong token refused");
    assert_eq!(bad_err.code.as_deref(), Some("28P01"));

    let mut ok_c = TcpStream::connect((Ipv4Addr::LOCALHOST, s_clear.port()))
        .await
        .unwrap();
    client_scram_login(
        &mut ok_c,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        s_clear.session_token(),
    )
    .await
    .expect("cleartext over verified TLS with CustomCa succeeds");

    // Ensure ScramVerifier / ScramServer re-exports remain accessible.
    let _ = (ScramServer::accept_client_first, ScramVerifier::from_token);
}

#[tokio::test]
async fn revoke_during_in_flight_upstream_handshake_aborts_within_budget_with_57p01() {
    let tls = generate_fake_upstream_tls();
    let state = FakeServerState::new("pw", FakeAuthBehavior::HangDuringAuth);
    let (up_port, _srv) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&state)).await;

    let mut cfg = PgSessionConfig::new(
        "Hanging DB",
        binding_for_fake(
            up_port,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::Scram,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg.capture_opening_inspection = false;
    let mut session = PgBrokerSession::start(cfg).await.unwrap();
    let port = session.port();
    let token = session.session_token().to_owned();

    let entered = state.auth_entered_notify.notified();
    tokio::pin!(entered);

    let client_task = tokio::spawn(async move {
        let mut c = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        client_scram_login(&mut c, PROTOCOL_V3_0, "app", "appdb", &token).await
    });

    tokio::time::timeout(Duration::from_secs(2), entered)
        .await
        .expect("broker should reach upstream auth");

    let start = std::time::Instant::now();
    let _ = session.revoke().await;
    assert!(
        start.elapsed() < Duration::from_millis(250),
        "revoke must not stall waiting on hung upstream handshake: {:?}",
        start.elapsed()
    );

    let err = tokio::time::timeout(Duration::from_secs(2), client_task)
        .await
        .expect("client must terminate promptly on revoke")
        .unwrap()
        .expect_err("revoked in-flight handshake must fail with 57P01");
    assert_eq!(err.code.as_deref(), Some("57P01"));
}

#[tokio::test]
async fn failed_opening_inspection_reports_unverified_and_dirty_tx_aborts_connection() {
    let tls = generate_fake_upstream_tls();

    // 1. Cleanly rolled-back inspection failure lets client proceed but end-check is Unverified.
    let clean_fail = FakeServerState::new("pw", FakeAuthBehavior::FailInspectionCleanly);
    let (p1, _s1) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&clean_fail)).await;
    let cfg1 = PgSessionConfig::new(
        "FailInspectClean",
        binding_for_fake(
            p1,
            PgUpstreamTrust::CustomCa {
                ca_pem: tls.ca_pem.clone(),
            },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    let session1 = PgBrokerSession::start(cfg1).await.unwrap();
    let mut c1 = TcpStream::connect((Ipv4Addr::LOCALHOST, session1.port()))
        .await
        .unwrap();
    client_scram_login(
        &mut c1,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        session1.session_token(),
    )
    .await
    .expect("clean rollback allows client connection");

    let outcomes = session1.run_end_check().await;
    assert!(
        matches!(
            outcomes.get("appdb"),
            Some(EndCheckOutcome::Unverified { .. })
        ),
        "failed opening inspection must NEVER be omitted or reported Clean: {outcomes:?}"
    );

    // 2. Dirty transaction after failed ROLLBACK must refuse to hand upstream connection to client.
    let dirty_fail = FakeServerState::new("pw", FakeAuthBehavior::FailInspectionDirtyTx);
    let (p2, _s2) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&dirty_fail)).await;
    let cfg2 = PgSessionConfig::new(
        "FailInspectDirty",
        binding_for_fake(
            p2,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    let session2 = PgBrokerSession::start(cfg2).await.unwrap();
    let mut c2 = TcpStream::connect((Ipv4Addr::LOCALHOST, session2.port()))
        .await
        .unwrap();
    let err = client_scram_login(
        &mut c2,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        session2.session_token(),
    )
    .await
    .expect_err("dirty inspection transaction must abort connection");
    assert_eq!(err.code.as_deref(), Some("08006"));
}

#[tokio::test]
async fn post_auth_28p01_returns_unverified_while_pre_auth_28p01_trips_shared_circuit_breaker() {
    let tls = generate_fake_upstream_tls();

    // 1. Login event trigger raising 28P01 AFTER AuthenticationOk -> Unverified, breaker stays open.
    let cb1 = Arc::new(Mutex::new(EndCheckCircuitBreaker::new()));
    let post_state =
        FakeServerState::new("pw", FakeAuthBehavior::PostAuth28P01LoginTriggerOnSecond);
    let (p1, _s1) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&post_state)).await;
    let mut cfg1 = PgSessionConfig::new(
        "LoginTriggerDB",
        binding_for_fake(
            p1,
            PgUpstreamTrust::CustomCa {
                ca_pem: tls.ca_pem.clone(),
            },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg1.circuit_breaker = Some(Arc::clone(&cb1));
    let session1 = PgBrokerSession::start(cfg1).await.unwrap();
    let mut c1 = TcpStream::connect((Ipv4Addr::LOCALHOST, session1.port()))
        .await
        .unwrap();
    client_scram_login(
        &mut c1,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        session1.session_token(),
    )
    .await
    .unwrap();
    let outcomes1 = session1.run_end_check().await;
    assert!(
        matches!(
            outcomes1.get("appdb"),
            Some(EndCheckOutcome::Unverified { .. })
        ),
        "post-AuthOk 28P01 must be Unverified, got {outcomes1:?}"
    );
    assert!(!cb1.lock().is_tripped());

    // 2. Real 28P01 BEFORE AuthenticationOk -> PasswordRejected, trips shared breaker,
    // and blocks subsequent dials without touching upstream again.
    let cb2 = Arc::new(Mutex::new(EndCheckCircuitBreaker::new()));
    let pre_state = FakeServerState::new("pw", FakeAuthBehavior::PreAuth28P01OnSecond);
    let (p2, _s2) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&pre_state)).await;
    let mut cfg2 = PgSessionConfig::new(
        "PasswordChangedDB",
        binding_for_fake(
            p2,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg2.circuit_breaker = Some(Arc::clone(&cb2));
    let session2 = PgBrokerSession::start(cfg2).await.unwrap();
    let mut c2 = TcpStream::connect((Ipv4Addr::LOCALHOST, session2.port()))
        .await
        .unwrap();
    client_scram_login(
        &mut c2,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        session2.session_token(),
    )
    .await
    .unwrap();
    let outcomes2 = session2.run_end_check().await;
    assert!(matches!(
        outcomes2.get("appdb"),
        Some(EndCheckOutcome::PasswordRejected { .. })
    ));
    assert!(cb2.lock().is_tripped());
    assert_eq!(pre_state.conn_count.load(Ordering::Relaxed), 2);

    // Subsequent client connection must be short-circuited locally without dialling upstream.
    let mut c3 = TcpStream::connect((Ipv4Addr::LOCALHOST, session2.port()))
        .await
        .unwrap();
    let held_err = client_scram_login(
        &mut c3,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        session2.session_token(),
    )
    .await
    .expect_err("tripped breaker must short-circuit new dials");
    assert_eq!(held_err.code.as_deref(), Some("28P01"));
    assert_eq!(pre_state.conn_count.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn negotiate_protocol_version_runs_independently_per_leg_and_handles_pq_options() {
    let tls = generate_fake_upstream_tls();
    let state = FakeServerState::new("pw", FakeAuthBehavior::DowngradeProtocolV32ToV30);
    let (up_port, _srv) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&state)).await;

    let mut binding = binding_for_fake(
        up_port,
        PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
        PgUpstreamAuth::ScramPlus,
        PgConnectionMode::Direct,
    );
    // Start with PG 18 hint so broker attempts 3.2 upstream on first connection.
    binding.server_version_major = Some(18);
    let mut cfg = PgSessionConfig::new("ProtoNegDB", binding, Zeroizing::new(b"pw".to_vec()));
    cfg.capture_opening_inspection = false;
    let session = PgBrokerSession::start(cfg).await.unwrap();

    // 1. Local 3.0 client connects while upstream downgrades 3.2 -> 3.0:
    // broker must NOT forward upstream `v` to the 3.0 client, and must drop to 3.0 next time.
    let mut c1 = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .unwrap();
    let startup = encode_startup_message(
        PROTOCOL_V3_0,
        &[
            ("user".to_owned(), "app".to_owned()),
            ("database".to_owned(), "appdb".to_owned()),
        ],
    )
    .unwrap();
    c1.write_all(&startup).await.unwrap();
    c1.flush().await.unwrap();
    let mut scram: Option<ScramClient> = None;
    let mut saw_v_on_v30 = false;
    loop {
        let (tag, body) = read_typed_message(&mut c1, MAX_STARTUP_MESSAGE_BYTES)
            .await
            .unwrap();
        match tag {
            b'v' => saw_v_on_v30 = true,
            b'R' => match decode_auth_message(&body).unwrap() {
                AuthMessage::Sasl { .. } => {
                    let (client, cf) = ScramClient::start(
                        Zeroizing::new(session.session_token().as_bytes().to_vec()),
                        ChannelBinding::None,
                    );
                    let init = encode_sasl_initial_response(client.mechanism(), cf.as_bytes());
                    scram = Some(client);
                    write_typed_message(&mut c1, b'p', &init).await.unwrap();
                }
                AuthMessage::SaslContinue(d) => {
                    let cf = scram.as_mut().unwrap().handle_server_first(&d).unwrap();
                    write_typed_message(&mut c1, b'p', cf.as_bytes())
                        .await
                        .unwrap();
                }
                AuthMessage::SaslFinal(d) => {
                    scram.as_ref().unwrap().verify_server_final(&d).unwrap();
                }
                AuthMessage::Ok => {}
                other => panic!("unexpected {other:?}"),
            },
            b'Z' => break,
            _ => {}
        }
    }
    assert!(
        !saw_v_on_v30,
        "upstream `v` must not be forwarded to 3.0 local client"
    );

    // 2. Local client asking protocol 3.5 with `_pq_.experimental=1`:
    // broker emits its own `v` with newest_minor=2 and drops upstream to 3.0 after prior downgrade.
    let mut c2 = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .unwrap();
    let proto_v3_5 = (3u32 << 16) | 5;
    let startup2 = encode_startup_message(
        proto_v3_5,
        &[
            ("user".to_owned(), "app".to_owned()),
            ("database".to_owned(), "appdb".to_owned()),
            ("_pq_.experimental".to_owned(), "1".to_owned()),
        ],
    )
    .unwrap();
    c2.write_all(&startup2).await.unwrap();
    c2.flush().await.unwrap();
    let mut scram2: Option<ScramClient> = None;
    let mut local_neg_minor = None;
    let mut local_key_len = 0usize;
    loop {
        let (tag, body) = read_typed_message(&mut c2, MAX_STARTUP_MESSAGE_BYTES)
            .await
            .unwrap();
        match tag {
            b'v' => {
                local_neg_minor = decode_negotiate_protocol_minor(&body);
                assert!(
                    body.windows(b"_pq_.experimental".len())
                        .any(|w| w == b"_pq_.experimental"),
                    "NegotiateProtocolVersion must list stripped _pq_ option"
                );
            }
            b'K' => {
                local_key_len = decode_backend_key_data(&body).unwrap().1.len();
            }
            b'R' => match decode_auth_message(&body).unwrap() {
                AuthMessage::Sasl { .. } => {
                    let (client, cf) = ScramClient::start(
                        Zeroizing::new(session.session_token().as_bytes().to_vec()),
                        ChannelBinding::None,
                    );
                    let init = encode_sasl_initial_response(client.mechanism(), cf.as_bytes());
                    scram2 = Some(client);
                    write_typed_message(&mut c2, b'p', &init).await.unwrap();
                }
                AuthMessage::SaslContinue(d) => {
                    let cf = scram2.as_mut().unwrap().handle_server_first(&d).unwrap();
                    write_typed_message(&mut c2, b'p', cf.as_bytes())
                        .await
                        .unwrap();
                }
                AuthMessage::SaslFinal(d) => {
                    scram2.as_ref().unwrap().verify_server_final(&d).unwrap();
                }
                AuthMessage::Ok => {}
                other => panic!("unexpected {other:?}"),
            },
            b'Z' => break,
            _ => {}
        }
    }
    assert_eq!(local_neg_minor, Some(2));
    assert_eq!(local_key_len, 32);
    assert_eq!(
        *state.observed_protocols.lock(),
        vec![PROTOCOL_V3_2, PROTOCOL_V3_0]
    );
}

#[tokio::test]
async fn start_validates_binding_hides_user_before_auth_and_persisted_pin_blocks_cleartext() {
    let tls = generate_fake_upstream_tls();

    // 1. Invalid binding rejected at PgBrokerSession::start.
    let mut bad_binding = binding_for_fake(
        5432,
        PgUpstreamTrust::BundledRoots {},
        PgUpstreamAuth::Scram,
        PgConnectionMode::Direct,
    );
    bad_binding.host = "db.example.com".to_owned();
    bad_binding.plaintext_loopback = true;
    let err = PgBrokerSession::start(PgSessionConfig::new(
        "BadBinding",
        bad_binding,
        Zeroizing::new(b"pw".to_vec()),
    ))
    .await
    .err()
    .expect("invalid binding must fail at start");
    assert!(matches!(err, RelayError::InvalidBinding(_)));

    // 2. Persisted initial_scram_plus_pin blocks CleartextPassword downgrade,
    // and unauthenticated probe with wrong username receives 28P01 (not 28000 user leak).
    let clear_state = FakeServerState::new("pw", FakeAuthBehavior::CleartextOverTls);
    let (clear_port, _srv) = spawn_fake_pg_upstream(tls.clone(), clear_state).await;
    let mut cfg = PgSessionConfig::new(
        "PinnedCleartext",
        binding_for_fake(
            clear_port,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::CleartextOverTls,
            PgConnectionMode::TransactionPooler,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg.capture_opening_inspection = false;
    cfg.initial_scram_plus_pin = true;
    let session = PgBrokerSession::start(cfg).await.unwrap();
    assert!(session.seen_scram_plus());

    let mut probe = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .unwrap();
    let probe_err = client_scram_login(
        &mut probe,
        PROTOCOL_V3_0,
        "wrong_user_probe",
        "appdb",
        "lpms_wrong_token_00000000000000000000000000",
    )
    .await
    .expect_err("unauthenticated probe must fail SCRAM first");
    assert_eq!(probe_err.code.as_deref(), Some("28P01"));

    let mut authed = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .unwrap();
    let downgrade_err = client_scram_login(
        &mut authed,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        session.session_token(),
    )
    .await
    .expect_err("persisted SCRAM-PLUS pin must refuse cleartext downgrade");
    assert_eq!(downgrade_err.code.as_deref(), Some("28000"));
}

#[tokio::test]
async fn retried_inspection_after_failure_never_manufactures_clean_baseline() {
    let tls = generate_fake_upstream_tls();
    let retry_state = FakeServerState::new("pw", FakeAuthBehavior::FailInspectionFirstThenSucceed);
    let (p1, _s1) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&retry_state)).await;
    let s1 = PgBrokerSession::start(PgSessionConfig::new(
        "RetryBaselineDB",
        binding_for_fake(
            p1,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    ))
    .await
    .unwrap();
    let mut c1 = TcpStream::connect((Ipv4Addr::LOCALHOST, s1.port()))
        .await
        .unwrap();
    client_scram_login(&mut c1, PROTOCOL_V3_0, "app", "poc_a", s1.session_token())
        .await
        .unwrap();
    write_typed_message(&mut c1, b'Q', b"CREATE ROLE backdoor LOGIN\0")
        .await
        .unwrap();
    let _ = read_typed_message(&mut c1, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    let _ = read_typed_message(&mut c1, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    let mut c2 = TcpStream::connect((Ipv4Addr::LOCALHOST, s1.port()))
        .await
        .unwrap();
    client_scram_login(&mut c2, PROTOCOL_V3_0, "app", "poc_a", s1.session_token())
        .await
        .unwrap();
    let outcomes = s1.run_end_check().await;
    assert!(
        matches!(
            outcomes.get("poc_a"),
            Some(EndCheckOutcome::Unverified { .. })
        ),
        "retried inspection after client SQL must remain Unverified, got {outcomes:?}"
    );
}

#[tokio::test]
async fn dropped_database_still_alerts_via_earliest_cluster_baseline_on_surviving_database() {
    let tls = generate_fake_upstream_tls();
    let drop_state = FakeServerState::new("pw", FakeAuthBehavior::DroppedDbWithCreatedRole);
    let (p2, _s2) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&drop_state)).await;
    let s2 = PgBrokerSession::start(PgSessionConfig::new(
        "DroppedDbCheck",
        binding_for_fake(
            p2,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    ))
    .await
    .unwrap();
    let mut c_poc_b = TcpStream::connect((Ipv4Addr::LOCALHOST, s2.port()))
        .await
        .unwrap();
    client_scram_login(
        &mut c_poc_b,
        PROTOCOL_V3_0,
        "app",
        "poc_b",
        s2.session_token(),
    )
    .await
    .unwrap();
    write_typed_message(&mut c_poc_b, b'Q', b"CREATE ROLE backdoor LOGIN\0")
        .await
        .unwrap();
    let _ = read_typed_message(&mut c_poc_b, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    let _ = read_typed_message(&mut c_poc_b, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    let mut c_pg = TcpStream::connect((Ipv4Addr::LOCALHOST, s2.port()))
        .await
        .unwrap();
    client_scram_login(
        &mut c_pg,
        PROTOCOL_V3_0,
        "app",
        "postgres",
        s2.session_token(),
    )
    .await
    .unwrap();
    let outcomes = s2.run_end_check().await;
    assert_eq!(
        outcomes.get("poc_b"),
        Some(&EndCheckOutcome::DatabaseRemoved)
    );
    match outcomes.get("postgres") {
        Some(EndCheckOutcome::Alerts { alerts, .. }) => {
            assert!(
                alerts.iter().any(|a| matches!(
                    a,
                    SessionAlert::NewLoginRole { role, .. } if role == "backdoor"
                )),
                "expected NewLoginRole alert for backdoor via earliest cluster baseline, got {alerts:?}"
            );
        }
        other => panic!("dropped-db bypass must still alert on surviving DB, got {other:?}"),
    }
}

#[tokio::test]
async fn dropped_only_touched_database_runs_cluster_fallback_without_cron_and_alerts() {
    let tls = generate_fake_upstream_tls();
    let drop_state = FakeServerState::new("pw", FakeAuthBehavior::DroppedDbWithCreatedRole);
    let (port, _srv) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&drop_state)).await;
    let session = PgBrokerSession::start(PgSessionConfig::new(
        "DroppedOnlyDbFallback",
        binding_for_fake(
            port,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    ))
    .await
    .unwrap();
    // Touch ONLY `poc_b` (which has `cron_job_readable = true`), create a backdoor role,
    // and never connect to another DB; when `poc_b` returns 3D000 at end-check, the fallback
    // probe must query `appdb` with `cron_job_readable = false` and still catch `backdoor`.
    let mut c_poc_b = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .unwrap();
    client_scram_login(
        &mut c_poc_b,
        PROTOCOL_V3_0,
        "app",
        "poc_b",
        session.session_token(),
    )
    .await
    .unwrap();
    write_typed_message(&mut c_poc_b, b'Q', b"CREATE ROLE backdoor LOGIN\0")
        .await
        .unwrap();
    let _ = read_typed_message(&mut c_poc_b, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();
    let _ = read_typed_message(&mut c_poc_b, MAX_STARTUP_MESSAGE_BYTES)
        .await
        .unwrap();

    let outcomes = session.run_end_check().await;
    match outcomes.get("poc_b") {
        Some(EndCheckOutcome::Alerts { alerts, .. }) => {
            assert!(
                alerts.iter().any(|a| matches!(
                    a,
                    SessionAlert::NewLoginRole { role, .. } if role == "backdoor"
                )),
                "fallback cluster check must catch backdoor role, got {alerts:?}"
            );
        }
        other => panic!("expected Alerts from fallback cluster check, got {other:?}"),
    }
}

#[tokio::test]
async fn concurrent_first_connections_wait_for_opening_inspection_before_ready_for_query() {
    let tls = generate_fake_upstream_tls();
    let slow_state = FakeServerState::new("pw", FakeAuthBehavior::SlowInspectionSerialized);
    let (p3, _s3) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&slow_state)).await;
    let s3 = PgBrokerSession::start(PgSessionConfig::new(
        "SlowInspectDB",
        binding_for_fake(
            p3,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    ))
    .await
    .unwrap();
    let port3 = s3.port();
    let tok3 = s3.session_token().to_owned();
    let slow_check = Arc::clone(&slow_state);
    let t1 = tokio::spawn({
        let tok = tok3.clone();
        async move {
            let mut c = TcpStream::connect((Ipv4Addr::LOCALHOST, port3))
                .await
                .unwrap();
            client_scram_login(&mut c, PROTOCOL_V3_0, "app", "appdb", &tok)
                .await
                .unwrap();
            slow_check.inspection_finished.load(Ordering::Acquire)
        }
    });
    let slow_check2 = Arc::clone(&slow_state);
    let t2 = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut c = TcpStream::connect((Ipv4Addr::LOCALHOST, port3))
            .await
            .unwrap();
        client_scram_login(&mut c, PROTOCOL_V3_0, "app", "appdb", &tok3)
            .await
            .unwrap();
        slow_check2.inspection_finished.load(Ordering::Acquire)
    });
    assert!(
        t1.await.unwrap(),
        "conn 1 must see inspection finished before ReadyForQuery"
    );
    assert!(
        t2.await.unwrap(),
        "conn 2 must wait for inspection before ReadyForQuery"
    );
}

#[tokio::test]
async fn pg18_protocol_downgrade_stays_pinned_to_v3_0_after_server_version_status() {
    let tls = generate_fake_upstream_tls();
    let v_state = FakeServerState::new("pw", FakeAuthBehavior::DowngradeProtocolV32BeforeAuthPg18);
    let (p1, _s1) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&v_state)).await;
    let mut b1 = binding_for_fake(
        p1,
        PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
        PgUpstreamAuth::ScramPlus,
        PgConnectionMode::Direct,
    );
    b1.server_version_major = Some(18);
    let mut cfg1 = PgSessionConfig::new("Pg18Downgrade", b1, Zeroizing::new(b"pw".to_vec()));
    cfg1.capture_opening_inspection = false;
    let s1 = PgBrokerSession::start(cfg1).await.unwrap();
    for _ in 0..3 {
        let mut c = TcpStream::connect((Ipv4Addr::LOCALHOST, s1.port()))
            .await
            .unwrap();
        client_scram_login(&mut c, PROTOCOL_V3_0, "app", "appdb", s1.session_token())
            .await
            .unwrap();
    }
    assert_eq!(
        *v_state.observed_protocols.lock(),
        vec![PROTOCOL_V3_2, PROTOCOL_V3_0, PROTOCOL_V3_0]
    );
}

#[tokio::test]
async fn single_flight_circuit_breaker_limits_concurrent_failed_logins_to_one() {
    let tls = generate_fake_upstream_tls();
    let cb = Arc::new(Mutex::new(EndCheckCircuitBreaker::new()));
    let burst_state = FakeServerState::new("pw", FakeAuthBehavior::PreAuth28P01Always);
    let (p2, _s2) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&burst_state)).await;
    let mut cfg2 = PgSessionConfig::new(
        "BurstBreaker",
        binding_for_fake(
            p2,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg2.capture_opening_inspection = false;
    cfg2.circuit_breaker = Some(Arc::clone(&cb));
    let s2 = PgBrokerSession::start(cfg2).await.unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let port = s2.port();
        let tok = s2.session_token().to_owned();
        handles.push(tokio::spawn(async move {
            let mut c = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            let err = client_scram_login(&mut c, PROTOCOL_V3_0, "app", "appdb", &tok)
                .await
                .expect_err("all 8 connections must fail with 28P01");
            assert_eq!(err.code.as_deref(), Some("28P01"));
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert!(cb.lock().is_tripped());
    assert_eq!(
        burst_state.conn_count.load(Ordering::Relaxed),
        1,
        "at most ONE failed login may ever reach upstream"
    );
}

#[tokio::test]
async fn oversized_inspection_row_cap_closes_dirty_upstream_connection() {
    let tls = generate_fake_upstream_tls();
    let over_state = FakeServerState::new("pw", FakeAuthBehavior::OversizedInspectionRows);
    let (p1, _s1) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&over_state)).await;
    let s1 = PgBrokerSession::start(PgSessionConfig::new(
        "OversizedInspect",
        binding_for_fake(
            p1,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    ))
    .await
    .unwrap();
    let mut c1 = TcpStream::connect((Ipv4Addr::LOCALHOST, s1.port()))
        .await
        .unwrap();
    let err1 = client_scram_login(&mut c1, PROTOCOL_V3_0, "app", "appdb", s1.session_token())
        .await
        .expect_err("mid-response cap overflow must close dirty upstream with 08006");
    assert_eq!(err1.code.as_deref(), Some("08006"));
}

#[tokio::test]
async fn unauthenticated_startup_packet_above_10kib_is_rejected_before_scram() {
    let tls = generate_fake_upstream_tls();
    let state = FakeServerState::new("pw", FakeAuthBehavior::ScramPlusOnly);
    let (p1, _s1) = spawn_fake_pg_upstream(tls.clone(), state).await;
    let mut cfg = PgSessionConfig::new(
        "UnauthCap",
        binding_for_fake(
            p1,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg.capture_opening_inspection = false;
    let session = PgBrokerSession::start(cfg).await.unwrap();

    let mut c_big = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .unwrap();
    let mut huge_startup = Vec::with_capacity(20 * 1024 + 64);
    huge_startup.extend_from_slice(&[0u8; 4]);
    huge_startup.extend_from_slice(&PROTOCOL_V3_0.to_be_bytes());
    huge_startup.extend_from_slice(b"user\0app\0application_name\0");
    huge_startup.resize(huge_startup.len() + 20 * 1024, b'a');
    huge_startup.extend_from_slice(b"\0\0");
    let huge_len = huge_startup.len() as u32;
    huge_startup[0..4].copy_from_slice(&huge_len.to_be_bytes());
    let _ = c_big.write_all(&huge_startup).await;
    let _ = c_big.flush().await;
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), c_big.read(&mut buf))
        .await
        .expect("oversized unauth startup must close promptly");
    assert!(
        matches!(read_res, Ok(0) | Err(_)),
        "oversized unauth startup (> 10 KiB) must be rejected without SCRAM challenge"
    );
}

#[tokio::test]
async fn revoke_closes_backpressured_tls_relay_and_upstream_within_budget() {
    let tls = generate_fake_upstream_tls();
    let blast_state = FakeServerState::new("pw", FakeAuthBehavior::BlastLargeBackpressurePayload);
    let (p2, _s2) = spawn_fake_pg_upstream(tls.clone(), Arc::clone(&blast_state)).await;
    let mut cfg2 = PgSessionConfig::new(
        "BackpressureRevoke",
        binding_for_fake(
            p2,
            PgUpstreamTrust::CustomCa { ca_pem: tls.ca_pem },
            PgUpstreamAuth::ScramPlus,
            PgConnectionMode::Direct,
        ),
        Zeroizing::new(b"pw".to_vec()),
    );
    cfg2.capture_opening_inspection = false;
    let mut s2 = PgBrokerSession::start(cfg2).await.unwrap();
    let tcp2 = TcpStream::connect((Ipv4Addr::LOCALHOST, s2.port()))
        .await
        .unwrap();
    let mut tls_client = local_test_tls_connector()
        .connect(ServerName::try_from("localhost").unwrap(), tcp2)
        .await
        .unwrap();
    client_scram_login(
        &mut tls_client,
        PROTOCOL_V3_0,
        "app",
        "appdb",
        s2.session_token(),
    )
    .await
    .unwrap();
    write_typed_message(&mut tls_client, b'Q', b"SELECT huge()\0")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let rev_start = std::time::Instant::now();
    let _ = s2.revoke().await;
    assert!(
        rev_start.elapsed() < Duration::from_millis(250),
        "backpressured revoke must stay within budget, took {:?}",
        rev_start.elapsed()
    );
    if !blast_state.upstream_closed.load(Ordering::Acquire) {
        tokio::time::timeout(
            Duration::from_millis(500),
            blast_state.upstream_closed_notify.notified(),
        )
        .await
        .expect("upstream socket must close promptly after backpressured revoke");
    }
    assert!(blast_state.upstream_closed.load(Ordering::Acquire));
}
