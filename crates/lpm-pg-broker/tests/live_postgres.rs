//! Live PostgreSQL integration test for `lpm-pg-broker`.
//!
//! Runs against a real PostgreSQL instance (14–18, Supabase Postgres image, or
//! Supavisor) whenever `LPM_PG_TEST_HOST` is set in the environment:
//! - `LPM_PG_TEST_HOST` (e.g. `127.0.0.1`)
//! - `LPM_PG_TEST_PORT` (default `5432`)
//! - `LPM_PG_TEST_USER` (default `postgres`)
//! - `LPM_PG_TEST_PASSWORD` (required when host is set)
//! - `LPM_PG_TEST_DB` (default `postgres`)
//! - `LPM_PG_TEST_CA_PEM` (optional path to CA PEM for verify-full TLS; if unset,
//!   uses `plaintext_loopback = true` on loopback)
//!
//! Skips cleanly with 0 failures when `LPM_PG_TEST_HOST` is not set so
//! offline `cargo test --workspace` stays fast and self-contained.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use lpm_env_companion::brokered::{
    PgConnectionMode, PgCredentialMode, PgProvider, PgUpstreamAuth, PgUpstreamTrust, PgUrlSyntax,
    PostgresqlBinding,
};
use lpm_pg_broker::checks::{EndCheckOutcome, SessionAlert, run_simple_query};
use lpm_pg_broker::relay::{PgBrokerSession, PgSessionConfig};
use lpm_pg_broker::scram::{ChannelBinding, MECH_SCRAM_SHA_256, ScramClient};
use lpm_pg_broker::wire::{
    AuthMessage, ErrorFields, MAX_STARTUP_MESSAGE_BYTES, PROTOCOL_V3_0, PROTOCOL_V3_2,
    decode_auth_message, decode_backend_key_data, encode_cancel_request,
    encode_sasl_initial_response, encode_startup_message, read_typed_message, write_typed_message,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use zeroize::Zeroizing;

#[tokio::test]
async fn live_postgres_opening_inspection_query_and_end_check_detects_new_login_role() {
    let Ok(host) = std::env::var("LPM_PG_TEST_HOST") else {
        return;
    };
    let port: u16 = std::env::var("LPM_PG_TEST_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5432);
    let user = std::env::var("LPM_PG_TEST_USER").unwrap_or_else(|_| "postgres".to_owned());
    let password = std::env::var("LPM_PG_TEST_PASSWORD")
        .expect("LPM_PG_TEST_PASSWORD must be set when LPM_PG_TEST_HOST is set");
    let database = std::env::var("LPM_PG_TEST_DB").unwrap_or_else(|_| "postgres".to_owned());
    let ca_pem = std::env::var("LPM_PG_TEST_CA_PEM")
        .ok()
        .map(|p| std::fs::read_to_string(p).expect("read LPM_PG_TEST_CA_PEM"));

    let (trust, plaintext_loopback, upstream_auth, require_cb) = match ca_pem {
        Some(pem) => (
            PgUpstreamTrust::CustomCa { ca_pem: pem },
            false,
            PgUpstreamAuth::ScramPlus,
            true,
        ),
        None => (
            PgUpstreamTrust::BundledRoots {},
            true,
            PgUpstreamAuth::Scram,
            false,
        ),
    };

    let binding = PostgresqlBinding {
        host,
        port,
        database: database.clone(),
        user: user.clone(),
        provider: PgProvider::Generic,
        mode: PgConnectionMode::Direct,
        url_syntax: PgUrlSyntax::Uri,
        kept_params: BTreeMap::new(),
        trust,
        upstream_auth,
        require_channel_binding: require_cb,
        require_auth: None,
        plaintext_loopback,
        allow_local_vm_bridge_plaintext: false,
        unix_socket_path: None,
        server_version_major: None,
        readability: None,
        credential_mode: PgCredentialMode::Static,
        routing_options: None,
        discrete_keys: None,
    };

    let cfg = PgSessionConfig::new(
        "Live Test PG",
        binding,
        Zeroizing::new(password.into_bytes()),
    );
    let mut session = PgBrokerSession::start(cfg)
        .await
        .expect("start live PG broker");

    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .expect("connect to local broker");

    let startup = encode_startup_message(
        PROTOCOL_V3_0,
        &[
            ("user".to_owned(), user.clone()),
            ("database".to_owned(), database.clone()),
            ("search_path".to_owned(), "public".to_owned()),
        ],
    )
    .unwrap();
    stream.write_all(&startup).await.unwrap();
    stream.flush().await.unwrap();

    let mut scram: Option<ScramClient> = None;
    let mut key_data = None;
    loop {
        let (tag, body) = read_typed_message(&mut stream, MAX_STARTUP_MESSAGE_BYTES)
            .await
            .unwrap();
        match tag {
            b'E' => panic!("unexpected login error: {:?}", ErrorFields::parse(&body)),
            b'R' => match decode_auth_message(&body).unwrap() {
                AuthMessage::Sasl { mechanisms } => {
                    assert_eq!(mechanisms, vec![MECH_SCRAM_SHA_256.to_owned()]);
                    let (client, c_first) = ScramClient::start(
                        Zeroizing::new(session.session_token().as_bytes().to_vec()),
                        ChannelBinding::None,
                    );
                    let init = encode_sasl_initial_response(client.mechanism(), c_first.as_bytes());
                    scram = Some(client);
                    write_typed_message(&mut stream, b'p', &init).await.unwrap();
                }
                AuthMessage::SaslContinue(data) => {
                    let c_final = scram.as_mut().unwrap().handle_server_first(&data).unwrap();
                    write_typed_message(&mut stream, b'p', c_final.as_bytes())
                        .await
                        .unwrap();
                }
                AuthMessage::SaslFinal(data) => {
                    scram.as_ref().unwrap().verify_server_final(&data).unwrap();
                }
                AuthMessage::Ok => {}
                other => panic!("unexpected auth {other:?}"),
            },
            b'K' => key_data = Some(decode_backend_key_data(&body).unwrap()),
            b'Z' => break,
            _ => {}
        }
    }
    let (local_pid, local_secret) = key_data.expect("BackendKeyData");
    assert_eq!(local_secret.len(), 4);
    if require_cb {
        assert!(
            session.seen_scram_plus(),
            "TLS live test must negotiate SCRAM-SHA-256-PLUS"
        );
    }

    // Verify opening inspection captured privilege report & snapshot.
    let report = session
        .privilege_report()
        .expect("opening privilege report captured");
    assert_eq!(report.role_name, user);
    assert!(session.opening_snapshots().contains_key(&database));

    // Verify live query works through the relay.
    let rows = run_simple_query(&mut stream, "SELECT 1 + 1;")
        .await
        .unwrap();
    assert_eq!(rows, vec![vec!["2".to_owned()]]);

    // Verify live CancelRequest terminates a running pg_sleep query with SQLSTATE 57014.
    write_typed_message(&mut stream, b'Q', b"SELECT pg_sleep(10);\0")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let mut cancel_conn = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .expect("connect cancel socket");
    let cancel_wire = encode_cancel_request(local_pid, &local_secret).unwrap();
    cancel_conn.write_all(&cancel_wire).await.unwrap();
    cancel_conn.flush().await.unwrap();
    drop(cancel_conn);
    let mut saw_57014 = false;
    loop {
        let (tag, body) = read_typed_message(&mut stream, MAX_STARTUP_MESSAGE_BYTES)
            .await
            .unwrap();
        if tag == b'E' {
            let fields = ErrorFields::parse(&body).unwrap();
            if fields.code.as_deref() == Some("57014") {
                saw_57014 = true;
            }
        } else if tag == b'Z' {
            break;
        }
    }
    assert!(
        saw_57014,
        "live CancelRequest should cancel pg_sleep with 57014"
    );

    // Verify a local protocol 3.2 client receives a 32-byte cancel key and can query live PG.
    let mut v32_stream = TcpStream::connect((Ipv4Addr::LOCALHOST, session.port()))
        .await
        .expect("connect v3.2 client");
    let v32_startup = encode_startup_message(
        PROTOCOL_V3_2,
        &[
            ("user".to_owned(), user.clone()),
            ("database".to_owned(), database.clone()),
        ],
    )
    .unwrap();
    v32_stream.write_all(&v32_startup).await.unwrap();
    v32_stream.flush().await.unwrap();
    let mut v32_scram: Option<ScramClient> = None;
    let mut v32_key_len = 0usize;
    loop {
        let (tag, body) = read_typed_message(&mut v32_stream, MAX_STARTUP_MESSAGE_BYTES)
            .await
            .unwrap();
        match tag {
            b'E' => panic!(
                "unexpected v3.2 login error: {:?}",
                ErrorFields::parse(&body)
            ),
            b'R' => match decode_auth_message(&body).unwrap() {
                AuthMessage::Sasl { .. } => {
                    let (client, cf) = ScramClient::start(
                        Zeroizing::new(session.session_token().as_bytes().to_vec()),
                        ChannelBinding::None,
                    );
                    let init = encode_sasl_initial_response(client.mechanism(), cf.as_bytes());
                    v32_scram = Some(client);
                    write_typed_message(&mut v32_stream, b'p', &init)
                        .await
                        .unwrap();
                }
                AuthMessage::SaslContinue(data) => {
                    let cf = v32_scram
                        .as_mut()
                        .unwrap()
                        .handle_server_first(&data)
                        .unwrap();
                    write_typed_message(&mut v32_stream, b'p', cf.as_bytes())
                        .await
                        .unwrap();
                }
                AuthMessage::SaslFinal(data) => {
                    v32_scram
                        .as_ref()
                        .unwrap()
                        .verify_server_final(&data)
                        .unwrap();
                }
                AuthMessage::Ok => {}
                other => panic!("unexpected v3.2 auth {other:?}"),
            },
            b'K' => v32_key_len = decode_backend_key_data(&body).unwrap().1.len(),
            b'Z' => break,
            _ => {}
        }
    }
    assert_eq!(v32_key_len, 32);
    let v32_rows = run_simple_query(&mut v32_stream, "SELECT 2 + 2;")
        .await
        .unwrap();
    assert_eq!(v32_rows, vec![vec!["4".to_owned()]]);
    let _ = write_typed_message(&mut v32_stream, b'X', &[]).await;
    drop(v32_stream);

    // End check on clean session reports Clean.
    let clean_outcomes = session.run_end_check().await;
    assert_eq!(clean_outcomes.get(&database), Some(&EndCheckOutcome::Clean));

    // Create a new login role through the session, then verify end-check alerts on it!
    let test_role = format!("lpm_test_login_{}", std::process::id());
    run_simple_query(
        &mut stream,
        &format!(
            "DROP ROLE IF EXISTS {test_role}; CREATE ROLE {test_role} LOGIN PASSWORD 'tmp_test_pw';"
        ),
    )
    .await
    .expect("create login role");

    let alert_outcomes = session.run_end_check().await;
    let outcome = alert_outcomes.get(&database).expect("outcome for db");
    match outcome {
        EndCheckOutcome::Alerts {
            alerts,
            hold_binding,
        } => {
            assert!(
                !hold_binding,
                "new login role alerts without holding binding"
            );
            assert!(
                alerts.iter().any(|a| matches!(
                    a,
                    SessionAlert::NewLoginRole { role, .. } if role == &test_role
                )),
                "expected NewLoginRole alert for {test_role}, got {alerts:?}"
            );
        }
        other => panic!("expected Alerts outcome, got {other:?}"),
    }

    // Clean up the test role.
    let _ = run_simple_query(&mut stream, &format!("DROP ROLE IF EXISTS {test_role};")).await;
    let _ = write_typed_message(&mut stream, b'X', &[]).await;
    let _ = session.revoke().await;
}
