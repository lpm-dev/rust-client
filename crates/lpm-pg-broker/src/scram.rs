//! Hand-written RFC 5802 / RFC 7677 SCRAM-SHA-256 and SCRAM-SHA-256-PLUS
//! server (local stand-in side) and client (upstream PostgreSQL side) built
//! directly on `aws-lc-rs` with constant-time proof checks and `Zeroizing`
//! secret buffers.

use std::num::NonZeroU32;

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::hmac;
use aws_lc_rs::pbkdf2;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand::Rng as _;
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::Zeroizing;

/// RFC 7677 / Appendix D default local SCRAM iteration count (<= 1.1 ms native).
pub const DEFAULT_LOCAL_SCRAM_ITERATIONS: u32 = 4096;
/// Maximum server iteration count accepted from upstream (guards CPU DoS).
pub const MAX_UPSTREAM_SCRAM_ITERATIONS: u32 = 1_000_000;
pub const MIN_UPSTREAM_SCRAM_ITERATIONS: u32 = 4096;

pub const MECH_SCRAM_SHA_256: &str = "SCRAM-SHA-256";
pub const MECH_SCRAM_SHA_256_PLUS: &str = "SCRAM-SHA-256-PLUS";

#[derive(Debug, Error)]
pub enum ScramError {
    #[error("malformed SCRAM message: {0}")]
    Malformed(String),
    #[error("SCRAM authentication failed")]
    AuthFailed,
    #[error("server signature verification failed")]
    InvalidServerSignature,
    #[error("unsupported SCRAM channel binding or mechanism: {0}")]
    Unsupported(String),
    #[error("SCRAM iteration count {0} is out of allowed range")]
    InvalidIterations(u32),
}

/// Precomputed SCRAM-SHA-256 verifier for a session's local stand-in token.
#[derive(Clone)]
pub struct ScramVerifier {
    salt: Vec<u8>,
    iterations: u32,
    stored_key: Zeroizing<[u8; 32]>,
    server_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for ScramVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScramVerifier")
            .field("iterations", &self.iterations)
            .field("salt_len", &self.salt.len())
            .finish()
    }
}

impl ScramVerifier {
    /// Derives a new random-salted SCRAM-SHA-256 verifier for `token`.
    pub fn from_token(token: &str, iterations: u32) -> Result<Self, ScramError> {
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        Self::from_token_and_salt(token, &salt, iterations)
    }

    pub fn from_token_and_salt(
        token: &str,
        salt: &[u8],
        iterations: u32,
    ) -> Result<Self, ScramError> {
        let iters = NonZeroU32::new(iterations)
            .filter(|&n| n.get() >= 1 && n.get() <= MAX_UPSTREAM_SCRAM_ITERATIONS)
            .ok_or(ScramError::InvalidIterations(iterations))?;
        let salted = hi_sha256(token.as_bytes(), salt, iters);
        let client_key = hmac_sha256(&*salted, b"Client Key");
        let stored_key = sha256_bytes(&*client_key);
        let server_key = hmac_sha256(&*salted, b"Server Key");
        Ok(Self {
            salt: salt.to_vec(),
            iterations,
            stored_key,
            server_key,
        })
    }
}

/// Local-side SCRAM-SHA-256 server state machine.
///
/// Offers `SCRAM-SHA-256` only (never `-PLUS` locally, per v1 §6).
pub struct ScramServer {
    verifier: ScramVerifier,
    combined_nonce: String,
    client_first_bare: String,
    server_first: String,
}

impl ScramServer {
    /// Processes `client-first-message` and returns `(ScramServer, server-first-message)`.
    pub fn accept_client_first(
        verifier: ScramVerifier,
        client_first: &[u8],
    ) -> Result<(Self, String), ScramError> {
        let mut server_nonce_raw = [0u8; 18];
        rand::rng().fill_bytes(&mut server_nonce_raw);
        let server_nonce = STANDARD.encode(server_nonce_raw);
        Self::accept_client_first_with_nonce(verifier, client_first, &server_nonce)
    }

    pub fn accept_client_first_with_nonce(
        verifier: ScramVerifier,
        client_first: &[u8],
        server_nonce: &str,
    ) -> Result<(Self, String), ScramError> {
        let text = std::str::from_utf8(client_first)
            .map_err(|_| ScramError::Malformed("non-UTF-8 client-first-message".to_owned()))?;
        // GS2 header: `n,,` or `y,,` (channel binding not offered locally; refuse `p=`).
        let (gs2_flag, rest) = text
            .split_once(',')
            .ok_or_else(|| ScramError::Malformed("missing GS2 header".to_owned()))?;
        if gs2_flag != "n" && gs2_flag != "y" {
            return Err(ScramError::Unsupported(format!(
                "local SCRAM does not support GS2 flag `{gs2_flag}`"
            )));
        }
        let (authzid, client_first_bare) = rest
            .split_once(',')
            .ok_or_else(|| ScramError::Malformed("missing GS2 authzid separator".to_owned()))?;
        if !authzid.is_empty() {
            return Err(ScramError::Unsupported(
                "local SCRAM does not support non-empty authzid".to_owned(),
            ));
        }

        let mut client_nonce = None;
        for attr in client_first_bare.split(',') {
            if let Some(r) = attr.strip_prefix("r=") {
                client_nonce = Some(r);
            } else if attr.starts_with("n=") {
                // Username is already validated in StartupMessage; SCRAM n= is ignored by PG.
            } else if attr.starts_with("m=") {
                return Err(ScramError::Unsupported(
                    "mandatory SCRAM extension not supported".to_owned(),
                ));
            }
        }
        let Some(c_nonce) = client_nonce else {
            return Err(ScramError::Malformed(
                "missing client nonce `r=`".to_owned(),
            ));
        };
        if c_nonce.is_empty() || c_nonce.len() > 256 || c_nonce.contains(',') {
            return Err(ScramError::Malformed("invalid client nonce".to_owned()));
        }

        let combined_nonce = format!("{c_nonce}{server_nonce}");
        let salt_b64 = STANDARD.encode(&verifier.salt);
        let server_first = format!("r={combined_nonce},s={salt_b64},i={}", verifier.iterations);
        Ok((
            Self {
                verifier,
                combined_nonce,
                client_first_bare: client_first_bare.to_owned(),
                server_first: server_first.clone(),
            },
            server_first,
        ))
    }

    /// Verifies `client-final-message` in constant time and returns `server-final-message`.
    pub fn finish(&self, client_final: &[u8]) -> Result<String, ScramError> {
        let text = std::str::from_utf8(client_final)
            .map_err(|_| ScramError::Malformed("non-UTF-8 client-final-message".to_owned()))?;
        let (without_proof, proof_part) = text
            .rsplit_once(",p=")
            .ok_or_else(|| ScramError::Malformed("missing client proof `p=`".to_owned()))?;

        let mut c_attr = None;
        let mut r_attr = None;
        for attr in without_proof.split(',') {
            if let Some(c) = attr.strip_prefix("c=") {
                c_attr = Some(c);
            } else if let Some(r) = attr.strip_prefix("r=") {
                r_attr = Some(r);
            }
        }
        let Some(c_b64) = c_attr else {
            return Err(ScramError::Malformed("missing `c=` attribute".to_owned()));
        };
        let gs2_bytes = STANDARD
            .decode(c_b64)
            .map_err(|_| ScramError::Malformed("invalid base64 in `c=`".to_owned()))?;
        if gs2_bytes != b"n,," && gs2_bytes != b"y,," {
            return Err(ScramError::AuthFailed);
        }
        if r_attr != Some(self.combined_nonce.as_str()) {
            return Err(ScramError::AuthFailed);
        }

        let proof_bytes = Zeroizing::new(
            STANDARD
                .decode(proof_part)
                .map_err(|_| ScramError::Malformed("invalid base64 in `p=`".to_owned()))?,
        );
        if proof_bytes.len() != 32 {
            return Err(ScramError::AuthFailed);
        }

        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, self.server_first, without_proof
        );
        let client_sig = hmac_sha256(&*self.verifier.stored_key, auth_message.as_bytes());
        let mut recovered_client_key = Zeroizing::new([0u8; 32]);
        for i in 0..32 {
            recovered_client_key[i] = proof_bytes[i] ^ client_sig[i];
        }
        let computed_stored_key = sha256_bytes(&*recovered_client_key);
        if computed_stored_key
            .as_slice()
            .ct_eq(self.verifier.stored_key.as_slice())
            .unwrap_u8()
            != 1
        {
            return Err(ScramError::AuthFailed);
        }

        let server_sig = hmac_sha256(&*self.verifier.server_key, auth_message.as_bytes());
        Ok(format!("v={}", STANDARD.encode(server_sig.as_slice())))
    }
}

/// Channel binding mode for upstream SCRAM client authentication.
#[derive(Debug, Clone)]
pub enum ChannelBinding {
    /// Plain `SCRAM-SHA-256` without TLS (gs2 header `n,,`).
    None,
    /// Plain `SCRAM-SHA-256` over TLS when server did not advertise `-PLUS` (gs2 header `y,,`).
    SupportedNotUsed,
    /// `SCRAM-SHA-256-PLUS` with `tls-server-end-point` certificate hash.
    TlsServerEndPoint(Vec<u8>),
}

/// Upstream SCRAM-SHA-256 / SCRAM-SHA-256-PLUS client state machine.
pub struct ScramClient {
    password: Zeroizing<Vec<u8>>,
    channel_binding: ChannelBinding,
    client_nonce: String,
    client_first_bare: String,
    expected_server_sig: Option<Zeroizing<[u8; 32]>>,
}

impl ScramClient {
    /// Starts a new SCRAM client exchange and returns `(ScramClient, client-first-message)`.
    pub fn start(password: Zeroizing<Vec<u8>>, channel_binding: ChannelBinding) -> (Self, String) {
        let mut nonce_raw = [0u8; 18];
        rand::rng().fill_bytes(&mut nonce_raw);
        let client_nonce = STANDARD.encode(nonce_raw);
        Self::start_with_nonce(password, channel_binding, client_nonce)
    }

    pub fn start_with_nonce(
        password: Zeroizing<Vec<u8>>,
        channel_binding: ChannelBinding,
        client_nonce: String,
    ) -> (Self, String) {
        let gs2_header = match &channel_binding {
            ChannelBinding::None => "n,,",
            ChannelBinding::SupportedNotUsed => "y,,",
            ChannelBinding::TlsServerEndPoint(_) => "p=tls-server-end-point,,",
        };
        let client_first_bare = format!("n=,r={client_nonce}");
        let client_first = format!("{gs2_header}{client_first_bare}");
        (
            Self {
                password,
                channel_binding,
                client_nonce,
                client_first_bare,
                expected_server_sig: None,
            },
            client_first,
        )
    }

    pub fn mechanism(&self) -> &'static str {
        match self.channel_binding {
            ChannelBinding::TlsServerEndPoint(_) => MECH_SCRAM_SHA_256_PLUS,
            ChannelBinding::None | ChannelBinding::SupportedNotUsed => MECH_SCRAM_SHA_256,
        }
    }

    /// Processes `server-first-message` and returns `client-final-message`.
    pub fn handle_server_first(&mut self, server_first: &[u8]) -> Result<String, ScramError> {
        let text = std::str::from_utf8(server_first)
            .map_err(|_| ScramError::Malformed("non-UTF-8 server-first-message".to_owned()))?;
        let mut combined_nonce = None;
        let mut salt_b64 = None;
        let mut iterations = None;

        for attr in text.split(',') {
            if let Some(r) = attr.strip_prefix("r=") {
                combined_nonce = Some(r);
            } else if let Some(s) = attr.strip_prefix("s=") {
                salt_b64 = Some(s);
            } else if let Some(i) = attr.strip_prefix("i=") {
                let parsed = i
                    .parse::<u32>()
                    .map_err(|_| ScramError::Malformed("invalid iteration count".to_owned()))?;
                iterations = Some(parsed);
            } else if attr.starts_with("m=") {
                return Err(ScramError::Unsupported(
                    "mandatory SCRAM extension from server not supported".to_owned(),
                ));
            }
        }

        let Some(r) = combined_nonce else {
            return Err(ScramError::Malformed(
                "missing server nonce `r=`".to_owned(),
            ));
        };
        if !r.starts_with(&self.client_nonce) || r.len() <= self.client_nonce.len() {
            return Err(ScramError::Malformed(
                "server nonce does not extend client nonce".to_owned(),
            ));
        }
        let Some(s_b64) = salt_b64 else {
            return Err(ScramError::Malformed("missing server salt `s=`".to_owned()));
        };
        let salt = STANDARD
            .decode(s_b64)
            .map_err(|_| ScramError::Malformed("invalid base64 salt".to_owned()))?;
        let Some(iters) = iterations else {
            return Err(ScramError::Malformed(
                "missing server iteration count `i=`".to_owned(),
            ));
        };
        if !(MIN_UPSTREAM_SCRAM_ITERATIONS..=MAX_UPSTREAM_SCRAM_ITERATIONS).contains(&iters) {
            return Err(ScramError::InvalidIterations(iters));
        }
        let iters_nz = NonZeroU32::new(iters).ok_or(ScramError::InvalidIterations(iters))?;

        let mut cb_input = Vec::new();
        match &self.channel_binding {
            ChannelBinding::None => cb_input.extend_from_slice(b"n,,"),
            ChannelBinding::SupportedNotUsed => cb_input.extend_from_slice(b"y,,"),
            ChannelBinding::TlsServerEndPoint(hash) => {
                cb_input.extend_from_slice(b"p=tls-server-end-point,,");
                cb_input.extend_from_slice(hash);
            }
        }
        let c_b64 = STANDARD.encode(&cb_input);
        let client_final_without_proof = format!("c={c_b64},r={r}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, text, client_final_without_proof
        );

        let salted = hi_sha256(&self.password, &salt, iters_nz);
        let client_key = hmac_sha256(&*salted, b"Client Key");
        let stored_key = sha256_bytes(&*client_key);
        let client_sig = hmac_sha256(&*stored_key, auth_message.as_bytes());
        let mut proof = Zeroizing::new([0u8; 32]);
        for idx in 0..32 {
            proof[idx] = client_key[idx] ^ client_sig[idx];
        }

        let server_key = hmac_sha256(&*salted, b"Server Key");
        let server_sig = hmac_sha256(&*server_key, auth_message.as_bytes());
        self.expected_server_sig = Some(server_sig);

        Ok(format!(
            "{client_final_without_proof},p={}",
            STANDARD.encode(proof.as_slice())
        ))
    }

    /// Verifies `server-final-message` (`v=<base64>`) in constant time.
    pub fn verify_server_final(&self, server_final: &[u8]) -> Result<(), ScramError> {
        let Some(expected) = &self.expected_server_sig else {
            return Err(ScramError::Malformed(
                "verify_server_final called before handle_server_first".to_owned(),
            ));
        };
        let text = std::str::from_utf8(server_final)
            .map_err(|_| ScramError::Malformed("non-UTF-8 server-final-message".to_owned()))?;
        let mut verifier_b64 = None;
        for attr in text.split(',') {
            if let Some(v) = attr.strip_prefix("v=") {
                verifier_b64 = Some(v);
            } else if attr.starts_with("e=") {
                return Err(ScramError::AuthFailed);
            }
        }
        let Some(v_b64) = verifier_b64 else {
            return Err(ScramError::Malformed(
                "missing server signature `v=`".to_owned(),
            ));
        };
        let got = STANDARD
            .decode(v_b64)
            .map_err(|_| ScramError::Malformed("invalid base64 in `v=`".to_owned()))?;
        if got.len() != 32 || got.as_slice().ct_eq(expected.as_slice()).unwrap_u8() != 1 {
            return Err(ScramError::InvalidServerSignature);
        }
        Ok(())
    }
}

fn hi_sha256(password: &[u8], salt: &[u8], iterations: NonZeroU32) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        password,
        &mut *out,
    );
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(tag.as_ref());
    out
}

fn sha256_bytes(data: &[u8]) -> Zeroizing<[u8; 32]> {
    let d = digest::digest(&SHA256, data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(d.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7677 Section 3 official SCRAM-SHA-256 test vector.
    #[test]
    fn scram_client_and_server_match_rfc_7677_test_vector() {
        let password = Zeroizing::new(b"pencil".to_vec());
        let client_nonce = "rOprNGfwEbeRWgbNEkqO".to_owned();
        let (mut client, c_first) =
            ScramClient::start_with_nonce(password, ChannelBinding::None, client_nonce);
        // RFC 7677 uses `n=user`, here we test both our `n=` and exact RFC vector math via server.
        assert_eq!(c_first, "n,,n=,r=rOprNGfwEbeRWgbNEkqO");

        // Exact RFC 7677 Section 3 verifier check using `n=user`.
        let salt = STANDARD.decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap();
        let verifier = ScramVerifier::from_token_and_salt("pencil", &salt, 4096).unwrap();
        let (server, s_first) = ScramServer::accept_client_first_with_nonce(
            verifier,
            b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
            "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        )
        .unwrap();
        assert_eq!(
            s_first,
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
        );
        let rfc_client_final = b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
        let s_final = server.finish(rfc_client_final).expect("RFC proof verifies");
        assert_eq!(s_final, "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=");

        // Full client <-> server round trip with our client.
        let verifier2 = ScramVerifier::from_token("pencil", 4096).unwrap();
        let (server2, s_first2) =
            ScramServer::accept_client_first(verifier2, c_first.as_bytes()).unwrap();
        let c_final2 = client.handle_server_first(s_first2.as_bytes()).unwrap();
        let s_final2 = server2.finish(c_final2.as_bytes()).unwrap();
        client.verify_server_final(s_final2.as_bytes()).unwrap();
    }

    #[test]
    fn scram_server_rejects_wrong_token_and_plus_gs2_header() {
        let verifier = ScramVerifier::from_token("lpms_real_token", 4096).unwrap();
        assert!(
            ScramServer::accept_client_first(verifier.clone(), b"p=tls-server-end-point,,n=,r=abc")
                .is_err()
        );
        let (server, s_first) =
            ScramServer::accept_client_first(verifier, b"n,,n=,r=clientnonce").unwrap();
        let (mut wrong_client, _) = ScramClient::start_with_nonce(
            Zeroizing::new(b"lpms_wrong_token".to_vec()),
            ChannelBinding::None,
            "clientnonce".to_owned(),
        );
        let bad_final = wrong_client
            .handle_server_first(s_first.as_bytes())
            .unwrap();
        assert!(matches!(
            server.finish(bad_final.as_bytes()),
            Err(ScramError::AuthFailed)
        ));
    }

    #[test]
    fn scram_client_rejects_out_of_range_iterations_and_tampered_server_signature() {
        let (mut client, _) = ScramClient::start_with_nonce(
            Zeroizing::new(b"secret".to_vec()),
            ChannelBinding::TlsServerEndPoint(vec![0x11; 32]),
            "cnonce".to_owned(),
        );
        assert_eq!(client.mechanism(), MECH_SCRAM_SHA_256_PLUS);
        // Iterations below 4096 refused.
        assert!(matches!(
            client.handle_server_first(b"r=cnoncesnonce,s=AAAA,i=100"),
            Err(ScramError::InvalidIterations(100))
        ));
        let _c_final = client
            .handle_server_first(b"r=cnoncesnonce,s=AAAA,i=4096")
            .unwrap();
        let bad_v = format!("v={}", STANDARD.encode([0u8; 32]));
        assert!(matches!(
            client.verify_server_final(bad_v.as_bytes()),
            Err(ScramError::InvalidServerSignature)
        ));
    }
}
