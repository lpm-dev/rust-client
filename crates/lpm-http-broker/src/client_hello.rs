//! Non-consuming TLS ClientHello parser, fingerprint computation, and
//! per-session passthrough tracking for clients that reject the session CA.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256};
use parking_lot::Mutex;

/// Maximum buffered bytes while peeking a TLS ClientHello across records.
pub const MAX_CLIENT_HELLO_PEEK_BYTES: usize = 16 * 1024;
/// Duration after which a recorded `(host, fingerprint)` TLS failure expires.
pub const FAILURE_TTL: Duration = Duration::from_secs(60);
/// Window after TLS accept during which an empty close counts as a CA rejection.
pub const POST_HANDSHAKE_CLOSE_WINDOW: Duration = Duration::from_secs(2);

const MAX_KNOWN_GOOD_FINGERPRINTS: usize = 4_096;
const MAX_FAILED_FINGERPRINT_ENTRIES: usize = 1_024;

/// Canonical SHA-256 fingerprint of a TLS ClientHello's non-random structure:
/// cipher suites, extensions (GREASE stripped, in order), ALPN, supported
/// groups, and signature algorithms.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientHelloFingerprint([u8; 32]);

impl ClientHelloFingerprint {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Debug for ClientHelloFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ClientHelloFingerprint({})", &self.to_hex()[..16])
    }
}

/// Parsed fields extracted from a peeked TLS ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub sni: Option<String>,
    pub alpn: Vec<Vec<u8>>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub signature_algorithms: Vec<u16>,
    pub fingerprint: ClientHelloFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloParseResult {
    Parsed(ParsedClientHello),
    NeedMore,
    NotClientHello,
}

/// Returns true if `val` is an RFC 8701 GREASE value (`0x?a?a` with equal bytes).
#[inline]
pub const fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) as u8) == (val as u8)
}

/// Parses a TLS ClientHello from a raw peeked TCP prefix without consuming it.
///
/// Reassembles fragmented TLS Handshake records (type `0x16`) up to the
/// ClientHello handshake message boundary.
pub fn parse_client_hello(buf: &[u8]) -> ClientHelloParseResult {
    if buf.is_empty() {
        return ClientHelloParseResult::NeedMore;
    }
    if buf[0] != 0x16 {
        return ClientHelloParseResult::NotClientHello;
    }
    if buf.len() < 5 {
        return ClientHelloParseResult::NeedMore;
    }
    // Reassemble handshake record payload(s) until we have the full ClientHello message.
    let mut offset = 0usize;
    let mut handshake = Vec::new();
    let mut expected_hs_len: Option<usize> = None;

    while offset < buf.len() {
        if buf.len() - offset < 5 {
            return ClientHelloParseResult::NeedMore;
        }
        let content_type = buf[offset];
        if content_type != 0x16 {
            return ClientHelloParseResult::NotClientHello;
        }
        let ver_major = buf[offset + 1];
        let ver_minor = buf[offset + 2];
        if ver_major != 0x03 || ver_minor > 0x04 {
            return ClientHelloParseResult::NotClientHello;
        }
        let record_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if record_len == 0 || record_len > 16_384 {
            return ClientHelloParseResult::NotClientHello;
        }
        offset += 5;
        if buf.len() - offset < record_len {
            // Check if the partial first record already proves it is not a ClientHello.
            if handshake.is_empty() && offset < buf.len() && buf[offset] != 0x01 {
                return ClientHelloParseResult::NotClientHello;
            }
            return ClientHelloParseResult::NeedMore;
        }
        handshake.extend_from_slice(&buf[offset..offset + record_len]);
        offset += record_len;

        if handshake.len() > MAX_CLIENT_HELLO_PEEK_BYTES {
            return ClientHelloParseResult::NotClientHello;
        }
        if expected_hs_len.is_none() && handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                return ClientHelloParseResult::NotClientHello;
            }
            let msg_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | (handshake[3] as usize);
            if msg_len > MAX_CLIENT_HELLO_PEEK_BYTES {
                return ClientHelloParseResult::NotClientHello;
            }
            expected_hs_len = Some(4 + msg_len);
        }
        if let Some(total) = expected_hs_len
            && handshake.len() >= total
        {
            return parse_client_hello_body(&handshake[4..total]);
        }
    }

    ClientHelloParseResult::NeedMore
}

fn parse_client_hello_body(body: &[u8]) -> ClientHelloParseResult {
    let mut pos = 0usize;
    // client_version (2) + random (32)
    if body.len() < 34 {
        return ClientHelloParseResult::NotClientHello;
    }
    pos += 34;

    // session_id
    let Some(&sid_len) = body.get(pos) else {
        return ClientHelloParseResult::NotClientHello;
    };
    pos += 1;
    let sid_len = sid_len as usize;
    if body.len().saturating_sub(pos) < sid_len {
        return ClientHelloParseResult::NotClientHello;
    }
    pos += sid_len;

    // cipher_suites
    let Some(cs_len) = read_u16(body, &mut pos) else {
        return ClientHelloParseResult::NotClientHello;
    };
    let cs_len = cs_len as usize;
    if cs_len == 0 || !cs_len.is_multiple_of(2) || body.len().saturating_sub(pos) < cs_len {
        return ClientHelloParseResult::NotClientHello;
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in body[pos..pos + cs_len].as_chunks::<2>().0 {
        let suite = u16::from_be_bytes(*chunk);
        if !is_grease(suite) {
            cipher_suites.push(suite);
        }
    }
    pos += cs_len;

    // compression_methods
    let Some(&comp_len) = body.get(pos) else {
        return ClientHelloParseResult::NotClientHello;
    };
    pos += 1;
    let comp_len = comp_len as usize;
    if comp_len == 0 || body.len().saturating_sub(pos) < comp_len {
        return ClientHelloParseResult::NotClientHello;
    }
    pos += comp_len;

    let mut sni: Option<String> = None;
    let mut alpn: Vec<Vec<u8>> = Vec::new();
    let mut extensions: Vec<u16> = Vec::new();
    let mut supported_groups: Vec<u16> = Vec::new();
    let mut signature_algorithms: Vec<u16> = Vec::new();

    if pos < body.len() {
        let Some(ext_total_len) = read_u16(body, &mut pos) else {
            return ClientHelloParseResult::NotClientHello;
        };
        let ext_total_len = ext_total_len as usize;
        if body.len().saturating_sub(pos) < ext_total_len {
            return ClientHelloParseResult::NotClientHello;
        }
        let ext_end = pos + ext_total_len;
        while pos < ext_end {
            let Some(ext_type) = read_u16(body, &mut pos) else {
                return ClientHelloParseResult::NotClientHello;
            };
            let Some(ext_len) = read_u16(body, &mut pos) else {
                return ClientHelloParseResult::NotClientHello;
            };
            let ext_len = ext_len as usize;
            if ext_end.saturating_sub(pos) < ext_len {
                return ClientHelloParseResult::NotClientHello;
            }
            let ext_data = &body[pos..pos + ext_len];
            pos += ext_len;

            if is_grease(ext_type) {
                continue;
            }
            extensions.push(ext_type);

            match ext_type {
                0x0000 => {
                    if let Some(name) = parse_sni_extension(ext_data) {
                        sni = Some(name);
                    }
                }
                0x000a => {
                    parse_u16_list_extension(ext_data, &mut supported_groups);
                }
                0x000d => {
                    parse_u16_list_extension(ext_data, &mut signature_algorithms);
                }
                0x0010 => {
                    parse_alpn_extension(ext_data, &mut alpn);
                }
                _ => {}
            }
        }
    }

    let fingerprint = compute_fingerprint(
        &cipher_suites,
        &extensions,
        &alpn,
        &supported_groups,
        &signature_algorithms,
    );

    ClientHelloParseResult::Parsed(ParsedClientHello {
        sni,
        alpn,
        cipher_suites,
        extensions,
        supported_groups,
        signature_algorithms,
        fingerprint,
    })
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Option<u16> {
    let slice = buf.get(*pos..*pos + 2)?;
    *pos += 2;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    let mut pos = 0;
    let list_len = read_u16(data, &mut pos)? as usize;
    if data.len().saturating_sub(pos) < list_len {
        return None;
    }
    let end = pos + list_len;
    while pos < end {
        let name_type = *data.get(pos)?;
        pos += 1;
        let name_len = read_u16(data, &mut pos)? as usize;
        if end.saturating_sub(pos) < name_len {
            return None;
        }
        let name_bytes = &data[pos..pos + name_len];
        pos += name_len;
        if name_type == 0 {
            return std::str::from_utf8(name_bytes).ok().map(ToOwned::to_owned);
        }
    }
    None
}

fn parse_u16_list_extension(data: &[u8], out: &mut Vec<u16>) {
    let mut pos = 0;
    let Some(list_len) = read_u16(data, &mut pos) else {
        return;
    };
    let list_len = list_len as usize;
    if !list_len.is_multiple_of(2) || data.len().saturating_sub(pos) < list_len {
        return;
    }
    for chunk in data[pos..pos + list_len].as_chunks::<2>().0 {
        let val = u16::from_be_bytes(*chunk);
        if !is_grease(val) {
            out.push(val);
        }
    }
}

fn parse_alpn_extension(data: &[u8], out: &mut Vec<Vec<u8>>) {
    let mut pos = 0;
    let Some(list_len) = read_u16(data, &mut pos) else {
        return;
    };
    let list_len = list_len as usize;
    if data.len().saturating_sub(pos) < list_len {
        return;
    }
    let end = pos + list_len;
    while pos < end {
        let proto_len = data[pos] as usize;
        pos += 1;
        if proto_len == 0 || end.saturating_sub(pos) < proto_len {
            return;
        }
        out.push(data[pos..pos + proto_len].to_vec());
        pos += proto_len;
    }
}

fn compute_fingerprint(
    cipher_suites: &[u16],
    extensions: &[u16],
    alpn: &[Vec<u8>],
    supported_groups: &[u16],
    signature_algorithms: &[u16],
) -> ClientHelloFingerprint {
    // Sort extension IDs and omit per-connection volatile extensions
    // (0x0015 padding, 0x0029 pre_shared_key, 0x002a early_data) so TLS stacks
    // that randomize extension order per handshake (rustls 0.23 / reqwest,
    // Chrome / BoringSSL) produce a stable fingerprint across retries.
    let mut stable_exts: Vec<u16> = extensions
        .iter()
        .copied()
        .filter(|&id| !matches!(id, 0x0015 | 0x0029 | 0x002a))
        .collect();
    stable_exts.sort_unstable();

    let mut ctx = Context::new(&SHA256);
    ctx.update(b"lpm-ch-fp-v1");
    hash_u16_slice(&mut ctx, cipher_suites);
    hash_u16_slice(&mut ctx, &stable_exts);
    ctx.update(&(alpn.len() as u32).to_be_bytes());
    for proto in alpn {
        ctx.update(&(proto.len() as u32).to_be_bytes());
        ctx.update(proto);
    }
    hash_u16_slice(&mut ctx, supported_groups);
    hash_u16_slice(&mut ctx, signature_algorithms);
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    ClientHelloFingerprint(out)
}

fn hash_u16_slice(ctx: &mut Context, values: &[u16]) {
    ctx.update(&(values.len() as u32).to_be_bytes());
    for &v in values {
        ctx.update(&v.to_be_bytes());
    }
}

/// First-failure notification for a client fingerprint that rejected the session CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassthroughFailureEvent {
    pub host: String,
    pub affected_keys: Vec<String>,
    pub fingerprint_hex: String,
    pub reason: String,
}

/// Per-session fingerprint passthrough state machine.
///
/// - A fingerprint becomes `known_good` ONLY when decrypted application request
///   bytes arrive over the session CA TLS connection.
/// - Known-good fingerprints are never downgraded.
/// - Recorded failures expire after `FAILURE_TTL` (60 s).
#[derive(Debug, Default)]
pub struct FingerprintTable {
    state: Mutex<FingerprintTableState>,
}

#[derive(Debug, Default)]
struct FingerprintTableState {
    known_good: HashSet<ClientHelloFingerprint>,
    failed: HashMap<(String, ClientHelloFingerprint), Instant>,
    reported_first_failure: HashSet<(String, ClientHelloFingerprint)>,
}

impl FingerprintTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns true if connections to `host` with `fp` should bypass TLS
    /// decryption and tunnel undecrypted.
    pub fn should_passthrough(&self, host: &str, fp: ClientHelloFingerprint, now: Instant) -> bool {
        let host_lc = host.to_ascii_lowercase();
        let mut guard = self.state.lock();
        if guard.known_good.contains(&fp) {
            return false;
        }
        let key = (host_lc, fp);
        if let Some(&failed_at) = guard.failed.get(&key) {
            if now.saturating_duration_since(failed_at) < FAILURE_TTL {
                return true;
            }
            guard.failed.remove(&key);
        }
        false
    }

    /// Marks `fp` as known-good after decrypted application request bytes arrive.
    pub fn mark_known_good(&self, fp: ClientHelloFingerprint) {
        let mut guard = self.state.lock();
        if guard.known_good.len() >= MAX_KNOWN_GOOD_FINGERPRINTS && !guard.known_good.contains(&fp)
        {
            return;
        }
        guard.known_good.insert(fp);
        guard
            .failed
            .retain(|(_, existing_fp), _| *existing_fp != fp);
    }

    /// Records a CA-rejection failure for `(host, fp)` unless `fp` is already
    /// known-good. Returns `true` if this is the first failure reported for
    /// this `(host, fp)` pair in this session.
    pub fn record_tls_failure(&self, host: &str, fp: ClientHelloFingerprint, now: Instant) -> bool {
        let host_lc = host.to_ascii_lowercase();
        let mut guard = self.state.lock();
        if guard.known_good.contains(&fp) {
            return false;
        }
        if guard.failed.len() >= MAX_FAILED_FINGERPRINT_ENTRIES {
            guard
                .failed
                .retain(|_, ts| now.saturating_duration_since(*ts) < FAILURE_TTL);
            if guard.failed.len() >= MAX_FAILED_FINGERPRINT_ENTRIES {
                guard.failed.clear();
            }
        }
        let key = (host_lc, fp);
        let needs_insert = match guard.failed.get(&key) {
            Some(&existing) => now.saturating_duration_since(existing) >= FAILURE_TTL,
            None => true,
        };
        if needs_insert {
            guard.failed.insert(key.clone(), now);
        }
        if guard.reported_first_failure.len() < MAX_FAILED_FINGERPRINT_ENTRIES {
            guard.reported_first_failure.insert(key)
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_client_hello(
        sni: Option<&str>,
        ciphers: &[u16],
        alpn: &[&[u8]],
        groups: &[u16],
        sig_algs: &[u16],
        include_grease: bool,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0x42; 32]); // random
        body.push(0); // empty session_id

        let mut cs_bytes = Vec::new();
        if include_grease {
            cs_bytes.extend_from_slice(&0x2a2au16.to_be_bytes());
        }
        for &c in ciphers {
            cs_bytes.extend_from_slice(&c.to_be_bytes());
        }
        body.extend_from_slice(&(cs_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(&cs_bytes);

        body.extend_from_slice(&[0x01, 0x00]); // 1 compression method: null

        let mut exts = Vec::new();
        if include_grease {
            exts.extend_from_slice(&0x6a6au16.to_be_bytes());
            exts.extend_from_slice(&0u16.to_be_bytes());
        }
        if let Some(host) = sni {
            let mut sni_data = Vec::new();
            let entry_len = 1 + 2 + host.len();
            sni_data.extend_from_slice(&(entry_len as u16).to_be_bytes());
            sni_data.push(0);
            sni_data.extend_from_slice(&(host.len() as u16).to_be_bytes());
            sni_data.extend_from_slice(host.as_bytes());
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&sni_data);
        }
        if !groups.is_empty() {
            let mut g_data = Vec::new();
            let mut list = Vec::new();
            if include_grease {
                list.extend_from_slice(&0x8a8au16.to_be_bytes());
            }
            for &g in groups {
                list.extend_from_slice(&g.to_be_bytes());
            }
            g_data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            g_data.extend_from_slice(&list);
            exts.extend_from_slice(&0x000au16.to_be_bytes());
            exts.extend_from_slice(&(g_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&g_data);
        }
        if !sig_algs.is_empty() {
            let mut s_data = Vec::new();
            let mut list = Vec::new();
            for &s in sig_algs {
                list.extend_from_slice(&s.to_be_bytes());
            }
            s_data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            s_data.extend_from_slice(&list);
            exts.extend_from_slice(&0x000du16.to_be_bytes());
            exts.extend_from_slice(&(s_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&s_data);
        }
        if !alpn.is_empty() {
            let mut a_data = Vec::new();
            let mut list = Vec::new();
            for p in alpn {
                list.push(p.len() as u8);
                list.extend_from_slice(p);
            }
            a_data.extend_from_slice(&(list.len() as u16).to_be_bytes());
            a_data.extend_from_slice(&list);
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&(a_data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&a_data);
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01);
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn client_hello_fingerprint_strips_grease_and_includes_groups_and_sig_algs() {
        let ch_plain = build_synthetic_client_hello(
            Some("api.openai.com"),
            &[0x1301, 0x1302],
            &[b"h2", b"http/1.1"],
            &[0x001d, 0x0017],
            &[0x0403, 0x0804],
            false,
        );
        let ch_grease = build_synthetic_client_hello(
            Some("api.openai.com"),
            &[0x1301, 0x1302],
            &[b"h2", b"http/1.1"],
            &[0x001d, 0x0017],
            &[0x0403, 0x0804],
            true,
        );
        let ch_diff_group = build_synthetic_client_hello(
            Some("api.openai.com"),
            &[0x1301, 0x1302],
            &[b"h2", b"http/1.1"],
            &[0x001d, 0x0018],
            &[0x0403, 0x0804],
            false,
        );
        let ClientHelloParseResult::Parsed(p1) = parse_client_hello(&ch_plain) else {
            panic!("expected parsed ClientHello");
        };
        let ClientHelloParseResult::Parsed(p2) = parse_client_hello(&ch_grease) else {
            panic!("expected parsed ClientHello with GREASE");
        };
        let ClientHelloParseResult::Parsed(p3) = parse_client_hello(&ch_diff_group) else {
            panic!("expected parsed ClientHello with different group");
        };
        assert_eq!(p1.sni.as_deref(), Some("api.openai.com"));
        assert_eq!(p1.fingerprint, p2.fingerprint);
        assert_ne!(p1.fingerprint, p3.fingerprint);
    }

    #[test]
    fn fingerprint_table_respects_60s_expiry_and_never_downgrades_known_good() {
        let table = FingerprintTable::new();
        let fp = ClientHelloFingerprint([0x11; 32]);
        let t0 = Instant::now();

        assert!(!table.should_passthrough("api.openai.com", fp, t0));
        assert!(table.record_tls_failure("api.openai.com", fp, t0));
        // Second failure does not re-report first failure.
        assert!(!table.record_tls_failure("api.openai.com", fp, t0 + Duration::from_secs(5)));
        assert!(table.should_passthrough("api.openai.com", fp, t0 + Duration::from_secs(30)));
        // Expires after 60 s.
        assert!(!table.should_passthrough("api.openai.com", fp, t0 + Duration::from_secs(61)));

        // Once known good, subsequent failures never trigger passthrough.
        table.mark_known_good(fp);
        assert!(!table.record_tls_failure("api.openai.com", fp, t0 + Duration::from_secs(62)));
        assert!(!table.should_passthrough("api.openai.com", fp, t0 + Duration::from_secs(63)));
    }
}
