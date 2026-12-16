//! Level-3 HTTPS API key credential broker (`lpm-http-broker`).
//!
//! Provides:
//! - Shared loopback `CONNECT` listener in the broker port block (`23552..=23615`)
//!   with constant-time 256-bit proxy authentication.
//! - Two-level ephemeral P-256 session CA (root key discarded; intermediate CA
//!   with critical `NameConstraints` permitting exact bound hosts and mandatory
//!   IP exclusions `0.0.0.0/0` and `::/0`; lazy leaf certs with SAN + AKI and no CN).
//! - ClientHello fingerprint passthrough for clients that reject the session CA
//!   (known-good promotion only after decrypted request bytes arrive, 2 s empty
//!   close window, 60 s failure TTL).
//! - Provider Catalog v1 (18 presets), path canonicalization/folding, smuggling
//!   and method-override refusals, placement-bound substitution, and JSON field
//!   redaction.
//! - High-speed response scrubbing (4-byte rare-window SIMD Teddy / DFA prefilter
//!   with prefix-only hold-back), bounded gzip/deflate/br/zstd decoding, HTTP/1.1,
//!   HTTP/2, SSE, gRPC trailers, WebSockets, chained corporate CONNECT proxies,
//!   and `<= 100 ms` session revocation.

pub mod ca;
pub mod catalog;
pub mod client_hello;
pub mod decode;
pub mod matching;
pub mod placeholder;
pub mod proxy;
pub mod scrub;
pub mod session_log;
pub mod ws;

pub use ca::{CaError, SessionCa, SessionCaMaterial, build_upstream_client_config};
pub use catalog::{CatalogPreset, MintingDenyRule, catalog_preset, is_admin_class_secret_shape};
pub use client_hello::{
    ClientHelloFingerprint, ClientHelloParseResult, FingerprintTable, ParsedClientHello,
    PassthroughFailureEvent, parse_client_hello,
};
pub use decode::{ContentEncoding, DecodeCaps, DecodeError, DecoderBudget, ResponseDecoder};
pub use matching::{
    ActiveHttpBinding, BROKER_PORT_BLOCK_END, BROKER_PORT_BLOCK_START, ParsedPath,
    RequestRejection, SubstitutionOutcome, canonicalize_and_fold_path,
};
pub use placeholder::{
    InjectedForms, PlaceholderError, generate_placeholder, validate_real_secret,
};
pub use proxy::{
    ChainedUpstreamProxy, HttpBindingGrant, HttpBrokerConfig, HttpBrokerError, HttpBrokerServer,
    HttpSessionInfo, HttpSessionSpec, UpstreamDialOverride,
};
pub use scrub::{
    REDACTED_MARKER, REDACTED_STR, ResponseScrubber, StreamScrubber, redact_json_fields,
};
pub use session_log::{SessionLog, SessionLogEntry, SessionLogSnapshot, SessionOutcome};
pub use ws::{WsFrameAction, WsRelayStats, rewrite_client_ws_text_frame};
