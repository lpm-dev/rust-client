//! Level-3 PostgreSQL credential broker relay (`lpm-pg-broker`).
//!
//! Provides:
//! - PostgreSQL v3.0 and v3.2 startup-phase codec and parameter filtering ([`wire`]);
//! - RFC 5802 / RFC 7677 SCRAM-SHA-256 and SCRAM-SHA-256-PLUS server & client ([`scram`]);
//! - Verify-full upstream TLS (custom CA, Supabase Root 2021, AWS RDS global bundle,
//!   bundled Mozilla roots, and first-contact SPKI pinning) plus lazy ephemeral P-256
//!   local TLS ([`tls`]);
//! - RFC 8305 Happy Eyeballs dialer, Unix-socket upstream support, IPv6-only diagnosis,
//!   and resolved-address broker port-block enforcement ([`connect`]);
//! - Stand-in URL / connection-string generation and 256-bit `lpms_` tokens ([`standin`]);
//! - Hardened role privilege reporting, session snapshots, end-of-session diffing,
//!   and single-failure circuit breaker ([`checks`]);
//! - Async loopback session listener and post-startup relay ([`relay`]).

pub mod checks;
pub mod connect;
pub mod relay;
pub mod scram;
pub mod standin;
pub mod tls;
pub mod wire;

pub use checks::{
    CatalogReadability, EndCheckCircuitBreaker, EndCheckOutcome, NewLoginAttribution,
    RolePrivilegeReport, SessionAlert, SessionSnapshot,
};
pub use relay::{PgBrokerSession, PgSessionConfig, RelayError};
pub use standin::{
    PgStandInEnv, build_hidden_display_form, build_standin_env, generate_session_token,
};
