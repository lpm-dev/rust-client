//! Hardened PostgreSQL role privilege reporting, session snapshot queries,
//! end-of-session diffing, Supavisor cache-delay scheduling, and single-failure
//! circuit breaker per v4 §7 and Appendix D.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use lpm_env_companion::brokered::{PgConnectionMode, PgProvider, PgReadabilityProbe};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Instant, timeout_at};

use crate::wire::{ErrorFields, WireError, read_typed_message, write_typed_message};

/// Supavisor caches credentials for ~15 s; wait 20 s before running the end
/// check on Supavisor bindings with custom roles per §7 & Appendix D.
pub const SUPAVISOR_END_CHECK_DELAY: Duration = Duration::from_secs(20);

/// Overall hard timeout for one opening-inspection or end-check query batch.
pub const INSPECTION_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_INSPECTION_ROWS: usize = 16_384;
const MAX_INSPECTION_BYTES: usize = 4 * 1024 * 1024;
const MAX_INSPECTION_MESSAGE_BYTES: usize = 1024 * 1024;

/// Hardened transaction preamble executed before every probe/snapshot/end-check
/// query so a client's `options=-c role=...`, `search_path`, `client_encoding`,
/// `TimeZone`, `DateStyle`, `IntervalStyle`, `extra_float_digits`, or
/// `bytea_output` cannot weaken or cause false alarms on the check.
pub const HARDENED_TX_PREAMBLE: &str = "BEGIN READ ONLY; \
SET LOCAL ROLE NONE; \
SET LOCAL search_path = pg_catalog, pg_temp; \
SET LOCAL client_encoding = 'UTF8'; \
SET LOCAL statement_timeout = '5000'; \
SET LOCAL lock_timeout = '2000'; \
SET LOCAL idle_in_transaction_session_timeout = '0'; \
SET LOCAL TimeZone = 'UTC'; \
SET LOCAL DateStyle = 'ISO, MDY'; \
SET LOCAL IntervalStyle = 'postgres'; \
SET LOCAL extra_float_digits = '0'; \
SET LOCAL bytea_output = 'hex';";

/// Builds the hardened transaction preamble, placing PG 17+ `transaction_timeout`
/// neutralization right after `BEGIN READ ONLY;` so a role-level
/// `ALTER ROLE ... SET transaction_timeout = '1ms'` cannot abort the remaining
/// preamble statements.
pub fn hardened_tx_preamble(server_version_major: Option<u16>) -> String {
    if server_version_major.is_some_and(|major| major >= 17) {
        HARDENED_TX_PREAMBLE.replacen(
            "BEGIN READ ONLY; ",
            "BEGIN READ ONLY; SET LOCAL transaction_timeout = '0'; ",
            1,
        )
    } else {
        HARDENED_TX_PREAMBLE.to_owned()
    }
}

/// Readability capabilities probed once per binding (and re-probed whenever
/// server major version or role changes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CatalogReadability {
    pub pg_authid_readable: bool,
    pub cron_job_readable: bool,
    pub server_version_num: u32,
}

impl CatalogReadability {
    pub fn from_probe(probe: &PgReadabilityProbe, server_version_major: Option<u16>) -> Self {
        Self {
            pg_authid_readable: probe.pg_authid_readable,
            cron_job_readable: probe.cron_job_readable,
            server_version_num: server_version_major.map_or(0, |m| u32::from(m) * 10_000),
        }
    }
}

/// Role privilege report collected at conversion and on a session's first
/// upstream connection. Never claims "read-only" as a fact.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RolePrivilegeReport {
    pub role_name: String,
    pub is_superuser: bool,
    pub can_createrole: bool,
    pub can_bypassrls: bool,
    pub can_replication: bool,
    pub is_supabase_postgres: bool,
    pub warnings: Vec<String>,
}

/// Per-role snapshot entry used to detect new logins and privilege escalations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleSnapshotEntry {
    pub name: String,
    pub can_login: bool,
    pub is_superuser: bool,
    pub can_createrole: bool,
    pub can_bypassrls: bool,
    pub can_replication: bool,
    pub valid_until: String,
    /// True if the binding's role holds ADMIN OPTION on this role (PG 16+ creator tracking).
    pub binding_role_has_admin: bool,
    /// True if granted by `supabase_admin` (used to label `cli_login_*` temporary logins).
    pub granted_by_supabase_admin: bool,
}

/// Hardened snapshot captured on the first upstream connection for a database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub database: String,
    pub readability: CatalogReadability,
    pub roles: BTreeMap<String, RoleSnapshotEntry>,
    pub roles_digest: String,
    pub auth_members_digest: String,
    pub event_triggers_digest: String,
    pub cron_jobs_digest: Option<String>,
    pub pg_authid_digest: Option<String>,
    /// Own role's password verifier digest when `pg_authid` is readable.
    pub own_password_digest: Option<String>,
    /// `pg_stat_all_tables` write counters for `pg_authid` when readable.
    pub pg_authid_write_count: Option<i64>,
}

/// Attribution label for a newly created login role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewLoginAttribution {
    SupabaseCliTemporaryLogin,
    LikelyCreatedThroughLpm,
    ChangedOnServerDuringRun,
}

/// Individual alert emitted by the end-of-session check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAlert {
    OwnPasswordChanged,
    NewLoginRole {
        role: String,
        attribution: NewLoginAttribution,
    },
    RolePrivilegeEscalated {
        role: String,
        gained: Vec<&'static str>,
    },
    PrivilegedMembershipChanged,
    EventTriggersChanged,
    CronJobsChanged,
    AuthidCatalogMutated,
}

/// Result of the end-of-session check for one database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndCheckOutcome {
    /// Check completed cleanly with zero alerts.
    Clean,
    /// Check detected security-relevant changes; `hold_binding` is `true` ONLY
    /// when the binding's own password no longer works (`28P01` after verified TLS).
    Alerts {
        alerts: Vec<SessionAlert>,
        hold_binding: bool,
    },
    /// Binding's own password was rejected (`28P01` after verified TLS before
    /// `AuthenticationOk`). Always holds the binding because new sessions would
    /// fail anyway.
    PasswordRejected { sqlstate: String },
    /// The database touched during the session was dropped before the end check
    /// (SQLSTATE `3D000`, e.g., Prisma shadow databases). Cluster-wide catalogs
    /// are still checked via any remaining touched database.
    DatabaseRemoved,
    /// Network failure, timeout, circuit breaker open, missing opening snapshot,
    /// or PG 17+ login event trigger raising on the end-check connection ->
    /// reported as "unverified", NEVER as a pass.
    Unverified { reason: String },
}

/// Failure detail from [`capture_opening_inspection`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionError {
    pub message: String,
    /// True when the upstream connection was not proven to be back in idle (`I`)
    /// transaction state after cleanup and must be closed rather than handed to
    /// the local client.
    pub connection_dirty: bool,
}

/// Per-credential-group circuit breaker ensuring at most ONE failed login
/// (`28P01`) ever reaches an upstream server (Supabase bans IPs on repeated failures),
/// including a single-flight authentication gate so concurrent connection bursts
/// cannot race past an untripped breaker.
#[derive(Debug)]
pub struct EndCheckCircuitBreaker {
    tripped: bool,
    auth_verified: bool,
    auth_flight_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Default for EndCheckCircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl EndCheckCircuitBreaker {
    pub fn new() -> Self {
        Self {
            tripped: false,
            auth_verified: false,
            auth_flight_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped
    }

    /// True once at least one upstream login with the current credentials has
    /// succeeded (and neither failed nor rotated since), allowing concurrent
    /// pool handshakes without serializing on `auth_flight_lock`.
    pub fn is_auth_verified(&self) -> bool {
        self.auth_verified && !self.tripped
    }

    pub fn auth_flight_gate(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.auth_flight_lock)
    }

    pub fn record_auth_succeeded(&mut self) {
        if !self.tripped {
            self.auth_verified = true;
        }
    }

    pub fn record_auth_rejected(&mut self) {
        self.tripped = true;
        self.auth_verified = false;
    }

    pub fn reset_after_password_change(&mut self) {
        self.tripped = false;
        self.auth_verified = false;
    }
}

/// Returns the delay before running the end-check for `provider`, `mode`, and `role`.
/// Only Supavisor pooler bindings with custom (non-`postgres`) roles need the 20 s
/// credential-cache delay.
pub fn end_check_delay(provider: PgProvider, mode: PgConnectionMode, role: &str) -> Duration {
    let is_default_supabase_postgres = role == "postgres" || role.starts_with("postgres.");
    if provider == PgProvider::Supabase
        && matches!(
            mode,
            PgConnectionMode::SessionPooler | PgConnectionMode::TransactionPooler
        )
        && !is_default_supabase_postgres
    {
        SUPAVISOR_END_CHECK_DELAY
    } else {
        Duration::ZERO
    }
}

/// Builds the startup `options` parameter for end-check connections so a hostile
/// role default (`ALTER ROLE ... SET statement_timeout = '1ms'`,
/// `idle_in_transaction_session_timeout`, or PG 17+ `transaction_timeout`) cannot
/// kill the end-check transaction before `HARDENED_TX_PREAMBLE` runs.
pub fn end_check_startup_options(
    routing_options: Option<&str>,
    server_version_major: Option<u16>,
) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if let Some(routing) = routing_options
        && !routing.trim().is_empty()
    {
        parts.push(routing.trim());
    }
    parts.push("-c idle_in_transaction_session_timeout=0");
    parts.push("-c statement_timeout=0");
    if server_version_major.is_some_and(|major| major >= 17) {
        parts.push("-c transaction_timeout=0");
    }
    parts.join(" ")
}

/// Builds the hardened readability probe SQL (runs inside `HARDENED_TX_PREAMBLE`).
/// Accepts `cron.job` only when owned by the `pg_cron` extension so a user-created
/// look-alike table or view cannot blind checks.
pub fn build_readability_probe_sql() -> &'static str {
    "SELECT \
        pg_catalog.has_table_privilege('pg_catalog.pg_authid'::pg_catalog.regclass, 'SELECT')::pg_catalog.text, \
        CASE WHEN pg_catalog.to_regclass('cron.job') IS NOT NULL \
             AND pg_catalog.has_table_privilege(pg_catalog.to_regclass('cron.job'), 'SELECT') \
             AND EXISTS (\
                 SELECT 1 FROM pg_catalog.pg_depend d \
                 JOIN pg_catalog.pg_extension e ON e.oid OPERATOR(pg_catalog.=) d.refobjid \
                 WHERE d.classid OPERATOR(pg_catalog.=) 'pg_catalog.pg_class'::pg_catalog.regclass \
                   AND d.refclassid OPERATOR(pg_catalog.=) 'pg_catalog.pg_extension'::pg_catalog.regclass \
                   AND d.objid OPERATOR(pg_catalog.=) pg_catalog.to_regclass('cron.job') \
                   AND d.deptype OPERATOR(pg_catalog.=) 'e' \
                   AND e.extname OPERATOR(pg_catalog.=) 'pg_cron'\
             ) \
             THEN 't' ELSE 'f' END, \
        pg_catalog.current_setting('server_version_num')::pg_catalog.text;"
}

/// Builds the hardened role privilege inspection SQL.
pub fn build_role_privilege_sql() -> &'static str {
    "SELECT \
        r.rolname::pg_catalog.text, \
        r.rolsuper::pg_catalog.text, \
        r.rolcreaterole::pg_catalog.text, \
        r.rolbypassrls::pg_catalog.text, \
        r.rolreplication::pg_catalog.text, \
        (pg_catalog.to_regrole('supabase_admin') IS NOT NULL \
         AND r.rolname OPERATOR(pg_catalog.=) 'postgres')::pg_catalog.text \
     FROM pg_catalog.pg_roles r \
     WHERE r.rolname OPERATOR(pg_catalog.=) CURRENT_USER;"
}

/// Builds the hardened session snapshot SQL tailored to `readability` so no
/// statement fails on missing privileges or absent `pg_cron`. Uses FIPS-safe
/// `sha256`, qualifies all operators against `pg_catalog`, wraps nullable
/// columns in `COALESCE`, and includes PG 16+ `inherit_option` and `set_option`.
pub fn build_snapshot_sql(readability: CatalogReadability) -> String {
    let authid_digest_expr = if readability.pg_authid_readable {
        "pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(COALESCE((\
            SELECT pg_catalog.string_agg(\
                a.rolname OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(a.rolpassword, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(a.rolvaliduntil::pg_catalog.text, ''), \
                '|' ORDER BY a.rolname\
            ) FROM pg_catalog.pg_authid a\
        ), ''), 'UTF8')), 'hex')"
    } else {
        "''"
    };
    let own_pw_expr = if readability.pg_authid_readable {
        "pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(COALESCE((\
            SELECT a.rolpassword FROM pg_catalog.pg_authid a \
            WHERE a.rolname OPERATOR(pg_catalog.=) CURRENT_USER\
        ), ''), 'UTF8')), 'hex')"
    } else {
        "''"
    };
    let authid_writes_expr = if readability.pg_authid_readable {
        "COALESCE((\
            SELECT (s.n_tup_ins OPERATOR(pg_catalog.+) s.n_tup_upd OPERATOR(pg_catalog.+) s.n_tup_del)::pg_catalog.text \
            FROM pg_catalog.pg_stat_all_tables s \
            WHERE s.relid OPERATOR(pg_catalog.=) 'pg_catalog.pg_authid'::pg_catalog.regclass\
        ), '0')"
    } else {
        "''"
    };
    let cron_digest_expr = if readability.cron_job_readable {
        "pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(COALESCE((\
            SELECT pg_catalog.string_agg(\
                COALESCE(j.jobid::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(j.schedule::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(j.command::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(j.nodename::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(j.nodeport::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(j.database::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(j.username::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(j.active::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                COALESCE(j.jobname::pg_catalog.text, ''), \
                '|' ORDER BY j.jobid\
            ) FROM cron.job j\
        ), ''), 'UTF8')), 'hex')"
    } else {
        "''"
    };
    let auth_members_cols = if readability.server_version_num >= 160_000 {
        "m.roleid::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
         m.member::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
         m.grantor::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
         m.admin_option::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
         m.inherit_option::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
         m.set_option::pg_catalog.text"
    } else {
        "m.roleid::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
         m.member::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
         m.grantor::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
         m.admin_option::pg_catalog.text"
    };
    format!(
        "SELECT \
            pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(COALESCE((\
                SELECT pg_catalog.string_agg(\
                    r.rolname OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    r.rolcanlogin::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    r.rolsuper::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    r.rolcreaterole::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    r.rolbypassrls::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    r.rolreplication::pg_catalog.text OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    COALESCE(r.rolvaliduntil::pg_catalog.text, ''), \
                    '|' ORDER BY r.rolname\
                ) FROM pg_catalog.pg_roles r\
            ), ''), 'UTF8')), 'hex'), \
            pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(COALESCE((\
                SELECT pg_catalog.string_agg(\
                    {auth_members_cols}, \
                    '|' ORDER BY m.roleid, m.member, m.grantor\
                ) FROM pg_catalog.pg_auth_members m\
            ), ''), 'UTF8')), 'hex'), \
            pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(COALESCE((\
                SELECT pg_catalog.string_agg(\
                    COALESCE(e.evtname::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    COALESCE(e.evtevent::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    COALESCE(e.evtenabled::pg_catalog.text, '') OPERATOR(pg_catalog.||) ':' OPERATOR(pg_catalog.||) \
                    COALESCE(e.evtfoid::pg_catalog.text, ''), \
                    '|' ORDER BY e.evtname\
                ) FROM pg_catalog.pg_event_trigger e\
            ), ''), 'UTF8')), 'hex'), \
            {cron_digest_expr}, \
            {authid_digest_expr}, \
            {own_pw_expr}, \
            {authid_writes_expr};"
    )
}

/// Builds the hardened per-role listing SQL used alongside the digest query to
/// attribute newly created login roles and privilege escalations.
pub fn build_roles_listing_sql() -> &'static str {
    "SELECT \
        r.rolname::pg_catalog.text, \
        r.rolcanlogin::pg_catalog.text, \
        r.rolsuper::pg_catalog.text, \
        r.rolcreaterole::pg_catalog.text, \
        r.rolbypassrls::pg_catalog.text, \
        r.rolreplication::pg_catalog.text, \
        COALESCE(r.rolvaliduntil::pg_catalog.text, ''), \
        EXISTS (\
            SELECT 1 FROM pg_catalog.pg_auth_members m \
            JOIN pg_catalog.pg_roles cur ON cur.oid OPERATOR(pg_catalog.=) m.member \
            WHERE m.roleid OPERATOR(pg_catalog.=) r.oid \
              AND cur.rolname OPERATOR(pg_catalog.=) CURRENT_USER \
              AND m.admin_option\
        )::pg_catalog.text, \
        EXISTS (\
            SELECT 1 FROM pg_catalog.pg_auth_members m \
            JOIN pg_catalog.pg_roles gr ON gr.oid OPERATOR(pg_catalog.=) m.grantor \
            WHERE m.roleid OPERATOR(pg_catalog.=) r.oid \
              AND gr.rolname OPERATOR(pg_catalog.=) 'supabase_admin'\
        )::pg_catalog.text \
     FROM pg_catalog.pg_roles r \
     ORDER BY r.rolname;"
}

/// Constructs user-facing warnings for `report` per §7 (never claims read-only).
pub fn populate_privilege_warnings(report: &mut RolePrivilegeReport) {
    report.warnings.clear();
    if report.is_superuser {
        report.warnings.push(format!(
            "Role `{}` is SUPERUSER and can take over the server.",
            report.role_name
        ));
    }
    if report.can_createrole {
        report.warnings.push(format!(
            "Role `{}` has CREATEROLE; LPM checks for new logins after every run.",
            report.role_name
        ));
    }
    if report.is_supabase_postgres {
        report.warnings.push(
            "Supabase `postgres` role: grants to `anon` and turning RLS off expose data."
                .to_owned(),
        );
    }
}

/// Diffs a session's opening `before` snapshot against its end-check `after`
/// snapshot and produces all security alerts per §7 & Appendix D.
pub fn diff_snapshots(before: &SessionSnapshot, after: &SessionSnapshot) -> Vec<SessionAlert> {
    let mut alerts = diff_cluster_wide_snapshots(before, after);
    if before.event_triggers_digest != after.event_triggers_digest {
        alerts.push(SessionAlert::EventTriggersChanged);
    }
    if before.cron_jobs_digest != after.cron_jobs_digest {
        alerts.push(SessionAlert::CronJobsChanged);
    }
    alerts
}

/// Diffs ONLY cluster-wide catalogs (roles, `pg_auth_members`, `pg_authid`, own
/// password) between two snapshots, so cluster-wide changes can be detected even
/// when the originally touched database was dropped before the end check.
pub fn diff_cluster_wide_snapshots(
    before: &SessionSnapshot,
    after: &SessionSnapshot,
) -> Vec<SessionAlert> {
    let mut alerts = Vec::new();

    if let (Some(b_pw), Some(a_pw)) = (&before.own_password_digest, &after.own_password_digest)
        && b_pw != a_pw
    {
        alerts.push(SessionAlert::OwnPasswordChanged);
    }

    for (name, after_role) in &after.roles {
        match before.roles.get(name) {
            None => {
                if after_role.can_login {
                    let attribution =
                        if name.starts_with("cli_login_") && after_role.granted_by_supabase_admin {
                            NewLoginAttribution::SupabaseCliTemporaryLogin
                        } else if after_role.binding_role_has_admin {
                            NewLoginAttribution::LikelyCreatedThroughLpm
                        } else {
                            NewLoginAttribution::ChangedOnServerDuringRun
                        };
                    alerts.push(SessionAlert::NewLoginRole {
                        role: name.clone(),
                        attribution,
                    });
                }
                let gained = collect_role_privileges(after_role);
                if !gained.is_empty() {
                    alerts.push(SessionAlert::RolePrivilegeEscalated {
                        role: name.clone(),
                        gained,
                    });
                }
            }
            Some(before_role) => {
                if !before_role.can_login && after_role.can_login {
                    let attribution = if after_role.binding_role_has_admin {
                        NewLoginAttribution::LikelyCreatedThroughLpm
                    } else {
                        NewLoginAttribution::ChangedOnServerDuringRun
                    };
                    alerts.push(SessionAlert::NewLoginRole {
                        role: name.clone(),
                        attribution,
                    });
                }
                let mut gained = Vec::new();
                if !before_role.is_superuser && after_role.is_superuser {
                    gained.push("SUPERUSER");
                }
                if !before_role.can_createrole && after_role.can_createrole {
                    gained.push("CREATEROLE");
                }
                if !before_role.can_bypassrls && after_role.can_bypassrls {
                    gained.push("BYPASSRLS");
                }
                if !before_role.can_replication && after_role.can_replication {
                    gained.push("REPLICATION");
                }
                if !gained.is_empty() {
                    alerts.push(SessionAlert::RolePrivilegeEscalated {
                        role: name.clone(),
                        gained,
                    });
                }
            }
        }
    }

    if before.auth_members_digest != after.auth_members_digest {
        alerts.push(SessionAlert::PrivilegedMembershipChanged);
    }
    if before.pg_authid_digest != after.pg_authid_digest
        || (before.pg_authid_write_count.is_some()
            && after.pg_authid_write_count != before.pg_authid_write_count)
    {
        alerts.push(SessionAlert::AuthidCatalogMutated);
    }

    alerts
}

fn collect_role_privileges(role: &RoleSnapshotEntry) -> Vec<&'static str> {
    let mut gained = Vec::new();
    if role.is_superuser {
        gained.push("SUPERUSER");
    }
    if role.can_createrole {
        gained.push("CREATEROLE");
    }
    if role.can_bypassrls {
        gained.push("BYPASSRLS");
    }
    if role.can_replication {
        gained.push("REPLICATION");
    }
    gained
}

struct BatchedQueryOutcome {
    /// Non-empty result sets (only statements that emitted a `RowDescription` `T`).
    result_sets: Vec<Vec<Vec<String>>>,
    /// `ReadyForQuery` transaction status byte (`b'I'`, `b'T'`, or `b'E'`).
    tx_status: u8,
}

/// Executes a Simple Query (`Q`) that may contain multiple semicolon-separated
/// statements in a single network round-trip, splitting result sets on
/// `RowDescription` (`T`) / `CommandComplete` (`C`) boundaries, bounded by
/// `deadline`, row count, and total byte size.
async fn run_batched_queries<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    sql: &str,
    deadline: Instant,
) -> Result<BatchedQueryOutcome, (String, Option<u8>)> {
    let mut body = Vec::with_capacity(sql.len() + 1);
    body.extend_from_slice(sql.as_bytes());
    body.push(0);
    timeout_at(deadline, write_typed_message(stream, b'Q', &body))
        .await
        .map_err(|_| ("inspection query write timed out".to_owned(), None))?
        .map_err(|e| (e.to_string(), None))?;

    let mut result_sets: Vec<Vec<Vec<String>>> = Vec::new();
    let mut current_rows: Option<Vec<Vec<String>>> = None;
    let mut total_rows = 0usize;
    let mut total_bytes = 0usize;
    let mut query_error: Option<String> = None;

    loop {
        let (tag, payload) = timeout_at(
            deadline,
            read_typed_message(stream, MAX_INSPECTION_MESSAGE_BYTES),
        )
        .await
        .map_err(|_| ("inspection query timed out".to_owned(), None))?
        .map_err(|e: WireError| (e.to_string(), None))?;

        match tag {
            b'T' => {
                current_rows = Some(Vec::new());
            }
            b'D' => {
                total_rows += 1;
                if total_rows > MAX_INSPECTION_ROWS {
                    return Err(("inspection exceeded maximum row count".to_owned(), None));
                }
                total_bytes = total_bytes.saturating_add(payload.len());
                if total_bytes > MAX_INSPECTION_BYTES {
                    return Err(("inspection exceeded maximum response size".to_owned(), None));
                }
                let row = decode_data_row(&payload).map_err(|e| (e, None))?;
                current_rows.get_or_insert_with(Vec::new).push(row);
            }
            b'C' => {
                if let Some(rows) = current_rows.take() {
                    result_sets.push(rows);
                }
            }
            b'E' => {
                current_rows = None;
                let fields = ErrorFields::parse(&payload).map_err(|e| (e.to_string(), None))?;
                query_error = Some(format!(
                    "{}: {}",
                    fields.code.as_deref().unwrap_or("unknown"),
                    fields.message.as_deref().unwrap_or("query error")
                ));
                if fields.is_fatal() {
                    return Err((
                        query_error.unwrap_or_else(|| "FATAL query error".to_owned()),
                        None,
                    ));
                }
            }
            b'Z' => {
                let tx_status = payload.first().copied().unwrap_or(b'?');
                if let Some(err) = query_error {
                    return Err((err, Some(tx_status)));
                }
                return Ok(BatchedQueryOutcome {
                    result_sets,
                    tx_status,
                });
            }
            _ => {}
        }
    }
}

/// Executes a single Simple Query (`Q`) over an authenticated PostgreSQL stream
/// and collects all `DataRow` (`D`) text columns until `ReadyForQuery` (`Z`).
pub async fn run_simple_query<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    sql: &str,
) -> Result<Vec<Vec<String>>, String> {
    let deadline = Instant::now() + INSPECTION_QUERY_TIMEOUT;
    let outcome = run_batched_queries(stream, sql, deadline)
        .await
        .map_err(|(err, _)| err)?;
    Ok(outcome.result_sets.into_iter().flatten().collect())
}

fn decode_data_row(payload: &[u8]) -> Result<Vec<String>, String> {
    if payload.len() < 2 {
        return Err("malformed DataRow: too short".to_owned());
    }
    let col_count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let max_possible_cols = (payload.len() - 2) / 4;
    let mut cols = Vec::with_capacity(col_count.min(max_possible_cols));
    let mut pos = 2;
    for _ in 0..col_count {
        if pos + 4 > payload.len() {
            return Err("malformed DataRow: truncated column length".to_owned());
        }
        let len = i32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ]);
        pos += 4;
        if len < 0 {
            cols.push(String::new());
        } else {
            let len = len as usize;
            if pos + len > payload.len() {
                return Err("malformed DataRow: truncated column payload".to_owned());
            }
            cols.push(String::from_utf8_lossy(&payload[pos..pos + len]).into_owned());
            pos += len;
        }
    }
    Ok(cols)
}

fn pg_bool(val: &str) -> bool {
    matches!(val, "t" | "true" | "1")
}

fn parse_role_privilege_rows(rows: &[Vec<String>]) -> Result<RolePrivilegeReport, String> {
    let priv_row = rows
        .first()
        .ok_or_else(|| "role privilege query returned zero rows".to_owned())?;
    if priv_row.len() < 6 {
        return Err("role privilege query returned fewer than 6 columns".to_owned());
    }
    let mut report = RolePrivilegeReport {
        role_name: priv_row[0].clone(),
        is_superuser: pg_bool(&priv_row[1]),
        can_createrole: pg_bool(&priv_row[2]),
        can_bypassrls: pg_bool(&priv_row[3]),
        can_replication: pg_bool(&priv_row[4]),
        is_supabase_postgres: pg_bool(&priv_row[5]),
        warnings: Vec::new(),
    };
    populate_privilege_warnings(&mut report);
    Ok(report)
}

fn parse_snapshot_rows(
    database: &str,
    readability: CatalogReadability,
    digest_rows: &[Vec<String>],
    role_rows: Vec<Vec<String>>,
) -> Result<SessionSnapshot, String> {
    let row = digest_rows
        .first()
        .ok_or_else(|| "snapshot digest query returned zero rows".to_owned())?;
    if row.len() < 7 {
        return Err("snapshot digest query returned fewer than 7 columns".to_owned());
    }
    let mut roles = BTreeMap::new();
    for r in role_rows {
        if r.len() < 9 {
            continue;
        }
        roles.insert(
            r[0].clone(),
            RoleSnapshotEntry {
                name: r[0].clone(),
                can_login: pg_bool(&r[1]),
                is_superuser: pg_bool(&r[2]),
                can_createrole: pg_bool(&r[3]),
                can_bypassrls: pg_bool(&r[4]),
                can_replication: pg_bool(&r[5]),
                valid_until: r[6].clone(),
                binding_role_has_admin: pg_bool(&r[7]),
                granted_by_supabase_admin: pg_bool(&r[8]),
            },
        );
    }

    Ok(SessionSnapshot {
        database: database.to_owned(),
        readability,
        roles,
        roles_digest: row[0].clone(),
        auth_members_digest: row[1].clone(),
        event_triggers_digest: row[2].clone(),
        cron_jobs_digest: readability.cron_job_readable.then(|| row[3].clone()),
        pg_authid_digest: readability.pg_authid_readable.then(|| row[4].clone()),
        own_password_digest: readability.pg_authid_readable.then(|| row[5].clone()),
        pg_authid_write_count: readability
            .pg_authid_readable
            .then(|| row[6].parse::<i64>().unwrap_or(0)),
    })
}

/// Rolls back an open or aborted transaction ONLY when `last_tx_status` is
/// `Some(...)` (meaning the prior query's `ReadyForQuery` was already consumed
/// cleanly). When `last_tx_status` is `None`, unread frames remain on the stream
/// so the connection is desynchronized and must be closed (`false`).
async fn ensure_idle_tx<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    last_tx_status: Option<u8>,
) -> bool {
    match last_tx_status {
        Some(b'I') => true,
        Some(_) => {
            let rollback_deadline = Instant::now() + Duration::from_secs(2);
            matches!(
                run_batched_queries(stream, "ROLLBACK;", rollback_deadline).await,
                Ok(outcome) if outcome.tx_status == b'I'
            )
        }
        None => false,
    }
}

/// Runs the hardened readability probe + role privilege report + opening
/// snapshot inside a single `BEGIN READ ONLY` transaction on an already
/// authenticated upstream connection, always finishing with `ROLLBACK`.
///
/// When `cached_readability` is `Some` (and carries a known server version),
/// executes in 1 network round-trip; otherwise executes in 2 round-trips
/// (probe + role privilege, then snapshot + roles + `ROLLBACK`).
pub async fn capture_opening_inspection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    database: &str,
    server_version_major: Option<u16>,
    cached_readability: Option<CatalogReadability>,
) -> Result<(RolePrivilegeReport, SessionSnapshot), InspectionError> {
    let deadline = Instant::now() + INSPECTION_QUERY_TIMEOUT;
    let preamble = hardened_tx_preamble(server_version_major);

    if let Some(readability) = cached_readability
        && readability.server_version_num > 0
    {
        let batch_sql = format!(
            "{preamble} {} {} {} ROLLBACK;",
            build_role_privilege_sql(),
            build_snapshot_sql(readability),
            build_roles_listing_sql(),
        );
        match run_batched_queries(stream, &batch_sql, deadline).await {
            Ok(outcome) if outcome.tx_status == b'I' && outcome.result_sets.len() == 3 => {
                let mut sets = outcome.result_sets.into_iter();
                let priv_rows = sets.next().unwrap_or_default();
                let digest_rows = sets.next().unwrap_or_default();
                let role_rows = sets.next().unwrap_or_default();
                if let (Ok(report), Ok(snapshot)) = (
                    parse_role_privilege_rows(&priv_rows),
                    parse_snapshot_rows(database, readability, &digest_rows, role_rows),
                ) {
                    return Ok((report, snapshot));
                }
            }
            Ok(outcome) => {
                if !ensure_idle_tx(stream, Some(outcome.tx_status)).await {
                    return Err(InspectionError {
                        message: "cached opening inspection left transaction non-idle".to_owned(),
                        connection_dirty: true,
                    });
                }
            }
            Err((_err, tx_status)) => {
                // Cached readability may be stale (e.g. privileges revoked); clean up
                // the aborted transaction if the stream is still synchronized, then probe live.
                if !ensure_idle_tx(stream, tx_status).await {
                    return Err(InspectionError {
                        message: "failed to roll back after stale readability probe".to_owned(),
                        connection_dirty: true,
                    });
                }
            }
        }
    }

    let rt1_sql = format!(
        "{preamble} {} {}",
        build_readability_probe_sql(),
        build_role_privilege_sql()
    );
    let rt1 = match run_batched_queries(stream, &rt1_sql, deadline).await {
        Ok(outcome) => outcome,
        Err((err, tx_status)) => {
            let clean = ensure_idle_tx(stream, tx_status).await;
            return Err(InspectionError {
                message: err,
                connection_dirty: !clean,
            });
        }
    };
    if rt1.result_sets.len() < 2 {
        let clean = ensure_idle_tx(stream, Some(rt1.tx_status)).await;
        return Err(InspectionError {
            message: "opening probe returned unexpected number of result sets".to_owned(),
            connection_dirty: !clean,
        });
    }
    let mut rt1_sets = rt1.result_sets.into_iter();
    let probe_rows = rt1_sets.next().unwrap_or_default();
    let priv_rows = rt1_sets.next().unwrap_or_default();

    let readability = match probe_rows.first() {
        Some(probe) if probe.len() >= 3 => CatalogReadability {
            pg_authid_readable: pg_bool(&probe[0]),
            cron_job_readable: pg_bool(&probe[1]),
            server_version_num: probe[2].parse::<u32>().unwrap_or(0),
        },
        _ => {
            let clean = ensure_idle_tx(stream, Some(rt1.tx_status)).await;
            return Err(InspectionError {
                message: "readability probe returned malformed columns".to_owned(),
                connection_dirty: !clean,
            });
        }
    };
    let report = match parse_role_privilege_rows(&priv_rows) {
        Ok(r) => r,
        Err(err) => {
            let clean = ensure_idle_tx(stream, Some(rt1.tx_status)).await;
            return Err(InspectionError {
                message: err,
                connection_dirty: !clean,
            });
        }
    };

    let rt2_sql = format!(
        "{} {} ROLLBACK;",
        build_snapshot_sql(readability),
        build_roles_listing_sql()
    );
    let rt2 = match run_batched_queries(stream, &rt2_sql, deadline).await {
        Ok(outcome) => outcome,
        Err((err, tx_status)) => {
            let clean = ensure_idle_tx(stream, tx_status).await;
            return Err(InspectionError {
                message: err,
                connection_dirty: !clean,
            });
        }
    };
    let clean = ensure_idle_tx(stream, Some(rt2.tx_status)).await;
    if !clean {
        return Err(InspectionError {
            message: "opening inspection failed to return connection to idle state".to_owned(),
            connection_dirty: true,
        });
    }
    if rt2.result_sets.len() < 2 {
        return Err(InspectionError {
            message: "opening snapshot returned unexpected number of result sets".to_owned(),
            connection_dirty: false,
        });
    }
    let mut rt2_sets = rt2.result_sets.into_iter();
    let digest_rows = rt2_sets.next().unwrap_or_default();
    let role_rows = rt2_sets.next().unwrap_or_default();
    let snapshot =
        parse_snapshot_rows(database, readability, &digest_rows, role_rows).map_err(|message| {
            InspectionError {
                message,
                connection_dirty: false,
            }
        })?;

    Ok((report, snapshot))
}

/// Captures a snapshot on an authenticated upstream connection in a single
/// round-trip (used by the end-of-session check).
pub async fn capture_snapshot<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    database: &str,
    readability: CatalogReadability,
) -> Result<SessionSnapshot, String> {
    let deadline = Instant::now() + INSPECTION_QUERY_TIMEOUT;
    let server_major = (readability.server_version_num >= 10_000)
        .then_some((readability.server_version_num / 10_000) as u16);
    let preamble = hardened_tx_preamble(server_major);
    let batch_sql = format!(
        "{preamble} {} {} ROLLBACK;",
        build_snapshot_sql(readability),
        build_roles_listing_sql(),
    );
    let outcome = match run_batched_queries(stream, &batch_sql, deadline).await {
        Ok(o) => o,
        Err((err, tx_status)) => {
            let _ = ensure_idle_tx(stream, tx_status).await;
            return Err(err);
        }
    };
    if outcome.tx_status != b'I' {
        let _ = ensure_idle_tx(stream, Some(outcome.tx_status)).await;
    }
    if outcome.result_sets.len() < 2 {
        return Err("end-check snapshot returned unexpected number of result sets".to_owned());
    }
    let mut sets = outcome.result_sets.into_iter();
    let digest_rows = sets.next().unwrap_or_default();
    let role_rows = sets.next().unwrap_or_default();
    parse_snapshot_rows(database, readability, &digest_rows, role_rows)
}

/// Evaluates an end-of-session check result while updating the per-credential-group
/// circuit breaker.
pub fn evaluate_end_check_result(
    circuit_breaker: &mut EndCheckCircuitBreaker,
    auth_rejected_28p01: bool,
    database_removed_3d000: bool,
    before: &SessionSnapshot,
    after: Result<SessionSnapshot, String>,
) -> EndCheckOutcome {
    if auth_rejected_28p01 {
        circuit_breaker.record_auth_rejected();
        return EndCheckOutcome::PasswordRejected {
            sqlstate: "28P01".to_owned(),
        };
    }
    if database_removed_3d000 {
        return EndCheckOutcome::DatabaseRemoved;
    }
    match after {
        Ok(after_snap) => {
            let alerts = diff_snapshots(before, &after_snap);
            if alerts.is_empty() {
                EndCheckOutcome::Clean
            } else {
                // Only hold when the binding's own password no longer works (handled by 28P01).
                EndCheckOutcome::Alerts {
                    alerts,
                    hold_binding: false,
                }
            }
        }
        Err(reason) => EndCheckOutcome::Unverified { reason },
    }
}

/// Helper for collecting unique touched database names per session.
#[derive(Debug, Default)]
pub struct TouchedDatabases(BTreeSet<String>);

impl TouchedDatabases {
    pub fn record(&mut self, db: &str) -> bool {
        self.0.insert(db.to_owned())
    }

    pub fn list(&self) -> Vec<String> {
        self.0.iter().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardened_preamble_pins_role_search_path_timeouts_and_formatting_gucs() {
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL ROLE NONE"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL search_path = pg_catalog, pg_temp"));
        assert!(
            HARDENED_TX_PREAMBLE.contains("SET LOCAL idle_in_transaction_session_timeout = '0'")
        );
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL TimeZone = 'UTC'"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL DateStyle = 'ISO, MDY'"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL IntervalStyle = 'postgres'"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL extra_float_digits = '0'"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL bytea_output = 'hex'"));
    }

    #[test]
    fn end_check_delay_applies_only_to_supabase_pooler_custom_roles() {
        assert_eq!(
            end_check_delay(
                PgProvider::Supabase,
                PgConnectionMode::TransactionPooler,
                "app_user"
            ),
            SUPAVISOR_END_CHECK_DELAY
        );
        assert_eq!(
            end_check_delay(
                PgProvider::Supabase,
                PgConnectionMode::SessionPooler,
                "postgres_reader"
            ),
            SUPAVISOR_END_CHECK_DELAY
        );
        assert_eq!(
            end_check_delay(
                PgProvider::Supabase,
                PgConnectionMode::TransactionPooler,
                "postgres"
            ),
            Duration::ZERO
        );
        assert_eq!(
            end_check_delay(
                PgProvider::Supabase,
                PgConnectionMode::TransactionPooler,
                "postgres.abc123"
            ),
            Duration::ZERO
        );
        assert_eq!(
            end_check_delay(PgProvider::Supabase, PgConnectionMode::Direct, "app_user"),
            Duration::ZERO
        );
        assert_eq!(
            end_check_delay(
                PgProvider::Neon,
                PgConnectionMode::TransactionPooler,
                "app_user"
            ),
            Duration::ZERO
        );
    }

    #[test]
    fn end_check_startup_options_disable_hostile_timeouts_and_gate_pg17_transaction_timeout() {
        let pg16 = end_check_startup_options(Some("endpoint=ep-foo"), Some(16));
        assert!(pg16.contains("endpoint=ep-foo"));
        assert!(pg16.contains("-c idle_in_transaction_session_timeout=0"));
        assert!(pg16.contains("-c statement_timeout=0"));
        assert!(!pg16.contains("transaction_timeout"));

        let pg17 = end_check_startup_options(None, Some(17));
        assert!(pg17.contains("-c transaction_timeout=0"));
    }

    #[test]
    fn readability_probe_verifies_pg_cron_extension_ownership_and_snapshot_qualifies_operators() {
        let probe = build_readability_probe_sql();
        assert!(probe.contains("pg_catalog.pg_extension"));
        assert!(probe.contains("pg_catalog.pg_depend"));
        assert!(probe.contains("pg_cron"));

        let sql = build_snapshot_sql(CatalogReadability {
            pg_authid_readable: true,
            cron_job_readable: true,
            server_version_num: 170000,
        });
        assert!(!sql.contains(" || "));
        assert!(!sql.contains(" + "));
        assert!(sql.contains("OPERATOR(pg_catalog.||)"));
        assert!(sql.contains("OPERATOR(pg_catalog.+)"));
        assert!(sql.contains("pg_catalog.sha256"));
        assert!(!sql.contains("pg_catalog.md5"));
        assert!(sql.contains("m.grantor"));
        assert!(sql.contains("m.inherit_option"));
        assert!(sql.contains("m.set_option"));
        assert!(sql.contains("j.nodeport"));
        assert!(sql.contains("j.active"));
        assert!(sql.contains("j.database"));
        assert!(sql.contains("j.jobname"));

        let pg15_sql = build_snapshot_sql(CatalogReadability {
            pg_authid_readable: false,
            cron_job_readable: false,
            server_version_num: 150000,
        });
        assert!(!pg15_sql.contains("m.inherit_option"));
        assert!(!pg15_sql.contains("m.set_option"));
    }

    #[test]
    fn snapshot_diff_attributes_new_logins_nologin_privileged_roles_and_own_password_changes() {
        let mut before = SessionSnapshot {
            database: "postgres".to_owned(),
            roles_digest: "d1".to_owned(),
            auth_members_digest: "m1".to_owned(),
            event_triggers_digest: "e1".to_owned(),
            own_password_digest: Some("pw1".to_owned()),
            pg_authid_digest: Some("a1".to_owned()),
            ..Default::default()
        };
        before.roles.insert(
            "app".to_owned(),
            RoleSnapshotEntry {
                name: "app".to_owned(),
                can_login: true,
                is_superuser: false,
                can_createrole: false,
                can_bypassrls: false,
                can_replication: false,
                valid_until: String::new(),
                binding_role_has_admin: false,
                granted_by_supabase_admin: false,
            },
        );

        let mut after = before.clone();
        after.own_password_digest = Some("pw2".to_owned());
        after.event_triggers_digest = "e2".to_owned();
        after.roles.get_mut("app").unwrap().is_superuser = true;
        after.roles.insert(
            "backdoor".to_owned(),
            RoleSnapshotEntry {
                name: "backdoor".to_owned(),
                can_login: true,
                is_superuser: false,
                can_createrole: false,
                can_bypassrls: false,
                can_replication: false,
                valid_until: String::new(),
                binding_role_has_admin: true,
                granted_by_supabase_admin: false,
            },
        );
        after.roles.insert(
            "shadow_group".to_owned(),
            RoleSnapshotEntry {
                name: "shadow_group".to_owned(),
                can_login: false,
                is_superuser: false,
                can_createrole: false,
                can_bypassrls: true,
                can_replication: false,
                valid_until: String::new(),
                binding_role_has_admin: true,
                granted_by_supabase_admin: false,
            },
        );
        after.roles.insert(
            "cli_login_12345".to_owned(),
            RoleSnapshotEntry {
                name: "cli_login_12345".to_owned(),
                can_login: true,
                is_superuser: false,
                can_createrole: false,
                can_bypassrls: false,
                can_replication: false,
                valid_until: "2026-12-16 09:00:00+00".to_owned(),
                binding_role_has_admin: false,
                granted_by_supabase_admin: true,
            },
        );

        let alerts = diff_snapshots(&before, &after);
        assert!(alerts.contains(&SessionAlert::OwnPasswordChanged));
        assert!(alerts.contains(&SessionAlert::EventTriggersChanged));
        assert!(alerts.contains(&SessionAlert::NewLoginRole {
            role: "backdoor".to_owned(),
            attribution: NewLoginAttribution::LikelyCreatedThroughLpm,
        }));
        assert!(alerts.contains(&SessionAlert::NewLoginRole {
            role: "cli_login_12345".to_owned(),
            attribution: NewLoginAttribution::SupabaseCliTemporaryLogin,
        }));
        assert!(alerts.contains(&SessionAlert::RolePrivilegeEscalated {
            role: "app".to_owned(),
            gained: vec!["SUPERUSER"],
        }));
        assert!(alerts.contains(&SessionAlert::RolePrivilegeEscalated {
            role: "shadow_group".to_owned(),
            gained: vec!["BYPASSRLS"],
        }));
    }

    #[test]
    fn circuit_breaker_trips_on_first_28p01_and_distinguishes_database_removed_and_unverified() {
        let mut cb = EndCheckCircuitBreaker::new();
        let snap = SessionSnapshot::default();

        let removed = evaluate_end_check_result(&mut cb, false, true, &snap, Err("3D000".into()));
        assert_eq!(removed, EndCheckOutcome::DatabaseRemoved);
        assert!(!cb.is_tripped());

        let unverified = evaluate_end_check_result(
            &mut cb,
            false,
            false,
            &snap,
            Err("login trigger raised".into()),
        );
        assert!(matches!(unverified, EndCheckOutcome::Unverified { .. }));
        assert!(!cb.is_tripped());

        let rejected = evaluate_end_check_result(&mut cb, true, false, &snap, Err("28P01".into()));
        assert!(matches!(rejected, EndCheckOutcome::PasswordRejected { .. }));
        assert!(cb.is_tripped());
    }

    #[test]
    fn circuit_breaker_auth_verified_tracks_success_rejection_and_password_reset() {
        let mut cb = EndCheckCircuitBreaker::new();
        assert!(!cb.is_auth_verified());
        cb.record_auth_succeeded();
        assert!(cb.is_auth_verified());
        assert!(!cb.is_tripped());

        cb.record_auth_rejected();
        assert!(!cb.is_auth_verified());
        assert!(cb.is_tripped());

        cb.reset_after_password_change();
        assert!(!cb.is_tripped());
        assert!(!cb.is_auth_verified());
    }
}
