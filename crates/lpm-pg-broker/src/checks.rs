//! Hardened PostgreSQL role privilege reporting, session snapshot queries,
//! end-of-session diffing, Supavisor cache-delay scheduling, and single-failure
//! circuit breaker per v4 §7 and Appendix D.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use lpm_env_companion::brokered::PgConnectionMode;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::wire::{ErrorFields, WireError, read_typed_message, write_typed_message};

/// Supavisor caches credentials for ~15 s; wait 20 s before running the end
/// check on Supavisor bindings with custom roles per §7 & Appendix D.
pub const SUPAVISOR_END_CHECK_DELAY: Duration = Duration::from_secs(20);

/// Hardened transaction preamble executed before every probe/snapshot/end-check
/// query so a client's `options=-c role=...`, `search_path`, `TimeZone`,
/// `DateStyle`, `IntervalStyle`, `extra_float_digits`, or `bytea_output` cannot
/// weaken or cause false alarms on the check.
pub const HARDENED_TX_PREAMBLE: &str = "BEGIN READ ONLY; \
SET LOCAL ROLE NONE; \
SET LOCAL search_path = pg_catalog, pg_temp; \
SET LOCAL statement_timeout = '5000'; \
SET LOCAL lock_timeout = '2000'; \
SET LOCAL TimeZone = 'UTC'; \
SET LOCAL DateStyle = 'ISO, MDY'; \
SET LOCAL IntervalStyle = 'postgres'; \
SET LOCAL extra_float_digits = '0'; \
SET LOCAL bytea_output = 'hex';";

/// Readability capabilities probed once per binding (and re-probed whenever
/// server major version or role changes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CatalogReadability {
    pub pg_authid_readable: bool,
    pub cron_job_readable: bool,
    pub server_version_num: u32,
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

/// Result of the end-of-session check for one credential group.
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
    /// Binding's own password was rejected (`28P01` after verified TLS).
    /// Always holds the binding because new sessions would fail anyway.
    PasswordRejected { sqlstate: String },
    /// Network failure, timeout, circuit breaker open, or PG 17+ login event
    /// trigger raising on the end-check connection -> reported as "unverified",
    /// NEVER as a pass!
    Unverified { reason: String },
}

/// Per-credential-group circuit breaker ensuring at most ONE failed login
/// (`28P01`) ever reaches an upstream server (Supabase bans IPs on repeated failures).
#[derive(Debug, Default)]
pub struct EndCheckCircuitBreaker {
    tripped: bool,
}

impl EndCheckCircuitBreaker {
    pub fn new() -> Self {
        Self { tripped: false }
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped
    }

    pub fn record_auth_rejected(&mut self) {
        self.tripped = true;
    }

    pub fn reset_after_password_change(&mut self) {
        self.tripped = false;
    }
}

/// Returns the delay before running the end-check for `mode` and `role`.
pub fn end_check_delay(mode: PgConnectionMode, role: &str) -> Duration {
    if matches!(
        mode,
        PgConnectionMode::SessionPooler | PgConnectionMode::TransactionPooler
    ) && !role.starts_with("postgres")
    {
        SUPAVISOR_END_CHECK_DELAY
    } else {
        Duration::ZERO
    }
}

/// Builds the hardened readability probe SQL (runs inside `HARDENED_TX_PREAMBLE`).
pub fn build_readability_probe_sql() -> &'static str {
    "SELECT \
        pg_catalog.has_table_privilege('pg_catalog.pg_authid'::pg_catalog.regclass, 'SELECT')::pg_catalog.text, \
        CASE WHEN pg_catalog.to_regclass('cron.job') IS NOT NULL \
             AND pg_catalog.has_table_privilege(pg_catalog.to_regclass('cron.job'), 'SELECT') \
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
/// statement fails on missing privileges or absent `pg_cron`.
pub fn build_snapshot_sql(readability: CatalogReadability) -> String {
    let authid_digest_expr = if readability.pg_authid_readable {
        "pg_catalog.md5(COALESCE((\
            SELECT pg_catalog.string_agg(\
                a.rolname || ':' || COALESCE(a.rolpassword, '') || ':' || COALESCE(a.rolvaliduntil::pg_catalog.text, ''), \
                '|' ORDER BY a.rolname\
            ) FROM pg_catalog.pg_authid a\
        ), ''))"
    } else {
        "''"
    };
    let own_pw_expr = if readability.pg_authid_readable {
        "pg_catalog.md5(COALESCE((\
            SELECT a.rolpassword FROM pg_catalog.pg_authid a WHERE a.rolname OPERATOR(pg_catalog.=) CURRENT_USER\
        ), ''))"
    } else {
        "''"
    };
    let authid_writes_expr = if readability.pg_authid_readable {
        "COALESCE((\
            SELECT (s.n_tup_ins + s.n_tup_upd + s.n_tup_del)::pg_catalog.text \
            FROM pg_catalog.pg_stat_all_tables s \
            WHERE s.relid OPERATOR(pg_catalog.=) 'pg_catalog.pg_authid'::pg_catalog.regclass\
        ), '0')"
    } else {
        "''"
    };
    let cron_digest_expr = if readability.cron_job_readable {
        "pg_catalog.md5(COALESCE((\
            SELECT pg_catalog.string_agg(\
                j.jobid::pg_catalog.text || ':' || j.schedule || ':' || j.command || ':' || j.username, \
                '|' ORDER BY j.jobid\
            ) FROM cron.job j\
        ), ''))"
    } else {
        "''"
    };
    format!(
        "SELECT \
            pg_catalog.md5(COALESCE((\
                SELECT pg_catalog.string_agg(\
                    r.rolname || ':' || r.rolcanlogin::pg_catalog.text || ':' || r.rolsuper::pg_catalog.text || ':' || \
                    r.rolcreaterole::pg_catalog.text || ':' || r.rolbypassrls::pg_catalog.text || ':' || \
                    r.rolreplication::pg_catalog.text || ':' || COALESCE(r.rolvaliduntil::pg_catalog.text, ''), \
                    '|' ORDER BY r.rolname\
                ) FROM pg_catalog.pg_roles r\
            ), '')), \
            pg_catalog.md5(COALESCE((\
                SELECT pg_catalog.string_agg(\
                    m.roleid::pg_catalog.text || ':' || m.member::pg_catalog.text || ':' || m.admin_option::pg_catalog.text, \
                    '|' ORDER BY m.roleid, m.member\
                ) FROM pg_catalog.pg_auth_members m\
            ), '')), \
            pg_catalog.md5(COALESCE((\
                SELECT pg_catalog.string_agg(\
                    e.evtname || ':' || e.evtevent || ':' || e.evtenabled::pg_catalog.text || ':' || e.evtfoid::pg_catalog.text, \
                    '|' ORDER BY e.evtname\
                ) FROM pg_catalog.pg_event_trigger e\
            ), '')), \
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
    let mut alerts = Vec::new();

    if let (Some(b_pw), Some(a_pw)) = (&before.own_password_digest, &after.own_password_digest)
        && b_pw != a_pw
    {
        alerts.push(SessionAlert::OwnPasswordChanged);
    }

    for (name, after_role) in &after.roles {
        match before.roles.get(name) {
            None if after_role.can_login => {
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
            None => {}
        }
    }

    if before.auth_members_digest != after.auth_members_digest {
        alerts.push(SessionAlert::PrivilegedMembershipChanged);
    }
    if before.event_triggers_digest != after.event_triggers_digest {
        alerts.push(SessionAlert::EventTriggersChanged);
    }
    if before.cron_jobs_digest != after.cron_jobs_digest {
        alerts.push(SessionAlert::CronJobsChanged);
    }
    if before.pg_authid_digest != after.pg_authid_digest
        || (before.pg_authid_write_count.is_some()
            && after.pg_authid_write_count != before.pg_authid_write_count)
    {
        alerts.push(SessionAlert::AuthidCatalogMutated);
    }

    alerts
}

/// Executes a Simple Query (`Q`) over an authenticated PostgreSQL stream and
/// collects all `DataRow` (`D`) text columns until `ReadyForQuery` (`Z`).
pub async fn run_simple_query<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    sql: &str,
) -> Result<Vec<Vec<String>>, String> {
    let mut body = Vec::with_capacity(sql.len() + 1);
    body.extend_from_slice(sql.as_bytes());
    body.push(0);
    write_typed_message(stream, b'Q', &body)
        .await
        .map_err(|e| e.to_string())?;

    let mut rows = Vec::new();
    let mut query_error: Option<String> = None;
    loop {
        let (tag, payload) = read_typed_message(stream, 4 * 1024 * 1024)
            .await
            .map_err(|e: WireError| e.to_string())?;
        match tag {
            b'D' => {
                rows.push(decode_data_row(&payload)?);
            }
            b'E' => {
                let fields = ErrorFields::parse(&payload).map_err(|e| e.to_string())?;
                query_error = Some(format!(
                    "{}: {}",
                    fields.code.as_deref().unwrap_or("unknown"),
                    fields.message.as_deref().unwrap_or("query error")
                ));
                if fields.is_fatal() {
                    return Err(query_error.unwrap_or_else(|| "FATAL query error".to_owned()));
                }
            }
            b'Z' => break,
            _ => {}
        }
    }
    if let Some(err) = query_error {
        return Err(err);
    }
    Ok(rows)
}

fn decode_data_row(payload: &[u8]) -> Result<Vec<String>, String> {
    if payload.len() < 2 {
        return Err("malformed DataRow: too short".to_owned());
    }
    let col_count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    let mut cols = Vec::with_capacity(col_count);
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

/// Runs the hardened readability probe + role privilege report + opening
/// snapshot inside a single `BEGIN READ ONLY` transaction on an already
/// authenticated upstream connection, always finishing with `ROLLBACK`.
pub async fn capture_opening_inspection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    database: &str,
) -> Result<(RolePrivilegeReport, SessionSnapshot), String> {
    run_simple_query(stream, HARDENED_TX_PREAMBLE).await?;

    let result = async {
        let probe_rows = run_simple_query(stream, build_readability_probe_sql()).await?;
        let probe = probe_rows
            .first()
            .ok_or_else(|| "readability probe returned zero rows".to_owned())?;
        if probe.len() < 3 {
            return Err("readability probe returned fewer than 3 columns".to_owned());
        }
        let readability = CatalogReadability {
            pg_authid_readable: pg_bool(&probe[0]),
            cron_job_readable: pg_bool(&probe[1]),
            server_version_num: probe[2].parse::<u32>().unwrap_or(0),
        };

        let priv_rows = run_simple_query(stream, build_role_privilege_sql()).await?;
        let priv_row = priv_rows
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

        let snapshot = capture_snapshot_in_tx(stream, database, readability).await?;
        Ok((report, snapshot))
    }
    .await;

    let _ = run_simple_query(stream, "ROLLBACK;").await;
    result
}

/// Captures a snapshot on an authenticated upstream connection (used by the
/// end-of-session check).
pub async fn capture_snapshot<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    database: &str,
    readability: CatalogReadability,
) -> Result<SessionSnapshot, String> {
    run_simple_query(stream, HARDENED_TX_PREAMBLE).await?;
    let res = capture_snapshot_in_tx(stream, database, readability).await;
    let _ = run_simple_query(stream, "ROLLBACK;").await;
    res
}

async fn capture_snapshot_in_tx<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    database: &str,
    readability: CatalogReadability,
) -> Result<SessionSnapshot, String> {
    let digest_sql = build_snapshot_sql(readability);
    let digest_rows = run_simple_query(stream, &digest_sql).await?;
    let row = digest_rows
        .first()
        .ok_or_else(|| "snapshot digest query returned zero rows".to_owned())?;
    if row.len() < 7 {
        return Err("snapshot digest query returned fewer than 7 columns".to_owned());
    }

    let role_rows = run_simple_query(stream, build_roles_listing_sql()).await?;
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

/// Evaluates an end-of-session check result while updating the per-credential-group
/// circuit breaker.
pub fn evaluate_end_check_result(
    circuit_breaker: &mut EndCheckCircuitBreaker,
    auth_rejected_28p01: bool,
    before: &SessionSnapshot,
    after: Result<SessionSnapshot, String>,
) -> EndCheckOutcome {
    if auth_rejected_28p01 {
        circuit_breaker.record_auth_rejected();
        return EndCheckOutcome::PasswordRejected {
            sqlstate: "28P01".to_owned(),
        };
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
    fn hardened_preamble_pins_role_search_path_and_formatting_gucs() {
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL ROLE NONE"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL search_path = pg_catalog, pg_temp"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL TimeZone = 'UTC'"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL DateStyle = 'ISO, MDY'"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL IntervalStyle = 'postgres'"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL extra_float_digits = '0'"));
        assert!(HARDENED_TX_PREAMBLE.contains("SET LOCAL bytea_output = 'hex'"));
    }

    #[test]
    fn snapshot_diff_attributes_new_logins_escalations_and_own_password_changes() {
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
    }

    #[test]
    fn circuit_breaker_trips_on_first_28p01_and_failed_query_returns_unverified() {
        let mut cb = EndCheckCircuitBreaker::new();
        let snap = SessionSnapshot::default();

        let unverified =
            evaluate_end_check_result(&mut cb, false, &snap, Err("login trigger raised".into()));
        assert!(matches!(unverified, EndCheckOutcome::Unverified { .. }));
        assert!(!cb.is_tripped());

        let rejected = evaluate_end_check_result(&mut cb, true, &snap, Err("28P01".into()));
        assert!(matches!(rejected, EndCheckOutcome::PasswordRejected { .. }));
        assert!(cb.is_tripped());
    }
}
