//! Secret detection in source code and configuration files.
//!
//! Detects hardcoded API keys, tokens, private keys, and other secrets
//! using known format patterns. Used by:
//! - `lpm publish` — pre-publish scan blocks upload if secrets found
//! - `lpm audit --secrets` — scans installed packages for leaked credentials
//!
//! Pattern matching uses `RegexSet` (compiled once, thread-safe) for
//! linear-time multi-pattern scanning against untrusted input.

use regex::bytes::RegexSet;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// A single secret detection match.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretMatch {
    /// The pattern name that matched (e.g., "stripe_live_key").
    pub pattern_name: String,
    /// Human-readable description (e.g., "Stripe live secret key").
    pub description: String,
    /// Package-relative path of the scanned file when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Line number where the match was found (1-based).
    pub line: usize,
    /// Severity: "critical" (live keys), "high" (test keys), "medium" (generic patterns).
    pub severity: String,
}

/// Result of secret scanning across a package or set of files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretScanResult {
    /// All matches found.
    pub matches: Vec<SecretMatch>,
    /// Number of files scanned.
    pub files_scanned: usize,
    /// Resource limit that stopped the scan before completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_exceeded: Option<SecretScanLimit>,
    /// Input failure that prevented a complete directory scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incomplete_reason: Option<String>,
}

impl SecretScanResult {
    pub fn has_secrets(&self) -> bool {
        !self.matches.is_empty()
    }

    pub fn critical_count(&self) -> usize {
        self.matches
            .iter()
            .filter(|m| m.severity == "critical")
            .count()
    }

    pub fn high_count(&self) -> usize {
        self.matches.iter().filter(|m| m.severity == "high").count()
    }

    pub fn merge(&mut self, other: &SecretScanResult) {
        self.matches.extend(other.matches.iter().cloned());
        self.files_scanned += other.files_scanned;
        if self.limit_exceeded.is_none() {
            self.limit_exceeded = other.limit_exceeded;
        }
        if self.incomplete_reason.is_none() {
            self.incomplete_reason = other.incomplete_reason.clone();
        }
    }
}

/// Resource whose operation-wide secret scan budget was exhausted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretScanLimit {
    Files,
    Bytes,
    Findings,
}

impl std::fmt::Display for SecretScanLimit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Files => "file",
            Self::Bytes => "byte",
            Self::Findings => "finding",
        })
    }
}

/// Maximum files inspected by one secret-scan operation.
pub const SECRET_SCAN_MAX_FILES: usize = 250_000;
/// Maximum source bytes inspected by one secret-scan operation.
pub const SECRET_SCAN_MAX_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum findings retained by one secret-scan operation.
pub const SECRET_SCAN_MAX_FINDINGS: usize = 10_000;

/// Shared atomic backing for a multi-threaded secret-scan operation budget.
#[derive(Debug)]
struct SharedBudgetInner {
    remaining_files: Option<std::sync::atomic::AtomicUsize>,
    remaining_bytes: Option<std::sync::atomic::AtomicU64>,
    remaining_findings: std::sync::atomic::AtomicUsize,
    /// 0 = None, 1 = Files, 2 = Bytes, 3 = Findings.
    exceeded: std::sync::atomic::AtomicU8,
}

impl SharedBudgetInner {
    fn encode_limit(limit: SecretScanLimit) -> u8 {
        match limit {
            SecretScanLimit::Files => 1,
            SecretScanLimit::Bytes => 2,
            SecretScanLimit::Findings => 3,
        }
    }

    fn decode_limit(code: u8) -> Option<SecretScanLimit> {
        match code {
            1 => Some(SecretScanLimit::Files),
            2 => Some(SecretScanLimit::Bytes),
            3 => Some(SecretScanLimit::Findings),
            _ => None,
        }
    }

    fn exceeded(&self) -> Option<SecretScanLimit> {
        Self::decode_limit(self.exceeded.load(std::sync::atomic::Ordering::Acquire))
    }

    fn record_exceeded(&self, limit: SecretScanLimit) {
        let _ = self.exceeded.compare_exchange(
            0,
            Self::encode_limit(limit),
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        );
    }
}

#[derive(Debug, Clone)]
enum BudgetStorage {
    Local {
        remaining_files: Option<usize>,
        remaining_bytes: Option<u64>,
        remaining_findings: usize,
        exceeded: Option<SecretScanLimit>,
    },
    Shared(std::sync::Arc<SharedBudgetInner>),
}

/// Shared resource budget for one complete audit or publish operation.
#[derive(Debug, Clone)]
pub struct SecretScanBudget {
    storage: BudgetStorage,
}

impl SecretScanBudget {
    /// The budget of a command that scans what it copies, whose own work is
    /// as large as what it scans: only its findings are limited.
    pub const fn for_copy() -> Self {
        Self {
            storage: BudgetStorage::Local {
                remaining_files: None,
                remaining_bytes: None,
                remaining_findings: SECRET_SCAN_MAX_FINDINGS,
                exceeded: None,
            },
        }
    }

    /// Create the aggregate budget for one audit or publish operation.
    pub const fn for_operation() -> Self {
        Self {
            storage: BudgetStorage::Local {
                remaining_files: Some(SECRET_SCAN_MAX_FILES),
                remaining_bytes: Some(SECRET_SCAN_MAX_BYTES),
                remaining_findings: SECRET_SCAN_MAX_FINDINGS,
                exceeded: None,
            },
        }
    }

    /// Create a shared atomic budget with explicit file, byte, and finding caps.
    pub fn for_limits_shared(files: usize, bytes: u64, findings: usize) -> Self {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize};
        Self {
            storage: BudgetStorage::Shared(Arc::new(SharedBudgetInner {
                remaining_files: Some(AtomicUsize::new(files)),
                remaining_bytes: Some(AtomicU64::new(bytes)),
                remaining_findings: AtomicUsize::new(findings),
                exceeded: AtomicU8::new(0),
            })),
        }
    }

    #[cfg(test)]
    const fn new(files: usize, bytes: u64, findings: usize) -> Self {
        Self {
            storage: BudgetStorage::Local {
                remaining_files: Some(files),
                remaining_bytes: Some(bytes),
                remaining_findings: findings,
                exceeded: None,
            },
        }
    }

    /// Return the first resource limit that stopped the scan.
    pub fn exceeded(&self) -> Option<SecretScanLimit> {
        match &self.storage {
            BudgetStorage::Local { exceeded, .. } => *exceeded,
            BudgetStorage::Shared(inner) => inner.exceeded(),
        }
    }

    fn remaining_findings(&self) -> usize {
        match &self.storage {
            BudgetStorage::Local {
                remaining_findings, ..
            } => *remaining_findings,
            BudgetStorage::Shared(inner) => inner
                .remaining_findings
                .load(std::sync::atomic::Ordering::Acquire),
        }
    }

    fn consume_file(&mut self) -> bool {
        use std::sync::atomic::Ordering;
        match &mut self.storage {
            BudgetStorage::Local {
                remaining_files,
                exceeded,
                ..
            } => match remaining_files {
                None => true,
                Some(0) => {
                    *exceeded = Some(SecretScanLimit::Files);
                    false
                }
                Some(remaining) => {
                    *remaining -= 1;
                    true
                }
            },
            BudgetStorage::Shared(inner) => {
                if inner.exceeded().is_some() {
                    return false;
                }
                let Some(counter) = &inner.remaining_files else {
                    return true;
                };
                match counter.try_update(Ordering::AcqRel, Ordering::Acquire, |rem| {
                    rem.checked_sub(1)
                }) {
                    Ok(_) => true,
                    Err(_) => {
                        inner.record_exceeded(SecretScanLimit::Files);
                        false
                    }
                }
            }
        }
    }

    fn consume_bytes(&mut self, bytes: u64) -> bool {
        use std::sync::atomic::Ordering;
        match &mut self.storage {
            BudgetStorage::Local {
                remaining_bytes,
                exceeded,
                ..
            } => match remaining_bytes {
                None => true,
                Some(remaining) if bytes > *remaining => {
                    *exceeded = Some(SecretScanLimit::Bytes);
                    false
                }
                Some(remaining) => {
                    *remaining -= bytes;
                    true
                }
            },
            BudgetStorage::Shared(inner) => {
                if inner.exceeded().is_some() {
                    return false;
                }
                let Some(counter) = &inner.remaining_bytes else {
                    return true;
                };
                match counter.try_update(Ordering::AcqRel, Ordering::Acquire, |rem| {
                    rem.checked_sub(bytes)
                }) {
                    Ok(_) => true,
                    Err(_) => {
                        inner.record_exceeded(SecretScanLimit::Bytes);
                        false
                    }
                }
            }
        }
    }

    fn consume_findings(&mut self, findings: usize) -> bool {
        use std::sync::atomic::Ordering;
        if findings == 0 {
            return self.exceeded().is_none();
        }
        match &mut self.storage {
            BudgetStorage::Local {
                remaining_findings,
                exceeded,
                ..
            } => {
                if findings > *remaining_findings {
                    *remaining_findings = 0;
                    *exceeded = Some(SecretScanLimit::Findings);
                    return false;
                }
                *remaining_findings -= findings;
                true
            }
            BudgetStorage::Shared(inner) => {
                if inner.exceeded().is_some() {
                    return false;
                }
                match inner.remaining_findings.try_update(
                    Ordering::AcqRel,
                    Ordering::Acquire,
                    |rem| rem.checked_sub(findings),
                ) {
                    Ok(_) => true,
                    Err(_) => {
                        inner.record_exceeded(SecretScanLimit::Findings);
                        false
                    }
                }
            }
        }
    }

    fn exceed_findings(&mut self) {
        match &mut self.storage {
            BudgetStorage::Local { exceeded, .. } => {
                *exceeded = Some(SecretScanLimit::Findings);
            }
            BudgetStorage::Shared(inner) => {
                inner.record_exceeded(SecretScanLimit::Findings);
            }
        }
    }
}

/// Known secret patterns with their metadata.
///
/// Each tuple: (regex_pattern, pattern_name, description, severity)
const SECRET_PATTERNS: &[(&str, &str, &str, &str)] = &[
    // ── Stripe ──
    (
        r"sk_live_[a-zA-Z0-9]{20,}",
        "stripe_live_secret",
        "Stripe live secret key",
        "critical",
    ),
    (
        r"sk_test_[a-zA-Z0-9]{20,}",
        "stripe_test_secret",
        "Stripe test secret key",
        "high",
    ),
    (
        r"rk_live_[a-zA-Z0-9]{20,}",
        "stripe_live_restricted",
        "Stripe live restricted key",
        "critical",
    ),
    (
        r"rk_test_[a-zA-Z0-9]{20,}",
        "stripe_test_restricted",
        "Stripe test restricted key",
        "high",
    ),
    (
        r"whsec_[a-zA-Z0-9]{20,}",
        "stripe_webhook_secret",
        "Stripe webhook signing secret",
        "high",
    ),
    // ── OpenAI ──
    (
        r"sk-(?:proj|svcacct|admin)-[a-zA-Z0-9_-]{20,}|sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}",
        "openai_api_key",
        "OpenAI API key",
        "critical",
    ),
    // ── Anthropic ──
    (
        r"sk-ant-(?:api|admin)[a-zA-Z0-9_-]{20,}",
        "anthropic_api_key",
        "Anthropic API key",
        "critical",
    ),
    // ── LPM ──
    (
        r"(?-u:\b)lpm_[a-fA-F0-9]{32,}(?-u:\b)",
        "lpm_token",
        "LPM access token",
        "critical",
    ),
    // ── GitHub ──
    (
        r"ghp_[a-zA-Z0-9]{36,}",
        "github_pat",
        "GitHub personal access token",
        "critical",
    ),
    (
        r"gho_[a-zA-Z0-9]{36,}",
        "github_oauth",
        "GitHub OAuth access token",
        "critical",
    ),
    (
        r"ghu_[a-zA-Z0-9]{36,}",
        "github_user_token",
        "GitHub user-to-server token",
        "critical",
    ),
    (
        r"ghs_[a-zA-Z0-9]{36,}",
        "github_server_token",
        "GitHub server-to-server token",
        "critical",
    ),
    (
        r"ghr_[a-zA-Z0-9]{36,}",
        "github_refresh_token",
        "GitHub refresh token",
        "critical",
    ),
    (
        r"github_pat_[a-zA-Z0-9]{22,}",
        "github_fine_grained",
        "GitHub fine-grained PAT",
        "critical",
    ),
    // ── GitLab ──
    (
        r"glpat-[a-zA-Z0-9_-]{20,}",
        "gitlab_pat",
        "GitLab personal access token",
        "critical",
    ),
    // ── Hugging Face ──
    (
        r"(?-u:\b)hf_[a-zA-Z0-9]{30,}(?-u:\b)",
        "huggingface_token",
        "Hugging Face access token",
        "critical",
    ),
    // ── Shopify ──
    (
        r"shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}",
        "shopify_token",
        "Shopify access token",
        "critical",
    ),
    // ── DigitalOcean ──
    (
        r"do[por]_v1_[a-f0-9]{64}",
        "digitalocean_token",
        "DigitalOcean access token",
        "critical",
    ),
    // ── AWS ──
    (
        r"(?-u:\b)(?:AKIA|ASIA)[A-Z0-9]{16}(?-u:\b)",
        "aws_access_key",
        "AWS access key ID",
        "critical",
    ),
    (
        r#"(?i)(?:aws_secret_access_key|secretAccessKey|secret_access_key)["']?\s*[=:]\s*["']?[a-zA-Z0-9/+=]{40}"#,
        "aws_secret_key",
        "AWS secret access key",
        "critical",
    ),
    // ── Azure ──
    (
        r"AccountKey=[A-Za-z0-9+/]{86}==",
        "azure_storage_key",
        "Azure Storage account key",
        "critical",
    ),
    // ── Google ──
    (
        r"AIza[a-zA-Z0-9_-]{35}",
        "google_api_key",
        "Google API key",
        "high",
    ),
    (
        r"ya29\.[a-zA-Z0-9_-]{30,}",
        "google_oauth_token",
        "Google OAuth access token",
        "critical",
    ),
    // ── Twilio ──
    (
        r"SK[a-f0-9]{32}",
        "twilio_api_key",
        "Twilio API key",
        "high",
    ),
    // ── SendGrid ──
    (
        r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}",
        "sendgrid_api_key",
        "SendGrid API key",
        "critical",
    ),
    // ── Slack ──
    (
        r"xoxb-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24,}",
        "slack_bot_token",
        "Slack bot token",
        "critical",
    ),
    (
        r"xoxp-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24,}",
        "slack_user_token",
        "Slack user token",
        "critical",
    ),
    (
        r"xapp-[0-9]+-[A-Za-z0-9]+-[0-9]+-[a-zA-Z0-9]+",
        "slack_app_token",
        "Slack app-level token",
        "critical",
    ),
    (
        r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[a-zA-Z0-9]{24,}",
        "slack_webhook",
        "Slack incoming webhook URL",
        "high",
    ),
    // ── Private Keys ── (every `private_key_` pattern is also looked for at
    // the start of a file of any name; see `PRIVATE_KEY_SNIFF_BYTES`)
    (
        r"-----BEGIN\s+RSA\s+PRIVATE\s+KEY-----",
        "private_key_rsa",
        "RSA private key",
        "critical",
    ),
    (
        r"-----BEGIN\s+PRIVATE\s+KEY-----",
        "private_key_pkcs8",
        "PKCS #8 private key",
        "critical",
    ),
    (
        r"-----BEGIN\s+ENCRYPTED\s+PRIVATE\s+KEY-----",
        "private_key_pkcs8_encrypted",
        "Encrypted PKCS #8 private key",
        "critical",
    ),
    (
        r"-----BEGIN\s+EC\s+PRIVATE\s+KEY-----",
        "private_key_ec",
        "EC private key",
        "critical",
    ),
    (
        r"-----BEGIN\s+DSA\s+PRIVATE\s+KEY-----",
        "private_key_dsa",
        "DSA private key",
        "critical",
    ),
    (
        r"-----BEGIN\s+OPENSSH\s+PRIVATE\s+KEY-----",
        "private_key_openssh",
        "OpenSSH private key",
        "critical",
    ),
    (
        r"----\s+BEGIN\s+SSH2\s+ENCRYPTED\s+PRIVATE\s+KEY\s+----",
        "private_key_ssh2",
        "SSH2 private key",
        "critical",
    ),
    (
        r"PuTTY-User-Key-File-[0-9]+:",
        "private_key_putty",
        "PuTTY private key",
        "critical",
    ),
    (
        r"-----BEGIN\s+PGP\s+PRIVATE\s+KEY\s+BLOCK-----",
        "private_key_pgp",
        "PGP private key",
        "critical",
    ),
    // ── Supabase ──
    (
        r"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_-]{50,}",
        "supabase_service_key",
        "Supabase service role key (JWT)",
        "critical",
    ),
    // ── Vercel ──
    (
        r#"(?:VERCEL_TOKEN|vercel_token)\s*[=:]\s*["']?[a-zA-Z0-9]{24,}"#,
        "vercel_token",
        "Vercel API token",
        "high",
    ),
    // ── npm ──
    (
        r"npm_[a-zA-Z0-9]{36,}",
        "npm_token",
        "npm access token",
        "critical",
    ),
    (
        r#"_authToken\s*=\s*["']?[a-zA-Z0-9._-]{20,}"#,
        "npm_auth_token",
        "npm auth token",
        "critical",
    ),
    // ── Database URLs ──
    (
        r#"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^/\s:@"'`]+:[^/\s@"'`]{6,}@[a-zA-Z0-9._-]+"#,
        "database_url_credentials",
        "Database URL with embedded credentials",
        "critical",
    ),
    // ── Generic high-value patterns ──
    (
        r#"(?i)(?:[a-z0-9_]*password|passwd|pwd)["']?\s*[=:]\s*(?:["'][^"'\r\n]{8,}["']|[^\s"'#,;{}\[\]()<>]{8,})"#,
        "generic_password",
        "Hardcoded password",
        "medium",
    ),
];

/// Credential files that never belong in a published package, besides
/// `.env` files: shell, network and registry credentials, SSH private keys,
/// and cloud service-account keys.
const BLOCKED_FILES: &[&str] = &[
    ".envrc",
    ".netrc",
    "_netrc",
    ".pgpass",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "credentials.json",
    "service-account.json",
    "gcloud-key.json",
];

/// `.env.<name>` files that hold no secrets by convention and are committed.
const ENV_TEMPLATE_NAMES: &[&str] = &["example", "sample", "template", "defaults", "vault"];

const MAX_SCANNABLE_FILE_BYTES: usize = 2 * 1024 * 1024;

/// How much of a file's start is looked through for a private key when its
/// name doesn't call for its whole content to be scanned: a key file of any
/// name, or one an export put a few attribute lines ahead of, starts with
/// its key. Not charged to the byte budget, which counts what is scanned in
/// full.
pub const PRIVATE_KEY_SNIFF_BYTES: usize = 64 * 1024;

/// Pieces a file is read in by [`scan_file_reader_with_budget`].
const READ_PIECE_BYTES: usize = 256 * 1024;

/// The longest line [`scan_file_reader_with_budget`] holds to match whole.
/// A longer one goes through the set's lazy DFA as it arrives, which finds
/// what matching it whole would.
const HELD_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Some of [`SECRET_PATTERNS`], compiled into one set.
struct PatternSet {
    set: RegexSet,
    /// The [`SECRET_PATTERNS`] index of each pattern in `set`.
    patterns: Vec<usize>,
    /// The same patterns as one DFA that reports every pattern that matches,
    /// built for the first line too long to hold.
    long_lines: OnceLock<regex_automata::hybrid::dfa::DFA>,
}

impl PatternSet {
    fn of(keep: impl Fn(&str) -> bool) -> Self {
        let patterns: Vec<usize> = SECRET_PATTERNS
            .iter()
            .enumerate()
            .filter(|(_, (_, name, _, _))| keep(name))
            .map(|(index, _)| index)
            .collect();
        let set = RegexSet::new(patterns.iter().map(|&index| SECRET_PATTERNS[index].0))
            .expect("failed to compile secret patterns");
        Self {
            set,
            patterns,
            long_lines: OnceLock::new(),
        }
    }

    fn long_lines(&self) -> &regex_automata::hybrid::dfa::DFA {
        use regex_automata::hybrid::dfa::DFA;
        self.long_lines.get_or_init(|| {
            let patterns: Vec<&str> = self
                .patterns
                .iter()
                .map(|&index| SECRET_PATTERNS[index].0)
                .collect();
            // As `regex::bytes` compiles them, so the two find the same.
            DFA::builder()
                .configure(DFA::config().match_kind(regex_automata::MatchKind::All))
                .syntax(regex_automata::util::syntax::Config::new().utf8(false))
                .thompson(regex_automata::nfa::thompson::Config::new().utf8(false))
                .build_many(&patterns)
                .expect("failed to compile secret patterns")
        })
    }
}

/// A line too long to hold, matched as its bytes arrive.
struct LongLine {
    cache: regex_automata::hybrid::dfa::Cache,
    state: regex_automata::hybrid::LazyStateID,
    /// For each pattern of the set, whether it has matched.
    matched: Vec<bool>,
}

fn every_pattern() -> &'static PatternSet {
    static SET: OnceLock<PatternSet> = OnceLock::new();
    SET.get_or_init(|| PatternSet::of(|_| true))
}

fn private_key_patterns() -> &'static PatternSet {
    static SET: OnceLock<PatternSet> = OnceLock::new();
    SET.get_or_init(|| PatternSet::of(|name| name.starts_with("private_key_")))
}

/// Matches of one pattern set in a file, gathered line by line.
struct LineScan<'a> {
    patterns: &'static PatternSet,
    file_path: &'a str,
    maximum_findings: usize,
    matches: Vec<SecretMatch>,
    line: usize,
    exceeded: bool,
}

impl<'a> LineScan<'a> {
    fn new(patterns: &'static PatternSet, file_path: &'a str, maximum_findings: usize) -> Self {
        Self {
            patterns,
            file_path,
            maximum_findings,
            matches: Vec::with_capacity(maximum_findings.min(16)),
            line: 1,
            exceeded: false,
        }
    }

    fn scan_rest(&mut self, content: &[u8]) {
        if !self.patterns.set.is_match(content) {
            return;
        }
        let mut rest = content;
        while let Some(end) = memchr::memchr(b'\n', rest) {
            let next_rest = &rest[end + 1..];
            let following = &next_rest[..next_rest.len().min(PEM_LOOKAHEAD_BYTES)];
            self.scan_line_with_following(&rest[..end], following);
            rest = next_rest;
        }
        self.scan_line_with_following(rest, &[]);
    }

    /// Scans the next line, whole, as a pattern can span all of it.
    fn scan_line(&mut self, line: &[u8]) {
        self.scan_line_with_following(line, &[]);
    }

    fn scan_line_with_following(&mut self, line: &[u8], following: &[u8]) {
        let number = self.line;
        self.line += 1;
        for index in self.patterns.set.matches(line).into_iter() {
            let (_, name, _, _) = SECRET_PATTERNS[self.patterns.patterns[index]];
            if name == "generic_password"
                && !generic_password_has_non_placeholder_value(line, self.file_path)
            {
                continue;
            }
            if name == "aws_access_key" && !aws_access_key_is_outside_base64_blob(line) {
                continue;
            }
            if name == "aws_secret_key" && !aws_secret_key_has_exact_40_char_value(line) {
                continue;
            }
            if name == "npm_auth_token" && !npm_auth_token_is_non_placeholder(line) {
                continue;
            }
            if name == "database_url_credentials"
                && !database_url_has_non_placeholder_password(line)
            {
                continue;
            }
            if name.starts_with("private_key_")
                && name != "private_key_putty"
                && is_pem_header_check_or_placeholder(line, following, self.file_path)
            {
                continue;
            }
            self.record(index, number);
        }
    }

    /// Starts the next line, too long to hold, with `start`.
    fn start_long_line(&self, start: &[u8]) -> std::io::Result<LongLine> {
        let dfa = self.patterns.long_lines();
        let mut cache = dfa.create_cache();
        let state = dfa
            .start_state(
                &mut cache,
                &regex_automata::util::start::Config::new().anchored(regex_automata::Anchored::No),
            )
            .map_err(std::io::Error::other)?;
        let mut line = LongLine {
            cache,
            state,
            matched: vec![false; self.patterns.patterns.len()],
        };
        self.continue_long_line(&mut line, start)?;
        Ok(line)
    }

    fn continue_long_line(&self, line: &mut LongLine, bytes: &[u8]) -> std::io::Result<()> {
        let dfa = self.patterns.long_lines();
        for &byte in bytes {
            line.state = dfa
                .next_state(&mut line.cache, line.state, byte)
                .map_err(std::io::Error::other)?;
            if line.state.is_match() {
                Self::note_matches(dfa, line);
            }
        }
        Ok(())
    }

    fn end_long_line(&mut self, mut line: LongLine) -> std::io::Result<()> {
        let dfa = self.patterns.long_lines();
        // A DFA reports a match one byte late, so the line's end can.
        line.state = dfa
            .next_eoi_state(&mut line.cache, line.state)
            .map_err(std::io::Error::other)?;
        if line.state.is_match() {
            Self::note_matches(dfa, &mut line);
        }
        let number = self.line;
        self.line += 1;
        for (index, _) in line
            .matched
            .iter()
            .enumerate()
            .filter(|(_, matched)| **matched)
        {
            self.record(index, number);
        }
        Ok(())
    }

    fn note_matches(dfa: &regex_automata::hybrid::dfa::DFA, line: &mut LongLine) {
        for match_index in 0..dfa.match_len(&line.cache, line.state) {
            line.matched[dfa
                .match_pattern(&line.cache, line.state, match_index)
                .as_usize()] = true;
        }
    }

    fn record(&mut self, index: usize, line: usize) {
        if self.exceeded {
            return;
        }
        if self.matches.len() == self.maximum_findings {
            self.exceeded = true;
            return;
        }
        let (_, name, description, severity) = SECRET_PATTERNS[self.patterns.patterns[index]];
        self.matches.push(SecretMatch {
            pattern_name: name.to_string(),
            description: format!("{description} in {}", self.file_path),
            file_path: Some(self.file_path.to_string()),
            line,
            severity: severity.to_string(),
        });
    }

    /// The matches, charged to `budget`, as `result`'s.
    fn finish_into(self, result: &mut SecretScanResult, budget: &mut SecretScanBudget) {
        let within_budget = budget.consume_findings(self.matches.len());
        result.files_scanned = 1;
        if within_budget {
            result.matches = self.matches;
        }
        if self.exceeded || !within_budget {
            budget.exceed_findings();
            result.limit_exceeded = budget.exceeded();
        }
    }
}

/// Scan a single source file for secrets.
///
/// Returns matches with line numbers. The `content` should be the raw file content
/// (NOT comment-stripped — secrets can appear in comments too, and we want to catch them).
/// At most [`SECRET_SCAN_MAX_FINDINGS`] matches are retained.
pub fn scan_content(content: &str, file_path: &str) -> Vec<SecretMatch> {
    let mut scan = LineScan::new(every_pattern(), file_path, SECRET_SCAN_MAX_FINDINGS);
    scan.scan_rest(content.as_bytes());
    scan.matches
}

/// Whether `name` is a registered secret pattern name in `SECRET_PATTERNS`.
pub fn is_known_secret_pattern(name: &str) -> bool {
    SECRET_PATTERNS
        .iter()
        .any(|(_, pattern_name, _, _)| *pattern_name == name)
}

/// Whether `path` points to documentation or example files where generic
/// password snippets are expected to be illustrative rather than live secrets.
pub fn is_documentation_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./");
    let (dirs, name) = trimmed.rsplit_once('/').unwrap_or(("", trimmed));
    if dirs.split('/').any(|segment| {
        matches!(
            segment.to_ascii_lowercase().as_str(),
            "docs" | "doc" | "documentation" | "examples" | "example"
        )
    }) {
        return true;
    }
    let lower_name = name.to_ascii_lowercase();
    let (stem, ext) = match lower_name.rsplit_once('.') {
        Some((stem, ext)) => (stem, Some(ext)),
        None => (lower_name.as_str(), None),
    };
    if matches!(ext, Some("md" | "mdx" | "markdown" | "rst" | "adoc")) {
        return true;
    }
    if let Some(license_suffix) = lower_name.strip_prefix("license.") {
        let allowed_trailing_ext = match license_suffix.rsplit_once('.') {
            None => true,
            Some((_, trailing)) => {
                matches!(trailing, "txt" | "md" | "mdx" | "markdown" | "rst" | "adoc")
                    || (!trailing.is_empty() && trailing.bytes().all(|b| b.is_ascii_digit()))
            }
        };
        let base = license_suffix
            .split(['-', '_', '.'])
            .next()
            .unwrap_or(license_suffix);
        if allowed_trailing_ext
            && matches!(
                base,
                "mit"
                    | "isc"
                    | "bsd"
                    | "0bsd"
                    | "apache"
                    | "gpl"
                    | "agpl"
                    | "lgpl"
                    | "mpl"
                    | "unlicense"
                    | "cc0"
                    | "wtfpl"
                    | "artistic"
                    | "epl"
                    | "zlib"
                    | "boost"
                    | "bsl"
                    | "cddl"
                    | "ofl"
                    | "eupl"
                    | "txt"
            )
        {
            return true;
        }
    }
    matches!(ext, None | Some("txt"))
        && matches!(
            stem,
            "readme"
                | "changelog"
                | "history"
                | "contributing"
                | "migration"
                | "security"
                | "license"
        )
}

fn generic_password_value_regex() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::Regex::new(
            r#"(?i)(?:[a-z0-9_]*password|passwd|pwd)["']?\s*([=:])\s*(?:(["'])([^"'\r\n]{8,})["']|([^\s"'#,;{}\[\]()<>]{8,}))"#,
        )
        .expect("valid generic_password value regex")
    })
}

fn aws_access_key_regex() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::Regex::new(r"(?-u:\b)(?:AKIA|ASIA)[A-Z0-9]{16}(?-u:\b)")
            .expect("valid aws_access_key regex")
    })
}

fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
}

fn aws_access_key_is_outside_base64_blob(line: &[u8]) -> bool {
    let mut saw_match = false;
    for m in aws_access_key_regex().find_iter(line) {
        saw_match = true;
        let mut start = m.start();
        while start > 0 && is_base64_byte(line[start - 1]) {
            start -= 1;
        }
        let mut end = m.end();
        while end < line.len() && is_base64_byte(line[end]) {
            end += 1;
        }
        let run = &line[start..end];
        let adjacent_b64_punct = (m.start() > 0 && matches!(line[m.start() - 1], b'+' | b'/'))
            || (m.end() < line.len() && matches!(line[m.end()], b'+' | b'/'));
        if run.len() >= 64 || (adjacent_b64_punct && run.len() > 24) {
            continue;
        }
        return true;
    }
    !saw_match
}

fn aws_secret_key_regex() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::Regex::new(
            r#"(?i)(?:aws_secret_access_key|secretAccessKey|secret_access_key)["']?\s*[=:]\s*["']?[a-zA-Z0-9/+=]{40}"#,
        )
        .expect("valid aws_secret_key regex")
    })
}

fn aws_secret_key_has_exact_40_char_value(line: &[u8]) -> bool {
    let mut saw_match = false;
    for m in aws_secret_key_regex().find_iter(line) {
        saw_match = true;
        if line.get(m.end()).is_none_or(|&b| !is_base64_byte(b)) {
            return true;
        }
    }
    !saw_match
}

fn npm_auth_token_value_regex() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::Regex::new(r#"_authToken\s*=\s*["']?([^\s"'#;]+)"#)
            .expect("valid npm_auth_token regex")
    })
}

fn npm_auth_token_is_non_placeholder(line: &[u8]) -> bool {
    let mut saw_match = false;
    for caps in npm_auth_token_value_regex().captures_iter(line) {
        saw_match = true;
        let Some(token_bytes) = caps.get(1) else {
            return true;
        };
        let Ok(value) = std::str::from_utf8(token_bytes.as_bytes()) else {
            return true;
        };
        if value.contains("${") || value.contains('<') || value.starts_with("npm_") {
            continue;
        }
        if value.len() >= 20 {
            return true;
        }
    }
    !saw_match
}

fn database_url_regex() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::Regex::new(
            r#"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://([^/\s:@"'`]+):([^/\s@"'`]{6,})@([a-zA-Z0-9._-]+)"#,
        )
        .expect("valid database_url regex")
    })
}

fn database_url_has_non_placeholder_password(line: &[u8]) -> bool {
    let mut saw_match = false;
    for caps in database_url_regex().captures_iter(line) {
        saw_match = true;
        let user = caps
            .get(1)
            .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
            .unwrap_or("");
        let Some(pass) = caps.get(2) else {
            return true;
        };
        let Ok(value) = std::str::from_utf8(pass.as_bytes()) else {
            return true;
        };
        let host = caps
            .get(3)
            .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
            continue;
        }
        if !user.is_empty() && value == user {
            continue;
        }
        if !is_generic_password_placeholder(value) {
            return true;
        }
    }
    !saw_match
}

const PEM_LOOKAHEAD_BYTES: usize = 512;

fn pem_begin_regex() -> &'static regex::bytes::Regex {
    static RE: OnceLock<regex::bytes::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::bytes::Regex::new(
            r"-----\s*BEGIN\s+(?:(?:RSA|ENCRYPTED|EC|DSA|OPENSSH|PGP)\s+)?PRIVATE\s+KEY(?:\s+BLOCK)?\s*-----|----\s+BEGIN\s+SSH2\s+ENCRYPTED\s+PRIVATE\s+KEY\s+----",
        )
        .expect("valid pem header regex")
    })
}

fn has_direct_pem_key_data(after_on_line: &[u8], following: &[u8]) -> bool {
    // Combine the remainder of the current line and bounded following context
    // into a single small window so we can scan strictly what directly follows
    // the `-----BEGIN ...-----` header.
    let mut combined = Vec::with_capacity(
        after_on_line.len().min(PEM_LOOKAHEAD_BYTES) + following.len().min(PEM_LOOKAHEAD_BYTES) + 1,
    );
    combined.extend_from_slice(&after_on_line[..after_on_line.len().min(PEM_LOOKAHEAD_BYTES)]);
    if !following.is_empty() {
        combined.push(b'\n');
        combined.extend_from_slice(&following[..following.len().min(PEM_LOOKAHEAD_BYTES)]);
    }

    let bytes = combined.as_slice();
    let mut i = 0usize;
    let mut at_line_start = false;
    while i < bytes.len() {
        let b = bytes[i];
        if matches!(b, b' ' | b'\t' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'\n' {
            at_line_start = true;
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() && matches!(bytes[i + 1], b'n' | b'r' | b't') {
            at_line_start = true;
            i += 2;
            continue;
        }
        if at_line_start {
            if bytes[i..].starts_with(b"//") {
                i += 2;
                continue;
            }
            if matches!(b, b'*' | b'#') {
                i += 1;
                continue;
            }
        }
        if matches!(b, b'"' | b'\'' | b'`' | b',' | b'+') {
            at_line_start = false;
            i += 1;
            continue;
        }
        break;
    }

    if i >= bytes.len() {
        return false;
    }
    let rest = &bytes[i..];
    if rest.starts_with(b"...") || rest.starts_with(b"<") || rest.starts_with(b"-----END") {
        return false;
    }

    let mut run = 0usize;
    let mut has_alpha = false;
    let mut has_digit = false;
    while i < bytes.len() && is_base64_byte(bytes[i]) {
        if bytes[i].is_ascii_alphabetic() {
            has_alpha = true;
        } else if bytes[i].is_ascii_digit() {
            has_digit = true;
        }
        run += 1;
        i += 1;
    }
    run >= 40 && has_alpha && has_digit
}

fn decode_b64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn der_sequence_declared_total_len(run: &[u8]) -> Option<usize> {
    if run.len() < 8 {
        return None;
    }
    let c0 = decode_b64_char(run[0])?;
    let c1 = decode_b64_char(run[1])?;
    let c2 = decode_b64_char(run[2])?;
    let c3 = decode_b64_char(run[3])?;
    let c4 = decode_b64_char(run[4])?;
    let c5 = decode_b64_char(run[5])?;
    let b0 = (c0 << 2) | (c1 >> 4);
    let b1 = (c1 << 4) | (c2 >> 2);
    let b2 = (c2 << 6) | c3;
    let b3 = (c4 << 2) | (c5 >> 4);
    if b0 != 0x30 {
        return None;
    }
    if (0x10..0x80).contains(&b1) {
        Some(2 + b1 as usize)
    } else if b1 == 0x81 && b2 >= 0x80 {
        Some(3 + b2 as usize)
    } else if b1 == 0x82 && b2 >= 0x01 {
        Some(4 + (((b2 as usize) << 8) | (b3 as usize)))
    } else {
        None
    }
}

fn match_pem_header_end(slice: &[u8], prefix: &[u8]) -> Option<usize> {
    if !slice.starts_with(prefix) {
        return None;
    }
    let label_start = prefix.len();
    let max_end = slice.len().min(label_start + 48);
    let mut i = label_start;
    while i < max_end {
        if slice[i..].starts_with(b"-----") {
            return (i > label_start).then_some(i + 5);
        }
        let b = slice[i];
        if !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ') {
            return None;
        }
        i += 1;
    }
    None
}

fn skip_pem_separators(bytes: &[u8], start: usize) -> usize {
    let mut j = start;
    let mut at_line_start = false;
    let mut after_plus = false;
    let mut outside_quote = false;
    let mut saw_backtick = false;
    while j < bytes.len() {
        let b = bytes[j];
        if matches!(b, b' ' | b'\t' | b'\r') {
            j += 1;
        } else if b == b'\n' {
            at_line_start = true;
            j += 1;
        } else if b == b'\\'
            && (bytes[j + 1..].starts_with(b"\r\n")
                || (bytes.get(j + 1) == Some(&b'\\')
                    && bytes
                        .get(j + 2)
                        .is_some_and(|c| matches!(c, b'n' | b'r' | b't'))))
        {
            at_line_start = true;
            j += 3;
        } else if b == b'\\'
            && bytes
                .get(j + 1)
                .is_some_and(|c| matches!(c, b'\n' | b'n' | b'r' | b't'))
        {
            at_line_start = true;
            j += 2;
        } else if bytes[j..].starts_with(b"//") {
            if at_line_start {
                j += 2;
            } else if outside_quote && !saw_backtick {
                let mut line_end = j + 2;
                let mut has_suspicious = false;
                let mut run_start: Option<usize> = None;
                while line_end < bytes.len() && bytes[line_end] != b'\n' {
                    if bytes[line_end..].starts_with(b"${") {
                        has_suspicious = true;
                        break;
                    }
                    if is_base64_byte(bytes[line_end]) {
                        if run_start.is_none() {
                            run_start = Some(line_end);
                        }
                    } else if let Some(mut start) = run_start.take() {
                        if start > 0
                            && bytes[start - 1] == b'\\'
                            && matches!(bytes[start], b'n' | b'r')
                        {
                            start += 1;
                        }
                        if is_indirect_pem_key_candidate_run(&bytes[start..line_end]) {
                            has_suspicious = true;
                            break;
                        }
                    }
                    line_end += 1;
                }
                if !has_suspicious && let Some(mut start) = run_start {
                    if start > 0 && bytes[start - 1] == b'\\' && matches!(bytes[start], b'n' | b'r')
                    {
                        start += 1;
                    }
                    if is_indirect_pem_key_candidate_run(&bytes[start..line_end]) {
                        has_suspicious = true;
                    }
                }
                if has_suspicious {
                    break;
                }
                j = line_end;
            } else {
                break;
            }
        } else if at_line_start && matches!(b, b'*' | b'#') {
            j += 1;
        } else if bytes[j..].starts_with(b"${") {
            let mut k = j + 2;
            while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                k += 1;
            }
            let eol_len = if bytes[k..].starts_with(b"os.EOL") {
                Some(6)
            } else if bytes[k..].starts_with(b"EOL") {
                Some(3)
            } else {
                None
            };
            if let Some(len) = eol_len {
                k += len;
                while k < bytes.len() && matches!(bytes[k], b' ' | b'\t') {
                    k += 1;
                }
                if bytes.get(k) == Some(&b'}') {
                    j = k + 1;
                    at_line_start = true;
                    after_plus = false;
                    continue;
                }
            }
            break;
        } else if b == b'+' {
            at_line_start = false;
            after_plus = true;
            j += 1;
        } else if matches!(b, b'"' | b'\'') {
            at_line_start = false;
            after_plus = false;
            outside_quote = !outside_quote;
            j += 1;
        } else if b == b'`' {
            at_line_start = false;
            after_plus = false;
            outside_quote = false;
            saw_backtick = true;
            j += 1;
        } else if b == b',' {
            at_line_start = false;
            after_plus = false;
            j += 1;
        } else if after_plus {
            let eol_len = if bytes[j..].starts_with(b"os.EOL")
                && !bytes
                    .get(j + 6)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                Some(6)
            } else if bytes[j..].starts_with(b"EOL")
                && !bytes
                    .get(j + 3)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                Some(3)
            } else {
                None
            };
            if let Some(len) = eol_len {
                let mut k = j + len;
                while k < bytes.len() && matches!(bytes[k], b' ' | b'\t' | b'\r' | b'\n') {
                    k += 1;
                }
                if bytes.get(k) == Some(&b'+') {
                    j = k + 1;
                    at_line_start = false;
                    after_plus = true;
                    continue;
                }
            }
            break;
        } else {
            break;
        }
    }
    j
}

fn is_truncated_template_eol_prefix(tail: &[u8]) -> bool {
    let Some(rest) = tail.strip_prefix(b"${") else {
        return tail == b"$";
    };
    let rest = rest.trim_ascii_start();
    if rest.is_empty() {
        return true;
    }
    if b"os.EOL".starts_with(rest) || b"EOL".starts_with(rest) {
        return true;
    }
    let after_ident = rest
        .strip_prefix(b"os.EOL")
        .or_else(|| rest.strip_prefix(b"EOL"));
    after_ident.is_some_and(|after| {
        let trimmed = after.trim_ascii_start();
        trimmed.is_empty() || trimmed == b"}"
    })
}

fn is_truncated_pem_trailer_at_eof(tail: &[u8], end_marker: &[u8]) -> bool {
    if tail.is_empty()
        || matches!(tail, b"\\" | b"\\\\" | b"\\\r")
        || end_marker.starts_with(tail)
        || is_truncated_template_eol_prefix(tail)
    {
        return true;
    }
    let trimmed = tail.trim_ascii_end();
    !trimmed.is_empty() && (b"os.EOL".starts_with(trimmed) || b"EOL".starts_with(trimmed))
}

fn contains_indirect_pem_key_run(bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"-----BEGIN ")
            && let Some(hdr_len) = match_pem_header_end(&bytes[i..], b"-----BEGIN ")
            && !pem_begin_regex().is_match(&bytes[i..i + hdr_len])
        {
            let label = &bytes[i + b"-----BEGIN ".len()..i + hdr_len - b"-----".len()];
            let mut end_marker = Vec::with_capacity(b"-----END ".len() + label.len() + 5);
            end_marker.extend_from_slice(b"-----END ");
            end_marker.extend_from_slice(label);
            end_marker.extend_from_slice(b"-----");
            let after_hdr = i + hdr_len;
            let mut cursor = after_hdr;
            let mut confirmed_end: Option<usize> = None;
            let mut saw_body_chunk = false;
            loop {
                let j = skip_pem_separators(bytes, cursor);
                let tail = &bytes[j..];
                if tail.starts_with(&end_marker) {
                    confirmed_end = Some(j + end_marker.len());
                    break;
                }
                if saw_body_chunk && is_truncated_pem_trailer_at_eof(tail, &end_marker) {
                    confirmed_end = Some(bytes.len());
                    break;
                }
                let run_start = j;
                let mut run_end = j;
                while run_end < bytes.len() && is_base64_byte(bytes[run_end]) {
                    run_end += 1;
                }
                let run = &bytes[run_start..run_end];
                if run.is_empty() {
                    break;
                }
                if let Some(first_eq) = run.iter().position(|&b| b == b'=') {
                    let pad_len = run.len() - first_eq;
                    let valid_terminal_pad =
                        first_eq > 0 && pad_len <= 2 && run[first_eq..].iter().all(|&b| b == b'=');
                    if !valid_terminal_pad {
                        break;
                    }
                    let after_pad = skip_pem_separators(bytes, run_end);
                    let after_tail = &bytes[after_pad..];
                    if after_tail.starts_with(&end_marker) {
                        confirmed_end = Some(after_pad + end_marker.len());
                    } else if (saw_body_chunk || run.len() >= 20)
                        && is_truncated_pem_trailer_at_eof(after_tail, &end_marker)
                    {
                        confirmed_end = Some(bytes.len());
                    }
                    break;
                }
                if run.len() >= 20 {
                    cursor = run_end;
                    saw_body_chunk = true;
                    if run_end == bytes.len() {
                        confirmed_end = Some(bytes.len());
                        break;
                    }
                } else {
                    let after_short = skip_pem_separators(bytes, run_end);
                    let after_tail = &bytes[after_short..];
                    if after_tail.starts_with(&end_marker) {
                        confirmed_end = Some(after_short + end_marker.len());
                    } else if saw_body_chunk
                        && is_truncated_pem_trailer_at_eof(after_tail, &end_marker)
                    {
                        confirmed_end = Some(bytes.len());
                    }
                    break;
                }
            }
            i = confirmed_end.unwrap_or(after_hdr);
            continue;
        }
        if !is_base64_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let mut start = i;
        while i < bytes.len() && is_base64_byte(bytes[i]) {
            i += 1;
        }
        if start > 0 && bytes[start - 1] == b'\\' && matches!(bytes[start], b'n' | b'r') {
            start += 1;
        }
        let run = &bytes[start..i];
        if is_indirect_pem_key_candidate_run(run) {
            return true;
        }
    }
    false
}

fn is_indirect_pem_key_candidate_run(run: &[u8]) -> bool {
    if run.len() < 40
        || !run.iter().any(u8::is_ascii_alphabetic)
        || !run.iter().any(u8::is_ascii_digit)
    {
        return false;
    }
    if run.starts_with(b"b3BlbnNzaC1r") {
        return true;
    }
    let Some(declared_total) = der_sequence_declared_total_len(run) else {
        return false;
    };
    let trailing_pad = run.iter().rev().take_while(|&&b| b == b'=').count();
    if trailing_pad > 0 {
        if trailing_pad > 2 || !run.len().is_multiple_of(4) {
            return false;
        }
        let decoded_len = (run.len() / 4) * 3 - trailing_pad;
        if declared_total != decoded_len {
            return false;
        }
    }
    true
}

fn has_indirect_pem_key_data(after_on_line: &[u8], following: &[u8]) -> bool {
    let after_bounded = &after_on_line[..after_on_line.len().min(PEM_LOOKAHEAD_BYTES)];
    let following_bounded = &following[..following.len().min(PEM_LOOKAHEAD_BYTES)];
    if after_on_line.len() > PEM_LOOKAHEAD_BYTES {
        return contains_indirect_pem_key_run(after_bounded)
            || contains_indirect_pem_key_run(following_bounded);
    }
    let mut combined = Vec::with_capacity(after_bounded.len() + following_bounded.len() + 1);
    combined.extend_from_slice(after_bounded);
    if !following_bounded.is_empty() {
        combined.push(b'\n');
        combined.extend_from_slice(following_bounded);
    }
    contains_indirect_pem_key_run(&combined)
}

fn bounded_pem_after_body(after: &[u8]) -> &str {
    let cap = after.len().min(80);
    let slice = &after[..cap];
    let mut end = slice.len();
    for (idx, &b) in slice.iter().enumerate() {
        if matches!(b, b'"' | b'\'' | b'`') {
            end = idx;
            break;
        }
    }
    let body = std::str::from_utf8(&slice[..end]).unwrap_or("");
    if let Some(pos) = body.find("-----END") {
        &body[..pos]
    } else {
        body
    }
}

fn is_pem_header_check_or_placeholder(line: &[u8], following: &[u8], file_path: &str) -> bool {
    let following_bounded = &following[..following.len().min(PEM_LOOKAHEAD_BYTES)];
    let trimmed = std::str::from_utf8(line).map_or("", str::trim_start);
    let is_comment_line =
        trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*');
    let next_meaningful_is_placeholder = if is_documentation_path(file_path) || is_comment_line {
        std::str::from_utf8(following_bounded)
            .unwrap_or("")
            .lines()
            .map(|l| {
                l.trim()
                    .trim_start_matches("//")
                    .trim_start_matches('*')
                    .trim_start_matches('#')
                    .trim()
            })
            .find(|l| !l.is_empty())
            .is_some_and(|next| {
                let next_upper = next.to_ascii_uppercase();
                next.starts_with("...")
                    || next.starts_with('<')
                    || next.starts_with("-----END")
                    || next_upper.contains("YOUR_")
                    || next_upper.contains("PLACEHOLDER")
                    || next_upper.contains("PRIVATE_KEY")
                    || next_upper.contains("BASE64")
            })
    } else {
        false
    };

    let mut saw_match = false;
    for m in pem_begin_regex().find_iter(line) {
        saw_match = true;
        let before = &line[..m.start()];
        let after = &line[m.end()..];
        if has_direct_pem_key_data(after, following_bounded) {
            return false;
        }

        let local_body = bounded_pem_after_body(after);
        let local_upper = local_body.to_ascii_uppercase();
        if local_body.contains("...")
            || local_body.contains('<')
            || local_upper.contains("YOUR_")
            || local_upper.contains("PLACEHOLDER")
        {
            continue;
        }

        let opening = before.last().copied();
        let closing = after.first().copied();
        let is_single_quoted_header = matches!(
            (opening, closing),
            (Some(b'"'), Some(b'"'))
                | (Some(b'\''), Some(b'\''))
                | (Some(b'`'), Some(b'`'))
                | (Some(b'/'), Some(b'/'))
        );
        if is_single_quoted_header {
            if !next_meaningful_is_placeholder
                && has_indirect_pem_key_data(after, following_bounded)
            {
                return false;
            }
            continue;
        }

        if next_meaningful_is_placeholder {
            continue;
        }

        return false;
    }

    saw_match
}

fn is_dts_path(file_path: &str) -> bool {
    let lower = file_path.to_ascii_lowercase();
    lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts")
}

const ISO_639_1_CODES: &[&str] = &[
    "aa", "ab", "ae", "af", "ak", "am", "an", "ar", "as", "av", "ay", "az", "ba", "be", "bg", "bh",
    "bi", "bm", "bn", "bo", "br", "bs", "ca", "ce", "ch", "co", "cr", "cs", "cu", "cv", "cy", "da",
    "de", "dv", "dz", "ee", "el", "en", "eo", "es", "et", "eu", "fa", "ff", "fi", "fj", "fo", "fr",
    "fy", "ga", "gd", "gl", "gn", "gu", "gv", "ha", "he", "hi", "ho", "hr", "ht", "hu", "hy", "hz",
    "ia", "id", "ie", "ig", "ii", "ik", "in", "io", "is", "it", "iu", "iw", "ja", "ji", "jv", "ka",
    "kg", "ki", "kj", "kk", "kl", "km", "kn", "ko", "kr", "ks", "ku", "kv", "kw", "ky", "la", "lb",
    "lg", "li", "ln", "lo", "lt", "lu", "lv", "mg", "mh", "mi", "mk", "ml", "mn", "mr", "ms", "mt",
    "my", "na", "nb", "nd", "ne", "ng", "nl", "nn", "no", "nr", "nv", "ny", "oc", "oj", "om", "or",
    "os", "pa", "pi", "pl", "ps", "pt", "qu", "rm", "rn", "ro", "ru", "rw", "sa", "sc", "sd", "se",
    "sg", "si", "sk", "sl", "sm", "sn", "so", "sq", "sr", "ss", "st", "su", "sv", "sw", "ta", "te",
    "tg", "th", "ti", "tk", "tl", "tn", "to", "tr", "ts", "tt", "tw", "ty", "ug", "uk", "ur", "uz",
    "ve", "vi", "vo", "wa", "wo", "xh", "yi", "yo", "za", "zh", "zu",
];

fn is_locale_path(file_path: &str) -> bool {
    let lower = file_path.to_ascii_lowercase().replace('\\', "/");
    let name = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if !matches!(ext, "json" | "yaml" | "yml" | "po" | "arb" | "ftl") {
        return false;
    }
    let dir_part = lower.rsplit_once('/').map_or("", |(dir, _)| dir);
    if dir_part
        .split('/')
        .any(|seg| matches!(seg, "locales" | "locale" | "i18n" | "l10n" | "translations"))
    {
        return true;
    }
    let mut parts = stem.split(['-', '_']);
    let Some(lang) = parts.next() else {
        return false;
    };
    if ISO_639_1_CODES.binary_search(&lang).is_err() {
        return false;
    }
    match parts.next() {
        None => true,
        Some(region) => {
            parts.next().is_none()
                && ((region.len() == 2 && region.bytes().all(|b| b.is_ascii_lowercase()))
                    || (region.len() == 4 && region.bytes().all(|b| b.is_ascii_lowercase())))
        }
    }
}

fn is_locale_label_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    trimmed.contains(char::is_whitespace) || !trimmed.bytes().any(|b| b.is_ascii_digit())
}

fn is_unquoted_password_config_path(file_path: &str) -> bool {
    let lower = file_path.to_ascii_lowercase();
    lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".env")
        || lower.contains(".env.")
        || lower.ends_with(".ini")
        || lower.ends_with(".conf")
        || lower.ends_with(".cfg")
        || lower.ends_with(".properties")
        || lower.ends_with(".toml")
}

fn is_natural_language_prose(value: &str) -> bool {
    const SENTENCE_CUES: &[&str] = &[
        "must",
        "your",
        "enter",
        "please",
        "invalid",
        "cannot",
        "should",
        "required",
        "confirm",
        "incorrect",
        "contains",
        "characters",
        "minimum",
        "maximum",
        "match",
        "expired",
        "reset",
        "forgot",
    ];
    let words: Vec<&str> = value.split_ascii_whitespace().collect();
    if words.len() < 3 {
        return false;
    }
    let alpha_words = words
        .iter()
        .filter(|w| {
            w.bytes().all(|b| {
                b.is_ascii_alphabetic() || matches!(b, b'\'' | b'-' | b'.' | b',' | b'!' | b'?')
            })
        })
        .count();
    if alpha_words < 2 {
        return false;
    }
    words.iter().any(|word| {
        let cleaned = word
            .trim_matches(|c: char| !c.is_ascii_alphabetic())
            .to_ascii_lowercase();
        SENTENCE_CUES.contains(&cleaned.as_str())
    })
}

fn is_plausible_route_cased_segment(seg: &str) -> bool {
    for part in seg.split(['-', '_', '.']) {
        if !part.bytes().any(|b| b.is_ascii_uppercase()) {
            continue;
        }
        let Some(&first) = part.as_bytes().first() else {
            continue;
        };
        if !first.is_ascii_alphabetic() {
            return false;
        }
        let starts_upper = first.is_ascii_uppercase();
        let max_uppers = if starts_upper { 3 } else { 2 };
        let mut upper_count = 0usize;
        let mut prev_upper = false;
        let mut cur_lower_len = 0usize;
        for (idx, b) in part.bytes().enumerate() {
            if b.is_ascii_uppercase() {
                if prev_upper {
                    return false;
                }
                if idx > 0 {
                    let min_prev_lower = if upper_count == 0 { 3 } else { 2 };
                    if cur_lower_len < min_prev_lower {
                        return false;
                    }
                }
                upper_count += 1;
                if upper_count > max_uppers {
                    return false;
                }
                cur_lower_len = 0;
                prev_upper = true;
            } else if b.is_ascii_lowercase() {
                cur_lower_len += 1;
                prev_upper = false;
            } else {
                return false;
            }
        }
        if prev_upper || cur_lower_len < 2 {
            return false;
        }
    }
    true
}

fn is_simple_route_ident(s: &str) -> bool {
    if !s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return false;
    }
    let digit_count = s.bytes().filter(u8::is_ascii_digit).count();
    let upper_count = s.bytes().filter(u8::is_ascii_uppercase).count();
    if s.len() >= 8 && (digit_count >= 2 || (upper_count > 0 && digit_count > 0)) {
        return false;
    }
    if upper_count > 4 {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut saw_upper_cluster = false;
    while i < bytes.len() {
        if bytes[i].is_ascii_uppercase() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_uppercase() {
                i += 1;
            }
            let run_len = i - start;
            if run_len >= 2 {
                let is_trailing_acronym = start >= 2
                    && bytes[start - 1].is_ascii_lowercase()
                    && i == bytes.len()
                    && run_len <= 4;
                if !is_trailing_acronym || saw_upper_cluster {
                    return false;
                }
                saw_upper_cluster = true;
            }
        } else {
            i += 1;
        }
    }
    if !saw_upper_cluster && upper_count > 3 {
        return false;
    }
    true
}

fn is_route_param_constraint(constraint: &str) -> bool {
    if constraint.is_empty() || constraint.len() > 16 {
        return false;
    }
    let bytes = constraint.as_bytes();
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut escaped = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            if !(b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'\\'
                        | b'('
                        | b')'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'|'
                        | b'+'
                        | b'*'
                        | b'?'
                        | b'.'
                        | b'-'
                        | b'_'
                        | b'^'
                        | b'$'
                        | b','
                        | b':'
                ))
            {
                return false;
            }
            continue;
        }
        match b {
            b'\\' => escaped = true,
            b'(' => paren_depth += 1,
            b')' => {
                if paren_depth == 0 {
                    return false;
                }
                paren_depth -= 1;
            }
            b'[' => bracket_depth += 1,
            b']' => {
                if bracket_depth == 0 {
                    return false;
                }
                bracket_depth -= 1;
            }
            b':' => {
                let is_non_capturing = idx >= 2 && bytes[idx - 2] == b'(' && bytes[idx - 1] == b'?';
                if bracket_depth == 0 && !is_non_capturing {
                    return false;
                }
            }
            _ if b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'{' | b'}'
                        | b'|'
                        | b'+'
                        | b'*'
                        | b'?'
                        | b'.'
                        | b'-'
                        | b'_'
                        | b'^'
                        | b'$'
                        | b','
                ) => {}
            _ => return false,
        }
    }
    if escaped || paren_depth != 0 || bracket_depth != 0 {
        return false;
    }
    let mut run_len = 0usize;
    let mut run_upper = false;
    let mut run_digit = false;
    for &b in bytes {
        if b.is_ascii_alphanumeric() {
            run_len += 1;
            if b.is_ascii_uppercase() {
                run_upper = true;
            }
            if b.is_ascii_digit() {
                run_digit = true;
            }
            if run_len >= 8 || (run_len >= 6 && run_upper && run_digit) {
                return false;
            }
        } else {
            run_len = 0;
            run_upper = false;
            run_digit = false;
        }
    }
    true
}

fn is_route_path_placeholder(seg: &str) -> bool {
    if seg == "*" {
        return true;
    }
    if let Some(rest) = seg.strip_prefix(':') {
        let rest = rest
            .strip_suffix('*')
            .or_else(|| rest.strip_suffix('+'))
            .or_else(|| rest.strip_suffix('?'))
            .unwrap_or(rest);
        if let Some(open) = rest.find('(') {
            let Some(constraint) = rest[open + 1..].strip_suffix(')') else {
                return false;
            };
            let name = &rest[..open];
            return is_simple_route_ident(name) && is_route_param_constraint(constraint);
        }
        return is_simple_route_ident(rest);
    }
    if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        if let Some(name) = inner.strip_prefix('*') {
            return is_simple_route_ident(name);
        }
        if let Some((name, ty)) = inner.split_once(':') {
            return is_simple_route_ident(name) && is_simple_route_ident(ty);
        }
        return is_simple_route_ident(inner);
    }
    if let Some(inner) = seg.strip_prefix("[[").and_then(|s| s.strip_suffix("]]")) {
        let name = inner.strip_prefix("...").unwrap_or(inner);
        return is_simple_route_ident(name);
    }
    if let Some(inner) = seg.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if let Some(name) = inner.strip_prefix("...") {
            return is_simple_route_ident(name);
        }
        if let Some((name, matcher)) = inner.split_once('=') {
            return is_simple_route_ident(name) && is_simple_route_ident(matcher);
        }
        return is_simple_route_ident(inner);
    }
    false
}

fn split_route_path_and_query(trimmed: &str) -> (&str, Option<&str>) {
    let bytes = trimmed.as_bytes();
    let mut paren_depth = 0usize;
    let mut in_colon_seg = false;
    for (idx, &b) in bytes.iter().enumerate() {
        match b {
            b'/' if paren_depth == 0 => {
                in_colon_seg = bytes.get(idx + 1) == Some(&b':');
            }
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b'?' if paren_depth == 0 => {
                let next = bytes.get(idx + 1).copied();
                if in_colon_seg && matches!(next, None | Some(b'/') | Some(b'?')) {
                    in_colon_seg = false;
                    continue;
                }
                return (&trimmed[..idx], Some(&trimmed[idx + 1..]));
            }
            _ => {}
        }
    }
    (trimmed, None)
}

fn is_valid_route_query(query: &str) -> bool {
    if query.is_empty() {
        return false;
    }
    for pair in query.split('&') {
        let Some((key, val)) = pair.split_once('=') else {
            return false;
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return false;
        }
        if val.is_empty() {
            continue;
        }
        if val.len() <= 6 && val.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let is_placeholder = val.strip_prefix(':').is_some_and(is_simple_route_ident)
            || val
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
                .is_some_and(is_simple_route_ident)
            || val
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .is_some_and(is_simple_route_ident);
        if is_placeholder {
            continue;
        }
        if val.len() >= 16
            || !val
                .bytes()
                .all(|b| b.is_ascii_alphabetic() || matches!(b, b'_' | b'-'))
        {
            return false;
        }
        if val.bytes().any(|b| b.is_ascii_uppercase()) && !is_plausible_route_cased_segment(val) {
            return false;
        }
    }
    true
}

fn is_route_path_value(trimmed: &str) -> bool {
    if !trimmed.starts_with('/') || trimmed.contains(char::is_whitespace) {
        return false;
    }
    let (path_part, query_part) = split_route_path_and_query(trimmed);
    if let Some(query) = query_part
        && !is_valid_route_query(query)
    {
        return false;
    }
    let mut saw_alpha_segment = false;
    for seg in path_part.split('/').skip(1) {
        if seg.is_empty() {
            continue;
        }
        if is_route_path_placeholder(seg) {
            saw_alpha_segment = true;
            continue;
        }
        if !seg.bytes().all(|b| {
            b.is_ascii_alphabetic() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        }) {
            return false;
        }
        let has_upper = seg.bytes().any(|b| b.is_ascii_uppercase());
        let has_digit = seg.bytes().any(|b| b.is_ascii_digit());
        if has_upper && has_digit {
            return false;
        }
        if has_upper && !is_plausible_route_cased_segment(seg) {
            return false;
        }
        if seg.len() >= 8 && has_digit {
            return false;
        }
        if seg.bytes().any(|b| b.is_ascii_alphabetic()) {
            saw_alpha_segment = true;
        }
    }
    saw_alpha_segment
}

fn is_route_or_ui_password_label(value: &str) -> bool {
    let trimmed = value.trim();
    if is_route_path_value(trimmed) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if (lower.contains("password") || lower.contains("passwd"))
        && (trimmed.contains(char::is_whitespace)
            || trimmed.ends_with(':')
            || trimmed.ends_with('?')
            || trimmed.ends_with('!'))
        && trimmed.bytes().all(|b| {
            b.is_ascii_alphabetic()
                || matches!(b, b' ' | b'-' | b'_' | b':' | b'?' | b'!' | b'.' | b'\'')
        })
    {
        return true;
    }
    false
}

fn is_format_specifier_placeholder(trimmed: &str) -> bool {
    if !trimmed.contains('%') {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut idx = 0;
    let mut saw_specifier = false;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let Some(&next) = bytes.get(idx + 1) else {
                return false;
            };
            if matches!(next, b's' | b'd' | b'v' | b'w' | b'%' | b'q') {
                saw_specifier = true;
                idx += 2;
                continue;
            }
            return false;
        }
        if matches!(bytes[idx], b'-' | b'_' | b':' | b'/' | b' ' | b'.') {
            idx += 1;
            continue;
        }
        return false;
    }
    saw_specifier
}

fn is_templated_placeholder(trimmed: &str) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Delim {
        DollarBrace,
        DoubleBrace,
    }

    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut stack: Vec<(Delim, usize, bool)> = Vec::new();
    let mut stripped_any = false;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"${") {
            stack.push((Delim::DollarBrace, out.len(), false));
            out.extend_from_slice(b"${");
            i += 2;
        } else if bytes[i..].starts_with(b"{{") {
            stack.push((Delim::DoubleBrace, out.len(), false));
            out.extend_from_slice(b"{{");
            i += 2;
        } else if bytes[i..].starts_with(b"}}")
            && matches!(stack.last(), Some(&(Delim::DoubleBrace, _, _)))
        {
            let (_, start, had_inner) = stack.pop().expect("checked above");
            if had_inner || !out[start + 2..].trim_ascii().is_empty() {
                out.truncate(start);
                stripped_any = true;
                if let Some(parent) = stack.last_mut() {
                    parent.2 = true;
                }
            } else {
                out.extend_from_slice(b"}}");
            }
            i += 2;
        } else if bytes[i] == b'}' && matches!(stack.last(), Some(&(Delim::DollarBrace, _, _))) {
            let (_, start, had_inner) = stack.pop().expect("checked above");
            if had_inner || !out[start + 2..].trim_ascii().is_empty() {
                out.truncate(start);
                stripped_any = true;
                if let Some(parent) = stack.last_mut() {
                    parent.2 = true;
                }
            } else {
                out.push(b'}');
            }
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    if !stripped_any || !stack.is_empty() {
        return false;
    }
    let Ok(remaining) = std::str::from_utf8(&out) else {
        return false;
    };
    remaining.chars().all(|c| {
        c.is_ascii_whitespace() || (c.is_ascii_punctuation() && !matches!(c, '{' | '}' | '$'))
    })
}

fn is_single_wrapped_placeholder(trimmed: &str, open: &str, close: &str) -> bool {
    let Some(inner) = trimmed
        .strip_prefix(open)
        .and_then(|s| s.strip_suffix(close))
    else {
        return false;
    };
    !inner.is_empty() && !inner.contains(close)
}

fn is_generic_password_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    if is_templated_placeholder(trimmed)
        || is_single_wrapped_placeholder(trimmed, "<", ">")
        || is_format_specifier_placeholder(trimmed)
        || trimmed.starts_with("...")
    {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.iter().all(|&b| b == bytes[0])
        || trimmed
            .chars()
            .all(|c| matches!(c, '*' | 'x' | 'X' | '•' | '.' | '-' | '_' | '#'))
    {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "password"
            | "mypassword"
            | "my-password"
            | "my_password"
            | "yourpassword"
            | "your-password"
            | "your_password"
            | "your-secret-password"
            | "new-password"
            | "old-password"
            | "test-password"
            | "test_password"
            | "dummy-password"
            | "sample-password"
            | "example-password"
            | "example_password"
            | "secret-password"
            | "enter-password"
            | "changeme"
            | "change-me"
            | "change_me"
            | "replaceme"
            | "replace-me"
            | "replace_me"
            | "placeholder"
            | "12345678"
            | "123456789"
            | "abcdefgh"
            | "super-secret"
            | "super_secret"
            | "mysecretpassword"
            | "my-secret-password"
            | "my_secret_password"
            | "redacted"
            | "[redacted]"
            | "***redacted***"
    ) {
        return true;
    }
    let placeholder_prefixes = [
        "your-",
        "your_",
        "example-",
        "example_",
        "placeholder-",
        "placeholder_",
        "dummy-",
        "dummy_",
        "enter-",
        "enter_",
        "insert-",
        "insert_",
    ];
    placeholder_prefixes.iter().any(|prefix| {
        lower.strip_prefix(prefix).is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b' '))
        })
    })
}

fn generic_password_has_non_placeholder_value(line: &[u8], file_path: &str) -> bool {
    let is_locale = is_locale_path(file_path);
    if is_dts_path(file_path) {
        let trimmed = line.trim_ascii_start();
        if trimmed.starts_with(b"//") || trimmed.starts_with(b"/*") || trimmed.starts_with(b"*") {
            return false;
        }
    }
    let mut saw_match = false;
    for caps in generic_password_value_regex().captures_iter(line) {
        saw_match = true;
        if let Some(quoted) = caps.get(3) {
            let Ok(value) = std::str::from_utf8(quoted.as_bytes()) else {
                return true;
            };
            if is_locale && is_locale_label_value(value) {
                continue;
            }
            if !is_generic_password_placeholder(value)
                && !is_natural_language_prose(value)
                && !is_route_or_ui_password_label(value)
            {
                return true;
            }
        } else if let Some(unquoted) = caps.get(4) {
            if !is_unquoted_password_config_path(file_path) {
                continue;
            }
            let Ok(value) = std::str::from_utf8(unquoted.as_bytes()) else {
                return true;
            };
            if is_locale && is_locale_label_value(value) {
                continue;
            }
            if value.starts_with('$')
                || value.contains('.')
                || matches!(
                    value.to_ascii_lowercase().as_str(),
                    "undefined" | "null" | "true" | "false" | "string" | "number" | "boolean"
                )
            {
                continue;
            }
            if !is_generic_password_placeholder(value) {
                return true;
            }
        }
    }
    !saw_match
}

/// Whether a file, by its name and whatever its directory, holds credentials
/// that never belong in a published package: `.env` and `.env.<name>`
/// files other than templates such as `.env.example` or
/// `.env.production.example`, and the files in `BLOCKED_FILES`. Case is
/// ignored, as on a case-insensitive disk.
pub fn is_blocked_file(filename: &str) -> bool {
    let filename = &*folded(filename);
    let name = file_name(filename).to_ascii_lowercase();
    if name == ".env" {
        return true;
    }
    if let Some(variant) = name.strip_prefix(".env.") {
        let last = variant.rsplit('.').next().unwrap_or(variant);
        return !ENV_TEMPLATE_NAMES.contains(&last);
    }
    BLOCKED_FILES.contains(&name.as_str())
}

fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `path` with case set aside beyond ASCII too, as a case-insensitive
/// filesystem sets it aside: on APFS `.pgpaſſ` and `.pgpaẞ` are the file
/// `.pgpass`, so the rules here judge the name that way. Lowercasing first
/// takes `ẞ` to `ß`, which uppercases to `SS`.
fn folded(path: &str) -> std::borrow::Cow<'_, str> {
    lpm_common::names::fold_name(path)
}

/// Scan one prepared package file without rediscovering it from the filesystem.
///
/// Blocked filenames are reported even when their contents are binary or empty.
/// Other binary and unsupported files are skipped consistently with
/// [`scan_directory`]. Publishing callers already enforce artifact size limits,
/// so selected text files are scanned regardless of size.
pub fn scan_file_content(content: &[u8], file_path: &str) -> SecretScanResult {
    let mut budget = SecretScanBudget::for_operation();
    scan_file_content_with_budget(content, file_path, &mut budget)
}

/// Scan one prepared package file while charging an operation-wide budget.
pub fn scan_file_content_with_budget(
    content: &[u8],
    file_path: &str,
    budget: &mut SecretScanBudget,
) -> SecretScanResult {
    let mut result = SecretScanResult::default();
    if let Some(limit) = budget.exceeded() {
        result.limit_exceeded = Some(limit);
        return result;
    }
    if !budget.consume_file() {
        result.limit_exceeded = budget.exceeded();
        return result;
    }

    scan_file_content_after_file_charge(content, file_path, budget)
}

fn scan_file_content_after_file_charge(
    content: &[u8],
    file_path: &str,
    budget: &mut SecretScanBudget,
) -> SecretScanResult {
    if is_blocked_file(file_path) {
        return blocked_file_result(file_path, budget);
    }
    let mut result = SecretScanResult::default();
    if !is_scannable_file(file_path)
        || is_scannable_only_as_text(file_path) && is_binary_content(content)
    {
        let start = &content[..content.len().min(PRIVATE_KEY_SNIFF_BYTES)];
        let mut scan = LineScan::new(
            private_key_patterns(),
            file_path,
            budget.remaining_findings(),
        );
        scan.scan_rest(start);
        if !start.is_empty() {
            scan.finish_into(&mut result, budget);
        }
        return result;
    }
    if !budget.consume_bytes(content.len() as u64) {
        result.limit_exceeded = budget.exceeded();
        return result;
    }

    let mut scan = LineScan::new(every_pattern(), file_path, budget.remaining_findings());
    scan.scan_rest(content);
    scan.finish_into(&mut result, budget);
    result
}

fn blocked_file_result(file_path: &str, budget: &mut SecretScanBudget) -> SecretScanResult {
    let mut result = SecretScanResult::default();
    if !budget.consume_findings(1) {
        budget.exceed_findings();
        result.limit_exceeded = budget.exceeded();
        return result;
    }
    result.matches.push(SecretMatch {
        pattern_name: "blocked_file".to_string(),
        description: format!("'{file_path}' should not be included in a published package"),
        file_path: Some(file_path.to_string()),
        line: 0,
        severity: "critical".to_string(),
    });
    result.files_scanned = 1;
    result
}

/// Scans the file `reader` reads, `size` bytes of it, as
/// [`scan_file_content_with_budget`] scans that content, reading it a piece
/// at a time: memory holds a piece and a line of at most
/// `HELD_LINE_BYTES`, whatever the file's size, a file the byte budget
/// can't cover is not read, and a file whose name doesn't call for its
/// content is read only as far as [`PRIVATE_KEY_SNIFF_BYTES`].
pub fn scan_file_reader_with_budget(
    reader: &mut dyn std::io::Read,
    size: u64,
    file_path: &str,
    budget: &mut SecretScanBudget,
) -> std::io::Result<SecretScanResult> {
    use std::io::Read as _;

    let mut result = SecretScanResult::default();
    if let Some(limit) = budget.exceeded() {
        result.limit_exceeded = Some(limit);
        return Ok(result);
    }
    if !budget.consume_file() {
        result.limit_exceeded = budget.exceeded();
        return Ok(result);
    }
    if is_blocked_file(file_path) {
        return Ok(blocked_file_result(file_path, budget));
    }
    let mut reader = reader.take(size);
    let sniff_only = !is_scannable_file(file_path);
    let text_only = is_scannable_only_as_text(file_path);
    let first = if sniff_only {
        PRIVATE_KEY_SNIFF_BYTES
    } else if text_only {
        BINARY_SNIFF_BYTES
    } else {
        0
    };
    let mut pending = Vec::with_capacity(usize::try_from(size).map_or(READ_PIECE_BYTES, |size| {
        size.min(first.max(READ_PIECE_BYTES))
    }));
    (&mut reader).take(first as u64).read_to_end(&mut pending)?;
    if sniff_only || text_only && is_binary_content(&pending) {
        (&mut reader)
            .take((PRIVATE_KEY_SNIFF_BYTES - pending.len().min(PRIVATE_KEY_SNIFF_BYTES)) as u64)
            .read_to_end(&mut pending)?;
        return Ok(scan_file_content_after_file_charge(
            &pending, file_path, budget,
        ));
    }
    if !budget.consume_bytes(size) {
        result.limit_exceeded = budget.exceeded();
        return Ok(result);
    }

    let mut scan = LineScan::new(every_pattern(), file_path, budget.remaining_findings());
    let mut piece = vec![0; READ_PIECE_BYTES];
    let mut buf = std::mem::take(&mut pending);
    let mut long: Option<LongLine> = None;
    let mut eof = false;

    let read_more = |reader: &mut std::io::Take<&mut dyn std::io::Read>,
                     buf: &mut Vec<u8>,
                     piece: &mut [u8],
                     eof: &mut bool|
     -> std::io::Result<bool> {
        if *eof {
            return Ok(false);
        }
        let read = loop {
            match reader.read(piece) {
                Ok(read) => break read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        };
        if read == 0 {
            *eof = true;
            return Ok(false);
        }
        buf.extend_from_slice(&piece[..read]);
        Ok(true)
    };

    loop {
        if buf.is_empty() && !read_more(&mut reader, &mut buf, &mut piece, &mut eof)? {
            break;
        }
        let mut offset = 0usize;
        let mut piece_matched = false;
        while offset < buf.len() {
            if !piece_matched
                && long.is_none()
                && pending.is_empty()
                && let Some(last_nl) = memchr::memrchr(b'\n', &buf[offset..])
            {
                let complete = &buf[offset..offset + last_nl];
                if !scan.patterns.set.is_match(complete) {
                    scan.line += bytecount::count(complete, b'\n') + 1;
                    offset += last_nl + 1;
                    continue;
                }
                piece_matched = true;
            }
            let end = memchr::memchr(b'\n', &buf[offset..]);
            let part_end = end.map_or(buf.len(), |nl| offset + nl);
            let after_start = end.map_or(buf.len(), |nl| offset + nl + 1);
            if let Some(line) = long.as_mut() {
                scan.continue_long_line(line, &buf[offset..part_end])?;
                if end.is_some() {
                    scan.end_long_line(long.take().expect("checked above"))?;
                }
                offset = after_start;
                continue;
            }

            if end.is_none() {
                pending.extend_from_slice(&buf[offset..part_end]);
                if pending.len() > HELD_LINE_BYTES {
                    long = Some(scan.start_long_line(&pending)?);
                    pending.clear();
                }
                offset = after_start;
                continue;
            }

            if !pending.is_empty() {
                pending.extend_from_slice(&buf[offset..part_end]);
                if pending.len() > HELD_LINE_BYTES {
                    let long_line = scan.start_long_line(&pending)?;
                    pending.clear();
                    scan.end_long_line(long_line)?;
                    offset = after_start;
                    continue;
                }
                if !eof
                    && buf.len().saturating_sub(after_start) < PEM_LOOKAHEAD_BYTES
                    && pem_begin_regex().is_match(&pending)
                {
                    buf.drain(..after_start);
                    while !eof
                        && buf.len() < PEM_LOOKAHEAD_BYTES
                        && read_more(&mut reader, &mut buf, &mut piece, &mut eof)?
                    {
                    }
                    let following = &buf[..buf.len().min(PEM_LOOKAHEAD_BYTES)];
                    scan.scan_line_with_following(&pending, following);
                    pending.clear();
                    offset = 0;
                    piece_matched = false;
                    continue;
                }
                let following_end = (after_start + PEM_LOOKAHEAD_BYTES).min(buf.len());
                scan.scan_line_with_following(&pending, &buf[after_start..following_end]);
                pending.clear();
                offset = after_start;
                continue;
            }

            if !eof
                && buf.len().saturating_sub(after_start) < PEM_LOOKAHEAD_BYTES
                && pem_begin_regex().is_match(&buf[offset..part_end])
            {
                let line_len = part_end - offset;
                if offset > 0 {
                    buf.drain(..offset);
                }
                while !eof
                    && buf.len().saturating_sub(line_len + 1) < PEM_LOOKAHEAD_BYTES
                    && read_more(&mut reader, &mut buf, &mut piece, &mut eof)?
                {}
                let after = line_len + 1;
                let following_end = (after + PEM_LOOKAHEAD_BYTES).min(buf.len());
                scan.scan_line_with_following(&buf[..line_len], &buf[after..following_end]);
                offset = after;
                piece_matched = false;
                continue;
            }

            let following_end = (after_start + PEM_LOOKAHEAD_BYTES).min(buf.len());
            scan.scan_line_with_following(&buf[offset..part_end], &buf[after_start..following_end]);
            offset = after_start;
        }
        buf.clear();
        if scan.exceeded {
            break;
        }
    }
    match long.take() {
        Some(line) => scan.end_long_line(line)?,
        None => scan.scan_line(&pending),
    }
    scan.finish_into(&mut result, budget);
    Ok(result)
}

/// How much of a file's start [`is_binary_content`] reads.
pub const BINARY_SNIFF_BYTES: usize = 8 * 1024;

/// Whether content that starts with `prefix` is binary, as git decides it:
/// a NUL byte in the first [`BINARY_SNIFF_BYTES`]. Native executables (ELF,
/// Mach-O, PE) all have one in their headers.
pub fn is_binary_content(prefix: &[u8]) -> bool {
    prefix[..prefix.len().min(BINARY_SNIFF_BYTES)].contains(&0)
}

/// Whether `file_path` is read only for being a file without an extension,
/// such as a `bin/` script or a key file, which can also be a native
/// executable: its content is scanned only when it is text.
pub fn is_scannable_only_as_text(file_path: &str) -> bool {
    let file_path = &*folded(file_path);
    file_extension(file_path).is_empty() && !is_scannable_by_name(file_path)
}

fn file_extension(file_path: &str) -> &str {
    std::path::Path::new(file_name(file_path))
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or("")
}

fn is_scannable_file(file_path: &str) -> bool {
    let file_path = &*folded(file_path);
    file_extension(file_path).is_empty() || is_scannable_by_name(file_path)
}

fn is_scannable_by_name(file_path: &str) -> bool {
    const SCANNABLE_EXTENSIONS: &[&str] = &[
        "js", "mjs", "cjs", "ts", "mts", "cts", "jsx", "tsx", "json", "yml", "yaml", "toml", "env",
        "cfg", "conf", "ini", "sh", "bash", "zsh", "py", "rb", "rs", "go", "java", "kt", "swift",
        "md", "txt", "xml", "pem", "key", "p8", "pk8", "ppk",
    ];

    let file_path = &*folded(file_path);
    let name = file_name(file_path);
    let ext = file_extension(file_path);
    SCANNABLE_EXTENSIONS
        .iter()
        .any(|candidate| ext.eq_ignore_ascii_case(candidate))
        || file_path.split(['/', '\\']).any(|component| {
            [
                "private",
                "secrets",
                ".secrets",
                "credentials",
                ".credentials",
            ]
            .iter()
            .any(|sensitive| component.eq_ignore_ascii_case(sensitive))
        })
        || name
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(".env"))
        || file_path
            .get(file_path.len().saturating_sub(2)..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case("rc"))
        || file_path
            .get(file_path.len().saturating_sub(6)..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".npmrc"))
}

/// Return whether secret detection needs the file contents for this path.
///
/// Blocked filenames remain detectable without reading their contents because
/// [`scan_file_content_with_budget`] reports them from the path alone.
pub fn file_content_requires_scan(file_path: &str) -> bool {
    is_scannable_file(file_path)
}

/// Scan all files in a directory for secrets and blocked files.
///
/// Walks the directory tree, skipping nested `node_modules` and `.git` directories.
/// Returns a combined result with all matches.
pub fn scan_directory(dir: &std::path::Path) -> SecretScanResult {
    let mut budget = SecretScanBudget::for_operation();
    scan_directory_with_budget(dir, &mut budget)
}

/// Scan a package directory while charging work to a command-wide budget.
pub fn scan_directory_with_budget(
    dir: &std::path::Path,
    budget: &mut SecretScanBudget,
) -> SecretScanResult {
    let mut result = SecretScanResult::default();

    if let Some(limit) = budget.exceeded() {
        result.limit_exceeded = Some(limit);
        return result;
    }

    let walker = ignore::WalkBuilder::new(dir)
        .standard_filters(false)
        .filter_entry(|entry| {
            let name = entry.file_name().to_str().unwrap_or("");
            // Skip node_modules and .git
            name != "node_modules" && name != ".git"
        })
        .build();

    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                result.incomplete_reason =
                    Some(format!("cannot enumerate package sources: {error}"));
                return result;
            }
        };
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        if !budget.consume_file() {
            result.limit_exceeded = budget.exceeded();
            return result;
        }
        let path = entry.path();
        let rel_path = path
            .strip_prefix(dir)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();

        let content = if is_blocked_file(&rel_path) || !is_scannable_file(&rel_path) {
            Vec::new()
        } else {
            match read_scannable_content(path, &rel_path) {
                Ok(Some(content)) => content,
                Ok(None) => continue,
                Err(error) => {
                    result.incomplete_reason = Some(format!("cannot scan {rel_path}: {error}"));
                    return result;
                }
            }
        };
        let mut file_scan = scan_file_content_after_file_charge(&content, &rel_path, budget);
        result.matches.append(&mut file_scan.matches);
        result.files_scanned += file_scan.files_scanned;
        if file_scan.limit_exceeded.is_some() {
            result.limit_exceeded = file_scan.limit_exceeded;
            return result;
        }
    }

    result
}

/// The content the scan reads at `path`, or `None` for a file it reads only
/// as text whose start is binary, which is not read further.
fn read_scannable_content(
    path: &std::path::Path,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, String> {
    if is_scannable_only_as_text(rel_path) {
        use std::io::Read as _;
        let mut prefix = Vec::with_capacity(BINARY_SNIFF_BYTES);
        std::fs::File::open(path)
            .and_then(|file| {
                file.take(BINARY_SNIFF_BYTES as u64)
                    .read_to_end(&mut prefix)
            })
            .map_err(|error| error.to_string())?;
        if is_binary_content(&prefix) {
            return Ok(None);
        }
    }
    lpm_common::read_file_capped(path, MAX_SCANNABLE_FILE_BYTES as u64)
        .map(Some)
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test fixtures use obviously fake values that still match detection patterns.
    // Values are constructed to pass regex matching without triggering GitHub push protection.

    #[test]
    fn detect_stripe_live_key() {
        // Construct the test value at runtime to avoid GitHub secret scanning
        let prefix = "sk_live_";
        let suffix = "FAKEFAKEFAKEFAKEFAKE";
        let content = format!(r#"const key = "{prefix}{suffix}";"#);
        let matches = scan_content(&content, "config.js");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "stripe_live_secret");
        assert_eq!(matches[0].severity, "critical");
        assert_eq!(matches[0].line, 1);
    }

    #[test]
    fn detect_stripe_test_key() {
        let prefix = "sk_test_";
        let suffix = "FAKEFAKEFAKEFAKEFAKE00";
        let content = format!("STRIPE_KEY={prefix}{suffix}");
        let matches = scan_content(&content, ".env");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].severity, "high");
    }

    #[test]
    fn detect_github_pat() {
        let content = r#"token: "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij""#;
        let matches = scan_content(content, "src/api.js");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "github_pat");
        assert_eq!(matches[0].severity, "critical");
    }

    #[test]
    fn detect_aws_access_key() {
        let content = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE";
        let matches = scan_content(content, "deploy.sh");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "aws_access_key");
    }

    #[test]
    fn detect_private_key() {
        let content =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBA...\n-----END RSA PRIVATE KEY-----";
        let matches = scan_content(content, "key.pem");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "private_key_rsa");
        assert_eq!(matches[0].severity, "critical");
    }

    #[test]
    fn detect_ec_private_key() {
        let content = "-----BEGIN EC PRIVATE KEY-----";
        let matches = scan_content(content, "ec.pem");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "private_key_ec");
    }

    #[test]
    fn private_keys_are_found_in_key_files_and_in_every_pem_form() {
        for path in [
            "server.key",
            "certs/client.p8",
            "signing.pk8",
            "TLS.KEY",
            "deploy.ppk",
        ] {
            assert!(file_content_requires_scan(path), "{path}");
        }
        for header in [
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN ENCRYPTED PRIVATE KEY-----",
            "-----BEGIN DSA PRIVATE KEY-----",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----",
            "PuTTY-User-Key-File-3: ssh-ed25519",
        ] {
            let matches = scan_content(header, "server.key");
            assert_eq!(matches.len(), 1, "{header}");
            assert_eq!(matches[0].severity, "critical", "{header}");
        }
    }

    #[test]
    fn a_private_key_a_file_starts_with_is_found_whatever_the_file_is_named() {
        let key = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n";
        let exported = format!("Bag Attributes\n    localKeyID: 01 02 03\n{key}");
        let in_a_data_file = scan_file_content(exported.as_bytes(), "assets/config.dat");
        assert_eq!(in_a_data_file.matches.len(), 1);
        assert_eq!(in_a_data_file.matches[0].pattern_name, "private_key_pkcs8");
        assert_eq!(in_a_data_file.matches[0].line, 3);

        let mut executable = b"\x7fELF\x02\x01\x01\0\0\0\n".to_vec();
        executable.extend_from_slice(b"-----BEGIN OPENSSH PRIVATE KEY-----\n");
        let in_a_binary = scan_file_content(&executable, "bin/tool");
        assert_eq!(in_a_binary.matches.len(), 1);
        assert_eq!(in_a_binary.matches[0].pattern_name, "private_key_openssh");

        let mut past_the_start = vec![b'x'; PRIVATE_KEY_SNIFF_BYTES];
        past_the_start.extend_from_slice(key.as_bytes());
        assert!(
            scan_file_content(&past_the_start, "assets/config.dat")
                .matches
                .is_empty()
        );
        assert!(
            scan_file_content(b"just data, nothing secret", "assets/config.dat")
                .matches
                .is_empty()
        );
    }

    /// Hands out what it holds a few bytes at a time.
    struct Trickle<'a> {
        content: &'a [u8],
        piece: usize,
    }

    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let length = self.piece.min(buffer.len()).min(self.content.len());
            buffer[..length].copy_from_slice(&self.content[..length]);
            self.content = &self.content[length..];
            Ok(length)
        }
    }

    fn found(result: &SecretScanResult) -> Vec<(String, usize)> {
        result
            .matches
            .iter()
            .map(|found| (found.pattern_name.clone(), found.line))
            .collect()
    }

    #[test]
    fn a_file_read_a_piece_at_a_time_is_scanned_as_its_whole_content_is() {
        let stripe = format!("sk_live_{}", "FAKEFAKEFAKEFAKEFAKE");
        let mut long_line = "x".repeat(3 * 1024 * 1024 + 17);
        long_line.push_str(&stripe);
        long_line.push_str(&format!(" and again {stripe}"));
        let content = format!(
            "const a = 1;\nconst key = \"{stripe}\";\n{long_line}\n\n-----BEGIN RSA PRIVATE KEY-----\nlast line {stripe}"
        );
        let whole = scan_file_content(content.as_bytes(), "src/config.js");
        assert_eq!(
            found(&whole),
            [
                ("stripe_live_secret".to_string(), 2),
                ("stripe_live_secret".to_string(), 3),
                ("private_key_rsa".to_string(), 5),
                ("stripe_live_secret".to_string(), 6),
            ]
        );
        for piece in [1, 7, 4096, 1 << 20, usize::MAX] {
            let mut budget = SecretScanBudget::for_operation();
            let streamed = scan_file_reader_with_budget(
                &mut Trickle {
                    content: content.as_bytes(),
                    piece,
                },
                content.len() as u64,
                "src/config.js",
                &mut budget,
            )
            .unwrap();
            assert_eq!(found(&streamed), found(&whole), "{piece}-byte pieces");
            assert_eq!(streamed.files_scanned, 1);
        }

        let mut budget = SecretScanBudget::for_operation();
        let key_file = scan_file_reader_with_budget(
            &mut Trickle {
                content: b"MZ\0\0\n-----BEGIN EC PRIVATE KEY-----\n",
                piece: 3,
            },
            38,
            "native/addon.node",
            &mut budget,
        )
        .unwrap();
        assert_eq!(
            found(&key_file),
            [("private_key_ec".to_string(), 2)],
            "a file of any name is checked for a private key at its start"
        );
    }

    #[test]
    fn a_secret_spread_over_a_long_line_is_found_however_the_file_is_read() {
        // The name a megabyte in, the value 20,000 spaces past it.
        let mut content = format!(
            "/*{}*/ const AWS_SECRET_ACCESS_KEY",
            "x".repeat((1 << 20) - 10_000)
        );
        content.push_str(&" ".repeat(20_000));
        content.push_str(&format!("= \"{}\";\n", "A".repeat(40)));
        let expected = [("aws_secret_key".to_string(), 1)];

        assert_eq!(
            found(&scan_file_content(content.as_bytes(), "index.js")),
            expected
        );
        for piece in [7, 4096, 1 << 20] {
            let mut budget = SecretScanBudget::for_operation();
            let streamed = scan_file_reader_with_budget(
                &mut Trickle {
                    content: content.as_bytes(),
                    piece,
                },
                content.len() as u64,
                "index.js",
                &mut budget,
            )
            .unwrap();
            assert_eq!(found(&streamed), expected, "{piece}-byte pieces");
        }
    }

    #[test]
    fn a_line_too_long_to_hold_is_scanned_as_it_arrives_with_the_same_findings() {
        let stripe = format!("sk_live_{}", "FAKEFAKEFAKEFAKEFAKE");
        let mut line = String::with_capacity(10 << 20);
        line.push_str(&stripe);
        line.push_str(&"x".repeat((4 << 20) - 30));
        // Across the length at which the line stops being held.
        line.push_str("AWS_SECRET_ACCESS_KEY");
        line.push_str(&" ".repeat(100));
        line.push_str(&format!("= \"{}\"", "A".repeat(40)));
        line.push_str(&"y".repeat(5 << 20));
        line.push_str("-----BEGIN OPENSSH PRIVATE KEY-----");
        let content = format!("first {stripe}\n{line}\nlast line\n{line}");
        let whole = scan_file_content(content.as_bytes(), "bundle.js");
        assert_eq!(
            found(&whole),
            [
                ("stripe_live_secret".to_string(), 1),
                ("stripe_live_secret".to_string(), 2),
                ("aws_secret_key".to_string(), 2),
                ("private_key_openssh".to_string(), 2),
                ("stripe_live_secret".to_string(), 4),
                ("aws_secret_key".to_string(), 4),
                ("private_key_openssh".to_string(), 4),
            ]
        );
        for piece in [4096, 1 << 20, 3 << 20] {
            let mut budget = SecretScanBudget::for_operation();
            let streamed = scan_file_reader_with_budget(
                &mut Trickle {
                    content: content.as_bytes(),
                    piece,
                },
                content.len() as u64,
                "bundle.js",
                &mut budget,
            )
            .unwrap();
            assert_eq!(found(&streamed), found(&whole), "{piece}-byte pieces");
        }
    }

    #[test]
    fn a_copy_budget_limits_findings_only() {
        let mut budget = SecretScanBudget::for_copy();
        for _ in 0..SECRET_SCAN_MAX_FILES + 1 {
            let result =
                scan_file_reader_with_budget(&mut &b"x"[..], u64::MAX, "a.js", &mut budget)
                    .unwrap();
            assert_eq!(result.limit_exceeded, None);
        }
    }

    #[test]
    fn a_file_the_byte_budget_cannot_cover_is_not_read() {
        struct Unreadable;
        impl std::io::Read for Unreadable {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                panic!("a file past the budget was read");
            }
        }
        let mut budget = SecretScanBudget::new(10, 100, 10);
        let result =
            scan_file_reader_with_budget(&mut Unreadable, 101, "src/index.js", &mut budget)
                .unwrap();
        assert_eq!(result.limit_exceeded, Some(SecretScanLimit::Bytes));
        assert!(result.matches.is_empty());
    }

    #[test]
    fn detect_openssh_private_key() {
        let content = "-----BEGIN OPENSSH PRIVATE KEY-----";
        let matches = scan_content(content, "id_ed25519");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "private_key_openssh");
    }

    #[test]
    fn detect_sendgrid_key() {
        // SG.{22 base64url}.{43 base64url} — construct at runtime
        let seg1 = "F".repeat(22); // 22 chars
        let seg2 = "A".repeat(43); // 43 chars
        let content = format!(r#"apiKey: "SG.{seg1}.{seg2}""#);
        let matches = scan_content(&content, "mailer.js");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "sendgrid_api_key");
    }

    #[test]
    fn detect_slack_bot_token() {
        let prefix = "xoxb-";
        let content = format!("SLACK_TOKEN={prefix}0000000000-0000000000-FAKEFAKEFAKEFAKEFAKEFAKE");
        let matches = scan_content(&content, "config.js");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "slack_bot_token");
    }

    #[test]
    fn detect_npm_token() {
        let content =
            r#"//registry.npmjs.org/:_authToken=npm_abcdefghijklmnopqrstuvwxyz1234567890"#;
        let matches = scan_content(content, ".npmrc");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "npm_token");
    }

    #[test]
    fn no_false_positive_on_clean_code() {
        let content = r#"
            const stripe = require('stripe')(process.env.STRIPE_KEY);
            const url = 'https://api.example.com';
            const port = 3000;
            console.log("hello world");
        "#;
        let matches = scan_content(content, "app.js");
        assert!(
            matches.is_empty(),
            "clean code should have no matches: {matches:?}"
        );
    }

    #[test]
    fn multiple_secrets_in_one_file() {
        let sk = format!("sk_live_{}", "F".repeat(20));
        let ghp = format!("ghp_{}", "A".repeat(36));
        let content = format!(
            r#"
            const stripe = "{sk}";
            const github = "{ghp}";
        "#
        );
        let matches = scan_content(&content, "config.js");
        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn line_numbers_correct() {
        let sk = format!("sk_live_{}", "F".repeat(20));
        let content = format!("line1\nline2\n{sk}\nline4");
        let matches = scan_content(&content, "test.js");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].line, 3);
    }

    #[test]
    fn blocked_env_files() {
        assert!(is_blocked_file(".env"));
        assert!(is_blocked_file(".env.local"));
        assert!(is_blocked_file(".env.production"));
        assert!(is_blocked_file(".env.development.local"));
        assert!(is_blocked_file(".env.preview"));
        assert!(is_blocked_file("path/to/.env"));
        assert!(is_blocked_file("config\\.ENV.Staging"));
        assert!(is_blocked_file("credentials.json"));
        assert!(!is_blocked_file("app.js"));
        assert!(!is_blocked_file(".env.example"));
        // As APFS reads them: `ſ` is `s`, `ẞ` is `ss`, the Kelvin sign `k`.
        assert!(is_blocked_file(".pgpa\u{17F}\u{17F}"));
        assert!(is_blocked_file(".pgpa\u{1E9E}"));
        assert!(is_blocked_file("id_r\u{17F}a"));
        assert!(is_blocked_file("gcloud-\u{212A}ey.json"));
        assert!(file_content_requires_scan("\u{17F}ecrets/payload.bin"));
        assert!(!is_scannable_only_as_text("\u{17F}ecrets/payload"));
        assert!(!is_blocked_file(".env.production.example"));
        assert!(!is_blocked_file(".env.sample"));
        assert!(!is_blocked_file(".environment"));
        assert!(!is_blocked_file("package.json"));
    }

    #[test]
    fn blocked_credential_files() {
        for name in [
            ".envrc",
            "keys/id_rsa",
            "ID_ED25519",
            ".netrc",
            "_netrc",
            ".pgpass",
            ".pypirc",
            ".git-credentials",
            "deploy/service-account.json",
            // HFS+ leaves zero-width and directional marks out of names.
            "config/.e\u{200C}nv",
            "id_r\u{FEFF}sa",
        ] {
            assert!(is_blocked_file(name), "{name}");
        }
        assert!(!is_blocked_file("keys/id_rsa.pub"));
    }

    #[test]
    fn files_without_an_extension_and_nested_env_files_are_scanned() {
        assert!(file_content_requires_scan("bin/deploy"));
        assert!(file_content_requires_scan("keys/id_rsa"));
        assert!(file_content_requires_scan("config/.env.preview"));
        assert!(!file_content_requires_scan("logo.png"));
    }

    #[test]
    fn scan_file_content_reports_blocked_filename_without_readable_content() {
        let result = scan_file_content(&[0xff, 0xfe], "config/credentials.json");

        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].pattern_name, "blocked_file");
        assert_eq!(result.matches[0].line, 0);
        assert_eq!(result.files_scanned, 1);
    }

    #[test]
    fn scan_file_content_preserves_path_and_line_for_detected_secret() {
        let secret = format!(
            "first line\npassword = \"{}\"\n",
            "fixture-secret".repeat(2)
        );
        let result = scan_file_content(secret.as_bytes(), "ignored/selected.js");

        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].pattern_name, "generic_password");
        assert_eq!(result.matches[0].line, 2);
        assert!(
            result.matches[0]
                .description
                .contains("ignored/selected.js")
        );
    }

    #[test]
    fn scan_file_content_skips_clean_selected_file() {
        let result = scan_file_content(b"module.exports = {}", "index.js");

        assert!(!result.has_secrets());
        assert_eq!(result.files_scanned, 1);
    }

    #[test]
    fn scan_file_content_scans_selected_text_larger_than_directory_audit_limit() {
        let mut content = vec![b'x'; MAX_SCANNABLE_FILE_BYTES];
        content.push(b'\n');
        content.extend_from_slice(b"sk_live_");
        content.extend_from_slice(b"FAKEFAKEFAKEFAKEFAKE\n");

        let result = scan_file_content(&content, "bundle.js");

        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].pattern_name, "stripe_live_secret");
        assert_eq!(result.files_scanned, 1);
    }

    #[test]
    fn scan_file_content_matches_supported_extensions_case_insensitively() {
        let secret = format!("token=npm_{}", "A".repeat(36));

        let result = scan_file_content(secret.as_bytes(), "CONFIG.JSON");

        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].pattern_name, "npm_token");
        assert_eq!(result.files_scanned, 1);
    }

    #[test]
    fn scan_file_content_scans_unknown_extensions_inside_sensitive_directories() {
        let secret = format!("token=npm_{}", "S".repeat(36));

        for path in [
            "private/export.dat",
            "secrets/export.dat",
            ".secrets/export.dat",
            "credentials/export.dat",
            ".credentials/export.dat",
        ] {
            let result = scan_file_content(secret.as_bytes(), path);

            assert_eq!(result.matches.len(), 1, "secret was not detected in {path}");
            assert_eq!(result.matches[0].pattern_name, "npm_token");
            assert_eq!(result.files_scanned, 1);
        }
    }

    #[test]
    fn scan_file_content_detects_ascii_secrets_around_invalid_utf8() {
        let mut content = vec![0xff, b'\n'];
        content.extend_from_slice(format!("token=npm_{}", "B".repeat(36)).as_bytes());

        let result = scan_file_content(&content, "config.json");

        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].pattern_name, "npm_token");
        assert_eq!(result.files_scanned, 1);
    }

    fn native_executable_with_key_text(size: usize) -> Vec<u8> {
        let mut content = b"\x7fELF\x02\x01\x01\x00".to_vec();
        content.extend_from_slice(
            b"\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBA\nAKIAIOSFODNN7EXAMPLE\n",
        );
        content.resize(size.max(content.len()), 0);
        content
    }

    #[test]
    fn an_extensionless_native_executable_is_not_scanned_as_text() {
        let binary = native_executable_with_key_text(64 * 1024);
        let mut budget = SecretScanBudget::for_operation();

        let executable = scan_file_content_with_budget(&binary, "bin/esbuild", &mut budget);
        assert_eq!(
            found(&executable),
            [("private_key_rsa".to_string(), 2)],
            "a binary is checked for a private key at its start, not read for the rest"
        );

        let named = scan_file_content_with_budget(&binary, "bin/tool.sh", &mut budget);
        assert!(named.has_secrets(), "a listed extension keeps its scan");

        let script = scan_file_content_with_budget(
            b"#!/bin/sh\nexport AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
            "bin/deploy",
            &mut budget,
        );
        assert!(
            script.has_secrets(),
            "an extensionless script is still scanned"
        );
    }

    #[test]
    fn a_large_extensionless_executable_leaves_the_directory_scan_complete() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("bin")).unwrap();
        std::fs::write(
            dir.path().join("bin/esbuild"),
            native_executable_with_key_text(MAX_SCANNABLE_FILE_BYTES + 1024),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("bin/deploy"),
            "#!/bin/sh\nexport AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n",
        )
        .unwrap();

        let result = scan_directory(dir.path());

        assert_eq!(result.incomplete_reason, None);
        assert_eq!(result.files_scanned, 1);
        assert!(result.has_secrets());
    }

    #[test]
    fn scan_directory_retains_large_file_limit() {
        let dir = tempfile::tempdir().unwrap();
        let mut content = vec![b'x'; MAX_SCANNABLE_FILE_BYTES];
        content.push(b'\n');
        content.extend_from_slice(b"sk_live_");
        content.extend_from_slice(b"FAKEFAKEFAKEFAKEFAKE\n");
        std::fs::write(dir.path().join("bundle.js"), content).unwrap();

        let result = scan_directory(dir.path());

        assert!(!result.has_secrets());
        assert_eq!(result.files_scanned, 0);
        assert!(
            result
                .incomplete_reason
                .as_deref()
                .unwrap()
                .contains("bundle.js")
        );
    }

    #[test]
    fn scan_directory_does_not_retain_more_than_ten_thousand_findings() {
        let dir = tempfile::tempdir().unwrap();
        let secret = format!("sk_{}_{}", "live", "F".repeat(20));
        let mut content = String::with_capacity((secret.len() + 1) * 10_001);
        for _ in 0..10_001 {
            content.push_str(&secret);
            content.push('\n');
        }
        std::fs::write(dir.path().join("secrets.js"), content).unwrap();

        let result = scan_directory(dir.path());

        assert!(
            result.matches.len() <= 10_000,
            "secret scanning must cap retained findings, got {}",
            result.matches.len()
        );
        assert_eq!(result.limit_exceeded, Some(SecretScanLimit::Findings));
    }

    #[test]
    fn detected_secret_metadata_does_not_retain_credential_fragments() {
        let secret = format!("sk_{}_{}", "live", "F".repeat(20));

        let matches = scan_content(&secret, "config.js");
        let serialized = serde_json::to_string(&matches).unwrap();

        assert!(!serialized.contains(&secret));
    }

    #[test]
    fn non_ascii_secret_is_redacted_without_panicking() {
        let matches = scan_content("password: 'Contraseña',", "messages.js");

        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn shared_file_budget_stops_before_scanning_another_file() {
        let mut budget = SecretScanBudget::new(1, 1024, 10);
        let first = scan_file_content_with_budget(b"module.exports = {};", "first.js", &mut budget);
        assert_eq!(first.limit_exceeded, None);

        let second =
            scan_file_content_with_budget(b"module.exports = {};", "second.js", &mut budget);

        assert_eq!(second.limit_exceeded, Some(SecretScanLimit::Files));
        assert_eq!(second.files_scanned, 0);
    }

    #[test]
    fn shared_byte_budget_rejects_content_before_matching() {
        let mut budget = SecretScanBudget::new(1, 3, 10);

        let result = scan_file_content_with_budget(b"four", "config.js", &mut budget);

        assert_eq!(result.limit_exceeded, Some(SecretScanLimit::Bytes));
        assert_eq!(result.files_scanned, 0);
    }

    #[test]
    fn shared_finding_budget_stops_at_the_configured_limit() {
        let mut budget = SecretScanBudget::new(1, 1024, 1);
        let first = format!("sk_{}_{}", "live", "A".repeat(20));
        let second = format!("sk_{}_{}", "test", "B".repeat(20));
        let content = format!("{first}\n{second}\n");

        let result = scan_file_content_with_budget(content.as_bytes(), "config.js", &mut budget);

        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.limit_exceeded, Some(SecretScanLimit::Findings));
    }

    #[test]
    fn scan_directory_does_not_allow_package_ignore_rules_to_hide_secrets() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("ignored/nested")).unwrap();
        std::fs::write(dir.path().join(".gitignore"), "ignored/\n").unwrap();
        std::fs::write(dir.path().join(".ignore"), "also-ignored.js\n").unwrap();
        std::fs::write(
            dir.path().join("ignored/nested/secret.js"),
            format!("const token = 'ghp_{}';\n", "A".repeat(36)),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("also-ignored.js"),
            "const token = 'AKIAIOSFODNN7EXAMPLE';\n",
        )
        .unwrap();

        let result = scan_directory(dir.path());

        assert_eq!(
            result.matches.len(),
            2,
            "installed package ignore files must not reduce secret-scan coverage: {result:?}"
        );
    }

    #[test]
    fn detect_google_api_key() {
        let content = r#"const key = "AIzaSyBcdef123456789_abcdefghijklmnopqrst""#;
        let matches = scan_content(content, "config.js");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "google_api_key");
    }

    #[test]
    fn detect_generic_password() {
        let content = r#"password = "my-super-secret-password""#;
        let matches = scan_content(content, "config.js");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "generic_password");
        assert_eq!(matches[0].severity, "medium");
    }

    #[test]
    fn generic_password_ignores_obvious_documentation_placeholders_and_masks() {
        let placeholders = [
            r#"const password = "${DB_PASSWORD}";"#,
            r#"const password = "{{db_password}}";"#,
            r#"const password = "<your-password>";"#,
            r#"const password = "your-password";"#,
            r#"const password = "example-password";"#,
            r#"const password = "changeme";"#,
            r#"const password = "********";"#,
            r#"const password = "xxxxxxxx";"#,
            r#"const password = "12345678";"#,
        ];
        for sample in placeholders {
            let matches = scan_content(sample, "config.js");
            assert!(
                matches.is_empty(),
                "placeholder `{sample}` must not trigger generic_password: {matches:?}"
            );
        }

        let real = r#"const password = "not-a-real-json-secret-fixture";"#;
        let matches = scan_content(real, "index.js");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern_name, "generic_password");
    }

    #[test]
    fn secret_scan_result_merge() {
        let mut a = SecretScanResult {
            matches: vec![SecretMatch {
                pattern_name: "test".into(),
                description: "test".into(),
                file_path: None,
                line: 1,
                severity: "high".into(),
            }],
            files_scanned: 1,
            limit_exceeded: None,
            incomplete_reason: None,
        };
        let b = SecretScanResult {
            matches: vec![SecretMatch {
                pattern_name: "test2".into(),
                description: "test2".into(),
                file_path: None,
                line: 5,
                severity: "critical".into(),
            }],
            files_scanned: 2,
            limit_exceeded: None,
            incomplete_reason: None,
        };
        a.merge(&b);
        assert_eq!(a.matches.len(), 2);
        assert_eq!(a.files_scanned, 3);
        assert_eq!(a.critical_count(), 1);
        assert_eq!(a.high_count(), 1);
    }

    #[test]
    fn streaming_chunk_fast_reject_preserves_exact_line_numbers_across_clean_chunks() {
        let mut content = String::new();
        for i in 1..=10_000 {
            content.push_str(&format!("const line_{i} = 'clean source code';\n"));
        }
        let stripe = format!("sk_live_{}", "FAKEFAKEFAKEFAKEFAKE");
        content.push_str(&format!("const leaked = \"{stripe}\";\n"));
        for i in 10_002..=12_000 {
            content.push_str(&format!("const tail_{i} = 'more clean code';\n"));
        }
        let whole = scan_file_content(content.as_bytes(), "src/big.js");
        assert_eq!(found(&whole), [("stripe_live_secret".to_string(), 10_001)]);
        for piece in [128, 4096, 65_536, READ_PIECE_BYTES] {
            let mut budget = SecretScanBudget::for_operation();
            let streamed = scan_file_reader_with_budget(
                &mut Trickle {
                    content: content.as_bytes(),
                    piece,
                },
                content.len() as u64,
                "src/big.js",
                &mut budget,
            )
            .unwrap();
            assert_eq!(found(&streamed), found(&whole), "{piece}-byte pieces");
        }
    }

    #[test]
    fn streaming_scan_with_late_match_in_large_chunk_does_not_go_quadratic() {
        // Fill a full 256 KiB read piece with 2-byte clean lines (`a\n`) followed
        // by a match at the end. Without gating the chunk prefilter to once per
        // read piece, this rescans ~16 GiB on a single piece.
        let clean_lines = (READ_PIECE_BYTES - 128) / 2;
        let mut content = String::with_capacity(READ_PIECE_BYTES);
        for _ in 0..clean_lines {
            content.push_str("a\n");
        }
        let stripe = format!("sk_live_{}", "FAKEFAKEFAKEFAKEFAKE");
        content.push_str(&format!("const k = \"{stripe}\";\n"));

        let started = std::time::Instant::now();
        let mut budget = SecretScanBudget::for_operation();
        let streamed = scan_file_reader_with_budget(
            &mut Trickle {
                content: content.as_bytes(),
                piece: READ_PIECE_BYTES,
            },
            content.len() as u64,
            "src/late.js",
            &mut budget,
        )
        .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(
            found(&streamed),
            [("stripe_live_secret".to_string(), clean_lines + 1)]
        );
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "streaming scan with late chunk match took {elapsed:?}, expected linear scan"
        );
    }

    #[test]
    fn shared_atomic_budget_enforces_concurrent_finding_and_byte_caps() {
        let stripe = format!("export const K = \"sk_live_{}\";\n", "A".repeat(24));
        let budget = SecretScanBudget::for_limits_shared(100, 1024 * 1024, 1);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));

        let spawn_worker = |idx: usize| {
            let mut worker_budget = budget.clone();
            let gate = std::sync::Arc::clone(&barrier);
            let payload = stripe.clone();
            std::thread::spawn(move || {
                gate.wait();
                scan_file_content_with_budget(
                    payload.as_bytes(),
                    &format!("src/w{idx}.js"),
                    &mut worker_budget,
                )
            })
        };
        let t0 = spawn_worker(0);
        let t1 = spawn_worker(1);
        let results = [t0.join().unwrap(), t1.join().unwrap()];
        let total_matches: usize = results.iter().map(|r| r.matches.len()).sum();
        assert!(
            total_matches <= 1,
            "concurrent workers sharing a 1-finding budget must never retain >1 match, got {total_matches}"
        );
        assert!(
            results
                .iter()
                .any(|r| r.limit_exceeded == Some(SecretScanLimit::Findings))
                || budget.exceeded() == Some(SecretScanLimit::Findings)
        );

        let mut byte_budget = SecretScanBudget::for_limits_shared(10, 8, 100);
        let over = scan_file_content_with_budget(b"0123456789abcdef", "src/a.js", &mut byte_budget);
        assert_eq!(over.limit_exceeded, Some(SecretScanLimit::Bytes));
        assert_eq!(byte_budget.exceeded(), Some(SecretScanLimit::Bytes));
    }

    #[test]
    fn documentation_path_excludes_production_source_and_arbitrary_txt_files() {
        for doc in [
            "README.md",
            "README.markdown",
            "README",
            "README.txt",
            "LICENSE",
            "LICENSE.MIT",
            "LICENSE.MIT.txt",
            "LICENSE.MIT.md",
            "LICENSE.APACHE-2.0",
            "LICENSE.APACHE-2.0.txt",
            "LICENSE.GPL-3.0",
            "SECURITY.md",
            "MIGRATION.txt",
            "docs/auth.js",
            "examples/login.ts",
        ] {
            assert!(is_documentation_path(doc), "expected doc path: {doc}");
        }
        for non_doc in [
            "src/security.js",
            "lib/migration.ts",
            "src/history.py",
            "src/license.js",
            "license.ts",
            "license.json",
            "license.mit.js",
            "license.apache.ts",
            "license.config.json",
            "license.apache-2.0.json",
            "license.txt.js",
            "license.mit.",
            "secrets.txt",
            "config/passwords.txt",
        ] {
            assert!(
                !is_documentation_path(non_doc),
                "expected non-doc path: {non_doc}"
            );
        }
    }

    #[test]
    fn placeholder_filter_retains_real_weak_or_punctuation_passwords() {
        for placeholder in [
            "password = \"your-password-here\"",
            "password = \"${DB_PASSWORD}\"",
            "password = \"${DB_PASSWORD:-${POSTGRES_PASSWORD}}\"",
            "password = \"${A:-${B:-${C}}}\"",
            "password = \"${DB_USER}:${DB_PASS}\"",
            "password = \"{{vault_password}}\"",
            "password = \"{{ user }}-{{ pass }}\"",
            "password = \"{{ user }}:{{ pass }}@{{ host }}\"",
            "password = \"${DB_PASSWORD:-{{FALLBACK}}}\"",
            "password = \"{{A:${B}}}\"",
            "password = \"<your-password>\"",
            "password = \"********\"",
            "password = \"changeme\"",
        ] {
            assert!(
                scan_content(placeholder, "src/index.js").is_empty(),
                "expected placeholder to be ignored: {placeholder}"
            );
        }
        for real_secret in [
            "password = \"admin123\"",
            "password = \"password123\"",
            "password = \"K%d93xQ!vzP2\"",
            "password = \"sample-Corp!Prod#2024\"",
            "password = \"realPass}}99\"",
            "password = \"${A}realSecretHere99${B}\"",
            "password = \"{{a}}realSecretHere99{{b}}\"",
            "password = \"<a>realSecretHere99<b>\"",
            "password = \"${DB_PASSWORD:-${UNCLOSED}\"",
            "password = \"${DB_PASSWORD}}\"",
            "password = \"prefix_${DB_PASSWORD}\"",
            "password = \"${}${}${}${}\"",
            "password = \"{{}}{{}}{{}}\"",
        ] {
            assert!(
                !scan_content(real_secret, "src/index.js").is_empty(),
                "expected real password to be flagged: {real_secret}"
            );
        }
    }

    #[test]
    fn secret_scanner_detects_modern_provider_tokens_and_password_variants() {
        let alpha = |n: usize| -> String {
            const A: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            (0..n).map(|i| A[(i * 7 + 3) % A.len()] as char).collect()
        };
        let hex = |n: usize| -> String {
            const H: &[u8] = b"0123456789abcdef";
            (0..n).map(|i| H[(i * 5 + 1) % H.len()] as char).collect()
        };
        let upper = |n: usize| -> String {
            const U: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            (0..n).map(|i| U[(i * 3 + 2) % U.len()] as char).collect()
        };

        let samples: Vec<(&str, String, &str)> = vec![
            (
                "openai_api_key",
                format!(
                    "const k = '{}{}{}{}';",
                    "sk-",
                    "proj-",
                    alpha(30),
                    alpha(30)
                ),
                "src/a.js",
            ),
            (
                "openai_api_key",
                format!(
                    "const k = '{}{}{}{}';",
                    "sk-",
                    alpha(20),
                    "T3BlbkFJ",
                    alpha(20)
                ),
                "src/a.js",
            ),
            (
                "anthropic_api_key",
                format!("const k = '{}{}{}AA';", "sk-ant-", "api03-", alpha(50)),
                "src/a.js",
            ),
            (
                "lpm_token",
                format!("const t = '{}{}';", "lpm_", hex(32)),
                "src/a.js",
            ),
            (
                "gitlab_pat",
                format!("const t = '{}{}';", "glpat-", alpha(20)),
                "src/a.js",
            ),
            (
                "huggingface_token",
                format!("const t = '{}{}';", "hf_", alpha(34)),
                "src/a.js",
            ),
            (
                "google_oauth_token",
                format!("const t = '{}{}';", "ya29.", alpha(40)),
                "src/a.js",
            ),
            (
                "shopify_token",
                format!("const t = '{}{}';", "shpat_", hex(32)),
                "src/a.js",
            ),
            (
                "digitalocean_token",
                format!("const t = '{}{}';", "dop_v1_", hex(64)),
                "src/a.js",
            ),
            (
                "slack_app_token",
                format!(
                    "const t = '{}{}-{}-{}-{}';",
                    "xapp-",
                    "1",
                    "A0123456789",
                    "1234567890123",
                    alpha(32)
                ),
                "src/a.js",
            ),
            (
                "slack_webhook",
                format!(
                    "const u = 'https://hooks.slack.com/services/T{}/B{}/{}';",
                    upper(9),
                    upper(9),
                    alpha(24)
                ),
                "src/a.js",
            ),
            (
                "azure_storage_key",
                format!(
                    "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey={}==;EndpointSuffix=core.windows.net",
                    alpha(86)
                ),
                "src/a.js",
            ),
            (
                "github_refresh_token",
                format!("const t = '{}{}';", "ghr_", alpha(36)),
                "src/a.js",
            ),
            (
                "aws_access_key",
                format!("const id = '{}{}';", "ASIA", upper(16)),
                "src/a.js",
            ),
            (
                "aws_secret_key",
                format!("const cfg = {{ secretAccessKey: '{}' }};", alpha(40)),
                "src/a.js",
            ),
            (
                "npm_auth_token",
                format!("//registry.example.test/:_authToken={}", alpha(32)),
                "src/config.txt",
            ),
            (
                "database_url_credentials",
                format!(
                    "const u = 'postgres://admin:{}@db.example.com/prod';",
                    alpha(18)
                ),
                "src/a.js",
            ),
            (
                "generic_password",
                format!("const DB_PASSWORD = '{}';", alpha(16)),
                "src/a.js",
            ),
            (
                "generic_password",
                format!("const dbPassword = '{}';", alpha(16)),
                "src/a.js",
            ),
            (
                "generic_password",
                format!("{{\"password\":\"{}\"}}", alpha(16)),
                "src/config.json",
            ),
            (
                "generic_password",
                format!("db_password: {}", alpha(16)),
                "config.yaml",
            ),
        ];

        for (expected_pattern, sample, path) in &samples {
            let found = scan_content(sample, path);
            assert!(
                found.iter().any(|m| m.pattern_name == *expected_pattern),
                "expected pattern `{expected_pattern}` for sample `{sample}` in {path}, got {found:?}"
            );
        }
    }

    #[test]
    fn secret_scanner_avoids_false_positives_on_base64_dts_comments_prose_and_pem_checks() {
        let base64_blob = format!(
            "const wasm = \"{}AKIA{}==\";",
            "AAAA".repeat(12),
            "ABCDEFGHIJKLMNOPQRSTUVWX"
        );
        assert!(
            scan_content(&base64_blob, "plugins/flow.js").is_empty(),
            "AKIA embedded in base64 must not trigger aws_access_key"
        );

        let dts_comment = "/** Sets the password: \"superSecretValue99\" for auth */\nexport interface AuthOptions { password?: string; }\n";
        assert!(
            scan_content(dts_comment, "types/index.d.ts").is_empty(),
            "password inside .d.ts comment must not block publish"
        );

        let prose_password =
            r#"export const messages = { password: "Your password must be 8 characters" };"#;
        assert!(
            scan_content(prose_password, "src/i18n.js").is_empty(),
            "natural-language translation string must not trigger generic_password"
        );

        let pem_header_check =
            r#"if (key.includes("-----BEGIN PRIVATE KEY-----")) { return true; }"#;
        assert!(
            scan_content(pem_header_check, "src/crypto.js").is_empty(),
            "header-only PEM check string must not trigger private_key_pkcs8"
        );

        let pem_doc_placeholder =
            "```pem\n-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----\n```\n";
        assert!(
            scan_content(pem_doc_placeholder, "README.md").is_empty(),
            "doc placeholder PEM must not trigger private_key_pkcs8"
        );

        let dfa = every_pattern().long_lines();
        let mut cache = dfa.create_cache();
        let _ = dfa
            .start_state(
                &mut cache,
                &regex_automata::util::start::Config::new().anchored(regex_automata::Anchored::No),
            )
            .expect("hybrid DFA must compile with all updated secret patterns");
    }

    #[test]
    fn secret_scanner_catches_pem_bypasses_and_matches_streaming_at_chunk_boundary() {
        let b64_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ";
        let header = ["-----BEGIN", " PRIVATE KEY-----"].join("");

        let array_pem = format!(r#"const k = ["{header}", "{b64_body}"].join("\n");"#);
        assert!(
            scan_content(&array_pem, "src/key.js")
                .iter()
                .any(|m| m.pattern_name == "private_key_pkcs8"),
            "JS array PEM with real base64 body must be detected"
        );

        let same_line_for_loop =
            format!(r#"const key = "{header}\n{b64_body}"; for (let i = 0; i < 10; i++) {{}}"#);
        assert!(
            scan_content(&same_line_for_loop, "src/key.js")
                .iter()
                .any(|m| m.pattern_name == "private_key_pkcs8"),
            "unrelated `<` later on the line must not suppress real PEM detection"
        );

        let check_then_real =
            format!(r#"const check = "{header}"; const real = "{header}\n{b64_body}";"#);
        assert!(
            scan_content(&check_then_real, "src/key.js")
                .iter()
                .any(|m| m.pattern_name == "private_key_pkcs8"),
            "harmless PEM check earlier on the line must not hide a real PEM later on the same line"
        );

        let mut doc_stream = "a".repeat(READ_PIECE_BYTES - header.len() - 4);
        doc_stream.push('\n');
        doc_stream.push_str(&header);
        doc_stream.push_str("\n...\n-----END PRIVATE KEY-----\n");
        let bytes = doc_stream.as_bytes();
        let mut cursor = std::io::Cursor::new(bytes);
        let mut budget_stream = SecretScanBudget::for_operation();
        let streamed = scan_file_reader_with_budget(
            &mut cursor,
            bytes.len() as u64,
            "README.md",
            &mut budget_stream,
        )
        .unwrap();
        let mut budget_mem = SecretScanBudget::for_operation();
        let in_mem = scan_file_content_with_budget(bytes, "README.md", &mut budget_mem);
        assert_eq!(
            streamed.matches.len(),
            in_mem.matches.len(),
            "streaming and in-memory scans must match across chunk boundaries"
        );
        assert!(streamed.matches.is_empty(), "{:?}", streamed.matches);
    }

    #[test]
    fn secret_scanner_handles_aws_secret_punctuation_npm_auth_comments_passphrases_and_local_db_urls()
     {
        let aws_ending_eq = format!(
            r#"aws_secret_access_key = "{}=""#,
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE"
        );
        assert!(
            scan_content(&aws_ending_eq, "src/aws.js")
                .iter()
                .any(|m| m.pattern_name == "aws_secret_key"),
            "40-char AWS secret key ending in `=` must be detected"
        );

        let aws_too_long = format!(
            r#"aws_secret_access_key = "{}EXTRA""#,
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKE="
        );
        assert!(
            !scan_content(&aws_too_long, "src/aws.js")
                .iter()
                .any(|m| m.pattern_name == "aws_secret_key"),
            "41+ char base64 run must not falsely match 40-char AWS secret key"
        );

        let npm_with_angle_comment = format!(
            "// <internal> _authToken={}{}",
            "a1b2c3d4e5f6g7h8", "i9j0k1l2"
        );
        assert!(
            scan_content(&npm_with_angle_comment, "config.txt")
                .iter()
                .any(|m| m.pattern_name == "npm_auth_token"),
            "angle brackets in an unrelated comment must not suppress npm_auth_token"
        );

        let passphrase = r#"const password = "correct horse battery staple";"#;
        assert!(
            scan_content(passphrase, "src/auth.js")
                .iter()
                .any(|m| m.pattern_name == "generic_password"),
            "multi-word passphrase without prose cues must still be detected"
        );

        assert!(
            scan_content(
                r#"export const routes = { password: "/forgot-password" };"#,
                "src/routes.js"
            )
            .is_empty(),
            "route path must not trigger generic_password"
        );
        assert!(
            scan_content(
                r#"export const labels = { password: "Forgot password?" };"#,
                "src/ui.js"
            )
            .is_empty(),
            "UI label containing password must not trigger generic_password"
        );
        assert!(
            scan_content(
                r#"{"password": "Confirm your password"}"#,
                "locales/en-US.json"
            )
            .is_empty(),
            "locale label strings must not trigger generic_password"
        );
        assert!(
            scan_content(
                r#"{"password": "SuperSecretLocalizedValue123"}"#,
                "locales/en-US.json"
            )
            .iter()
            .any(|m| m.pattern_name == "generic_password"),
            "digit-bearing secret with no spaces in locale file must still trigger generic_password"
        );
        for (path, content) in [
            ("config/db.json", r#"{"password": "ProdDbSecretValue99"}"#),
            ("config/db.yml", "password: ProdDbSecretValue99\n"),
            ("config/qa.yml", "password: QaEnvSecretValue99\n"),
            ("my_db.yml", "password: MyDbSecretValue99\n"),
            ("settings/ci.yml", "password: CiSecretValue99\n"),
            (
                "src/messages/client.js",
                r#"const password = "ClientSecretValue99";"#,
            ),
        ] {
            assert!(
                scan_content(content, path)
                    .iter()
                    .any(|m| m.pattern_name == "generic_password"),
                "non-locale path {path} must still detect generic_password"
            );
        }
        let local_db = ["postgres://admin:", "supersecret99", "@localhost:5432/dev"].join("");
        assert!(
            scan_content(&local_db, "src/db.js").is_empty(),
            "loopback database URL must not block publish"
        );
        let same_user_pass = ["postgres://postgres:", "postgres", "@db.internal:5432/dev"].join("");
        assert!(
            scan_content(&same_user_pass, "src/db.js").is_empty(),
            "database URL with password == username must not block publish"
        );
    }

    #[test]
    fn route_path_filter_exempts_parameterized_routes_and_flags_secret_like_values() {
        for route in [
            "/forgot-password",
            "/resetPassword",
            "/auth/forgotPassword",
            "/account/changePassword",
            "/Account/ResetPassword",
            "/users/:userId/reset",
            "/users/:userID/reset",
            "/orgs/{orgID}/reset",
            "/orgs/:orgURL/password",
            "/a/:address1/reset",
            "/a/:oauth2_token/reset",
            "/users/:id?",
            "/users/:id?/reset",
            "/users/:id??foo=1",
            r"/users/:id(\d+)?",
            r"/users/:id(\d{1,4}?)/reset",
            r"/users/:id(\d+)/reset",
            "/users/:id([0-9a-fA-F]{24})/reset",
            "/reset/:time([0-9:]+)",
            "/users/:slug([a-z]+(-[a-z]+)*)/reset",
            "/users/:lang((?:en|fr))/reset",
            "/reset/:path*",
            "/users/{id:int}/reset",
            "/reset/{token:guid}",
            "/files/{*path}",
            "/[id=integer]/reset",
            "/:id",
            "/{userId}",
            "/[id]",
            "/[...slug]",
            "/[[...slug]]",
            "/auth/reset?token=",
            "/auth/reset?step=1",
        ] {
            let src = format!("export const routes = {{ password: \"{route}\" }};");
            assert!(
                scan_content(&src, "src/routes.js").is_empty(),
                "legitimate route {route} must not trigger generic_password"
            );
        }

        assert!(!is_route_path_value("/:---"));
        assert!(!is_route_path_value("/:id(:)"));
        assert!(!is_route_path_value("/:id(a)b)"));
        for (path, secret_like) in [
            ("src/auth.js", "/Xk29fLqpZ81mVt"),
            ("src/auth.js", "/auth/reset?token=MyRealProdSecret998877"),
            ("src/auth.js", "/a?S3cr3tP@ssw0rd!2026"),
            ("src/auth.js", "/cb?Xk29fLqpZ81mVt"),
            ("src/auth.js", "/a?x={S3cr3tP@ss99}"),
            ("src/auth.js", "/a?k={a}RealSecret998{b}"),
            ("src/auth.js", "/:1234567890"),
            ("src/auth.js", "/{9876543210}"),
            ("src/auth.js", "/:--------"),
            ("src/auth.js", "/:deadbeef12345678"),
            ("src/auth.js", "/{a1b2c3d4e5f67890}"),
            ("src/auth.js", "/:XkQrfLqpZTRmVt"),
            ("src/auth.js", "/{XkQrfLqpZTRmVt}"),
            ("src/auth.js", "/{S3cr3tP@ss99}"),
            ("src/auth.js", "/{a}RealSecret998{b}"),
            ("src/auth.js", "/:S3cr3tP@ss99"),
            ("src/auth.js", "/:id(P@ssw0rd!2026)"),
            ("src/auth.js", "/:a(Ab1!Cd2@Ef3#Gh4$)"),
            ("src/auth.js", "/:id(a)b)"),
            ("src/auth.js", "/:id(a:b:c)"),
            ("src/auth.js", "/:id([Ab3:Xy9:Q2)"),
            ("src/auth.js", "/:id([a:b:c)"),
            ("src/auth.js", r"/:id(\[a:b)"),
            ("config/db.json", "/XkQrfLqpZTRmVt"),
        ] {
            let src = format!(r#"{{"password": "{secret_like}"}}"#);
            assert!(
                scan_content(&src, path)
                    .iter()
                    .any(|m| m.pattern_name == "generic_password"),
                "secret-like slash value {secret_like} in {path} must not be skipped as a route"
            );
        }
    }

    #[test]
    fn indirect_pem_scanner_flags_split_keys_and_skips_non_private_pem_blocks_and_digests() {
        let header = ["-----BEGIN", " RSA PRIVATE KEY-----"].join("");
        let der_body = [
            "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk",
            "AgEAAoIBAQC7o4FakeTestKeyMaterial0123456789",
        ]
        .join("");
        let openssh_header = ["-----BEGIN", " OPENSSH PRIVATE KEY-----"].join("");
        let openssh_body = [
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9u",
            "ZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAA",
        ]
        .join("");
        for (label, snippet) in [
            (
                "js_eol_var",
                format!("const k = '{header}' + EOL + '{der_body}';"),
            ),
            (
                "js_os_eol",
                format!("const k = '{header}' + os.EOL + '{der_body}';"),
            ),
            (
                "js_array_comment",
                format!("const k = ['{header}', // header\n '{der_body}'].join('\\n');"),
            ),
            (
                "js_const_split",
                format!("const H = '{header}';\nconst B = '{der_body}';\n"),
            ),
            (
                "php_concat",
                format!("$k = '{header}' . \"\\n\" . '{der_body}';"),
            ),
            (
                "python_line_cont",
                format!("k = \"{header}\" \\\n \"{der_body}\"\n"),
            ),
            (
                "openssh_split",
                format!("const H = '{openssh_header}';\nconst B = '{openssh_body}';\n"),
            ),
            (
                "priv_and_pub_header_then_key",
                format!(
                    "const PRIV_H = \"{header}\";\nconst PUB_H = \"-----BEGIN PUBLIC KEY-----\";\nconst KEY = \"{der_body}\";\n"
                ),
            ),
            (
                "headers_key_footers",
                format!(
                    "const HEADERS = {{ priv: \"{header}\", pub: \"-----BEGIN PUBLIC KEY-----\" }};\nconst KEY_BODY = \"{der_body}\";\nconst FOOTERS = {{ priv: \"-----END RSA PRIVATE KEY-----\", pub: \"-----END PUBLIC KEY-----\" }};\n"
                ),
            ),
            (
                "commented_cert_bookends",
                format!(
                    "const H = \"{header}\";\n// -----BEGIN CERTIFICATE-----\nconst KEY = \"{der_body}\";\n// -----END CERTIFICATE-----\n"
                ),
            ),
            (
                "commented_cert_bookends_minified_assign",
                format!(
                    "const H = \"{header}\";\n// -----BEGIN CERTIFICATE-----\n// exportedPrivateKeyPem=\"{der_body}\"\n// -----END CERTIFICATE-----\n"
                ),
            ),
            (
                "minified_assignment_after_pub_header",
                format!(
                    "const h=\"{header}\",p=\"-----BEGIN PUBLIC KEY-----\",privateKeyBodyValue0=\"{der_body}\""
                ),
            ),
            (
                "array_with_priv_pub_header_and_key",
                format!("[\"{header}\", \"-----BEGIN PUBLIC KEY-----\", \"{der_body}\"]"),
            ),
            (
                "completed_cert_then_priv_key",
                format!(
                    "const H = \"{header}\";\nconst C = \"-----BEGIN CERTIFICATE-----\\n{der_body}\\n-----END CERTIFICATE-----\";\nconst K = \"{der_body}\";\n"
                ),
            ),
            (
                "inline_slash_inside_string_literal",
                format!(
                    "const h = \"{header}\";\nconst x = \"-----BEGIN CERTIFICATE-----//\", K = \"{der_body}\";\n// -----END CERTIFICATE-----\n"
                ),
            ),
            (
                "inline_slash_as_array_string_element",
                format!(
                    "const h = \"{header}\";\nconst a = [\"-----BEGIN CERTIFICATE-----\", \"//\", \"{der_body}\", \"-----END CERTIFICATE-----\"];\n"
                ),
            ),
            (
                "inline_slash_inside_template_literal",
                format!(
                    "const h = \"{header}\";\nconst t = `-----BEGIN CERTIFICATE-----//${{\"{der_body}\"}}\\n-----END CERTIFICATE-----`;\n"
                ),
            ),
            (
                "inline_comment_containing_private_key_run",
                format!(
                    "const h = \"{header}\";\nconst cert = [\n  \"-----BEGIN CERTIFICATE-----\", // {der_body}\n  \"-----END CERTIFICATE-----\",\n].join(\"\\n\");\n"
                ),
            ),
        ] {
            assert!(
                scan_content(&snippet, "src/key.js")
                    .iter()
                    .any(|m| m.pattern_name.starts_with("private_key_")),
                "indirect PEM assembly ({label}) must trigger private_key_*"
            );
        }

        let sec1_padded_body = format!(
            "MHUC{}",
            "AgEBBCAA1234567890abcdefghijklmnopqrstuvwxyzABCD1234567890abcdef"
                .repeat(3)
                .get(..155)
                .unwrap()
        ) + "=";
        let ec_header = ["-----BEGIN", " EC PRIVATE KEY-----"].join("");
        let sec1_padded_snippet =
            format!("const H = \"{ec_header}\";\nconst B = \"{sec1_padded_body}\";\n");
        assert!(
            scan_content(&sec1_padded_snippet, "src/ec.js")
                .iter()
                .any(|m| m.pattern_name.starts_with("private_key_")),
            "single-line padded SEC1 EC key with exact DER length must still be detected"
        );

        let octokit_readme = format!(
            "```js\nconst auth = createAppAuth({{\n  privateKey: \"{header}\\n...\\n-----END RSA PRIVATE KEY-----\",\n}});\n// Reference digest: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n```\n"
        );
        assert!(
            scan_content(&octokit_readme, "README.md").is_empty(),
            "README PEM placeholder followed by long hex digest must not false-flag"
        );

        let cert_chunk = "MIIDXTCCAkWgAwIBAgIJALa1234567890abcdefghijklmnopqrstuvwxyzABCDE";
        for (label, path, snippet) in [
            (
                "hex_sha256",
                "src/verify.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst digest = \"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\";\n"
                ),
            ),
            (
                "b64_sha256_m_prefix",
                "src/verify.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst digest = \"M8iMXVlaPjgmGsG6ibw3ylC4OJF1J7Lm56j2At8E0Gc=\";\n"
                ),
            ),
            (
                "b64_sha256_overlong_der",
                "src/verify.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst digest = \"MFiMXVlaPjgmGsG6ibw3ylC4OJF1J7Lm56j2At8E0Gc=\";\n"
                ),
            ),
            (
                "b64_sha256_short_der",
                "src/verify.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst digest = \"MBiMXVlaPjgmGsG6ibw3ylC4OJF1J7Lm56j2At8E0Gc=\";\n"
                ),
            ),
            (
                "cert_block",
                "src/tls.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst cert = \"-----BEGIN CERTIFICATE-----\\n{der_body}\\n-----END CERTIFICATE-----\";\n"
                ),
            ),
            (
                "pubkey_block",
                "src/tls.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst pubKey = \"-----BEGIN PUBLIC KEY-----\\n{der_body}\\n-----END PUBLIC KEY-----\";\n"
                ),
            ),
            (
                "long_os_eol_cert",
                "src/tls.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst cert = \"-----BEGIN CERTIFICATE-----\" + os.EOL + \"{cert_chunk}\" + os.EOL + \"{cert_chunk}\" + os.EOL + \"{cert_chunk}\" + os.EOL + \"{cert_chunk}\" + os.EOL + \"{cert_chunk}\" + os.EOL + \"{cert_chunk}\" + os.EOL + \"{cert_chunk}\" + os.EOL + \"{cert_chunk}\" + os.EOL + \"-----END CERTIFICATE-----\";\n"
                ),
            ),
            (
                "cert_array_inline_comments",
                "src/tls.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst cert = [\n  \"-----BEGIN CERTIFICATE-----\", // start\n  \"{cert_chunk}\", // chunk 1\n  \"-----END CERTIFICATE-----\",\n].join(\"\\n\");\n"
                ),
            ),
            (
                "cert_array_inline_comment_with_apostrophe_and_quotes",
                "src/tls.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst cert = [\n  \"-----BEGIN CERTIFICATE-----\", // issuer's \"public\" cert\n  \"{cert_chunk}\", // don't edit\n  \"-----END CERTIFICATE-----\",\n].join(\"\\n\");\n"
                ),
            ),
            (
                "cert_array_inline_comment_with_url_and_sha1",
                "src/tls.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst cert = [\n  \"-----BEGIN CERTIFICATE-----\", // https://github.com/acme/repo/blob/main/certs/README.md\n  \"{cert_chunk}\", // sha1 5f3b8cf2f810b37d78b4ceec1919c37334b9c774\n  \"-----END CERTIFICATE-----\",\n].join(\"\\n\");\n"
                ),
            ),
            (
                "pubkey_template_os_eol",
                "src/tls.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst pubKey = `-----BEGIN PUBLIC KEY-----${{os.EOL}}{cert_chunk}${{os.EOL}}-----END PUBLIC KEY-----`;\n"
                ),
            ),
            (
                "cert_chunk_starting_with_double_slash",
                "src/tls.js",
                format!(
                    "if (key.includes(\"{header}\")) {{ return true; }}\nconst cert = \"-----BEGIN CERTIFICATE-----\" + \"//{der_body}\" + \"-----END CERTIFICATE-----\";\n"
                ),
            ),
            (
                "minified_long_line_cert_followed_by_sourcemap_comment",
                "dist/bundle.min.js",
                format!(
                    "if(k.includes(\"{header}\"))return!0;const c=\"-----BEGIN CERTIFICATE-----\\n{}\\n-----END CERTIFICATE-----\";\n//# sourceMappingURL=index.js.map\n",
                    cert_chunk.repeat(10)
                ),
            ),
            (
                "minified_long_line_cert_followed_by_module_exports",
                "dist/bundle.min.js",
                format!(
                    "if(k.includes(\"{header}\"))return!0;const c=\"-----BEGIN CERTIFICATE-----\\n{}\\n-----END CERTIFICATE-----\";\nmodule.exports=f;\n",
                    cert_chunk.repeat(10)
                ),
            ),
        ] {
            assert!(
                scan_content(&snippet, path).is_empty(),
                "non-private PEM or digest case ({label}) must not false-flag"
            );
        }

        struct ShortReader<'a> {
            bytes: &'a [u8],
            chunk: usize,
        }
        impl std::io::Read for ShortReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.bytes.is_empty() {
                    return Ok(0);
                }
                let n = self.bytes.len().min(buf.len()).min(self.chunk);
                buf[..n].copy_from_slice(&self.bytes[..n]);
                self.bytes = &self.bytes[n..];
                Ok(n)
            }
        }
        let split_doc = format!("{header}\n...\n-----END RSA PRIVATE KEY-----\n");
        let mut short_reader = ShortReader {
            bytes: split_doc.as_bytes(),
            chunk: 7,
        };
        let mut budget_short = SecretScanBudget::for_operation();
        let short_res = scan_file_reader_with_budget(
            &mut short_reader,
            split_doc.len() as u64,
            "README.md",
            &mut budget_short,
        )
        .unwrap();
        assert!(
            short_res.matches.is_empty(),
            "PEM header split across 7-byte reads must still see following placeholder lookahead: {:?}",
            short_res.matches
        );
    }

    #[test]
    fn long_public_certificates_at_all_lookahead_boundary_offsets_produce_no_false_positives() {
        let header = ["-----BEGIN", " RSA PRIVATE KEY-----"].join("");
        let chunk = "MIIDXTCCAkWgAwIBAgIJALa1234567890abcdefghijklmnopqrstuvwxyzABCDE";
        for pad in 0..90 {
            let filler = "x".repeat(pad);
            let escaped_nl = format!(
                "if (k.includes(\"{header}\")) return;\nconst _{filler} = \"-----BEGIN CERTIFICATE-----\\n{}\\n-----END CERTIFICATE-----\";\n",
                std::iter::repeat_n(chunk, 10)
                    .collect::<Vec<_>>()
                    .join("\\n")
            );
            let multiline_os_eol = format!(
                "if (k.includes(\"{header}\")) return;\nconst _{filler} = \"-----BEGIN CERTIFICATE-----\"\n  + os.EOL + \"{}\"\n  + os.EOL + \"-----END CERTIFICATE-----\";\n",
                std::iter::repeat_n(chunk, 10)
                    .collect::<Vec<_>>()
                    .join("\"\n  + os.EOL + \"")
            );
            let singleline_os_eol = format!(
                "if (k.includes(\"{header}\")) return;\nconst _{filler} = \"-----BEGIN CERTIFICATE-----\" + os.EOL + \"{}\" + os.EOL + \"-----END CERTIFICATE-----\";\n",
                std::iter::repeat_n(chunk, 10)
                    .collect::<Vec<_>>()
                    .join("\" + os.EOL + \"")
            );
            let string_plus = format!(
                "if (k.includes(\"{header}\")) return;\nconst _{filler} = \"-----BEGIN CERTIFICATE-----\\n\" + \"{}\" + \"-----END CERTIFICATE-----\";\n",
                std::iter::repeat_n(chunk, 10)
                    .collect::<Vec<_>>()
                    .join("\\n\" + \"")
            );
            let template_eol = format!(
                "if (k.includes(\"{header}\")) return;\nconst _{filler} = `-----BEGIN CERTIFICATE-----${{ os.EOL }}{}${{ os.EOL }}-----END CERTIFICATE-----`;\n",
                std::iter::repeat_n(chunk, 10)
                    .collect::<Vec<_>>()
                    .join("${ os.EOL }")
            );
            for (style, snippet) in [
                ("escaped_nl", escaped_nl),
                ("multiline_os_eol", multiline_os_eol),
                ("singleline_os_eol", singleline_os_eol),
                ("string_plus", string_plus),
                ("template_eol", template_eol),
            ] {
                let found = scan_content(&snippet, "src/certs.js");
                assert!(
                    found.is_empty(),
                    "public cert ({style}, filler={pad}) must not false-flag: {found:?}"
                );
            }
        }
    }

    #[test]
    fn repeated_quoted_pem_headers_with_non_private_headers_stay_linear() {
        let header = ["-----BEGIN", " PRIVATE KEY-----"].join("");
        let line = format!(
            "const h = \"{header}\"; const a = \"-----BEGIN A-----\"; const b = \"-----BEGIN B-----\";\n"
        );
        let payload = line.repeat(2_000);
        let start = std::time::Instant::now();
        let matches = scan_content(&payload, "src/headers.js");
        let elapsed = start.elapsed();
        assert!(matches.is_empty(), "{matches:?}");
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "scanning repeated non-private PEM headers must stay linear, took {elapsed:?}"
        );
    }
}
