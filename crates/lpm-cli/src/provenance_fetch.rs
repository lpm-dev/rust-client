pub(crate) use lpm_sigstore::provenance_fetch::*;

/// Resolve the operator-persistent posture for commands that do not surface
/// their own `--unverified-provenance{,-all}` flags, reading
/// `[sigstore] verify` from `~/.lpm/config.toml`.
pub(crate) fn resolve_verify_policy_no_cli() -> VerifyPolicy {
    let cfg = crate::commands::config::GlobalConfig::load();
    VerifyPolicy::resolve_no_cli_with(|| cfg.get_sigstore_verify())
}
