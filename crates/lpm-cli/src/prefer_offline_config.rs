use std::path::Path;

use lpm_common::LpmError;

use crate::commands::config::GlobalConfig;

pub use lpm_cli_config::prefer_offline_config::{
    PREFER_OFFLINE_ENV, PREFER_OFFLINE_KEY, parse_prefer_offline_bool, read_prefer_offline_env,
    read_prefer_offline_from_table, resolve_prefer_offline_global,
};

/// Resolve the effective `--prefer-offline` setting using the precedence chain:
///
/// 1. CLI `--offline` (forces `false` because full offline mode supersedes)
/// 2. CLI `--prefer-offline` / `--no-prefer-offline`
/// 3. `LPM_PREFER_OFFLINE` environment variable
/// 4. `./lpm.toml > prefer-offline` (then owning workspace root `lpm.toml` if distinct)
/// 5. `~/.lpm/config.toml > prefer-offline`
/// 6. Built-in default (`false`)
pub fn resolve_prefer_offline(
    project_dir: &Path,
    cli_prefer_offline: bool,
    cli_no_prefer_offline: bool,
    offline: bool,
    global: Option<&GlobalConfig>,
) -> Result<bool, LpmError> {
    lpm_cli_config::prefer_offline_config::resolve_prefer_offline_with_workspace_root(
        project_dir,
        || {
            crate::workspace_discovery_cache::find_workspace_root(project_dir)
                .ok()
                .flatten()
        },
        cli_prefer_offline,
        cli_no_prefer_offline,
        offline,
        global,
    )
}
