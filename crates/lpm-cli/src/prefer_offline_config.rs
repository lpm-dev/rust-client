use std::path::Path;

use lpm_common::LpmError;

use crate::commands::config::GlobalConfig;

pub use lpm_cli_config::prefer_offline_config::{
    PREFER_OFFLINE_ENV, PREFER_OFFLINE_KEY, parse_prefer_offline_bool, read_prefer_offline_env,
    read_prefer_offline_from_table, resolve_prefer_offline_global,
};

pub fn resolve_prefer_offline(
    project_dir: &Path,
    cli_prefer_offline: bool,
    cli_no_prefer_offline: bool,
    offline: bool,
    global: Option<&GlobalConfig>,
) -> Result<bool, LpmError> {
    let ws_root = crate::workspace_discovery_cache::find_workspace_root(project_dir)
        .ok()
        .flatten();
    lpm_cli_config::prefer_offline_config::resolve_prefer_offline_with_workspace_root(
        project_dir,
        ws_root.as_deref(),
        cli_prefer_offline,
        cli_no_prefer_offline,
        offline,
        global,
    )
}
