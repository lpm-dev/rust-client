//! The `[socket]` settings in `~/.lpm/config.toml`: whether installs check
//! npm packages with Socket.dev before downloading them.

use crate::commands::config::GlobalConfig;
use lpm_common::LpmError;

/// The `[socket]` table in `~/.lpm/config.toml`.
pub(crate) const SOCKET_TABLE: &str = "socket";
/// `[socket] firewall`: check npm packages with Socket.dev before
/// installing them, and stop when the organization's Socket.dev security
/// policy blocks one. Off by default.
pub(crate) const FIREWALL_KEY: &str = "firewall";
/// The dotted name `lpm config` uses for `[socket] firewall`.
pub(crate) const FIREWALL_SETTING: &str = "socket.firewall";
/// The variable that turns the Socket.dev firewall on or off for one run.
pub(crate) const FIREWALL_ENV: &str = "LPM_SOCKET_FIREWALL";
pub(crate) const DEFAULT_FIREWALL: bool = false;

/// Where the Socket.dev firewall setting a command runs with came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FirewallRequestSource {
    Default,
    Config,
    Env,
}

/// The Socket.dev firewall setting a command asks for: `LPM_SOCKET_FIREWALL`
/// when set, else `[socket] firewall`, else off.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FirewallRequest {
    pub(crate) enabled: bool,
    pub(crate) source: FirewallRequestSource,
}

/// `[socket] firewall` in `config`, off when unset.
pub(crate) fn read_firewall(config: &GlobalConfig) -> Result<bool, LpmError> {
    match socket_table(config)?.and_then(|table| table.get(FIREWALL_KEY)) {
        None => Ok(DEFAULT_FIREWALL),
        Some(value) => parse_bool(value).ok_or_else(|| {
            LpmError::Config(format!(
                "invalid `{FIREWALL_SETTING}` in ~/.lpm/config.toml; must be true or false"
            ))
        }),
    }
}

/// Whether `config` sets `[socket] firewall` itself.
pub(crate) fn firewall_configured(config: &GlobalConfig) -> bool {
    socket_table(config)
        .ok()
        .flatten()
        .is_some_and(|table| table.contains_key(FIREWALL_KEY))
}

/// Writes `[socket] firewall` into `table`, the whole user config.
pub(crate) fn write_firewall(
    table: &mut toml::map::Map<String, toml::Value>,
    enabled: bool,
) -> Result<(), LpmError> {
    table
        .entry(SOCKET_TABLE)
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| {
            LpmError::Config(format!(
                "`{SOCKET_TABLE}` in ~/.lpm/config.toml is not a table; fix it before changing Socket.dev settings"
            ))
        })?
        .insert(FIREWALL_KEY.into(), toml::Value::Boolean(enabled));
    Ok(())
}

/// `LPM_SOCKET_FIREWALL`, when set.
pub(crate) fn env_firewall() -> Result<Option<bool>, LpmError> {
    match std::env::var(FIREWALL_ENV) {
        Ok(raw) => crate::commands::config::parse_env_bool(&raw)
            .map(Some)
            .ok_or_else(|| {
                LpmError::Config(format!(
                    "invalid `{FIREWALL_ENV}` value `{raw}`; must be true or false"
                ))
            }),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(LpmError::Config(format!(
            "`{FIREWALL_ENV}` must be valid UTF-8: true or false"
        ))),
    }
}

/// The Socket.dev firewall setting a command asks for. The environment
/// overrides the config either way; turning it off where the approved
/// posture keeps it on still needs approval when the command runs.
pub(crate) fn firewall_request(config: &GlobalConfig) -> Result<FirewallRequest, LpmError> {
    if let Some(enabled) = env_firewall()? {
        return Ok(FirewallRequest {
            enabled,
            source: FirewallRequestSource::Env,
        });
    }
    let enabled = read_firewall(config)?;
    Ok(FirewallRequest {
        enabled,
        source: if firewall_configured(config) {
            FirewallRequestSource::Config
        } else {
            FirewallRequestSource::Default
        },
    })
}

fn socket_table(config: &GlobalConfig) -> Result<Option<&toml::value::Table>, LpmError> {
    match config.get_value(SOCKET_TABLE) {
        None => Ok(None),
        Some(value) => value.as_table().map(Some).ok_or_else(|| {
            LpmError::Config(format!(
                "invalid `{SOCKET_TABLE}` in ~/.lpm/config.toml; must be a table"
            ))
        }),
    }
}

fn parse_bool(value: &toml::Value) -> Option<bool> {
    match value {
        toml::Value::Boolean(value) => Some(*value),
        toml::Value::String(value) => {
            crate::commands::config::parse_user_bool(&value.trim().to_ascii_lowercase())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(contents: &str) -> GlobalConfig {
        let value: toml::Value = toml::from_str(contents).unwrap();
        GlobalConfig::from_table(value.as_table().unwrap().clone())
    }

    #[test]
    fn the_socket_dev_firewall_is_off_unless_the_socket_table_turns_it_on() {
        assert!(!read_firewall(&GlobalConfig::empty()).unwrap());
        assert!(!read_firewall(&config("[socket]\n")).unwrap());
        assert!(read_firewall(&config("[socket]\nfirewall = true\n")).unwrap());
        assert!(read_firewall(&config("[socket]\nfirewall = \"on\"\n")).unwrap());
        assert!(!read_firewall(&config("[socket]\nfirewall = false\n")).unwrap());
    }

    #[test]
    fn an_unreadable_socket_dev_firewall_setting_is_refused_rather_than_read_as_off() {
        for contents in [
            "socket = true\n",
            "[socket]\nfirewall = \"maybe\"\n",
            "[socket]\nfirewall = 1\n",
        ] {
            assert!(read_firewall(&config(contents)).is_err(), "{contents}");
        }
    }

    #[test]
    fn writing_the_setting_keeps_the_rest_of_the_socket_table() {
        let mut table = toml::from_str::<toml::Table>("[socket]\nother = 1\n").unwrap();

        write_firewall(&mut table, true).unwrap();

        assert_eq!(table["socket"]["firewall"].as_bool(), Some(true));
        assert_eq!(table["socket"]["other"].as_integer(), Some(1));
        let mut not_a_table = toml::from_str::<toml::Table>("socket = \"x\"\n").unwrap();
        assert!(write_firewall(&mut not_a_table, true).is_err());
    }

    #[test]
    fn the_environment_overrides_the_config_either_way() {
        let on = config("[socket]\nfirewall = true\n");
        {
            let _env = crate::test_env::ScopedEnv::set([(FIREWALL_ENV, "0".into())]);
            assert_eq!(
                firewall_request(&on).unwrap(),
                FirewallRequest {
                    enabled: false,
                    source: FirewallRequestSource::Env
                }
            );
            assert_eq!(
                firewall_request(&GlobalConfig::empty()).unwrap().source,
                FirewallRequestSource::Env
            );
        }
        {
            let _env = crate::test_env::ScopedEnv::set([(FIREWALL_ENV, "maybe".into())]);
            assert!(firewall_request(&on).is_err());
        }
        let _env = crate::test_env::ScopedEnv::update([(FIREWALL_ENV, None)]);
        assert_eq!(
            firewall_request(&on).unwrap(),
            FirewallRequest {
                enabled: true,
                source: FirewallRequestSource::Config
            }
        );
        assert_eq!(
            firewall_request(&GlobalConfig::empty()).unwrap(),
            FirewallRequest {
                enabled: false,
                source: FirewallRequestSource::Default
            }
        );
    }
}
