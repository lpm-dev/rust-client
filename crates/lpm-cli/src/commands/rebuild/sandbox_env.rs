use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};

/// The environment a lifecycle script or toolchain probe runs with. Values keep
/// their exact bytes, which need not be valid UTF-8.
pub(in crate::commands) type ChildEnvironment = HashMap<OsString, OsString>;

const BASELINE_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "FORCE_COLOR",
    "CI",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
];

pub(in crate::commands) fn build_sanitized_env() -> ChildEnvironment {
    collect_environment(std::env::vars_os(), &BTreeSet::new())
}

pub(super) fn build_env_with_approved_names(
    approved: &BTreeSet<String>,
) -> Result<ChildEnvironment, String> {
    if let Some(name) = approved
        .iter()
        .find(|name| crate::capability::reserved_env_name(name))
    {
        return Err(format!(
            "passEnv cannot override reserved runtime variable {name}"
        ));
    }
    Ok(collect_environment(std::env::vars_os(), approved))
}

fn collect_environment(
    parent: impl IntoIterator<Item = (OsString, OsString)>,
    approved: &BTreeSet<String>,
) -> ChildEnvironment {
    let mut env = HashMap::with_capacity(BASELINE_ENV.len() + approved.len());
    for (name, value) in parent {
        // Every selectable name is ASCII, so a name that is not valid UTF-8
        // can never be selected.
        let Some(text) = name.to_str() else {
            continue;
        };
        #[cfg(windows)]
        let requested = approved.iter().any(|key| key.eq_ignore_ascii_case(text));
        #[cfg(not(windows))]
        let requested = approved.contains(text);
        // LPM's own, which no package may ask for: an lpm a script starts
        // reports what it uses through it to the tasks above it.
        if lpm_vault::override_marker::names_the_marker(&name)
            || (!crate::capability::reserved_env_name(text)
                && (requested
                    || BASELINE_ENV
                        .iter()
                        .any(|baseline| OsStr::new(baseline).eq_ignore_ascii_case(&name))))
        {
            env.insert(name, value);
        }
    }
    #[cfg(unix)]
    for name in [
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "NPM_CONFIG_GLOBALCONFIG",
        "NPM_CONFIG_USERCONFIG",
    ] {
        env.insert(name.into(), "/dev/null".into());
    }
    env
}

/// The Unix sockets named in a script's environment, such as the SSH agent's
/// `SSH_AUTH_SOCK` when the user approved passing it. Only the baseline and
/// approved names reach that environment, and on macOS the lifecycle sandbox
/// refuses every socket outside the script's own directories but these. A
/// value names one when it is an absolute path, or a `unix://` URL, of an
/// existing socket.
pub(super) fn approved_unix_sockets<'a>(
    values: impl IntoIterator<Item = &'a OsStr>,
) -> Vec<std::path::PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;
        let mut sockets: Vec<std::path::PathBuf> = values
            .into_iter()
            .filter_map(|value| {
                let bytes = value.as_bytes();
                let path = bytes.strip_prefix(b"unix://").unwrap_or(bytes);
                if !path.starts_with(b"/") {
                    return None;
                }
                let path = std::path::Path::new(OsStr::from_bytes(path));
                std::fs::metadata(path)
                    .is_ok_and(|metadata| metadata.file_type().is_socket())
                    .then(|| path.to_path_buf())
            })
            .collect();
        sockets.sort_unstable();
        sockets.dedup();
        sockets
    }
    #[cfg(not(unix))]
    {
        let _ = values;
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn approved_unix_sockets_are_existing_sockets_named_by_path_or_unix_url() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let file = dir.path().join("plain");
        std::fs::write(&file, "not a socket").unwrap();
        let url = OsString::from(format!("unix://{}", socket.display()));
        let values = [
            socket.as_os_str(),
            url.as_os_str(),
            file.as_os_str(),
            dir.path().as_os_str(),
            OsStr::new("relative/agent.sock"),
            OsStr::new("/no/such/socket"),
        ];
        assert_eq!(approved_unix_sockets(values), [socket]);
    }

    #[test]
    fn explicit_passthrough_does_not_bypass_runtime_environment_reservations() {
        for name in [
            "NODE_OPTIONS",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "GIT_CONFIG_COUNT",
            "TMPDIR",
            "npm_config_ignore_scripts",
            "PNPM_CONFIG_IGNORE_SCRIPTS",
            "YARN_ENABLE_SCRIPTS",
            "LPM_PERSONAL_OVERRIDES_MARKER",
        ] {
            let error =
                build_env_with_approved_names(&BTreeSet::from([name.to_string()])).unwrap_err();
            assert!(error.contains(name));
        }
    }

    #[cfg(unix)]
    #[test]
    fn values_keep_their_bytes_and_names_that_are_not_utf8_are_never_selected() {
        use std::os::unix::ffi::OsStrExt;

        let env = collect_environment(
            [
                (
                    "HOME".into(),
                    OsStr::from_bytes(b"/home/\xff").to_os_string(),
                ),
                (OsStr::from_bytes(b"HOME\xff").to_os_string(), "x".into()),
                (OsStr::from_bytes(b"APP\xff").to_os_string(), "x".into()),
            ],
            &BTreeSet::from(["APP".to_string()]),
        );

        assert_eq!(
            env.get(OsStr::new("HOME"))
                .map(|value| value.as_encoded_bytes()),
            Some(b"/home/\xff".as_slice())
        );
        assert!(env.keys().all(|name| name.to_str().is_some()));
    }

    #[test]
    fn a_scrubbed_environment_keeps_where_an_lpm_a_script_starts_reports_what_it_uses() {
        let env = collect_environment(
            [
                (
                    "LPM_PERSONAL_OVERRIDES_MARKER".into(),
                    "/tmp/lpm-personal-overrides-1".into(),
                ),
                ("APP_TOKEN".into(), "dummy".into()),
            ],
            &BTreeSet::new(),
        );

        assert_eq!(
            env.get(OsStr::new("LPM_PERSONAL_OVERRIDES_MARKER")),
            Some(&OsString::from("/tmp/lpm-personal-overrides-1"))
        );
        assert!(!env.contains_key(OsStr::new("APP_TOKEN")));
    }

    #[test]
    fn environment_names_are_exact_and_do_not_authorize_similar_secrets() {
        let env = collect_environment(
            [
                ("APP_TOKEN".into(), "dummy".into()),
                ("APP_TOKEN_OTHER".into(), "dummy".into()),
                ("OTHER".into(), "dummy".into()),
            ],
            &BTreeSet::from(["APP_TOKEN".to_string()]),
        );
        assert_eq!(
            env.get(OsStr::new("APP_TOKEN")),
            Some(&OsString::from("dummy"))
        );
        assert!(!env.contains_key(OsStr::new("APP_TOKEN_OTHER")));
        assert!(!env.contains_key(OsStr::new("OTHER")));
    }
}
