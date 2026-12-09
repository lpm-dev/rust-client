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

/// The Unix sockets named by the values of approved `passEnv` names, such as
/// the SSH agent's `SSH_AUTH_SOCK`. With the network allowed, the macOS
/// lifecycle sandbox refuses every socket outside the script's own
/// directories except these. A value names a socket when it is the absolute
/// path of an existing socket, or a `unix:` URL of one (`unix:/path`,
/// `unix:///path` or `unix://localhost/path`, in any case). Nothing is looked
/// up where the sandbox renders no socket allowlist.
pub(super) fn unix_socket_connect_allow<'a>(
    values: impl IntoIterator<Item = &'a OsStr>,
    sandbox_mode: lpm_sandbox::SandboxMode,
    options: &lpm_sandbox::SandboxOptions,
) -> Vec<std::path::PathBuf> {
    if !cfg!(target_os = "macos")
        || sandbox_mode == lpm_sandbox::SandboxMode::Disabled
        || options.deny_outbound_network
    {
        return Vec::new();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        sockets_named(values, |path| {
            std::fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_socket())
        })
    }
    #[cfg(not(unix))]
    {
        let _ = values;
        Vec::new()
    }
}

/// The distinct absolute paths `values` name, directly or as `unix:` URLs,
/// that `is_socket` accepts. Each candidate is checked once.
#[cfg(unix)]
fn sockets_named<'a>(
    values: impl IntoIterator<Item = &'a OsStr>,
    mut is_socket: impl FnMut(&std::path::Path) -> bool,
) -> Vec<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let candidates: BTreeSet<std::path::PathBuf> = values
        .into_iter()
        .filter_map(|value| {
            let bytes = value.as_bytes();
            let path = match strip_ascii_prefix_ignoring_case(bytes, b"unix:") {
                Some(url_path) => {
                    let url_path = match url_path.strip_prefix(b"//") {
                        Some(after) if after.starts_with(b"/") => after,
                        Some(after) => {
                            strip_ascii_prefix_ignoring_case(after, b"localhost/")?;
                            &after[b"localhost".len()..]
                        }
                        None => url_path,
                    };
                    percent_decoded(url_path)?
                }
                None => bytes.to_vec(),
            };
            path.starts_with(b"/")
                .then(|| std::path::PathBuf::from(OsStr::from_bytes(&path)))
        })
        .collect();
    candidates
        .into_iter()
        .filter(|path| is_socket(path))
        .collect()
}

/// What follows `prefix` at the start of `bytes`, compared ignoring ASCII case.
#[cfg(unix)]
fn strip_ascii_prefix_ignoring_case<'b>(bytes: &'b [u8], prefix: &[u8]) -> Option<&'b [u8]> {
    bytes
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &bytes[prefix.len()..])
}

/// `bytes` with each `%XX` escape decoded, or `None` for a malformed escape.
#[cfg(unix)]
fn percent_decoded(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut rest = bytes.iter().copied();
    while let Some(byte) = rest.next() {
        if byte == b'%' {
            let high = char::from(rest.next()?).to_digit(16)?;
            let low = char::from(rest.next()?).to_digit(16)?;
            decoded.push(u8::try_from(high * 16 + low).ok()?);
        } else {
            decoded.push(byte);
        }
    }
    Some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn listening_socket(
        dir: &std::path::Path,
        name: &str,
    ) -> (std::path::PathBuf, std::os::unix::net::UnixListener) {
        let path = dir.join(name);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        (path, listener)
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_named_by_its_absolute_path_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, _listener) = listening_socket(dir.path(), "agent.sock");
        let found = sockets_named([socket.as_os_str()], |path| {
            std::fs::metadata(path).is_ok_and(|metadata| {
                std::os::unix::fs::FileTypeExt::is_socket(&metadata.file_type())
            })
        });
        assert_eq!(found, [socket]);
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_named_by_a_unix_url_is_found_with_its_escapes_decoded() {
        let url = OsString::from("unix:///tmp/agent%20dir/docker.sock");
        assert_eq!(
            sockets_named([url.as_os_str()], |_| true),
            [std::path::PathBuf::from("/tmp/agent dir/docker.sock")]
        );
        assert_eq!(
            sockets_named([OsStr::new("unix:/tmp/grpc.sock")], |_| true),
            [std::path::PathBuf::from("/tmp/grpc.sock")]
        );
        for spelling in ["UNIX:///tmp/grpc.sock", "unix://localhost/tmp/grpc.sock"] {
            assert_eq!(
                sockets_named([OsStr::new(spelling)], |_| true),
                [std::path::PathBuf::from("/tmp/grpc.sock")],
                "{spelling}"
            );
        }
        for unsupported in [
            "unix:///tmp/bad%zz",
            "unix://host/tmp/x.sock",
            "unix:path=/tmp/bus",
        ] {
            assert!(
                sockets_named([OsStr::new(unsupported)], |_| true).is_empty(),
                "{unsupported}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn relative_paths_and_values_that_are_not_sockets_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain");
        std::fs::write(&file, "not a socket").unwrap();
        let values = [
            file.as_os_str(),
            dir.path().as_os_str(),
            OsStr::new("relative/agent.sock"),
            OsStr::new("/no/such/socket"),
        ];
        let found = sockets_named(values, |path| {
            std::fs::metadata(path).is_ok_and(|metadata| {
                std::os::unix::fs::FileTypeExt::is_socket(&metadata.file_type())
            })
        });
        assert!(found.is_empty(), "{found:?}");
    }

    #[cfg(unix)]
    #[test]
    fn each_socket_candidate_is_looked_up_once() {
        let mut lookups = 0;
        let value = OsStr::new("/tmp/agent.sock");
        let url = OsStr::new("unix:///tmp/agent.sock");
        sockets_named([value, value, url], |_| {
            lookups += 1;
            false
        });
        assert_eq!(lookups, 1);
    }

    #[test]
    fn nothing_is_looked_up_where_no_socket_allowlist_is_rendered() {
        let strict = lpm_sandbox::SandboxOptions {
            deny_outbound_network: true,
            ..Default::default()
        };
        let socket = OsStr::new("/tmp/agent.sock");
        assert!(
            unix_socket_connect_allow([socket], lpm_sandbox::SandboxMode::Enforce, &strict)
                .is_empty()
        );
        assert!(
            unix_socket_connect_allow(
                [socket],
                lpm_sandbox::SandboxMode::Disabled,
                &lpm_sandbox::SandboxOptions::default()
            )
            .is_empty()
        );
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
            "xcrun_db",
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
