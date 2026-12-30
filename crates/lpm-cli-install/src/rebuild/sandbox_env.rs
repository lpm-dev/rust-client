use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};

/// The environment a lifecycle script or toolchain probe runs with. Values keep
/// their exact bytes, which need not be valid UTF-8.
pub type ChildEnvironment = HashMap<OsString, OsString>;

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

const MAX_REPORTED_FILTERED_ENV_NAMES: usize = 32;

/// Returns true when an inherited environment variable name is a recognized
/// operational setting (proxy, CA bundle, browser/binary download switch, or
/// non-secret `npm_config_*` flag) that users commonly expect install scripts
/// to observe. Credential-shaped names are always excluded.
pub(crate) fn is_operational_filtered_env_name(name: &str) -> bool {
    if crate::capability::reserved_env_name(name) {
        return false;
    }
    let upper = name.to_ascii_uppercase();
    if upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("PASSPHRASE")
        || upper.contains("BEARER")
        || upper.contains("AUTH")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("API_KEY")
        || upper.contains("ACCESS_KEY")
        || upper.contains("SIGNING_KEY")
        || upper.contains("CREDENTIAL")
        || upper.contains("COOKIE")
        || upper.contains("SESSION")
        || upper.starts_with("NPM_CONFIG_//")
        || upper.contains(":_")
    {
        return false;
    }
    if matches!(
        upper.as_str(),
        "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
            | "NODE_EXTRA_CA_CERTS"
            | "SSL_CERT_FILE"
            | "SSL_CERT_DIR"
            | "REQUESTS_CA_BUNDLE"
            | "CURL_CA_BUNDLE"
            | "NODE_TLS_REJECT_UNAUTHORIZED"
            | "NPM_CONFIG_REGISTRY"
            | "NPM_CONFIG_PROXY"
            | "NPM_CONFIG_HTTPS_PROXY"
            | "NPM_CONFIG_HTTP_PROXY"
            | "NPM_CONFIG_CAFILE"
            | "NPM_CONFIG_STRICT_SSL"
            | "NPM_CONFIG_DEVDIR"
            | "NPM_CONFIG_NODEDIR"
            | "NPM_CONFIG_DISTURL"
            | "NPM_CONFIG_PYTHON"
            | "NPM_CONFIG_BUILD_FROM_SOURCE"
            | "NPM_CONFIG_FALLBACK_TO_BUILD"
            | "NPM_CONFIG_TARGET"
            | "NPM_CONFIG_ARCH"
            | "NPM_CONFIG_PLATFORM"
            | "NPM_CONFIG_RUNTIME"
            | "NPM_CONFIG_MSVS_VERSION"
    ) {
        return true;
    }
    const TOOL_PREFIXES: &[&str] = &[
        "PUPPETEER_",
        "PLAYWRIGHT_",
        "CYPRESS_",
        "ELECTRON_MIRROR",
        "ELECTRON_CUSTOM_",
        "ELECTRON_CACHE",
        "ELECTRON_SKIP_",
        "ELECTRON_GET_",
        "ELECTRON_BUILDER_",
        "ELECTRON_ARTIFACT_",
        "ELECTRON_DOWNLOAD_",
        "ELECTRON_NIGHTLY_",
        "PRISMA_",
        "ESBUILD_",
        "SHARP_",
        "SENTRYCLI_",
        "SWC_",
        "SASS_",
        "CANVAS_",
        "NODE_PRE_GYP_",
        "PREBUILD_",
        "MONGOMS_",
        "CHROMEDRIVER_",
        "GECKODRIVER_",
        "OPERADRIVER_",
        "SQLITE3_",
        "BETTER_SQLITE3_",
    ];
    if let Some(suffix) = upper.strip_prefix("NPM_CONFIG_") {
        const KNOWN_NPM_CONFIG_SUFFIXES: &[&str] = &[
            "_MIRROR",
            "_BINARY_HOST",
            "_BINARY_HOST_MIRROR",
            "_BINARY_SITE",
            "_CDNURL",
            "_DOWNLOAD_HOST",
            "_DOWNLOAD_BASE_URL",
            "_SKIP_DOWNLOAD",
            "_SKIP_CHROMIUM_DOWNLOAD",
            "_EXECUTABLE_PATH",
            "_CACHE_DIR",
        ];
        return TOOL_PREFIXES
            .iter()
            .any(|prefix| suffix.starts_with(prefix))
            || KNOWN_NPM_CONFIG_SUFFIXES
                .iter()
                .any(|known| suffix.ends_with(known));
    }
    TOOL_PREFIXES.iter().any(|prefix| upper.starts_with(prefix))
}

pub fn build_sanitized_env() -> ChildEnvironment {
    collect_environment(std::env::vars_os(), &BTreeSet::new()).0
}

#[cfg(test)]
pub(super) fn build_env_with_approved_names(
    approved: &BTreeSet<String>,
) -> Result<ChildEnvironment, String> {
    build_env_with_approved_names_report(approved).map(|(env, _)| env)
}

/// Collects the sanitized lifecycle child environment along with a bounded,
/// sorted list of known operational variable names that were withheld (names
/// only, never values).
pub(super) fn build_env_with_approved_names_report(
    approved: &BTreeSet<String>,
) -> Result<(ChildEnvironment, Vec<String>), String> {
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
) -> (ChildEnvironment, Vec<String>) {
    let mut env = HashMap::with_capacity(BASELINE_ENV.len() + approved.len());
    let mut filtered_names = BTreeSet::new();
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
        let is_baseline = BASELINE_ENV
            .iter()
            .any(|baseline| OsStr::new(baseline).eq_ignore_ascii_case(&name));
        let is_reserved = crate::capability::reserved_env_name(text);
        // LPM's own, which no package may ask for: an lpm a script starts
        // reports what it uses through it to the tasks above it.
        if lpm_vault::override_marker::names_the_marker(&name)
            || (!is_reserved && (requested || is_baseline))
        {
            env.insert(name, value);
        } else if !is_reserved && !value.is_empty() && is_operational_filtered_env_name(text) {
            filtered_names.insert(text.to_owned());
        }
    }
    // Keep git configuration isolated from host files. npm configuration
    // isolation uses two distinct empty files inside each lifecycle scratch
    // directory (prepared in `script_execution.rs`) because npm refuses to
    // load the same path for both userconfig and globalconfig.
    #[cfg(unix)]
    for name in ["GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"] {
        env.insert(name.into(), "/dev/null".into());
    }
    (
        env,
        filtered_names
            .into_iter()
            .take(MAX_REPORTED_FILTERED_ENV_NAMES)
            .collect(),
    )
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
    if !cfg!(any(target_os = "macos", target_os = "linux"))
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

        let (env, _) = collect_environment(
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
        let (env, _) = collect_environment(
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
        let (env, _) = collect_environment(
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

    #[test]
    fn filtered_lifecycle_settings_are_reported_by_name_without_values() {
        let (env, filtered) = collect_environment(
            [
                ("PUPPETEER_SKIP_DOWNLOAD".into(), "true".into()),
                ("HTTPS_PROXY".into(), "http://proxy.internal:8080".into()),
                ("ELECTRON_MIRROR".into(), "https://mirror.internal/".into()),
                ("ELECTRON_RUN_AS_NODE".into(), "1".into()),
                ("NPM_TOKEN".into(), "super-secret-token".into()),
                ("SSH_PASSPHRASE".into(), "passphrase-value".into()),
                ("BEARER_HEADER".into(), "bearer-value".into()),
                (
                    "npm_config_//registry.npmjs.org/:_authToken".into(),
                    "scoped-secret".into(),
                ),
                ("npm_config_user_agent".into(), "npm/10.0.0".into()),
                ("npm_config__authToken".into(), "another-secret".into()),
                ("npm_config_electron_mirror".into(), "https://m/".into()),
                ("HOME".into(), "/home/dev".into()),
            ],
            &BTreeSet::new(),
        );
        assert!(!env.contains_key(OsStr::new("PUPPETEER_SKIP_DOWNLOAD")));
        assert!(!env.contains_key(OsStr::new("HTTPS_PROXY")));
        assert_eq!(
            filtered,
            vec![
                "ELECTRON_MIRROR".to_string(),
                "HTTPS_PROXY".to_string(),
                "PUPPETEER_SKIP_DOWNLOAD".to_string(),
                "npm_config_electron_mirror".to_string(),
            ]
        );
    }

    #[test]
    fn filtered_lifecycle_name_capping_is_deterministic_across_iteration_orders() {
        let forward: Vec<(OsString, OsString)> = (0..45)
            .map(|i| (format!("PUPPETEER_VAR_{i:02}").into(), "1".into()))
            .collect();
        let mut reverse = forward.clone();
        reverse.reverse();
        let (_, names_a) = collect_environment(forward, &BTreeSet::new());
        let (_, names_b) = collect_environment(reverse, &BTreeSet::new());
        assert_eq!(names_a.len(), MAX_REPORTED_FILTERED_ENV_NAMES);
        assert_eq!(names_a, names_b);
        assert_eq!(names_a[0], "PUPPETEER_VAR_00");
        assert_eq!(names_a[31], "PUPPETEER_VAR_31");
    }

    #[test]
    fn approved_environment_settings_are_forwarded_without_a_filtered_warning() {
        let (env, filtered) = collect_environment(
            [
                ("PUPPETEER_SKIP_DOWNLOAD".into(), "true".into()),
                ("HTTPS_PROXY".into(), "http://proxy.internal:8080".into()),
            ],
            &BTreeSet::from(["PUPPETEER_SKIP_DOWNLOAD".to_string()]),
        );
        assert_eq!(
            env.get(OsStr::new("PUPPETEER_SKIP_DOWNLOAD")),
            Some(&OsString::from("true"))
        );
        assert_eq!(filtered, vec!["HTTPS_PROXY".to_string()]);
    }
}
