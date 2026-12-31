use super::forwarder_executable::ForwarderExecutable;
use super::listener_args;
use super::proxy_platform::{
    install_privileged_forwarder_platform, install_proxy_service_platform,
    uninstall_privileged_forwarder_platform, uninstall_proxy_service_platform,
};
use super::resolve_start_options;
use lpm_cli_ui::install_ui;
use lpm_common::LpmError;
use lpm_common::paths::LpmRoot;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub(super) fn run_install(
    project_dir: &Path,
    json_output: bool,
    privileged_ports: bool,
    replace: bool,
    http_port: Option<u16>,
    http_redirect_port: Option<u16>,
    tls_port: Option<u16>,
) -> Result<(), LpmError> {
    let mut requested_options =
        resolve_start_options(project_dir, http_port, http_redirect_port, tls_port)?;
    let listener_flags_explicit =
        http_port.is_some() || http_redirect_port.is_some() || tls_port.is_some();
    if privileged_ports && !listener_flags_explicit {
        let config = lpm_runner::lpm_json::read_lpm_json_preserving_typed_errors(
            project_dir,
            LpmError::Proxy,
        )?;
        let redirect = config
            .as_ref()
            .and_then(|config| config.proxy.as_ref())
            .and_then(|proxy| proxy.http_redirect)
            .unwrap_or(true);
        requested_options.tls_port = Some(443);
        requested_options.http_redirect_port = redirect.then_some(80);
    }
    let plan = ProxyServicePlan::new(
        project_dir,
        requested_options,
        privileged_ports,
        listener_flags_explicit,
        replace,
    )?;

    if proxy_service_dry_run() {
        print_service_json("install", false, true, &plan);
        return Ok(());
    }

    // The forwarder goes first: it follows whatever listeners the running
    // daemon advertises, so a declined elevation prompt leaves the previous
    // user service and forwarder working together.
    if let Some(forwarder) = &plan.privileged_forwarder {
        install_privileged_forwarder_platform(forwarder)?;
    }
    install_proxy_service_platform(&plan.user_service)?;
    if json_output {
        print_service_json("install", true, false, &plan);
    } else {
        install_ui::done("local proxy service installed");
        if plan.privileged_forwarder.is_some() {
            install_ui::done("privileged local-domain forwarder installed");
        } else if !cfg!(windows) {
            // Windows lets any user bind 80 and 443, so it has no forwarder.
            install_ui::warn(
                "the service is user-scoped; use `lpm proxy install --privileged-ports` for Unix 80/443 forwarding",
            );
        }
    }
    Ok(())
}

pub(super) fn run_uninstall(json_output: bool, privileged_ports: bool) -> Result<(), LpmError> {
    let plan = ProxyServicePlan::uninstall(privileged_ports)?;
    if proxy_service_dry_run() {
        print_service_json("uninstall", false, true, &plan);
        return Ok(());
    }

    if let Some(forwarder) = &plan.privileged_forwarder {
        uninstall_privileged_forwarder_platform(forwarder).map_err(|err| {
            LpmError::Proxy(format_privileged_forwarder_cleanup_error(&err, forwarder))
        })?;
    }
    let removed = uninstall_proxy_service_platform(&plan.user_service)?;
    if json_output {
        print_service_json(
            "uninstall",
            removed || plan.privileged_forwarder.is_some(),
            false,
            &plan,
        );
    } else {
        if removed {
            install_ui::done("local proxy service removed");
        } else {
            install_ui::warn("no local proxy service was installed");
        }
        if plan.privileged_forwarder.is_some() {
            install_ui::done("privileged local-domain forwarder removed");
        }
    }
    Ok(())
}

pub(super) fn format_privileged_forwarder_cleanup_error(
    err: &LpmError,
    forwarder: &PrivilegedForwarderSpec,
) -> String {
    format!(
        "{err}; privileged forwarder artifacts may remain at {} and {}",
        forwarder.service_path.display(),
        forwarder.config_path.display()
    )
}

#[derive(Debug, Clone)]
struct ProxyServicePlan {
    user_service: ProxyServiceSpec,
    privileged_forwarder: Option<PrivilegedForwarderSpec>,
}

impl ProxyServicePlan {
    fn new(
        project_dir: &Path,
        requested_options: lpm_proxy::ProxyDaemonOptions,
        privileged_ports: bool,
        listener_flags_explicit: bool,
        replace_existing: bool,
    ) -> Result<Self, LpmError> {
        if !privileged_ports {
            reject_privileged_user_service_ports(requested_options)?;
            return Ok(Self {
                user_service: ProxyServiceSpec::new(project_dir, requested_options)?,
                privileged_forwarder: None,
            });
        }

        let forwarder = PrivilegedForwarderSpec::new(
            requested_options,
            listener_flags_explicit,
            replace_existing,
        )?;
        let user_service = ProxyServiceSpec::new(project_dir, forwarder.backend_options)?;
        Ok(Self {
            user_service,
            privileged_forwarder: Some(forwarder),
        })
    }

    fn uninstall(privileged_ports: bool) -> Result<Self, LpmError> {
        let user_service =
            ProxyServiceSpec::new(Path::new("."), lpm_proxy::ProxyDaemonOptions::default())?;
        let privileged_forwarder = privileged_ports
            .then(PrivilegedForwarderSpec::for_uninstall)
            .transpose()?;
        Ok(Self {
            user_service,
            privileged_forwarder,
        })
    }
}

#[derive(Debug, Clone)]
#[cfg_attr(windows, allow(dead_code))]
pub(super) struct ProxyServiceSpec {
    pub(super) label: &'static str,
    pub(super) exe: PathBuf,
    pub(super) working_dir: PathBuf,
    pub(super) lpm_home: PathBuf,
    pub(super) start_args: Vec<String>,
    pub(super) launcher_path: PathBuf,
    pub(super) stdout_log: PathBuf,
    pub(super) stderr_log: PathBuf,
}

impl ProxyServiceSpec {
    fn new(project_dir: &Path, options: lpm_proxy::ProxyDaemonOptions) -> Result<Self, LpmError> {
        let root = LpmRoot::from_env()?;
        let lpm_home = root.root().to_path_buf();
        let service_dir = lpm_home.join("services").join("proxy");
        let mut start_args = Vec::with_capacity(2 + 6);
        start_args.push("proxy".to_string());
        start_args.push("start".to_string());
        start_args.extend(listener_args(options));
        let launcher_name = if cfg!(windows) {
            "start-proxy.cmd"
        } else {
            "start-proxy.sh"
        };
        Ok(Self {
            label: "dev.lpm.proxy",
            exe: std::env::current_exe().map_err(LpmError::Io)?,
            working_dir: project_dir.to_path_buf(),
            lpm_home,
            start_args,
            launcher_path: service_dir.join(launcher_name),
            stdout_log: service_dir.join("proxy.out.log"),
            stderr_log: service_dir.join("proxy.err.log"),
        })
    }
}

#[derive(Debug, Clone)]
#[cfg_attr(windows, allow(dead_code))]
pub(super) struct PrivilegedForwarderSpec {
    pub(super) label: &'static str,
    /// Root-owned copy of lpm that the service runs; see [`ForwarderExecutable`].
    pub(super) exe: PathBuf,
    pub(super) executable: ForwarderExecutable,
    pub(super) start_args: Vec<String>,
    pub(super) config_path: PathBuf,
    pub(super) service_path: PathBuf,
    pub(super) stdout_log: PathBuf,
    pub(super) stderr_log: PathBuf,
    pub(super) backend_options: lpm_proxy::ProxyDaemonOptions,
    pub(super) config: PrivilegedForwarderConfig,
    pub(super) replace_existing: bool,
}

impl PrivilegedForwarderSpec {
    fn new(
        requested_options: lpm_proxy::ProxyDaemonOptions,
        listener_flags_explicit: bool,
        replace_existing: bool,
    ) -> Result<Self, LpmError> {
        #[cfg(not(unix))]
        {
            let _ = requested_options;
            let _ = listener_flags_explicit;
            let _ = replace_existing;
            Err(LpmError::Proxy(
                "`--privileged-ports` is only supported on Unix platforms".into(),
            ))
        }

        #[cfg(unix)]
        {
            #[cfg(all(not(target_os = "linux"), not(target_os = "macos")))]
            {
                let _ = requested_options;
                let _ = listener_flags_explicit;
                let _ = replace_existing;
                return Err(LpmError::Proxy(
                    "`--privileged-ports` is only supported on Linux and macOS".into(),
                ));
            }

            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let external_options =
                    privileged_external_options(requested_options, listener_flags_explicit)?;
                validate_privileged_external_options(external_options)?;
                let target_uid = current_effective_uid();
                if target_uid == 0 {
                    return Err(LpmError::Proxy(
                    "`lpm proxy install --privileged-ports` must be run as the target user, not with sudo"
                        .into(),
                ));
                }
                let root = LpmRoot::from_env()?;
                let config_path = privileged_forwarder_config_path();
                reject_conflicting_privileged_forwarder_owner(
                    &config_path,
                    target_uid,
                    replace_existing,
                )?;
                let backend_options = privileged_backend_options(external_options);
                let service_path = privileged_forwarder_service_path("dev.lpm.proxy.forwarder");
                let stdout_log = privileged_forwarder_stdout_log();
                let stderr_log = privileged_forwarder_stderr_log();
                let start_args = vec![
                    "proxy".to_string(),
                    "forwarder".to_string(),
                    "--forwarder-config".to_string(),
                    config_path.display().to_string(),
                ];
                let executable = ForwarderExecutable::for_running_executable(
                    privileged_forwarder_executable_dir(),
                )?;
                let exe = executable.installed_executable().to_path_buf();
                let config = PrivilegedForwarderConfig::new(
                    target_uid,
                    root.proxy_state(),
                    exe.clone(),
                    external_options,
                )?;
                Ok(Self {
                    label: "dev.lpm.proxy.forwarder",
                    exe,
                    executable,
                    start_args,
                    config_path,
                    service_path,
                    stdout_log,
                    stderr_log,
                    backend_options,
                    config,
                    replace_existing,
                })
            }
        }
    }

    fn for_uninstall() -> Result<Self, LpmError> {
        #[cfg(not(unix))]
        {
            Err(LpmError::Proxy(
                "`--privileged-ports` is only supported on Unix platforms".into(),
            ))
        }

        #[cfg(unix)]
        {
            #[cfg(all(not(target_os = "linux"), not(target_os = "macos")))]
            {
                return Err(LpmError::Proxy(
                    "`--privileged-ports` is only supported on Linux and macOS".into(),
                ));
            }

            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                let root = LpmRoot::from_env()?;
                let config_path = privileged_forwarder_config_path();
                let service_path = privileged_forwarder_service_path("dev.lpm.proxy.forwarder");
                let start_args = vec![
                    "proxy".to_string(),
                    "forwarder".to_string(),
                    "--forwarder-config".to_string(),
                    config_path.display().to_string(),
                ];
                let executable =
                    ForwarderExecutable::for_removal(privileged_forwarder_executable_dir());
                let exe = executable.installed_executable().to_path_buf();
                Ok(Self {
                    label: "dev.lpm.proxy.forwarder",
                    exe: exe.clone(),
                    executable,
                    start_args,
                    config_path,
                    service_path,
                    stdout_log: privileged_forwarder_stdout_log(),
                    stderr_log: privileged_forwarder_stderr_log(),
                    backend_options: lpm_proxy::ProxyDaemonOptions::default(),
                    config: PrivilegedForwarderConfig {
                        target_uid: current_effective_uid(),
                        state_path: root.proxy_state(),
                        binary_path: exe,
                        rules: Vec::new(),
                        lpm_version: None,
                    },
                    replace_existing: false,
                })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PrivilegedForwarderConfig {
    pub(super) target_uid: u32,
    pub(super) state_path: PathBuf,
    pub(super) binary_path: PathBuf,
    pub(super) rules: Vec<PrivilegedForwarderRuleConfig>,
    /// Version of the root-owned lpm copy the forwarder runs, which stays put
    /// when the user's own lpm updates. Absent in configs from earlier releases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) lpm_version: Option<String>,
}

impl PrivilegedForwarderConfig {
    #[cfg_attr(windows, allow(dead_code))]
    pub(super) fn new(
        target_uid: u32,
        state_path: PathBuf,
        binary_path: PathBuf,
        external_options: lpm_proxy::ProxyDaemonOptions,
    ) -> Result<Self, LpmError> {
        let mut rules = Vec::with_capacity(2);
        if let Some(external_port) = external_options.tls_port {
            rules.push(PrivilegedForwarderRuleConfig::new(
                lpm_proxy::ForwarderTarget::Https,
                external_port,
            ));
        }
        if let Some(external_port) = external_options.http_redirect_port {
            rules.push(PrivilegedForwarderRuleConfig::new(
                lpm_proxy::ForwarderTarget::HttpRedirect,
                external_port,
            ));
        }
        if rules.is_empty() {
            return Err(LpmError::Proxy(
                "`--privileged-ports` requires at least one low-port HTTPS or redirect listener"
                    .into(),
            ));
        }
        Ok(Self {
            target_uid,
            state_path,
            binary_path,
            rules,
            lpm_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        })
    }
}

/// One low-port listener of the root forwarder.
///
/// The rule names the user-daemon listener it delivers to rather than a
/// backend address: the forwarder resolves that address from the daemon's
/// guarded state for each connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PrivilegedForwarderRuleConfig {
    #[serde(rename = "name")]
    pub(super) target: lpm_proxy::ForwarderTarget,
    pub(super) listen_addr: SocketAddr,
    /// Ignored. Earlier releases pinned the backend here and cannot parse a
    /// config without it, which would also stop them from uninstalling this
    /// forwarder after a downgrade. New configs record the former default
    /// port, which the daemon no longer binds, so an earlier forwarder that
    /// reads one relays nothing instead of failing to start.
    #[serde(rename = "targetAddr")]
    pub(super) legacy_target_addr: SocketAddr,
}

impl PrivilegedForwarderRuleConfig {
    #[cfg_attr(windows, allow(dead_code))]
    pub(super) fn new(target: lpm_proxy::ForwarderTarget, listen_port: u16) -> Self {
        let legacy_target_port = match target {
            lpm_proxy::ForwarderTarget::Https => 9443,
            lpm_proxy::ForwarderTarget::HttpRedirect => 9080,
        };
        Self {
            target,
            listen_addr: loopback_socket_addr(listen_port),
            legacy_target_addr: loopback_socket_addr(legacy_target_port),
        }
    }
}

#[cfg_attr(windows, allow(dead_code))]
pub(super) fn privileged_external_options(
    requested_options: lpm_proxy::ProxyDaemonOptions,
    listener_flags_explicit: bool,
) -> Result<lpm_proxy::ProxyDaemonOptions, LpmError> {
    if requested_options.http_port.is_some() {
        return Err(LpmError::Proxy(
            "`--privileged-ports` supports HTTPS plus HTTP redirect only; plain `--http-port` is not forwarded in v1"
                .into(),
        ));
    }
    if !listener_flags_explicit {
        if requested_options.tls_port.is_none() && requested_options.http_redirect_port.is_none() {
            return Ok(lpm_proxy::ProxyDaemonOptions {
                public_tls_port: None,
                http_port: None,
                http_redirect_port: Some(80),
                tls_port: Some(443),
            });
        }
        return Ok(lpm_proxy::ProxyDaemonOptions {
            public_tls_port: None,
            http_port: None,
            http_redirect_port: requested_options.http_redirect_port.map(|_| 80),
            tls_port: requested_options.tls_port.map(|_| 443),
        });
    }
    if requested_options.tls_port.is_none() && requested_options.http_redirect_port.is_none() {
        return Ok(lpm_proxy::ProxyDaemonOptions {
            public_tls_port: None,
            http_port: None,
            http_redirect_port: Some(80),
            tls_port: Some(443),
        });
    }
    Ok(requested_options)
}

#[cfg_attr(windows, allow(dead_code))]
pub(super) fn validate_privileged_external_options(
    options: lpm_proxy::ProxyDaemonOptions,
) -> Result<(), LpmError> {
    if options.http_redirect_port.is_some() && options.tls_port.is_none() {
        return Err(LpmError::Proxy(
            "`--privileged-ports` HTTP redirect forwarding requires an HTTPS listener".into(),
        ));
    }
    let mut privileged_ports = Vec::with_capacity(2);
    if let Some(port) = options.tls_port {
        privileged_ports.push(("HTTPS", port));
    }
    if let Some(port) = options.http_redirect_port {
        privileged_ports.push(("HTTP redirect", port));
    }
    for (label, port) in privileged_ports {
        if !(1..1024).contains(&port) {
            return Err(LpmError::Proxy(format!(
                "`--privileged-ports` expects low external listener ports; {label} port {port} does not need the Unix forwarder"
            )));
        }
    }
    Ok(())
}

/// Backend listeners for the user daemon behind the privileged forwarder.
///
/// The daemon binds free loopback ports each time it starts, and the
/// forwarder follows the addresses it advertises, so another program holding
/// a port the daemon used before cannot keep the service from starting.
#[cfg_attr(windows, allow(dead_code))]
pub(super) fn privileged_backend_options(
    external_options: lpm_proxy::ProxyDaemonOptions,
) -> lpm_proxy::ProxyDaemonOptions {
    lpm_proxy::ProxyDaemonOptions {
        public_tls_port: external_options.tls_port,
        http_port: None,
        http_redirect_port: external_options.http_redirect_port.map(|_| 0),
        tls_port: external_options.tls_port.map(|_| 0),
    }
}

#[cfg_attr(windows, allow(dead_code))]
pub(super) fn reject_conflicting_privileged_forwarder_owner(
    config_path: &Path,
    target_uid: u32,
    replace_existing: bool,
) -> Result<(), LpmError> {
    match read_existing_privileged_forwarder_owner(config_path)? {
        Some(owner_uid) if owner_uid != target_uid && !replace_existing => {
            Err(LpmError::Proxy(format!(
                "privileged proxy forwarder is already owned by UID {owner_uid}; refusing to replace it for UID {target_uid}. Re-run `lpm proxy install --privileged-ports --replace` to intentionally replace it, or delete {} with administrator approval.",
                config_path.display()
            )))
        }
        _ => Ok(()),
    }
}

#[cfg_attr(windows, allow(dead_code))]
pub(super) fn reject_removing_foreign_privileged_forwarder(
    config_path: &Path,
    target_uid: u32,
) -> Result<(), LpmError> {
    match read_existing_privileged_forwarder_owner(config_path)? {
        Some(owner_uid) if owner_uid != target_uid => Err(LpmError::Proxy(format!(
            "privileged proxy forwarder is owned by UID {owner_uid}; refusing to remove it as UID {target_uid}"
        ))),
        _ => Ok(()),
    }
}

/// Read only the owning UID, so ownership checks keep working across config
/// formats from other releases.
#[cfg_attr(windows, allow(dead_code))]
fn read_existing_privileged_forwarder_owner(config_path: &Path) -> Result<Option<u32>, LpmError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ForwarderOwner {
        target_uid: u32,
    }

    let bytes =
        match lpm_common::read_file_capped(config_path, lpm_common::CONFIG_FILE_SIZE_CAP_BYTES) {
            Ok(bytes) => bytes,
            Err(lpm_common::BoundedReadError::NotFound { .. }) => return Ok(None),
            Err(err) => {
                return Err(LpmError::Proxy(format!(
                    "read existing privileged proxy forwarder config {}: {err}",
                    config_path.display()
                )));
            }
        };
    serde_json::from_slice::<ForwarderOwner>(&bytes)
        .map(|owner| Some(owner.target_uid))
        .map_err(|err| {
            LpmError::Proxy(format!(
                "parse existing privileged proxy forwarder config {}: {err}",
                config_path.display()
            ))
        })
}

#[cfg_attr(windows, allow(dead_code))]
pub(super) fn loopback_socket_addr(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[cfg(unix)]
pub(super) fn current_effective_uid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and does not dereference pointers.
    unsafe { libc::geteuid() as u32 }
}

#[cfg(target_os = "linux")]
fn privileged_forwarder_config_path() -> PathBuf {
    PathBuf::from("/etc/lpm/proxy-forwarder.json")
}

#[cfg(target_os = "macos")]
fn privileged_forwarder_config_path() -> PathBuf {
    PathBuf::from("/Library/Application Support/LPM/proxy-forwarder.json")
}

/// A warning `lpm proxy status` shows about the installed privileged forwarder.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn installed_forwarder_notice() -> Option<String> {
    super::forwarder_executable::installed_forwarder_notice(&privileged_forwarder_config_path())
}

#[cfg(target_os = "linux")]
fn privileged_forwarder_executable_dir() -> PathBuf {
    PathBuf::from("/opt/lpm/proxy-forwarder")
}

#[cfg(target_os = "macos")]
fn privileged_forwarder_executable_dir() -> PathBuf {
    PathBuf::from("/Library/Application Support/LPM/Forwarder")
}

#[cfg(target_os = "linux")]
fn privileged_forwarder_service_path(label: &str) -> PathBuf {
    PathBuf::from("/etc/systemd/system").join(super::proxy_platform::linux_systemd_unit_name(label))
}

#[cfg(target_os = "macos")]
fn privileged_forwarder_service_path(label: &str) -> PathBuf {
    PathBuf::from("/Library/LaunchDaemons").join(format!("{label}.plist"))
}

#[cfg(unix)]
fn privileged_forwarder_stdout_log() -> PathBuf {
    PathBuf::from("/var/log/lpm-proxy-forwarder.out.log")
}

#[cfg(unix)]
fn privileged_forwarder_stderr_log() -> PathBuf {
    PathBuf::from("/var/log/lpm-proxy-forwarder.err.log")
}

#[cfg_attr(
    not(unix),
    expect(clippy::unnecessary_wraps, reason = "Unix refuses privileged ports")
)]
pub(super) fn reject_privileged_user_service_ports(
    options: lpm_proxy::ProxyDaemonOptions,
) -> Result<(), LpmError> {
    #[cfg(unix)]
    {
        let privileged = [
            options.http_port,
            options.http_redirect_port,
            options.tls_port,
        ]
        .into_iter()
        .flatten()
        .filter(|port| (1..1024).contains(port))
        .collect::<Vec<_>>();
        if !privileged.is_empty() {
            return Err(LpmError::Proxy(format!(
                "`lpm proxy install` installs a user-scoped service and cannot bind privileged ports {}. Use `lpm proxy install --privileged-ports` for Unix 80/443 forwarding, or set `proxy.port` to a high port such as 9443.",
                privileged
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    }
    let _ = options;
    Ok(())
}

fn proxy_service_dry_run() -> bool {
    matches!(
        std::env::var("LPM_PROXY_SERVICE_DRY_RUN").as_deref(),
        Ok("1") | Ok("true") | Ok("yes") | Ok("on")
    )
}

fn print_service_json(action: &str, changed: bool, dry_run: bool, plan: &ProxyServicePlan) {
    let forwarder = plan
        .privileged_forwarder
        .as_ref()
        .map(privileged_forwarder_json);
    // The Windows sign-in task runs lpm itself, with no launcher script.
    let launcher = if cfg!(windows) {
        &plan.user_service.exe
    } else {
        &plan.user_service.launcher_path
    };
    println!(
        "{}",
        serde_json::json!({
            "success": true,
            "action": action,
            "changed": changed,
            "dryRun": dry_run,
            "service": plan.user_service.label,
            "launcher": launcher,
            "args": plan.user_service.start_args,
            "privilegedForwarder": forwarder,
        })
    );
}

fn privileged_forwarder_json(spec: &PrivilegedForwarderSpec) -> serde_json::Value {
    serde_json::json!({
        "service": spec.label,
        "servicePath": spec.service_path,
        "configPath": spec.config_path,
        "executable": spec.exe,
        "args": spec.start_args,
        "targetUid": spec.config.target_uid,
        "statePath": spec.config.state_path,
        "rules": spec
            .config
            .rules
            .iter()
            .map(|rule| serde_json::json!({
                "name": rule.target,
                "listenAddr": rule.listen_addr,
            }))
            .collect::<Vec<_>>(),
    })
}
