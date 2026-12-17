//! Upstream PostgreSQL connection dialling:
//! - RFC 8305 Happy Eyeballs (IPv6 first, 250 ms stagger);
//! - TCP keepalive via `socket2`;
//! - IPv6-only error diagnosis (`EHOSTUNREACH`, `ENETUNREACH`, `EADDRNOTAVAIL`,
//!   or connect timeout on an AAAA-only host);
//! - Unix-domain socket upstream support on Unix;
//! - Resolved-address guard refusing the broker listener port block (`23552..=23615`)
//!   on local addresses and verifying loopback / local-VM-bridge plaintext eligibility.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::sync::Arc;
use std::time::Duration;

/// Optional callback invoked when the sandboxed Relay needs a connected
/// Unix-domain socket descriptor for a local PostgreSQL upstream (for example,
/// obtained from the Agent via `xpc_fd_create`).
#[cfg(unix)]
pub type UnixUpstreamConnector =
    Arc<dyn Fn(&str) -> std::io::Result<std::os::unix::net::UnixStream> + Send + Sync>;

use lpm_broker_protocol::{PORT_BLOCK_END, PORT_BLOCK_START};
use lpm_env_companion::brokered::PostgresqlBinding;
use socket2::{SockRef, TcpKeepalive};
use thiserror::Error;
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{Instant, timeout, timeout_at};

/// RFC 8305 connection attempt stagger between IPv6 and IPv4.
pub const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HAPPY_EYEBALLS_ADDRS: usize = 16;
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Error)]
pub enum ConnectError {
    #[error(
        "LPM Vault: `{host}` is IPv6-only and this network has no IPv6 connectivity; use the session pooler URL or an IPv4-capable endpoint"
    )]
    Ipv6OnlyUnreachable { host: String },
    #[error("LPM Vault: refused to dial local broker port block address {addr}")]
    RefusedBrokerPortBlock { addr: SocketAddr },
    #[error("LPM Vault: plaintext upstream `{host}` resolved to non-loopback address {addr}")]
    RefusedNonLoopbackPlaintext { host: String, addr: SocketAddr },
    #[error("LPM Vault: plaintext local-VM bridge `{host}` resolved to disallowed address {addr}")]
    RefusedNonVmBridgePlaintext { host: String, addr: SocketAddr },
    #[error("LPM Vault: unix-domain socket upstreams are not supported on this platform")]
    UnixSocketUnsupported,
    #[error("LPM Vault: failed to resolve `{host}:{port}`: {source}")]
    Dns {
        host: String,
        port: u16,
        #[source]
        source: std::io::Error,
    },
    #[error("LPM Vault: could not connect to `{host}:{port}`: {detail}")]
    DialFailed {
        host: String,
        port: u16,
        detail: String,
    },
}

/// Established raw upstream transport prior to TLS or PostgreSQL startup.
pub enum UpstreamTransport {
    Tcp {
        stream: TcpStream,
        peer_addr: SocketAddr,
    },
    #[cfg(unix)]
    Unix {
        stream: tokio::net::UnixStream,
        path: String,
    },
}

/// Target remembered for forwarding `CancelRequest` to the exact upstream endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelTarget {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(String),
}

impl UpstreamTransport {
    pub fn cancel_target(&self) -> CancelTarget {
        match self {
            Self::Tcp { peer_addr, .. } => CancelTarget::Tcp(*peer_addr),
            #[cfg(unix)]
            Self::Unix { path, .. } => CancelTarget::Unix(path.clone()),
        }
    }
}

/// Whether `ip` targets the local host (loopback, unspecified, or IPv4-mapped loopback).
pub fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}

/// Validates a resolved `SocketAddr` against the broker port block and the
/// binding's plaintext policy before dialling.
pub fn validate_resolved_addr(
    binding: &PostgresqlBinding,
    addr: SocketAddr,
) -> Result<(), ConnectError> {
    if is_local_ip(addr.ip()) && (PORT_BLOCK_START..=PORT_BLOCK_END).contains(&addr.port()) {
        return Err(ConnectError::RefusedBrokerPortBlock { addr });
    }
    if binding.plaintext_loopback && binding.unix_socket_path.is_none() && !addr.ip().is_loopback()
    {
        return Err(ConnectError::RefusedNonLoopbackPlaintext {
            host: binding.host.clone(),
            addr,
        });
    }
    if binding.allow_local_vm_bridge_plaintext && !is_allowed_vm_bridge_ip(addr.ip()) {
        return Err(ConnectError::RefusedNonVmBridgePlaintext {
            host: binding.host.clone(),
            addr,
        });
    }
    Ok(())
}

fn is_allowed_vm_bridge_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// Returns true iff `iface` is a known local VM / container bridge interface
/// on macOS (`bridge100+`, `vmenet*`, `vmnet*`, `orb*`). Rejects `bridge0`
/// (Thunderbolt/LAN bridge), `en*`, `utun*`, `lo*`, etc.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn is_macos_vm_bridge_iface(iface: &str) -> bool {
    if iface.starts_with("vmenet") || iface.starts_with("vmnet") || iface.starts_with("orb") {
        return true;
    }
    if let Some(rest) = iface.strip_prefix("bridge")
        && let Ok(num) = rest.parse::<u32>()
    {
        return num >= 100;
    }
    false
}

/// Returns true iff `iface` is a known local VM / container bridge interface
/// on Linux (`docker*`, Docker `br-<12 hex>`, `virbr*`, `podman*`, `cni*`,
/// `veth*`, `incusbr*`, `lxdbr*`, `orb*`, `colima*`, `lima*`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_linux_vm_bridge_iface(iface: &str) -> bool {
    let is_docker_br = iface
        .strip_prefix("br-")
        .is_some_and(|rest| rest.len() == 12 && rest.bytes().all(|b| b.is_ascii_hexdigit()));
    is_docker_br
        || iface.starts_with("docker")
        || iface.starts_with("virbr")
        || iface.starts_with("podman")
        || iface.starts_with("cni")
        || iface.starts_with("veth")
        || iface.starts_with("incusbr")
        || iface.starts_with("lxdbr")
        || iface.starts_with("orb")
        || iface.starts_with("colima")
        || iface.starts_with("lima")
}

#[cfg(target_os = "macos")]
fn lookup_macos_route_interface_native(ip: IpAddr) -> Option<String> {
    use std::ffi::CStr;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::sync::atomic::{AtomicI32, Ordering};

    static ROUTE_SEQ: AtomicI32 = AtomicI32::new(1);
    const RTM_GET: u8 = 0x4;
    const RTA_DST: i32 = 0x1;

    // SAFETY: `PF_ROUTE`/`SOCK_RAW` socket creation and owned fd management.
    let raw_fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
    if raw_fd < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    unsafe {
        let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }

    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 200_000,
    };
    unsafe {
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const tv).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let pid = unsafe { libc::getpid() };
    let seq = ROUTE_SEQ.fetch_add(1, Ordering::Relaxed);
    let hdr_len = size_of::<libc::rt_msghdr>();
    let mut req = [0u8; 256];
    let sa_len = match ip {
        IpAddr::V4(v4) => {
            let mut sin: libc::sockaddr_in = unsafe { zeroed() };
            sin.sin_len = size_of::<libc::sockaddr_in>() as u8;
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.octets()),
            };
            let len = size_of::<libc::sockaddr_in>();
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&raw const sin).cast::<u8>(),
                    req.as_mut_ptr().add(hdr_len),
                    len,
                );
            }
            len
        }
        IpAddr::V6(v6) => {
            let mut sin6: libc::sockaddr_in6 = unsafe { zeroed() };
            sin6.sin6_len = size_of::<libc::sockaddr_in6>() as u8;
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.octets(),
            };
            let len = size_of::<libc::sockaddr_in6>();
            unsafe {
                std::ptr::copy_nonoverlapping(
                    (&raw const sin6).cast::<u8>(),
                    req.as_mut_ptr().add(hdr_len),
                    len,
                );
            }
            len
        }
    };
    let total_len = hdr_len + sa_len;
    let mut hdr: libc::rt_msghdr = unsafe { zeroed() };
    hdr.rtm_msglen = total_len as u16;
    hdr.rtm_version = libc::RTM_VERSION as u8;
    hdr.rtm_type = RTM_GET;
    hdr.rtm_addrs = RTA_DST;
    hdr.rtm_pid = pid;
    hdr.rtm_seq = seq;
    unsafe {
        std::ptr::copy_nonoverlapping((&raw const hdr).cast::<u8>(), req.as_mut_ptr(), hdr_len);
    }

    let written = unsafe { libc::write(fd.as_raw_fd(), req.as_ptr().cast(), total_len) };
    if written as usize != total_len {
        return None;
    }

    let mut resp = [0u8; 2048];
    for _ in 0..64 {
        let n = unsafe { libc::read(fd.as_raw_fd(), resp.as_mut_ptr().cast(), resp.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return None;
        }
        if n < hdr_len as isize {
            return None;
        }
        let reply: libc::rt_msghdr =
            unsafe { std::ptr::read_unaligned(resp.as_ptr().cast::<libc::rt_msghdr>()) };
        if reply.rtm_pid != pid || reply.rtm_seq != seq || reply.rtm_type != RTM_GET {
            continue;
        }
        if reply.rtm_errno != 0 || reply.rtm_index == 0 {
            return None;
        }
        let mut ifname = [0 as libc::c_char; libc::IFNAMSIZ];
        let ptr = unsafe { libc::if_indextoname(u32::from(reply.rtm_index), ifname.as_mut_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let cstr = unsafe { CStr::from_ptr(ptr) };
        return cstr.to_str().ok().map(str::to_owned);
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn lookup_linux_ipv4_route_iface(table: &str, ip: Ipv4Addr) -> Option<String> {
    let target = u32::from_ne_bytes(ip.octets());
    let mut best: Option<(u32, u32, String)> = None;
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let Ok(dest) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        if (flags & 0x1) == 0 {
            continue;
        }
        let Ok(metric) = cols[6].parse::<u32>() else {
            continue;
        };
        let Ok(mask) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        if (target & mask) != (dest & mask) {
            continue;
        }
        let prefix_len = mask.count_ones();
        let better = match &best {
            None => true,
            Some((best_len, best_metric, _)) => {
                prefix_len > *best_len || (prefix_len == *best_len && metric < *best_metric)
            }
        };
        if better {
            best = Some((prefix_len, metric, iface.to_owned()));
        }
    }
    best.map(|(_, _, iface)| iface)
}

#[cfg(any(target_os = "linux", test))]
fn lookup_linux_ipv6_route_iface(table: &str, ip: Ipv6Addr) -> Option<String> {
    let target = u128::from_be_bytes(ip.octets());
    let mut best: Option<(u32, u32, String)> = None;
    for line in table.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Ok(dest) = u128::from_str_radix(cols[0], 16) else {
            continue;
        };
        let Ok(prefix_len) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        if prefix_len > 128 {
            continue;
        }
        let Ok(metric) = u32::from_str_radix(cols[5], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[8], 16) else {
            continue;
        };
        if (flags & 0x1) == 0 {
            continue;
        }
        let iface = cols[9];
        let mask = if prefix_len == 0 {
            0u128
        } else {
            !0u128 << (128 - prefix_len)
        };
        if (target & mask) != (dest & mask) {
            continue;
        }
        let better = match &best {
            None => true,
            Some((best_len, best_metric, _)) => {
                prefix_len > *best_len || (prefix_len == *best_len && metric < *best_metric)
            }
        };
        if better {
            best = Some((prefix_len, metric, iface.to_owned()));
        }
    }
    best.map(|(_, _, iface)| iface)
}

/// Verifies via the OS kernel routing table that `ip` routes out through a
/// local VM / container bridge interface (never over Wi-Fi/Ethernet LAN or VPN).
pub async fn verify_local_vm_bridge_route(
    binding: &PostgresqlBinding,
    addr: SocketAddr,
    deadline: Instant,
) -> Result<(), ConnectError> {
    if !binding.allow_local_vm_bridge_plaintext {
        return Ok(());
    }
    if !is_allowed_vm_bridge_ip(addr.ip()) {
        return Err(ConnectError::RefusedNonVmBridgePlaintext {
            host: binding.host.clone(),
            addr,
        });
    }
    let ip = addr.ip();
    let is_vm_bridge = timeout_at(
        deadline,
        tokio::task::spawn_blocking(move || is_ip_routed_via_local_vm_bridge(ip)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .unwrap_or(false);

    if !is_vm_bridge {
        return Err(ConnectError::RefusedNonVmBridgePlaintext {
            host: binding.host.clone(),
            addr,
        });
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn is_ip_routed_via_local_vm_bridge(ip: IpAddr) -> bool {
    lookup_macos_route_interface_native(ip).is_some_and(|iface| is_macos_vm_bridge_iface(&iface))
}

#[cfg(target_os = "linux")]
fn is_ip_routed_via_local_vm_bridge(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let Ok(table) = std::fs::read_to_string("/proc/net/route") else {
                return false;
            };
            lookup_linux_ipv4_route_iface(&table, v4)
                .is_some_and(|iface| is_linux_vm_bridge_iface(&iface))
        }
        IpAddr::V6(v6) => {
            let Ok(table) = std::fs::read_to_string("/proc/net/ipv6_route") else {
                return false;
            };
            lookup_linux_ipv6_route_iface(&table, v6)
                .is_some_and(|iface| is_linux_vm_bridge_iface(&iface))
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn is_ip_routed_via_local_vm_bridge(_ip: IpAddr) -> bool {
    false
}

/// Dials the upstream PostgreSQL endpoint for `binding` using RFC 8305 Happy
/// Eyeballs (IPv6 first, 250 ms stagger) or a Unix-domain socket.
pub async fn dial_upstream(
    binding: &PostgresqlBinding,
    connect_timeout: Duration,
) -> Result<UpstreamTransport, ConnectError> {
    #[cfg(unix)]
    {
        dial_upstream_with_connector(binding, connect_timeout, None).await
    }
    #[cfg(not(unix))]
    {
        dial_upstream_inner(binding, connect_timeout).await
    }
}

/// Dials the upstream PostgreSQL endpoint, delegating Unix-domain socket
/// connections to `unix_connector` when provided (used by sandboxed Relays that
/// obtain connected descriptors from the Agent).
#[cfg(unix)]
pub async fn dial_upstream_with_connector(
    binding: &PostgresqlBinding,
    connect_timeout: Duration,
    unix_connector: Option<&UnixUpstreamConnector>,
) -> Result<UpstreamTransport, ConnectError> {
    if let Some(socket_path) = &binding.unix_socket_path {
        return dial_unix_with_connector(socket_path, connect_timeout, unix_connector).await;
    }
    dial_upstream_inner(binding, connect_timeout).await
}

async fn dial_upstream_inner(
    binding: &PostgresqlBinding,
    connect_timeout: Duration,
) -> Result<UpstreamTransport, ConnectError> {
    if let Some(socket_path) = &binding.unix_socket_path {
        return dial_unix(socket_path, connect_timeout).await;
    }

    let deadline = Instant::now() + connect_timeout;

    // If `host` is literally `localhost`, resolve to literal loopback addresses only
    // so `/etc/hosts` tampering can never steer a loopback binding off-host.
    let addrs: Vec<SocketAddr> = if binding.host.eq_ignore_ascii_case("localhost") {
        vec![
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), binding.port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), binding.port),
        ]
    } else {
        let resolved = timeout_at(deadline, lookup_host((binding.host.as_str(), binding.port)))
            .await
            .map_err(|_| ConnectError::DialFailed {
                host: binding.host.clone(),
                port: binding.port,
                detail: "DNS resolution timed out".to_owned(),
            })?
            .map_err(|source| ConnectError::Dns {
                host: binding.host.clone(),
                port: binding.port,
                source,
            })?;
        resolved.collect()
    };

    if addrs.is_empty() {
        return Err(ConnectError::DialFailed {
            host: binding.host.clone(),
            port: binding.port,
            detail: "host resolved to zero addresses".to_owned(),
        });
    }

    let ipv6: Vec<SocketAddr> = addrs.iter().copied().filter(SocketAddr::is_ipv6).collect();
    let ipv4: Vec<SocketAddr> = addrs.iter().copied().filter(SocketAddr::is_ipv4).collect();
    let aaaa_only = !ipv6.is_empty() && ipv4.is_empty();

    let mut ordered = interleave_happy_eyeballs(&ipv6, &ipv4);
    ordered.truncate(MAX_HAPPY_EYEBALLS_ADDRS);

    for &addr in &ordered {
        validate_resolved_addr(binding, addr)?;
        verify_local_vm_bridge_route(binding, addr, deadline).await?;
    }

    let dial_res = happy_eyeballs_connect(&ordered, deadline).await;
    match dial_res {
        Ok((stream, peer_addr)) => {
            configure_tcp_keepalive(&stream);
            Ok(UpstreamTransport::Tcp { stream, peer_addr })
        }
        Err(err) => {
            if aaaa_only && is_ipv6_unreachable_error(&err) {
                return Err(ConnectError::Ipv6OnlyUnreachable {
                    host: binding.host.clone(),
                });
            }
            Err(ConnectError::DialFailed {
                host: binding.host.clone(),
                port: binding.port,
                detail: err.to_string(),
            })
        }
    }
}

/// Dials a remembered `CancelTarget` directly for cancel forwarding, re-verifying
/// resolved-address and VM-bridge route invariants before connecting.
pub async fn dial_cancel_target(
    binding: &PostgresqlBinding,
    target: &CancelTarget,
    connect_timeout: Duration,
) -> Result<UpstreamTransport, ConnectError> {
    #[cfg(unix)]
    {
        dial_cancel_target_with_connector(binding, target, connect_timeout, None).await
    }
    #[cfg(not(unix))]
    {
        dial_cancel_target_inner(binding, target, connect_timeout).await
    }
}

#[cfg(unix)]
pub async fn dial_cancel_target_with_connector(
    binding: &PostgresqlBinding,
    target: &CancelTarget,
    connect_timeout: Duration,
    unix_connector: Option<&UnixUpstreamConnector>,
) -> Result<UpstreamTransport, ConnectError> {
    if let CancelTarget::Unix(path) = target {
        return dial_unix_with_connector(path, connect_timeout, unix_connector).await;
    }
    dial_cancel_target_inner(binding, target, connect_timeout).await
}

async fn dial_cancel_target_inner(
    binding: &PostgresqlBinding,
    target: &CancelTarget,
    connect_timeout: Duration,
) -> Result<UpstreamTransport, ConnectError> {
    let deadline = Instant::now() + connect_timeout;
    match target {
        CancelTarget::Tcp(addr) => {
            validate_resolved_addr(binding, *addr)?;
            verify_local_vm_bridge_route(binding, *addr, deadline).await?;
            let stream = timeout_at(deadline, TcpStream::connect(*addr))
                .await
                .map_err(|_| ConnectError::DialFailed {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    detail: "cancel connection timed out".to_owned(),
                })?
                .map_err(|e| ConnectError::DialFailed {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    detail: e.to_string(),
                })?;
            let _ = stream.set_nodelay(true);
            Ok(UpstreamTransport::Tcp {
                stream,
                peer_addr: *addr,
            })
        }
        #[cfg(unix)]
        CancelTarget::Unix(path) => dial_unix(path, connect_timeout).await,
    }
}

#[cfg(unix)]
async fn dial_unix_with_connector(
    path: &str,
    connect_timeout: Duration,
    unix_connector: Option<&UnixUpstreamConnector>,
) -> Result<UpstreamTransport, ConnectError> {
    if let Some(connector) = unix_connector {
        let connector = Arc::clone(connector);
        let owned_path = path.to_owned();
        let std_stream = timeout(
            connect_timeout,
            tokio::task::spawn_blocking(move || connector(&owned_path)),
        )
        .await
        .map_err(|_| ConnectError::DialFailed {
            host: path.to_owned(),
            port: 0,
            detail: "unix socket delegate connect timed out".to_owned(),
        })?
        .map_err(|e| ConnectError::DialFailed {
            host: path.to_owned(),
            port: 0,
            detail: e.to_string(),
        })?
        .map_err(|e| ConnectError::DialFailed {
            host: path.to_owned(),
            port: 0,
            detail: e.to_string(),
        })?;
        std_stream
            .set_nonblocking(true)
            .map_err(|e| ConnectError::DialFailed {
                host: path.to_owned(),
                port: 0,
                detail: e.to_string(),
            })?;
        let stream =
            tokio::net::UnixStream::from_std(std_stream).map_err(|e| ConnectError::DialFailed {
                host: path.to_owned(),
                port: 0,
                detail: e.to_string(),
            })?;
        return Ok(UpstreamTransport::Unix {
            stream,
            path: path.to_owned(),
        });
    }
    dial_unix(path, connect_timeout).await
}

#[cfg(unix)]
async fn dial_unix(
    path: &str,
    connect_timeout: Duration,
) -> Result<UpstreamTransport, ConnectError> {
    let stream = timeout(connect_timeout, tokio::net::UnixStream::connect(path))
        .await
        .map_err(|_| ConnectError::DialFailed {
            host: path.to_owned(),
            port: 0,
            detail: "unix socket connect timed out".to_owned(),
        })?
        .map_err(|e| ConnectError::DialFailed {
            host: path.to_owned(),
            port: 0,
            detail: e.to_string(),
        })?;
    Ok(UpstreamTransport::Unix {
        stream,
        path: path.to_owned(),
    })
}

#[cfg(not(unix))]
async fn dial_unix(
    _path: &str,
    _connect_timeout: Duration,
) -> Result<UpstreamTransport, ConnectError> {
    Err(ConnectError::UnixSocketUnsupported)
}

/// Interleaves IPv6 and IPv4 addresses per RFC 8305 (IPv6 first).
pub fn interleave_happy_eyeballs(ipv6: &[SocketAddr], ipv4: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(ipv6.len() + ipv4.len());
    let max_len = ipv6.len().max(ipv4.len());
    for idx in 0..max_len {
        if let Some(&v6) = ipv6.get(idx) {
            out.push(v6);
        }
        if let Some(&v4) = ipv4.get(idx) {
            out.push(v4);
        }
    }
    out
}

async fn happy_eyeballs_connect(
    addrs: &[SocketAddr],
    deadline: Instant,
) -> Result<(TcpStream, SocketAddr), std::io::Error> {
    timeout_at(deadline, async move {
        let mut join_set = tokio::task::JoinSet::new();
        let mut last_err: Option<std::io::Error> = None;

        for (idx, &addr) in addrs.iter().enumerate() {
            join_set.spawn(async move {
                let res = TcpStream::connect(addr).await;
                (addr, res)
            });

            // Wait up to HAPPY_EYEBALLS_STAGGER before spawning the next address.
            let is_last = idx + 1 == addrs.len();
            if !is_last {
                match timeout(HAPPY_EYEBALLS_STAGGER, join_set.join_next()).await {
                    Ok(Some(Ok((peer, Ok(stream))))) => {
                        join_set.abort_all();
                        return Ok((stream, peer));
                    }
                    Ok(Some(Ok((_peer, Err(e))))) => {
                        last_err = Some(e);
                    }
                    Ok(Some(Err(_))) | Ok(None) | Err(_) => {}
                }
            }
        }

        while let Some(res) = join_set.join_next().await {
            match res {
                Ok((peer, Ok(stream))) => {
                    join_set.abort_all();
                    return Ok((stream, peer));
                }
                Ok((_peer, Err(e))) => {
                    last_err = Some(e);
                }
                Err(_) => {}
            }
        }

        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "all connect attempts failed",
            )
        }))
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))?
}

fn configure_tcp_keepalive(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL);
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

/// Maps `EHOSTUNREACH`, `ENETUNREACH`, `EADDRNOTAVAIL`, and connect timeouts
/// on an AAAA-only host to the IPv6-only diagnostic per Appendix D.
pub fn is_ipv6_unreachable_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error()
        && matches!(
            code,
            libc::EHOSTUNREACH | libc::ENETUNREACH | libc::EADDRNOTAVAIL
        )
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_env_companion::brokered::{
        PgConnectionMode, PgCredentialMode, PgProvider, PgUpstreamAuth, PgUpstreamTrust,
        PgUrlSyntax,
    };
    use std::collections::BTreeMap;

    fn sample_binding(host: &str, port: u16) -> PostgresqlBinding {
        PostgresqlBinding {
            host: host.to_owned(),
            port,
            database: "postgres".to_owned(),
            user: "postgres".to_owned(),
            provider: PgProvider::Generic,
            mode: PgConnectionMode::Direct,
            url_syntax: PgUrlSyntax::Uri,
            kept_params: BTreeMap::new(),
            trust: PgUpstreamTrust::BundledRoots {},
            upstream_auth: PgUpstreamAuth::Scram,
            require_channel_binding: false,
            require_auth: None,
            plaintext_loopback: false,
            allow_local_vm_bridge_plaintext: false,
            unix_socket_path: None,
            server_version_major: None,
            readability: None,
            credential_mode: PgCredentialMode::Static,
            routing_options: None,
            discrete_keys: None,
        }
    }

    #[test]
    fn happy_eyeballs_interleaves_ipv6_before_ipv4() {
        let v6 = vec![
            "[2001:db8::1]:5432".parse().unwrap(),
            "[2001:db8::2]:5432".parse().unwrap(),
        ];
        let v4 = vec!["198.51.100.1:5432".parse().unwrap()];
        let ordered = interleave_happy_eyeballs(&v6, &v4);
        assert_eq!(ordered, vec![v6[0], v4[0], v6[1]]);
    }

    #[test]
    fn resolved_addr_guard_rejects_broker_port_block_and_non_loopback_plaintext() {
        let mut binding = sample_binding("127.0.0.1", 23_560);
        binding.plaintext_loopback = true;
        assert!(matches!(
            validate_resolved_addr(&binding, "127.0.0.1:23560".parse().unwrap()),
            Err(ConnectError::RefusedBrokerPortBlock { .. })
        ));
        assert!(matches!(
            validate_resolved_addr(&binding, "198.51.100.5:5432".parse().unwrap()),
            Err(ConnectError::RefusedNonLoopbackPlaintext { .. })
        ));
        assert!(validate_resolved_addr(&binding, "127.0.0.1:5432".parse().unwrap()).is_ok());

        let mut vm = sample_binding("192.168.147.2", 5432);
        vm.allow_local_vm_bridge_plaintext = true;
        assert!(validate_resolved_addr(&vm, "192.168.147.2:5432".parse().unwrap()).is_ok());
        assert!(matches!(
            validate_resolved_addr(&vm, "169.254.169.254:5432".parse().unwrap()),
            Err(ConnectError::RefusedNonVmBridgePlaintext { .. })
        ));
    }

    #[test]
    fn ipv6_unreachable_error_classifier_catches_standard_error_kinds() {
        for kind in [
            std::io::ErrorKind::TimedOut,
            std::io::ErrorKind::AddrNotAvailable,
            std::io::ErrorKind::HostUnreachable,
            std::io::ErrorKind::NetworkUnreachable,
        ] {
            assert!(is_ipv6_unreachable_error(&std::io::Error::new(kind, "x")));
        }
        assert!(!is_ipv6_unreachable_error(&std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "refused"
        )));
    }

    #[test]
    fn vm_bridge_interface_classifiers_distinguish_vm_bridges_from_lan_and_vpn() {
        assert!(is_macos_vm_bridge_iface("bridge100"));
        assert!(is_macos_vm_bridge_iface("bridge101"));
        assert!(is_macos_vm_bridge_iface("vmenet0"));
        assert!(is_macos_vm_bridge_iface("vmnet8"));
        assert!(is_macos_vm_bridge_iface("orb0"));
        assert!(!is_macos_vm_bridge_iface("bridge0"));
        assert!(!is_macos_vm_bridge_iface("bridge99"));
        assert!(!is_macos_vm_bridge_iface("en0"));
        assert!(!is_macos_vm_bridge_iface("utun4"));
        assert!(!is_macos_vm_bridge_iface("lo0"));

        assert!(is_linux_vm_bridge_iface("docker0"));
        assert!(is_linux_vm_bridge_iface("br-1234567890ab"));
        assert!(!is_linux_vm_bridge_iface("br-lan"));
        assert!(is_linux_vm_bridge_iface("virbr0"));
        assert!(is_linux_vm_bridge_iface("podman0"));
        assert!(is_linux_vm_bridge_iface("cni0"));
        assert!(!is_linux_vm_bridge_iface("eth0"));
        assert!(!is_linux_vm_bridge_iface("wlan0"));
        assert!(!is_linux_vm_bridge_iface("wg0"));
        assert!(!is_linux_vm_bridge_iface("tun0"));
    }

    #[test]
    fn macos_and_linux_route_table_parsers_select_longest_prefix_interface() {
        #[cfg(target_os = "macos")]
        {
            assert_eq!(
                lookup_macos_route_interface_native(IpAddr::V4(Ipv4Addr::LOCALHOST)).as_deref(),
                Some("lo0")
            );
            assert_eq!(
                lookup_macos_route_interface_native(IpAddr::V6(Ipv6Addr::LOCALHOST)).as_deref(),
                Some("lo0")
            );
        }

        let dest_default = format!("{:08X}", u32::from_ne_bytes([0, 0, 0, 0]));
        let mask_default = format!("{:08X}", u32::from_ne_bytes([0, 0, 0, 0]));
        let dest_docker = format!("{:08X}", u32::from_ne_bytes([172, 17, 0, 0]));
        let mask_docker = format!("{:08X}", u32::from_ne_bytes([255, 255, 0, 0]));
        let linux_v4 = format!(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             eth0\t{dest_default}\t0100A8C0\t0003\t0\t0\t100\t{mask_default}\t0\t0\t0\n\
             docker0\t{dest_docker}\t00000000\t0001\t0\t0\t0\t{mask_docker}\t0\t0\t0\n"
        );
        assert_eq!(
            lookup_linux_ipv4_route_iface(&linux_v4, Ipv4Addr::new(172, 17, 0, 2)).as_deref(),
            Some("docker0")
        );
        assert_eq!(
            lookup_linux_ipv4_route_iface(&linux_v4, Ipv4Addr::new(10, 0, 0, 5)).as_deref(),
            Some("eth0")
        );

        let linux_v6 = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000064 00000000 00000000 00000003 eth0\n\
fd000000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000001 00000000 00000000 00000001 docker0\n";
        assert_eq!(
            lookup_linux_ipv6_route_iface(linux_v6, "fd00::2".parse().unwrap()).as_deref(),
            Some("docker0")
        );
        assert_eq!(
            lookup_linux_ipv6_route_iface(linux_v6, "fd11::2".parse().unwrap()).as_deref(),
            Some("eth0")
        );
    }

    #[tokio::test]
    async fn local_vm_bridge_route_check_rejects_non_vm_private_or_loopback_ip() {
        let mut vm = sample_binding("127.0.0.1", 5432);
        vm.allow_local_vm_bridge_plaintext = true;
        let deadline = Instant::now() + Duration::from_secs(2);
        assert!(matches!(
            verify_local_vm_bridge_route(&vm, "127.0.0.1:5432".parse().unwrap(), deadline).await,
            Err(ConnectError::RefusedNonVmBridgePlaintext { .. })
        ));
    }
}
