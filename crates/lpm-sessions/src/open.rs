//! Finding the session a person named and the local URL it is safe to open.

use crate::model::{SessionState, SessionView, Snapshot};
use lpm_runner::dev_session::DevSessionId;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

/// The fewest ID characters accepted on the command line.
pub const MIN_ID_PREFIX: usize = 4;

/// Why a session could not be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    /// The text is not an ID or ID prefix.
    InvalidId(String),
    /// No running session has that ID.
    NoMatch(String),
    /// Several sessions start with that prefix.
    Ambiguous {
        prefix: String,
        matches: Vec<String>,
    },
    /// Only one readable session starts with the prefix, but some records
    /// couldn't be read, so another may start with it too.
    Unproven(String),
    /// Several records carry the whole ID, so one is a copy and neither is
    /// known to be the session.
    Duplicated(String),
    /// The session was republished since it was shown.
    Changed,
    /// The session's server is not listening now.
    NotListening,
    /// The scan couldn't check the session's processes or listener.
    Unverified,
    /// The launch published no browser URL, or its listener is gone.
    NoPreview,
    /// The preview host does not resolve to this computer only.
    NotLocal(String),
    /// Another process may answer at every address that would reach the
    /// session.
    Contested { port: u16 },
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidId(id) => write!(
                formatter,
                "`{id}` is not a session ID; give at least {MIN_ID_PREFIX} of its hexadecimal characters"
            ),
            Self::NoMatch(id) => write!(formatter, "no running session has the ID `{id}`"),
            Self::Ambiguous { prefix, matches } => {
                const LISTED: usize = 5;
                let mut listed = matches
                    .iter()
                    .take(LISTED)
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                if matches.len() > LISTED {
                    listed.push_str(&format!(" and {} more", matches.len() - LISTED));
                }
                write!(
                    formatter,
                    "`{prefix}` matches {} sessions ({listed}); give more of the ID",
                    matches.len()
                )
            }
            Self::Unproven(prefix) => write!(
                formatter,
                "some session records could not be read, so `{prefix}` may match another session; give the full session ID, which `lpm sessions list --json` shows"
            ),
            Self::Duplicated(id) => write!(
                formatter,
                "more than one session record carries the ID `{id}`, so none of them is opened"
            ),
            Self::Changed => formatter
                .write_str("the session changed since it was listed; refresh and try again"),
            Self::NotListening => formatter.write_str("the session's server is not listening"),
            Self::Unverified => formatter.write_str(
                "the session's server could not be checked; run `lpm sessions list` and try again",
            ),
            Self::NoPreview => formatter.write_str("the session has no verified browser URL"),
            Self::NotLocal(host) => write!(
                formatter,
                "the preview host `{host}` does not resolve only to this computer"
            ),
            Self::Contested { port } => write!(
                formatter,
                "another process may also answer on port {port}, so the preview was not opened"
            ),
        }
    }
}

impl std::error::Error for OpenError {}

/// Checks the session whose ID is `selector`, or starts with it, again and
/// returns it with the local URL it is safe to open. Only sessions with a
/// matching ID are scanned.
pub fn resolve(
    root: &lpm_common::LpmRoot,
    selector: &str,
) -> Result<(SessionView, String), lpm_common::LpmError> {
    let prefix = id_prefix(selector).map_err(sessions_error)?;
    let snapshot = crate::model::snapshot_of(root, &prefix)?;
    let session = find(&snapshot, &prefix).map_err(sessions_error)?;
    let url = verified_local_url(session).map_err(sessions_error)?;
    Ok((session.clone(), url))
}

/// Checks the session with exactly `id` again, still at `generation`, and
/// returns the local URL it is safe to open.
pub fn resolve_exact(
    root: &lpm_common::LpmRoot,
    id: &DevSessionId,
    generation: u64,
) -> Result<String, String> {
    let snapshot =
        crate::model::snapshot_of(root, id.as_str()).map_err(|error| error.to_string())?;
    find_exact(&snapshot, id, generation)
        .and_then(verified_local_url)
        .map_err(|error| error.to_string())
}

/// Resolves an owner-verified, uncontested loopback IP (`127.0.0.1` or `::1`)
/// for forwarding to a session's target `port`.
///
/// If `preferred` is `Some`, only that loopback family is accepted (matching
/// `any_loopback_family == false`). Otherwise both `127.0.0.1` and `::1` are
/// checked against the live listener table so a foreign process on the sibling
/// loopback family can never hijack the forward.
pub fn verified_loopback_ip(
    owners: &[u32],
    port: u16,
    preferred: Option<IpAddr>,
) -> Result<IpAddr, OpenError> {
    if port == 0 || owners.is_empty() {
        return Err(OpenError::NotListening);
    }
    let Some(listeners) =
        lpm_runner::ports::list_listening_ports_on_port(port, owners, LISTENER_TABLE_TIMEOUT)
    else {
        return Err(OpenError::Unverified);
    };
    verified_loopback_ip_checked(
        &listeners,
        owners,
        port,
        preferred,
        lpm_runner::ports::PORT_TABLE_LISTS_EVERY_USER,
        |addr| {
            PROBES_BEFORE_THE_TABLE
                .then(|| lpm_runner::ports::probe_connection(addr, CONNECT_PROBE_TIMEOUT))
        },
    )
}

fn verified_loopback_ip_checked(
    listeners: &[lpm_runner::ports::ListeningPort],
    owners: &[u32],
    port: u16,
    preferred: Option<IpAddr>,
    table_lists_everyone: bool,
    probe: impl Fn(SocketAddr) -> Option<lpm_runner::ports::ConnectProbe>,
) -> Result<IpAddr, OpenError> {
    let owned_listeners: Vec<IpAddr> = listeners
        .iter()
        .filter(|listener| listener.pid.is_some_and(|pid| owners.contains(&pid)))
        .filter_map(listening_address)
        .collect();
    if owned_listeners.is_empty() {
        return Err(OpenError::NotListening);
    }

    let candidates: Vec<IpAddr> = match preferred.map(canonical) {
        Some(ip) if ip.is_loopback() => vec![ip],
        Some(_) => return Err(OpenError::NotListening),
        None => vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ],
    };

    let mut contested = false;
    for candidate in candidates {
        let reach = probe(SocketAddr::new(candidate, port));
        let verdict = if owned_listeners
            .iter()
            .any(|owned| canonical(*owned) == candidate)
            && reach != Some(lpm_runner::ports::ConnectProbe::Refused)
        {
            table_verdict(listeners, owners, &owned_listeners, candidate)
        } else {
            reach_verdict(
                reach,
                || Some(listeners),
                table_lists_everyone,
                owners,
                &owned_listeners,
                candidate,
            )
        };
        match verdict {
            Probe::Session => return Ok(candidate),
            Probe::Stranger => contested = true,
            Probe::Nobody => {}
        }
    }

    if contested {
        Err(OpenError::Contested { port })
    } else {
        Err(OpenError::NotListening)
    }
}

fn sessions_error(error: OpenError) -> lpm_common::LpmError {
    lpm_common::LpmError::Sessions(error.to_string())
}

fn id_prefix(selector: &str) -> Result<String, OpenError> {
    let prefix = selector.trim().to_ascii_lowercase();
    if prefix.len() < MIN_ID_PREFIX
        || prefix.len() > 32
        || !prefix.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(OpenError::InvalidId(lpm_common::sanitize_server_text(
            selector, 40,
        )));
    }
    Ok(prefix)
}

/// The session whose ID is `selector` or starts with it.
pub fn find<'s>(snapshot: &'s Snapshot, selector: &str) -> Result<&'s SessionView, OpenError> {
    let prefix = id_prefix(selector)?;
    let mut matches = snapshot.sessions.iter().filter(|session| {
        session
            .id
            .as_ref()
            .is_some_and(|id| id.as_str().starts_with(&prefix))
    });
    let Some(first) = matches.next() else {
        return Err(OpenError::NoMatch(prefix));
    };
    let rest: Vec<&SessionView> = matches.collect();
    if rest.is_empty() {
        let every_record_read = !snapshot.discovery.truncated
            && snapshot.discovery.skipped_records == 0
            && snapshot.discovery.unreadable_entries == 0;
        let whole_id = DevSessionId::try_from(prefix.clone()).is_ok();
        if !whole_id && !every_record_read {
            return Err(OpenError::Unproven(prefix));
        }
        return Ok(first);
    }
    if rest.iter().all(|session| session.id == first.id)
        && let Some(id) = &first.id
    {
        return Err(OpenError::Duplicated(id.as_str()[..8].to_owned()));
    }
    let matches = std::iter::once(first)
        .chain(rest)
        .filter_map(|session| session.id.as_ref().map(|id| id.as_str()[..12].to_owned()))
        .collect();
    Err(OpenError::Ambiguous { prefix, matches })
}

/// The session with exactly `id`, still at `generation`.
pub fn find_exact<'s>(
    snapshot: &'s Snapshot,
    id: &DevSessionId,
    generation: u64,
) -> Result<&'s SessionView, OpenError> {
    let mut matches = snapshot
        .sessions
        .iter()
        .filter(|session| session.id.as_ref() == Some(id));
    let session = matches
        .next()
        .ok_or_else(|| OpenError::NoMatch(id.as_str()[..8].to_owned()))?;
    // Two records with one ID can only be a copied record: neither is
    // known to be the session that was shown.
    if matches.next().is_some() {
        return Err(OpenError::Duplicated(id.as_str()[..8].to_owned()));
    }
    if session.generation != Some(generation) {
        return Err(OpenError::Changed);
    }
    Ok(session)
}

/// The session's browser URL, after checking that its server is ready, one
/// of its own processes holds the URL's port and the host is this computer.
pub fn verified_local_url(session: &SessionView) -> Result<String, OpenError> {
    let (owners, preview_listeners) = session
        .preview
        .as_ref()
        .map_or((&[][..], &[][..]), |preview| {
            (preview.owners.as_slice(), preview.listeners.as_slice())
        });
    let table = std::cell::OnceCell::new();
    let (url, verified_ip) = verified_local_url_and_ip(
        session,
        |address| {
            reach_verdict(
                PROBES_BEFORE_THE_TABLE
                    .then(|| lpm_runner::ports::probe_connection(address, CONNECT_PROBE_TIMEOUT)),
                || {
                    table
                        .get_or_init(|| {
                            lpm_runner::ports::list_listening_ports_on_port(
                                address.port(),
                                owners,
                                LISTENER_TABLE_TIMEOUT,
                            )
                        })
                        .as_deref()
                },
                lpm_runner::ports::PORT_TABLE_LISTS_EVERY_USER,
                owners,
                preview_listeners,
                address.ip(),
            )
        },
        |address| {
            let listeners = table.get()?.as_ref()?;
            Some(table_verdict(listeners, owners, preview_listeners, address))
        },
    )?;
    if (session.is_passive_script || session.script.is_some())
        && url.starts_with("http://")
        && let Some(preview) = session.preview.as_ref()
        && probe_listener_speaks_tls(
            SocketAddr::new(verified_ip, preview.port),
            CONNECT_PROBE_TIMEOUT,
        )
    {
        let host_for_url = if url == preview.url {
            preview.host.clone()
        } else {
            verified_ip.to_string()
        };
        if let Some(https_url) = crate::model::preview_url(
            lpm_common::LocalScheme::Https,
            &host_for_url,
            preview.port,
            &preview.base_path,
        ) {
            return Ok(https_url);
        }
    }
    Ok(url)
}

fn probe_listener_speaks_tls(address: SocketAddr, timeout: std::time::Duration) -> bool {
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpStream;

    // Minimal TLS 1.2 ClientHello; triggers a TLS ServerHello (0x16) or Alert
    // (0x15) on TLS listeners and HTTP 400 on plain HTTP servers without
    // executing application routes.
    const CLIENT_HELLO: &[u8] = &[
        0x16, 0x03, 0x01, 0x00, 0x35, // TLS record: Handshake, TLS 1.0, len 53
        0x01, 0x00, 0x00, 0x31, // Handshake: ClientHello, len 49
        0x03, 0x03, // Client version: TLS 1.2
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f, 0x00, // Session ID len: 0
        0x00, 0x08, // Cipher suites len: 8 (4 suites)
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x01, 0x00, // Compression methods: null
        0x00, 0x00, // Extensions len: 0
    ];

    let deadline = std::time::Instant::now() + timeout;
    let Ok(mut stream) = TcpStream::connect_timeout(&address, timeout) else {
        return false;
    };
    let _ = stream.set_write_timeout(Some(timeout));
    if stream.write_all(CLIENT_HELLO).is_err() {
        return false;
    }
    let mut header = [0u8; 3];
    let mut filled = 0usize;
    while filled < header.len() {
        let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now()) else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut header[filled..]) {
            Ok(0) => return false,
            Ok(n) => filled += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    matches!(header[0], 0x16 | 0x15) && header[1] == 0x03 && header[2] <= 0x04
}

/// Whether `open` connects to an address before reading the listener table.
/// Windows retries a refused loopback connection for seconds, so a probe
/// there would wait out its limit at every address nothing listens on,
/// while its table lists every user's listeners and can decide alone.
const PROBES_BEFORE_THE_TABLE: bool = !cfg!(windows);

/// Who answers at `address`, from what connecting there said, `None` when
/// nothing was asked, and, unless the connection was refused, the listener
/// `table`, which on some systems lists only this user's listeners.
fn reach_verdict<'t>(
    reach: Option<lpm_runner::ports::ConnectProbe>,
    table: impl FnOnce() -> Option<&'t [lpm_runner::ports::ListeningPort]>,
    table_lists_everyone: bool,
    owners: &[u32],
    preview_listeners: &[IpAddr],
    address: IpAddr,
) -> Probe {
    use lpm_runner::ports::ConnectProbe;

    if reach == Some(ConnectProbe::Refused) {
        return Probe::Nobody;
    }
    let Some(listeners) = table() else {
        return Probe::Stranger;
    };
    // Not asked, unreachable from here now or no answer, where a table that
    // lists every user's listeners shows none there: nothing a browser could
    // reach either. A table of this user's listeners alone can't say so.
    let silent = table_lists_everyone && reach != Some(ConnectProbe::Accepted);
    if silent && !listeners.iter().any(|listener| may_take(listener, address)) {
        return Probe::Nobody;
    }
    attribute(listeners, owners, preview_listeners, address)
}

/// Who answers at an address the session's listeners don't name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    Nobody,
    /// The session itself, through a socket that also takes this address,
    /// such as an IPv6 wildcard that accepts IPv4 too.
    Session,
    /// Another process, or one the listener table couldn't attribute.
    Stranger,
}

const LISTENER_TABLE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1_500);

/// Who answered at `address`: the session only when one of the preview's
/// own verified sockets takes the address and no other socket may, not
/// even another of the session's processes' sockets, which could serve
/// something else; anything the table can't account for is a stranger.
fn attribute(
    listeners: &[lpm_runner::ports::ListeningPort],
    owners: &[u32],
    preview_listeners: &[IpAddr],
    address: IpAddr,
) -> Probe {
    let address = canonical(address);
    let is_preview_socket = |listener: &lpm_runner::ports::ListeningPort| {
        listener.pid.is_some_and(|pid| owners.contains(&pid))
            && listening_address(listener).is_some_and(|listening| {
                preview_listeners
                    .iter()
                    .any(|preview| canonical(*preview) == listening)
            })
    };
    if listeners
        .iter()
        .any(|listener| !is_preview_socket(listener) && may_take(listener, address))
    {
        return Probe::Stranger;
    }
    if listeners
        .iter()
        .any(|listener| is_preview_socket(listener) && surely_takes(listener, address))
    {
        return Probe::Session;
    }
    Probe::Stranger
}

/// Who the listener table says takes connections to `address`. While a
/// preview socket is bound to it, the sockets bound to it alone decide,
/// since a wildcard never takes what a socket bound to the address itself
/// takes; once that socket is gone, whatever may take the address does.
fn table_verdict(
    listeners: &[lpm_runner::ports::ListeningPort],
    owners: &[u32],
    preview_listeners: &[IpAddr],
    address: IpAddr,
) -> Probe {
    let address = canonical(address);
    if preview_listeners
        .iter()
        .any(|preview| canonical(*preview) == address)
    {
        let mut bound = false;
        for listener in listeners
            .iter()
            .filter(|listener| may_be_bound_to(listener, address))
        {
            let preview_socket = listener.pid.is_some_and(|pid| owners.contains(&pid))
                && listening_address(listener) == Some(address);
            if !preview_socket {
                return Probe::Stranger;
            }
            bound = true;
        }
        if bound {
            return Probe::Session;
        }
    }
    if listeners.iter().any(|listener| may_take(listener, address)) {
        attribute(listeners, owners, preview_listeners, address)
    } else {
        Probe::Nobody
    }
}

/// Whether `listener` may be bound to `address` itself: a known wildcard is
/// not, and an address the table doesn't describe precisely may be.
fn may_be_bound_to(listener: &lpm_runner::ports::ListeningPort, address: IpAddr) -> bool {
    match listener.address.as_deref() {
        None => listener.address_family.is_none(),
        Some(text) => text
            .parse::<IpAddr>()
            .map_or(true, |listening| canonical(listening) == address),
    }
}

/// The address a listener is bound to, a wildcard standing for every
/// address of its family.
fn listening_address(listener: &lpm_runner::ports::ListeningPort) -> Option<IpAddr> {
    use lpm_runner::ports::ListeningAddressFamily;

    match listener.address.as_deref() {
        None => match listener.address_family? {
            ListeningAddressFamily::Ipv4 => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            ListeningAddressFamily::Ipv6 => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
        },
        Some(text) => text.parse::<IpAddr>().ok().map(canonical),
    }
}

/// Whether `listener` is known to accept connections to `address`: on that
/// address, or a wildcard of its family, or an IPv6 wildcard, which accepts
/// IPv4 too where the system lets it.
fn surely_takes(listener: &lpm_runner::ports::ListeningPort, address: IpAddr) -> bool {
    use lpm_runner::ports::ListeningAddressFamily;

    match listener.address.as_deref() {
        None => match listener.address_family {
            Some(ListeningAddressFamily::Ipv6) => true,
            Some(ListeningAddressFamily::Ipv4) => address.is_ipv4(),
            None => false,
        },
        Some(text) => text.parse::<IpAddr>().is_ok_and(|listening| {
            let listening = canonical(listening);
            if listening.is_unspecified() {
                listening.is_ipv6() || address.is_ipv4()
            } else {
                listening == address
            }
        }),
    }
}

/// Whether `listener` could accept connections to `address`: anything the
/// table doesn't describe precisely could.
fn may_take(listener: &lpm_runner::ports::ListeningPort, address: IpAddr) -> bool {
    use lpm_runner::ports::ListeningAddressFamily;

    match listener.address.as_deref() {
        None => listener.address_family != Some(ListeningAddressFamily::Ipv4) || address.is_ipv4(),
        Some(text) => text.parse::<IpAddr>().map_or(true, |listening| {
            let listening = canonical(listening);
            if listening.is_unspecified() {
                listening.is_ipv6() || address.is_ipv4()
            } else {
                listening == address
            }
        }),
    }
}

const CONNECT_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(200);

/// An IPv4-mapped IPv6 address as the IPv4 address it reaches.
pub(crate) fn canonical(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        IpAddr::V4(_) => address,
    }
}

#[cfg(test)]
fn verified_local_url_with(
    session: &SessionView,
    probe: impl Fn(SocketAddr) -> Probe,
) -> Result<String, OpenError> {
    verified_local_url_and_ip(session, probe, |_| None).map(|(url, _)| url)
}

#[cfg(test)]
fn verified_local_url_checked(
    session: &SessionView,
    probe: impl Fn(SocketAddr) -> Probe,
    recheck: impl Fn(IpAddr) -> Option<Probe>,
) -> Result<String, OpenError> {
    verified_local_url_and_ip(session, probe, recheck).map(|(url, _)| url)
}

/// `probe` tells who answers at an address the preview's listeners don't
/// name exactly. `recheck` tells it again, once a listener table read
/// during this check can say, and `None` before: for an address they do
/// name, and for one that refused before the table was read.
fn verified_local_url_and_ip(
    session: &SessionView,
    probe: impl Fn(SocketAddr) -> Probe,
    recheck: impl Fn(IpAddr) -> Option<Probe>,
) -> Result<(String, IpAddr), OpenError> {
    match session.state {
        SessionState::Ready => {}
        SessionState::NotListening => return Err(OpenError::NotListening),
        SessionState::Unverified => return Err(OpenError::Unverified),
    }
    let preview = session
        .preview
        .as_ref()
        .filter(|preview| preview.listening)
        .ok_or(OpenError::NoPreview)?;
    let Some(resolved) = addresses_of_this_computer(&preview.host) else {
        return Err(OpenError::NotLocal(preview.host.clone()));
    };
    // Only a socket bound to the address itself is sure to get its
    // connections: a more specific bind of another process wins over a
    // wildcard, so an address a wildcard covers is checked like any other.
    let bound_exactly = |address: IpAddr| {
        preview
            .listeners
            .iter()
            .any(|listener| canonical(*listener) == canonical(address))
    };
    let mut verdicts: Vec<(IpAddr, Probe)> = Vec::with_capacity(4);
    let mut verdict = |address: IpAddr| {
        let address = canonical(address);
        if let Some(&(_, known)) = verdicts.iter().find(|(seen, _)| *seen == address) {
            return known;
        }
        // An exact bind stands unless a table read meanwhile says otherwise.
        let found = if bound_exactly(address) {
            recheck(address).unwrap_or(Probe::Session)
        } else {
            probe(SocketAddr::new(address, preview.port))
        };
        verdicts.push((address, found));
        found
    };
    // Addresses checked through the table go first, so the exact binds are
    // judged against the newest table there is.
    for &address in resolved.iter().filter(|&&address| !bound_exactly(address)) {
        verdict(address);
    }
    // A browser tries every address the host resolves to. One the session
    // doesn't take could reach whatever answers there instead, and a host
    // the session takes at no address reaches nothing of it, so then the
    // URL names an address that is surely the session's.
    let mut own = None;
    let mut stranger = false;
    for &address in &resolved {
        let found = match verdict(address) {
            // Another process may have taken it since it refused.
            Probe::Nobody if recheck(address) == Some(Probe::Stranger) => Probe::Stranger,
            found => found,
        };
        match found {
            Probe::Session => {
                own.get_or_insert(address);
            }
            Probe::Stranger => stranger = true,
            Probe::Nobody => {}
        }
    }
    if let Some(own) = own
        && !stranger
    {
        return Ok((preview.url.clone(), own));
    }
    let Some(own) = own.or_else(|| {
        loopback_candidates(&preview.listeners).find(|&address| verdict(address) == Probe::Session)
    }) else {
        return Err(
            if stranger || verdicts.iter().any(|&(_, found)| found == Probe::Stranger) {
                OpenError::Contested { port: preview.port }
            } else {
                OpenError::NoPreview
            },
        );
    };
    let url = crate::model::preview_url(
        preview.scheme,
        &own.to_string(),
        preview.port,
        &preview.base_path,
    )
    .ok_or(OpenError::NoPreview)?;
    Ok((url, own))
}

/// The loopback addresses the preview's listeners could serve it on, each
/// still to be checked.
fn loopback_candidates(listeners: &[IpAddr]) -> impl Iterator<Item = IpAddr> + '_ {
    listeners.iter().filter_map(|listener| match listener {
        address if address.is_loopback() => Some(*address),
        IpAddr::V4(address) if address.is_unspecified() => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        IpAddr::V6(address) if address.is_unspecified() => Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        _ => None,
    })
}

/// The loopback addresses `host` stands for, or `None` unless it is this
/// computer: `localhost`, a `.localhost` name, a loopback address, or a
/// name the hosts file maps to loopback addresses only. No DNS lookup is
/// made, so a resolver can neither stall the check nor answer differently
/// once the browser asks.
fn addresses_of_this_computer(host: &str) -> Option<Vec<IpAddr>> {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host == "localhost" || host.ends_with(".localhost") {
        return Some(vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ]);
    }
    let mut addresses: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(address) => vec![address],
        // The system's own file, found through Windows rather than an
        // environment variable that could point anywhere.
        Err(_) => hosts_file_addresses(&lpm_runner::local_domains::system_hosts_file_path(), host)?,
    };
    if addresses.is_empty() || !addresses.iter().all(IpAddr::is_loopback) {
        return None;
    }
    addresses.dedup();
    Some(addresses)
}

const HOSTS_FILE_CAP_BYTES: u64 = 4 * 1024 * 1024;

/// Every address the hosts file at `path` gives `host`. `None` when a line
/// naming `host` has an address this parser can't read, such as a scoped
/// IPv6 address or a shorthand IPv4 one, which the system resolver still
/// returns.
fn hosts_file_addresses(path: &Path, host: &str) -> Option<Vec<IpAddr>> {
    let Ok((bytes, _)) =
        lpm_common::read_regular_file_capped_with_metadata(path, HOSTS_FILE_CAP_BYTES)
    else {
        return Some(Vec::new());
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut addresses = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        if fields.any(|name| name.eq_ignore_ascii_case(host)) {
            addresses.push(address.parse::<IpAddr>().ok()?);
        }
    }
    Some(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::label::ProjectLabel;
    use crate::model::{Discovery, Preview};
    use lpm_common::LocalScheme;
    use std::path::PathBuf;

    fn session(id: &str, generation: u64, listeners: &[IpAddr]) -> SessionView {
        SessionView {
            id: DevSessionId::try_from(id.to_string()).ok(),
            generation: Some(generation),
            project_dir: PathBuf::from("/code/shop"),
            project: ProjectLabel {
                name: "shop".to_string(),
                branch: None,
                folder: "shop".to_string(),
                worktree: false,
            },
            show_folder: true,
            distinct_folder: None,
            service: None,
            services: Vec::new(),
            script: None,
            is_passive_script: false,
            worktree_root: None,
            state: SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: Some(Preview {
                url: "https://localhost:9443/app".to_string(),
                host: "localhost".to_string(),
                scheme: LocalScheme::Https,
                port: 9443,
                base_path: "/app".to_string(),
                listening: !listeners.is_empty(),
                listeners: listeners.to_vec(),
                owners: vec![10, 20],
            }),
            proxy_hosts: Vec::new(),
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
            log_file: None,
            lpm_pid: 10,
            lpm_identity: None,
            local_origin: true,
            shared_controller_sessions: 1,
        }
    }

    const IPV4: &[IpAddr] = &[IpAddr::V4(Ipv4Addr::LOCALHOST)];

    fn snapshot(sessions: Vec<SessionView>) -> Snapshot {
        Snapshot {
            sessions,
            inactive: Vec::new(),
            discovery: Discovery::default(),
            observed_at_ms: 0,
        }
    }

    #[test]
    fn loopback_names_and_addresses_are_this_computer() {
        for host in ["localhost", "shop.localhost", "127.0.0.1", "::1", "[::1]"] {
            assert!(addresses_of_this_computer(host).is_some(), "{host}");
        }
        for host in [
            "192.0.2.10",
            "0.0.0.0",
            "lpm-sessions-test-name-absent.example",
        ] {
            assert!(addresses_of_this_computer(host).is_none(), "{host}");
        }
    }

    #[test]
    fn a_host_name_counts_only_when_the_hosts_file_maps_it_to_loopback_alone() {
        let temp = tempfile::tempdir().unwrap();
        let hosts = temp.path().join("hosts");
        std::fs::write(
            &hosts,
            "127.0.0.1 shop.test # dev\n::1 shop.test\n10.0.0.5 split.test\n127.0.0.1 split.test\n# 127.0.0.1 commented.test\n",
        )
        .unwrap();

        assert_eq!(
            hosts_file_addresses(&hosts, "SHOP.test"),
            Some(vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ])
        );
        assert_eq!(hosts_file_addresses(&hosts, "split.test").unwrap().len(), 2);
        assert_eq!(
            hosts_file_addresses(&hosts, "commented.test"),
            Some(Vec::new())
        );
        assert_eq!(
            hosts_file_addresses(&temp.path().join("absent"), "shop.test"),
            Some(Vec::new())
        );
    }

    #[test]
    fn a_hosts_line_for_the_name_with_an_unreadable_address_fails_closed() {
        let temp = tempfile::tempdir().unwrap();
        let hosts = temp.path().join("hosts");
        std::fs::write(
            &hosts,
            "127.0.0.1 scoped.test short.test\nfe80::1%en0 scoped.test\n10.1 short.test\nnot-an-address other.test\n",
        )
        .unwrap();

        assert_eq!(hosts_file_addresses(&hosts, "scoped.test"), None);
        assert_eq!(hosts_file_addresses(&hosts, "short.test"), None);
        assert_eq!(
            hosts_file_addresses(&hosts, "unrelated.test"),
            Some(Vec::new()),
            "an unreadable line for another name blocked this one"
        );
    }

    #[test]
    fn an_ambiguity_error_lists_a_few_matches_and_counts_the_rest() {
        let error = OpenError::Ambiguous {
            prefix: "abcd".to_string(),
            matches: (0..300).map(|index| format!("abcd{index:08}")).collect(),
        };

        let message = error.to_string();

        assert!(message.contains("matches 300 sessions"), "{message}");
        assert!(message.contains("and 295 more"), "{message}");
        assert!(message.len() < 200, "{message}");
    }

    #[test]
    fn localhost_opens_as_is_when_no_other_process_answers_in_the_other_family() {
        let url =
            verified_local_url_with(&session(&"a".repeat(32), 1, IPV4), |_| Probe::Nobody).unwrap();

        assert_eq!(url, "https://localhost:9443/app");
    }

    #[test]
    fn another_process_in_the_other_family_makes_the_url_use_the_session_s_own_address() {
        let probed = std::cell::RefCell::new(Vec::new());
        let url = verified_local_url_with(&session(&"a".repeat(32), 1, IPV4), |address| {
            probed.borrow_mut().push(address);
            if address.is_ipv6() {
                Probe::Stranger
            } else {
                Probe::Nobody
            }
        })
        .unwrap();

        assert_eq!(url, "https://127.0.0.1:9443/app");
        assert_eq!(
            probed.into_inner(),
            vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9443)],
            "only the family the session doesn't own is probed"
        );
    }

    #[test]
    fn a_preview_host_the_session_serves_at_no_address_opens_the_session_s_own_address() {
        for host in ["[::1]", "127.0.0.2"] {
            let mut ipv4_only = session(&"b".repeat(32), 1, IPV4);
            let preview = ipv4_only.preview.as_mut().unwrap();
            preview.host = host.to_string();
            preview.url = format!("https://{host}:9443/app");

            let url = verified_local_url_with(&ipv4_only, |_| Probe::Nobody).unwrap();

            assert_eq!(url, "https://127.0.0.1:9443/app", "{host}");
        }
    }

    #[test]
    fn localhost_stays_the_url_when_the_session_s_own_dual_stack_socket_answers_ipv4() {
        let dual_stack = session(&"f".repeat(32), 1, &[IpAddr::V6(Ipv6Addr::UNSPECIFIED)]);
        let probed = std::cell::RefCell::new(Vec::new());

        let url = verified_local_url_with(&dual_stack, |address| {
            probed.borrow_mut().push(address.ip());
            Probe::Session
        })
        .unwrap();

        assert_eq!(url, "https://localhost:9443/app");
        assert_eq!(
            probed.into_inner(),
            vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ],
            "an address only the wildcard covers went unchecked"
        );
    }

    fn table_listener(pid: Option<u32>, address: Option<&str>) -> lpm_runner::ports::ListeningPort {
        lpm_runner::ports::ListeningPort {
            port: 9443,
            address: address.map(str::to_owned),
            address_family: address
                .and_then(|address| address.parse::<IpAddr>().ok())
                .map(|address| match address {
                    IpAddr::V4(_) => lpm_runner::ports::ListeningAddressFamily::Ipv4,
                    IpAddr::V6(_) => lpm_runner::ports::ListeningAddressFamily::Ipv6,
                }),
            pid,
            process: None,
            command: None,
            cwd: None,
            project_dir: None,
            project: None,
            framework: None,
            uptime: None,
        }
    }

    #[test]
    fn an_answer_is_the_session_s_only_when_its_own_listener_takes_the_address() {
        let ipv4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let ipv6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let owners = [10, 20];
        let preview = [IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
        let attribute = |listeners: &[lpm_runner::ports::ListeningPort], address| {
            attribute(listeners, &owners, &preview, address)
        };
        let own_dual_stack = || table_listener(Some(20), Some("::"));

        assert_eq!(attribute(&[own_dual_stack()], ipv4), Probe::Session);
        assert_eq!(
            attribute(&[], ipv4),
            Probe::Stranger,
            "an empty table credited the answer to the session"
        );
        assert_eq!(
            attribute(
                &[
                    own_dual_stack(),
                    table_listener(Some(30), Some("127.0.0.1"))
                ],
                ipv4
            ),
            Probe::Stranger
        );
        assert_eq!(
            attribute(
                &[
                    own_dual_stack(),
                    table_listener(Some(30), Some("::ffff:127.0.0.1"))
                ],
                ipv4
            ),
            Probe::Stranger,
            "an IPv4-mapped listener of another process went unnoticed"
        );
        assert_eq!(
            attribute(
                &[own_dual_stack(), table_listener(None, Some("127.0.0.1"))],
                ipv4
            ),
            Probe::Stranger,
            "a listener without a known owner was ruled out"
        );
        assert_eq!(
            attribute(
                &[own_dual_stack(), table_listener(Some(30), Some("0.0.0.0"))],
                ipv6
            ),
            Probe::Session
        );
    }

    #[test]
    fn another_socket_of_the_session_s_own_processes_is_not_the_preview() {
        let owners = [10, 20];
        let ipv4_preview = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let listeners = [
            table_listener(Some(20), Some("127.0.0.1")),
            table_listener(Some(20), Some("::1")),
        ];

        assert_eq!(
            attribute(
                &listeners,
                &owners,
                &ipv4_preview,
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ),
            Probe::Stranger,
            "a second socket of the server, outside the published preview, was credited"
        );
        assert_eq!(
            attribute(
                &[table_listener(Some(20), Some("127.0.0.1"))],
                &owners,
                &ipv4_preview,
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            ),
            Probe::Stranger,
            "an IPv4 preview socket was credited with an IPv6 answer"
        );
    }

    /// A probe as `verified_local_url` makes it, over a fixed table in which
    /// a listener that may take the address answers.
    fn table_probe(
        listeners: &[lpm_runner::ports::ListeningPort],
        preview: &[IpAddr],
    ) -> impl Fn(SocketAddr) -> Probe {
        let listeners = listeners.to_vec();
        let preview = preview.to_vec();
        move |address| {
            if listeners
                .iter()
                .any(|listener| may_take(listener, address.ip()))
            {
                attribute(&listeners, &[10, 20], &preview, address.ip())
            } else {
                Probe::Nobody
            }
        }
    }

    #[test]
    fn an_address_the_session_bound_is_checked_again_once_a_newer_table_is_read() {
        let ipv4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let checked_order = std::cell::RefCell::new(Vec::new());

        let opened = verified_local_url_checked(
            &session(&"a".repeat(32), 1, IPV4),
            |address| {
                checked_order.borrow_mut().push(address.ip());
                Probe::Nobody
            },
            |address| {
                checked_order.borrow_mut().push(address);
                // The table read for the other family no longer shows the
                // session's socket on its own address.
                (address == ipv4).then_some(Probe::Stranger)
            },
        );

        assert!(
            matches!(opened, Err(OpenError::Contested { port: 9443 })),
            "{opened:?}"
        );
        assert_eq!(
            checked_order.into_inner().first(),
            Some(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
            "the address the session bound was settled before the table was read"
        );
    }

    #[test]
    fn only_a_refusal_proves_nobody_listens_without_a_look_at_the_table() {
        use lpm_runner::ports::ConnectProbe;

        let preview = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let ipv6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
        let other = [table_listener(Some(30), Some("::1"))];
        let verdict = |reach, table: Option<&[lpm_runner::ports::ListeningPort]>| {
            reach_verdict(reach, || table, false, &[10, 20], &preview, ipv6)
        };

        assert_eq!(
            verdict(Some(ConnectProbe::Refused), None),
            Probe::Nobody,
            "a refusal read the table"
        );
        assert_eq!(
            verdict(Some(ConnectProbe::Unreachable), Some(&other)),
            Probe::Stranger,
            "an address out of local ports hid the process listening there"
        );
        // This user's table can't show another user's listener there, and
        // running out of local ports makes an address unreachable too.
        assert_eq!(
            verdict(Some(ConnectProbe::Unreachable), Some(&[])),
            Probe::Stranger,
            "an unreachable address no table could fully see was taken for nobody's"
        );
        assert_eq!(
            verdict(Some(ConnectProbe::NoAnswer), Some(&[])),
            Probe::Stranger
        );
        assert_eq!(
            verdict(Some(ConnectProbe::Unreachable), None),
            Probe::Stranger
        );

        // Windows retries a refused loopback connection past the probe's
        // wait, but its table lists every user's listeners.
        let listing_everyone =
            |reach, table| reach_verdict(reach, || Some(table), true, &[10, 20], &preview, ipv6);
        assert_eq!(
            listing_everyone(Some(ConnectProbe::NoAnswer), &[]),
            Probe::Nobody
        );
        assert_eq!(
            listing_everyone(Some(ConnectProbe::Unreachable), &[]),
            Probe::Nobody
        );
        assert_eq!(
            listing_everyone(Some(ConnectProbe::NoAnswer), &other),
            Probe::Stranger
        );
        assert_eq!(
            listing_everyone(Some(ConnectProbe::Accepted), &[]),
            Probe::Stranger
        );
        // Not asked at all, as on Windows: the table decides alone.
        assert_eq!(listing_everyone(None, &[]), Probe::Nobody);
        assert_eq!(listing_everyone(None, &other), Probe::Stranger);
    }

    #[test]
    fn an_address_that_refused_is_judged_again_by_a_table_read_after_it() {
        let ipv4 = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let opened = verified_local_url_checked(
            &session(&"a".repeat(32), 1, &[IpAddr::V6(Ipv6Addr::UNSPECIFIED)]),
            |address| {
                if address.ip() == ipv4 {
                    Probe::Nobody
                } else {
                    Probe::Session
                }
            },
            // The table read for IPv6 shows another process on the IPv4
            // address since it refused the connection.
            |address| {
                Some(if address == ipv4 {
                    Probe::Stranger
                } else {
                    Probe::Session
                })
            },
        );

        assert_eq!(opened.unwrap(), "https://[::1]:9443/app");
    }

    #[test]
    fn another_process_s_wildcard_never_takes_the_address_the_session_bound() {
        let preview = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let table = [
            table_listener(Some(20), Some("127.0.0.1")),
            table_listener(Some(30), Some("::")),
            table_listener(Some(31), Some("0.0.0.0")),
        ];

        let opened = verified_local_url_checked(
            &session(&"a".repeat(32), 1, &preview),
            table_probe(&table, &preview),
            |address| Some(table_verdict(&table, &[10, 20], &preview, address)),
        );

        assert_eq!(opened.unwrap(), "https://127.0.0.1:9443/app");
        let mut gone = table.to_vec();
        gone.remove(0);
        assert_eq!(
            table_verdict(&gone, &[10, 20], &preview, preview[0]),
            Probe::Stranger,
            "once the session's socket closed, the wildcards take its address"
        );
        assert_eq!(
            table_verdict(&gone[..0], &[10, 20], &preview, preview[0]),
            Probe::Nobody
        );
        let mut shared = table.to_vec();
        shared.push(table_listener(Some(32), Some("127.0.0.1")));
        assert_eq!(
            table_verdict(&shared, &[10, 20], &preview, preview[0]),
            Probe::Stranger
        );
    }

    #[test]
    fn a_wildcard_does_not_credit_an_address_another_process_binds_specifically() {
        let preview = [IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
        let table = [
            table_listener(Some(20), Some("0.0.0.0")),
            table_listener(Some(30), Some("127.0.0.1")),
        ];
        for host in ["localhost", "[::1]"] {
            let mut wildcard = session(&"c".repeat(32), 1, &preview);
            let shown = wildcard.preview.as_mut().unwrap();
            shown.host = host.to_string();
            shown.url = format!("https://{host}:9443/app");

            let opened = verified_local_url_with(&wildcard, table_probe(&table, &preview));

            assert!(
                matches!(opened, Err(OpenError::Contested { port: 9443 })),
                "{host}: {opened:?}"
            );
        }
    }

    #[test]
    fn a_dual_stack_session_s_url_avoids_an_ipv6_loopback_another_process_holds() {
        let preview = [IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
        let table = [
            table_listener(Some(20), Some("::")),
            table_listener(Some(30), Some("::1")),
        ];

        let url = verified_local_url_with(
            &session(&"d".repeat(32), 1, &preview),
            table_probe(&table, &preview),
        )
        .unwrap();

        assert_eq!(url, "https://127.0.0.1:9443/app");
    }

    #[test]
    fn a_wildcard_serves_the_addresses_of_its_family_that_no_other_process_takes() {
        let preview = [IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
        let wildcard = session(&"c".repeat(32), 1, &preview);

        let url = verified_local_url_with(
            &wildcard,
            table_probe(&[table_listener(Some(20), Some("0.0.0.0"))], &preview),
        )
        .unwrap();

        assert_eq!(url, "https://localhost:9443/app");
    }

    #[test]
    fn a_session_nothing_of_which_answers_on_loopback_has_no_url_to_open() {
        let lan_only = session(&"e".repeat(32), 1, &["192.168.1.5".parse().unwrap()]);

        let opened = verified_local_url_with(&lan_only, |_| Probe::Nobody);

        assert!(matches!(opened, Err(OpenError::NoPreview)), "{opened:?}");
    }

    #[test]
    fn a_prefix_is_not_taken_as_unique_while_some_records_could_not_be_read() {
        let id = format!("abcd{}", "1".repeat(28));
        let mut partial = snapshot(vec![session(&id, 1, IPV4)]);
        partial.discovery.skipped_records = 1;

        assert!(matches!(
            find(&partial, "abcd"),
            Err(OpenError::Unproven(prefix)) if prefix == "abcd"
        ));
        assert!(
            OpenError::Unproven("abcd".to_string())
                .to_string()
                .contains("lpm sessions list --json"),
            "the error asks for a full ID without saying where it is shown"
        );
        assert!(find(&partial, &id).is_ok(), "a whole ID is never ambiguous");
        partial.discovery.skipped_records = 0;
        partial.discovery.truncated = true;
        assert!(matches!(
            find(&partial, "abcd"),
            Err(OpenError::Unproven(_))
        ));
    }

    #[test]
    fn a_prefix_shared_by_two_sessions_is_ambiguous() {
        let current = snapshot(vec![
            session(&format!("abcd{}", "1".repeat(28)), 1, IPV4),
            session(&format!("abcd{}", "2".repeat(28)), 1, IPV4),
        ]);

        assert!(matches!(
            find(&current, "abcd"),
            Err(OpenError::Ambiguous { matches, .. }) if matches.len() == 2
        ));
        assert!(find(&current, "abcd1").is_ok());
        assert!(matches!(
            find(&current, "abc"),
            Err(OpenError::InvalidId(_))
        ));
        assert!(matches!(find(&current, "ffff"), Err(OpenError::NoMatch(_))));
    }

    #[test]
    fn an_id_two_records_carry_is_never_taken_as_one_session() {
        let id = "c".repeat(32);
        let mut copy = session(&id, 1, IPV4);
        copy.project_dir = PathBuf::from("/code/other");
        let duplicated = snapshot(vec![session(&id, 1, IPV4), copy]);
        let id = DevSessionId::try_from(id).unwrap();

        assert!(matches!(
            find_exact(&duplicated, &id, 1),
            Err(OpenError::Duplicated(_))
        ));
        assert!(matches!(
            find(&duplicated, "cccc"),
            Err(OpenError::Duplicated(_))
        ));
    }

    #[test]
    fn a_session_republished_since_it_was_shown_is_not_opened() {
        let id = "c".repeat(32);
        let current = snapshot(vec![session(&id, 3, IPV4)]);
        let id = DevSessionId::try_from(id).unwrap();

        assert!(matches!(
            find_exact(&current, &id, 2),
            Err(OpenError::Changed)
        ));
        assert!(find_exact(&current, &id, 3).is_ok());
    }

    #[test]
    fn a_session_that_is_not_ready_or_has_no_listening_preview_is_not_opened() {
        let mut stopped = session(&"d".repeat(32), 1, IPV4);
        stopped.state = SessionState::NotListening;
        let silent = session(&"e".repeat(32), 1, &[]);

        let mut unchecked = session(&"f".repeat(32), 1, IPV4);
        unchecked.state = SessionState::Unverified;

        assert_eq!(
            verified_local_url_with(&stopped, |_| Probe::Nobody),
            Err(OpenError::NotListening)
        );
        assert_eq!(
            verified_local_url_with(&unchecked, |_| Probe::Nobody),
            Err(OpenError::Unverified),
            "a session the scan couldn't check was reported as not listening"
        );
        assert_eq!(
            verified_local_url_with(&silent, |_| Probe::Nobody),
            Err(OpenError::NoPreview)
        );
    }

    #[test]
    fn verified_loopback_ip_skips_foreign_ipv4_and_selects_owned_ipv6() {
        use lpm_runner::ports::ConnectProbe;

        let listeners = vec![
            table_listener(Some(9999), Some("127.0.0.1")),
            table_listener(Some(42), Some("::1")),
        ];

        let chosen = verified_loopback_ip_checked(&listeners, &[42], 3000, None, false, |_| {
            Some(ConnectProbe::Accepted)
        });
        assert_eq!(chosen, Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let explicit_v4 = verified_loopback_ip_checked(
            &listeners,
            &[42],
            3000,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            false,
            |_| Some(ConnectProbe::Accepted),
        );
        assert_eq!(explicit_v4, Err(OpenError::Contested { port: 3000 }));
    }

    #[test]
    fn passive_script_session_open_upgrades_url_to_https_when_listener_speaks_tls() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf)
                && n > 0
                && buf[0] == 0x16
            {
                let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
            }
        });

        let mut view = session(&"a".repeat(32), 1, IPV4);
        view.script = Some("preview".to_string());
        view.is_passive_script = true;
        if let Some(preview) = view.preview.as_mut() {
            preview.host = "127.0.0.1".to_string();
            preview.port = port;
            preview.base_path = "/".to_string();
            preview.url = format!("http://127.0.0.1:{port}/");
            preview.owners = vec![std::process::id()];
        }

        let url = verified_local_url(&view).unwrap();
        server.join().unwrap();
        assert_eq!(
            url,
            format!("https://127.0.0.1:{port}/"),
            "passive script session speaking TLS must open with https://"
        );
    }

    #[test]
    fn tls_scheme_probe_handles_fragmented_three_byte_record_header() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let _ = stream.read(&mut buf);
            for byte in [0x16u8, 0x03, 0x03] {
                let _ = stream.write_all(&[byte]);
                let _ = stream.flush();
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });

        assert!(probe_listener_speaks_tls(
            addr,
            std::time::Duration::from_millis(500)
        ));
        server.join().unwrap();
    }
}
