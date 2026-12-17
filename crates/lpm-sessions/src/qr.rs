//! Phone reachability planning and compact 1-bit BMP QR rendering for Sessions.

use crate::model::{LanAccess, SessionState, SessionView};
use lpm_common::{LocalScheme, LpmRoot};
use lpm_network::qr::QrMatrix;
use lpm_network::{InterfaceType, NetworkAddress};
use lpm_runner::dev_session::{DevSessionId, DevSessionState, TunnelAccess};
use lpm_runner::ports::{ConnectProbe, ListeningAddressFamily, ListeningPort};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Documentation page for trusting LPM's local HTTPS CA on a phone.
pub const HTTPS_TRUST_DOCS_URL: &str =
    "https://cli.lpm.dev/docs/infra/local-https#use-https-on-another-device";

const MAX_QR_BMP_BYTES: usize = 2 * 1024 * 1024;
const MAX_LAN_DESTINATIONS: usize = 5;
const LISTENER_TABLE_TIMEOUT: Duration = Duration::from_secs(2);
const DUAL_STACK_PROBE_TIMEOUT: Duration = Duration::from_millis(150);

/// How a phone reaches a planned destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneAccess {
    PublicTunnel {
        domain: String,
    },
    ProtectedTunnel {
        domain: String,
    },
    UnknownTunnel {
        domain: String,
    },
    Lan {
        interface_name: String,
        interface_type: String,
        ip: String,
        scheme: LocalScheme,
        port: u16,
    },
}

/// One phone-scannable destination for a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneDestination {
    /// Short selector label (for example `Wi-Fi (en0)` or `Public tunnel`).
    pub label: String,
    /// Full scannable URL, never targeting loopback.
    pub url: String,
    pub access: PhoneAccess,
    /// True when the URL uses LPM's local HTTPS CA, which the phone must trust.
    pub https_untrusted_hint: bool,
    /// True when opening the tunnel URL requires the tunnel's access token.
    pub requires_tunnel_token: bool,
}

/// Verified non-loopback listener inventory owned by a session on one `(scheme, port)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedLanTarget {
    pub scheme: LocalScheme,
    pub port: u16,
    pub owned_addresses: Vec<IpAddr>,
    /// True when an owned `[::]` socket also accepts IPv4 connections (dual-stack).
    pub dual_stack_v4: bool,
    /// Addresses on `port` held by a process outside this session.
    pub contested_addresses: Vec<IpAddr>,
}

/// Everything the Test-on-phone view needs for one verified session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhonePlan {
    pub session_id: DevSessionId,
    pub generation: u64,
    pub title: String,
    pub destinations: Vec<PhoneDestination>,
    pub warnings: Vec<String>,
    pub loopback_only: bool,
    pub network_hint_command: Option<String>,
}

/// Re-verifies the exact session (`id` + `generation`) and computes its
/// phone-reachable destinations without opening any new network listener.
pub fn resolve_phone_plan(
    root: &LpmRoot,
    id: &DevSessionId,
    generation: u64,
    display_title: Option<String>,
) -> Result<PhonePlan, String> {
    let observation = lpm_runner::dev_session::observe_sessions_with_id(root, id.as_str())
        .map_err(|error| error.to_string())?;
    let mut matches = observation.sessions().iter().filter(|observed| {
        observed
            .launch()
            .is_some_and(|launch| &launch.session_id == id)
    });
    let observed = matches
        .next()
        .ok_or_else(|| format!("no running session has the ID `{}`", &id.as_str()[..8]))?;
    if matches.next().is_some() {
        return Err(format!(
            "more than one session record carries the ID `{}`, so no QR code was shown",
            &id.as_str()[..8]
        ));
    }
    let launch = observed
        .launch()
        .ok_or_else(|| "the session record has no launch metadata".to_string())?;
    if launch.generation != generation {
        return Err("the session changed since it was listed; refresh and try again".to_string());
    }
    if observed.state() != DevSessionState::Active || !observed.preview_listening() {
        return Err("the session's server is not listening right now".to_string());
    }

    let snapshot =
        crate::model::snapshot_of(root, id.as_str()).map_err(|error| error.to_string())?;
    let session =
        crate::open::find_exact(&snapshot, id, generation).map_err(|error| error.to_string())?;
    if session.state != SessionState::Ready || session.preview.as_ref().is_none_or(|p| !p.listening)
    {
        return Err("the session's server is not listening right now".to_string());
    }

    let mut owned_targets = Vec::new();
    let mut addresses = Vec::new();
    let mut vpn_warning = None;

    if let Some(lan) = session.lan {
        let raw_addresses = lpm_network::interfaces::get_network_addresses().unwrap_or_default();
        addresses = raw_addresses
            .into_iter()
            .filter(|addr| {
                addr.interface_type != InterfaceType::Loopback
                    && addr.interface_type != InterfaceType::Docker
            })
            .collect();
        vpn_warning = lpm_network::vpn::detect_vpn(&addresses).map(|vpn_info| {
            format!("VPN active ({vpn_info}) — your phone may not reach local Wi-Fi addresses.")
        });

        let owners: Vec<u32> = std::iter::once(observed.session().lpm_pid)
            .chain(observed.session().owner_pid)
            .collect();
        let mut candidate_ports: Vec<(LocalScheme, u16)> = Vec::new();
        match lan {
            LanAccess::Lpm { scheme, port } => candidate_ports.push((scheme, port)),
            LanAccess::Server => {
                if let Some(preview) = session.preview.as_ref() {
                    candidate_ports.push((preview.scheme, preview.port));
                }
                let target = &observed.session().target;
                if !candidate_ports.iter().any(|(_, port)| *port == target.port) {
                    candidate_ports.push((target.scheme, target.port));
                }
            }
        }

        for (scheme, port) in candidate_ports {
            if let Some(ports) = lpm_runner::ports::list_listening_ports_on_port(
                port,
                &owners,
                LISTENER_TABLE_TIMEOUT,
            ) {
                let mut target = classify_port_listeners(scheme, port, &owners, &ports);
                if target
                    .owned_addresses
                    .contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED))
                    && !target
                        .owned_addresses
                        .contains(&IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                    && !target
                        .contested_addresses
                        .contains(&IpAddr::V4(Ipv4Addr::LOCALHOST))
                    && !target
                        .contested_addresses
                        .contains(&IpAddr::V4(Ipv4Addr::UNSPECIFIED))
                {
                    let probe = lpm_runner::ports::probe_connection(
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                        DUAL_STACK_PROBE_TIMEOUT,
                    );
                    target.dual_stack_v4 = probe == ConnectProbe::Accepted;
                }
                if !target.owned_addresses.is_empty() {
                    owned_targets.push(target);
                }
            }
        }
    }

    let mut plan = plan_phone_targets(
        session,
        id.clone(),
        generation,
        display_title,
        &owned_targets,
        &addresses,
        Vec::new(),
    );

    // Only invoke the firewall check when we actually have LAN destinations to warn about.
    let has_lan = plan
        .destinations
        .iter()
        .any(|dest| matches!(dest.access, PhoneAccess::Lan { .. }));
    if has_lan {
        if let Some(warning) = vpn_warning {
            plan.warnings.push(warning);
        }
        if let Some(fw_warning) = lpm_network::firewall::check_firewall() {
            plan.warnings.push(fw_warning);
        }
    }

    Ok(plan)
}

fn listener_ip(listener: &ListeningPort) -> Option<IpAddr> {
    match listener.address.as_deref() {
        None => match listener.address_family {
            Some(ListeningAddressFamily::Ipv4) => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            Some(ListeningAddressFamily::Ipv6) => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            None => None,
        },
        Some(raw) => raw.parse::<IpAddr>().ok(),
    }
}

fn classify_port_listeners(
    scheme: LocalScheme,
    port: u16,
    owners: &[u32],
    ports: &[ListeningPort],
) -> OwnedLanTarget {
    let mut owned_addresses = Vec::new();
    let mut contested_addresses = Vec::new();

    for listener in ports {
        if listener.port != port {
            continue;
        }
        let Some(ip) = listener_ip(listener) else {
            continue;
        };
        let is_owner = listener.pid.is_some_and(|pid| owners.contains(&pid));
        if is_owner {
            if !ip.is_loopback() && !owned_addresses.contains(&ip) {
                owned_addresses.push(ip);
            }
        } else if !contested_addresses.contains(&ip) {
            contested_addresses.push(ip);
        }
    }

    OwnedLanTarget {
        scheme,
        port,
        owned_addresses,
        dual_stack_v4: false,
        contested_addresses,
    }
}

/// Computes phone-reachable destinations from an already-verified session,
/// owned LAN listener inventory, and discovered network interfaces.
pub fn plan_phone_targets(
    session: &SessionView,
    session_id: DevSessionId,
    generation: u64,
    display_title: Option<String>,
    owned_lan_targets: &[OwnedLanTarget],
    addresses: &[NetworkAddress],
    warnings: Vec<String>,
) -> PhonePlan {
    let title = display_title.unwrap_or_else(|| {
        let mut fallback = session.title();
        if let Some(service) = &session.service {
            fallback.push_str(" · ");
            fallback.push_str(service);
        }
        if let Some(script) = &session.script {
            fallback.push_str(" · ");
            fallback.push_str(script);
        }
        fallback
    });

    let base_path = session
        .preview
        .as_ref()
        .map_or_else(|| "/".to_string(), |p| normalize_base_path(&p.base_path));

    let mut lan_destinations = Vec::new();
    let mut seen_urls = HashSet::new();

    // Order IPv4 addresses ahead of IPv6 so phones default to broadly routable Wi-Fi IPv4.
    let mut usable_addrs: Vec<&NetworkAddress> = addresses
        .iter()
        .filter(|addr| {
            !matches!(
                addr.interface_type,
                InterfaceType::Loopback | InterfaceType::Docker | InterfaceType::Vpn
            )
        })
        .collect();
    usable_addrs.sort_by_key(|addr| (addr.is_ipv6, !addr.is_preferred));

    for target in owned_lan_targets {
        if target.port == 0 {
            continue;
        }
        let covers_all_v4 = target
            .owned_addresses
            .contains(&IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            || (target.dual_stack_v4
                && target
                    .owned_addresses
                    .contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
        let covers_all_v6 = target
            .owned_addresses
            .contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED));

        for addr in &usable_addrs {
            if lan_destinations.len() >= MAX_LAN_DESTINATIONS {
                break;
            }
            let Ok(parsed_ip) = addr.ip.parse::<IpAddr>() else {
                continue;
            };
            if parsed_ip.is_loopback() || parsed_ip.is_unspecified() {
                continue;
            }
            let owned = match parsed_ip {
                IpAddr::V4(_) => covers_all_v4 || target.owned_addresses.contains(&parsed_ip),
                IpAddr::V6(_) => covers_all_v6 || target.owned_addresses.contains(&parsed_ip),
            };
            if !owned {
                continue;
            }
            let contested = target.contested_addresses.contains(&parsed_ip)
                || match parsed_ip {
                    IpAddr::V4(_) => target
                        .contested_addresses
                        .contains(&IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    IpAddr::V6(_) => target
                        .contested_addresses
                        .contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                };
            if contested {
                continue;
            }
            let url = format_lan_url(target.scheme, parsed_ip, target.port, &base_path);
            if !seen_urls.insert(url.clone()) {
                continue;
            }
            lan_destinations.push(PhoneDestination {
                label: format!("{} ({})", addr.interface_type, addr.interface_name),
                url,
                access: PhoneAccess::Lan {
                    interface_name: addr.interface_name.clone(),
                    interface_type: addr.interface_type.to_string(),
                    ip: addr.ip.clone(),
                    scheme: target.scheme,
                    port: target.port,
                },
                https_untrusted_hint: target.scheme == LocalScheme::Https,
                requires_tunnel_token: false,
            });
        }
    }

    // Disambiguate when multiple addresses share the same interface label.
    let mut label_counts: HashMap<String, usize> = HashMap::new();
    for dest in &lan_destinations {
        *label_counts.entry(dest.label.clone()).or_insert(0) += 1;
    }
    for dest in &mut lan_destinations {
        if label_counts.get(&dest.label).copied().unwrap_or(0) > 1
            && let PhoneAccess::Lan {
                interface_name,
                interface_type,
                ip,
                ..
            } = &dest.access
        {
            dest.label = format!("{interface_type} ({interface_name} · {ip})");
        }
    }

    let mut destinations = lan_destinations;

    if let Some(tunnel) = &session.tunnel
        && let Some(domain) = tunnel.domain.as_deref()
        && is_safe_public_domain(domain)
    {
        let url = format!("https://{domain}");
        if seen_urls.insert(url.clone()) {
            let (label, access, requires_tunnel_token) = match tunnel.access {
                TunnelAccess::Public => (
                    "Public tunnel".to_string(),
                    PhoneAccess::PublicTunnel {
                        domain: domain.to_string(),
                    },
                    false,
                ),
                TunnelAccess::Protected => (
                    "Protected tunnel".to_string(),
                    PhoneAccess::ProtectedTunnel {
                        domain: domain.to_string(),
                    },
                    true,
                ),
                TunnelAccess::Unknown => (
                    "Tunnel".to_string(),
                    PhoneAccess::UnknownTunnel {
                        domain: domain.to_string(),
                    },
                    false,
                ),
            };
            destinations.push(PhoneDestination {
                label,
                url,
                access,
                https_untrusted_hint: false,
                requires_tunnel_token,
            });
        }
    }

    let loopback_only = destinations.is_empty() && session.lan.is_none();
    let network_hint_command = destinations
        .is_empty()
        .then(|| "lpm dev --network".to_string());

    let has_lan = destinations
        .iter()
        .any(|dest| matches!(dest.access, PhoneAccess::Lan { .. }));
    let warnings = if has_lan { warnings } else { Vec::new() };

    PhonePlan {
        session_id,
        generation,
        title,
        destinations,
        warnings,
        loopback_only,
        network_hint_command,
    }
}

fn normalize_base_path(base_path: &str) -> String {
    if base_path.is_empty() || base_path == "/" {
        "/".to_string()
    } else if base_path.starts_with('/') {
        base_path.to_string()
    } else {
        format!("/{base_path}")
    }
}

fn format_lan_url(scheme: LocalScheme, ip: IpAddr, port: u16, base_path: &str) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{scheme}://{v4}:{port}{base_path}"),
        IpAddr::V6(v6) => format!("{scheme}://[{v6}]:{port}{base_path}"),
    }
}

fn is_safe_public_domain(domain: &str) -> bool {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty()
        || !trimmed.contains('.')
        || trimmed.parse::<IpAddr>().is_ok()
        || !crate::model::is_hostname(trimmed)
    {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return false;
    }
    if trimmed.len() > ".localhost".len()
        && trimmed[trimmed.len() - ".localhost".len()..].eq_ignore_ascii_case(".localhost")
    {
        return false;
    }
    true
}

/// Picks an integer module pixel size so the encoded QR bitmap (including quiet
/// zone) is at least `target_px` wide, avoiding blurry upscaling on Retina displays.
pub fn recommended_qr_module_px(matrix_width: usize, quiet_modules: u32, target_px: u32) -> u32 {
    let total_modules = u32::try_from(matrix_width)
        .unwrap_or(1)
        .saturating_add(quiet_modules.saturating_mul(2))
        .max(1);
    target_px.div_ceil(total_modules).max(4)
}

/// Encodes `matrix` into a compact, uncompressed 1-bit palettized BMP with a
/// pure white `quiet_modules` border (palette 0 = `#FFFFFF`, palette 1 = `#000000`).
pub fn encode_qr_bmp(matrix: &QrMatrix, module_px: u32, quiet_modules: u32) -> Option<Vec<u8>> {
    if matrix.width == 0 || module_px == 0 {
        return None;
    }
    let expected_len = matrix.width.checked_mul(matrix.width)?;
    if matrix.dark.len() != expected_len {
        return None;
    }
    let width_u32 = u32::try_from(matrix.width).ok()?;
    let total_modules = width_u32.checked_add(quiet_modules.checked_mul(2)?)?;
    let img_px = total_modules.checked_mul(module_px)?;
    // 1 bit per pixel, padded to 4-byte row boundary.
    let row_bytes = img_px.checked_add(7)? / 8;
    let stride = row_bytes.checked_add(3)? & !3;
    let pixel_bytes = stride.checked_mul(img_px)?;
    // 14-byte BITMAPFILEHEADER + 40-byte BITMAPINFOHEADER + 8-byte 2-color palette = 62 bytes.
    const PIXEL_OFFSET: u32 = 62;
    let file_size = PIXEL_OFFSET.checked_add(pixel_bytes)?;
    if (file_size as usize) > MAX_QR_BMP_BYTES {
        return None;
    }

    let mut bmp = Vec::with_capacity(file_size as usize);
    // BITMAPFILEHEADER (14 bytes)
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&PIXEL_OFFSET.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&img_px.to_le_bytes());
    bmp.extend_from_slice(&img_px.to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
    bmp.extend_from_slice(&1u16.to_le_bytes()); // 1 bit per pixel
    bmp.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    bmp.extend_from_slice(&pixel_bytes.to_le_bytes());
    bmp.extend_from_slice(&2835u32.to_le_bytes());
    bmp.extend_from_slice(&2835u32.to_le_bytes());
    bmp.extend_from_slice(&2u32.to_le_bytes()); // biClrUsed
    bmp.extend_from_slice(&2u32.to_le_bytes()); // biClrImportant
    // Color table (BGRA): index 0 = white, index 1 = black
    bmp.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0x00]);
    bmp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

    // Zero bits map to index 0 (white background + quiet zone + zero row padding).
    bmp.resize(file_size as usize, 0x00);

    let stride_usize = stride as usize;
    let img_px_usize = img_px as usize;
    let module_px_usize = module_px as usize;
    let quiet_usize = quiet_modules as usize;
    let pixel_base = PIXEL_OFFSET as usize;

    // Standard bottom-up BMP: visual row `y` maps to BMP row `(img_px - 1 - y)`.
    for my in 0..matrix.width {
        for mx in 0..matrix.width {
            if !matrix.dark[my * matrix.width + mx] {
                continue;
            }
            let x0 = (mx + quiet_usize) * module_px_usize;
            let y0 = (my + quiet_usize) * module_px_usize;
            for dy in 0..module_px_usize {
                let bmp_row = img_px_usize - 1 - (y0 + dy);
                let row_start = pixel_base + bmp_row * stride_usize;
                for dx in 0..module_px_usize {
                    let x = x0 + dx;
                    bmp[row_start + (x / 8)] |= 0x80 >> (x % 8);
                }
            }
        }
    }

    Some(bmp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::label::ProjectLabel;
    use crate::model::{Preview, Tunnel};
    use std::path::PathBuf;

    fn sample_id() -> DevSessionId {
        DevSessionId::try_from("a".repeat(32)).unwrap()
    }

    fn base_session() -> SessionView {
        SessionView {
            id: Some(sample_id()),
            generation: Some(1),
            project_dir: PathBuf::from("/code/shop"),
            project: ProjectLabel {
                name: "shop".to_string(),
                branch: None,
                folder: "shop".to_string(),
                worktree: false,
            },
            show_folder: false,
            distinct_folder: None,
            service: None,
            script: None,
            state: SessionState::Ready,
            readiness: None,
            started_at_ms: None,
            ready_at_ms: None,
            preview: Some(Preview {
                url: "http://localhost:3000/app".to_string(),
                host: "localhost".to_string(),
                scheme: LocalScheme::Http,
                port: 3000,
                base_path: "/app".to_string(),
                listening: true,
                listeners: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                owners: vec![42],
            }),
            proxy_hosts: vec!["shop.localhost".to_string()],
            environment: None,
            lan: None,
            tunnel: None,
            cache: None,
        }
    }

    fn iface_addr(name: &str, kind: InterfaceType, ip: &str, preferred: bool) -> NetworkAddress {
        NetworkAddress {
            ip: ip.to_string(),
            interface_name: name.to_string(),
            interface_type: kind,
            is_preferred: preferred,
            is_ipv6: ip.contains(':'),
        }
    }

    #[test]
    fn loopback_only_session_never_encodes_localhost_and_offers_network_hint() {
        let session = base_session();
        let plan = plan_phone_targets(
            &session,
            sample_id(),
            1,
            Some("storefront · main".to_string()),
            &[],
            &[iface_addr("en0", InterfaceType::WiFi, "192.168.1.42", true)],
            vec!["VPN active".to_string()],
        );
        assert!(plan.loopback_only);
        assert_eq!(plan.title, "storefront · main");
        assert!(plan.destinations.is_empty());
        assert_eq!(
            plan.network_hint_command.as_deref(),
            Some("lpm dev --network")
        );
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn lan_only_advertises_actually_bound_addresses_and_excludes_vpn_and_contested_ports() {
        let mut session = base_session();
        session.lan = Some(LanAccess::Lpm {
            scheme: LocalScheme::Http,
            port: 3000,
        });
        // LPM bound 192.168.1.42 at startup, then user joined Ethernet (10.0.0.15) and VPN (10.8.0.2).
        let owned = vec![OwnedLanTarget {
            scheme: LocalScheme::Http,
            port: 3000,
            owned_addresses: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99)),
            ],
            dual_stack_v4: false,
            contested_addresses: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99))],
        }];
        let plan = plan_phone_targets(
            &session,
            sample_id(),
            1,
            None,
            &owned,
            &[
                iface_addr("en0", InterfaceType::WiFi, "192.168.1.42", true),
                iface_addr("en1", InterfaceType::Ethernet, "10.0.0.15", false),
                iface_addr("en2", InterfaceType::Ethernet, "192.168.1.99", false),
                iface_addr("utun3", InterfaceType::Vpn, "10.8.0.2", false),
            ],
            vec!["VPN warning".to_string()],
        );
        assert!(!plan.loopback_only);
        assert_eq!(plan.destinations.len(), 1);
        assert_eq!(plan.destinations[0].url, "http://192.168.1.42:3000/app");
        assert_eq!(plan.warnings, vec!["VPN warning"]);
    }

    #[test]
    fn dual_stack_ipv6_wildcard_includes_ipv4_first_while_strict_v6_excludes_ipv4() {
        let mut session = base_session();
        session.lan = Some(LanAccess::Server);
        let addrs = vec![
            iface_addr("en0", InterfaceType::WiFi, "fd00::12", false),
            iface_addr("en0", InterfaceType::WiFi, "192.168.1.42", true),
        ];

        let dual_stack = vec![OwnedLanTarget {
            scheme: LocalScheme::Http,
            port: 3000,
            owned_addresses: vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)],
            dual_stack_v4: true,
            contested_addresses: Vec::new(),
        }];
        let plan = plan_phone_targets(&session, sample_id(), 1, None, &dual_stack, &addrs, vec![]);
        assert_eq!(plan.destinations.len(), 2);
        assert_eq!(plan.destinations[0].url, "http://192.168.1.42:3000/app");
        assert_eq!(plan.destinations[1].url, "http://[fd00::12]:3000/app");
        // Duplicate interface label gets disambiguated with the IP.
        assert!(plan.destinations[0].label.contains("192.168.1.42"));
        assert!(plan.destinations[1].label.contains("fd00::12"));

        let v6_only = vec![OwnedLanTarget {
            scheme: LocalScheme::Http,
            port: 3000,
            owned_addresses: vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)],
            dual_stack_v4: false,
            contested_addresses: Vec::new(),
        }];
        let v6_plan = plan_phone_targets(&session, sample_id(), 1, None, &v6_only, &addrs, vec![]);
        assert_eq!(v6_plan.destinations.len(), 1);
        assert_eq!(v6_plan.destinations[0].url, "http://[fd00::12]:3000/app");
    }

    #[test]
    fn tunnel_access_modes_preserve_public_protected_and_unknown_distinctly() {
        let mut session = base_session();
        session.tunnel = Some(Tunnel {
            domain: Some("docs.lpm.fyi".to_string()),
            access: TunnelAccess::Protected,
        });
        let protected = plan_phone_targets(&session, sample_id(), 1, None, &[], &[], Vec::new());
        assert_eq!(protected.destinations.len(), 1);
        assert!(protected.destinations[0].requires_tunnel_token);
        assert!(matches!(
            protected.destinations[0].access,
            PhoneAccess::ProtectedTunnel { .. }
        ));

        session.tunnel.as_mut().unwrap().access = TunnelAccess::Public;
        let public_plan = plan_phone_targets(&session, sample_id(), 1, None, &[], &[], Vec::new());
        assert!(!public_plan.destinations[0].requires_tunnel_token);
        assert!(matches!(
            public_plan.destinations[0].access,
            PhoneAccess::PublicTunnel { .. }
        ));

        session.tunnel.as_mut().unwrap().access = TunnelAccess::Unknown;
        let unknown_plan = plan_phone_targets(&session, sample_id(), 1, None, &[], &[], Vec::new());
        assert!(!unknown_plan.destinations[0].requires_tunnel_token);
        assert!(matches!(
            unknown_plan.destinations[0].access,
            PhoneAccess::UnknownTunnel { .. }
        ));
    }

    #[test]
    fn is_safe_public_domain_rejects_ip_literals_localhost_and_malformed_hosts() {
        assert!(is_safe_public_domain("docs.lpm.fyi"));
        assert!(!is_safe_public_domain("127.0.0.1"));
        assert!(!is_safe_public_domain("192.168.1.42"));
        assert!(!is_safe_public_domain("localhost"));
        assert!(!is_safe_public_domain("localhost."));
        assert!(!is_safe_public_domain("shop.localhost."));
        assert!(!is_safe_public_domain("singlelabel"));
        assert!(!is_safe_public_domain("-bad.lpm.fyi"));
        assert!(!is_safe_public_domain("..."));
    }

    #[test]
    fn encode_qr_bmp_writes_valid_1bit_header_quiet_zone_and_dark_modules() {
        let matrix = QrMatrix {
            width: 2,
            dark: vec![true, false, false, true],
        };
        let bmp = encode_qr_bmp(&matrix, 2, 1).expect("valid 1-bit bmp");
        assert_eq!(&bmp[0..2], b"BM");
        // Total modules = 2 + 2*1 = 4; img_px = 8; 1-bit row_bytes = 1, stride = 4.
        let file_size = u32::from_le_bytes(bmp[2..6].try_into().unwrap());
        let width = u32::from_le_bytes(bmp[18..22].try_into().unwrap());
        let height = u32::from_le_bytes(bmp[22..26].try_into().unwrap());
        let bpp = u16::from_le_bytes(bmp[28..30].try_into().unwrap());
        assert_eq!(width, 8);
        assert_eq!(height, 8);
        assert_eq!(bpp, 1);
        assert_eq!(file_size as usize, 62 + 4 * 8);
        assert_eq!(bmp.len(), file_size as usize);

        // Top-left quiet zone row (visual y=0 -> bmp_row=7): all white (0x00).
        assert_eq!(bmp[62 + 7 * 4], 0x00);
        // Module (0,0) dark at visual x=2..4, y=2..4 -> bmp_row=5: bits 2 and 3 set (0b0011_0000 = 0x30).
        assert_eq!(bmp[62 + 5 * 4], 0x30);
        // Module (1,1) dark at visual x=4..6, y=4..6 -> bmp_row=3: bits 4 and 5 set (0b0000_1100 = 0x0C).
        assert_eq!(bmp[62 + 3 * 4], 0x0C);
    }

    #[test]
    fn encode_qr_bmp_rejects_malformed_or_oversized_matrices() {
        assert!(
            encode_qr_bmp(
                &QrMatrix {
                    width: 0,
                    dark: vec![]
                },
                4,
                4
            )
            .is_none()
        );
        assert!(
            encode_qr_bmp(
                &QrMatrix {
                    width: 2,
                    dark: vec![true]
                },
                4,
                4
            )
            .is_none()
        );
        assert!(
            encode_qr_bmp(
                &QrMatrix {
                    width: 21,
                    dark: vec![false; 21 * 21]
                },
                2000,
                4
            )
            .is_none()
        );
    }
}
