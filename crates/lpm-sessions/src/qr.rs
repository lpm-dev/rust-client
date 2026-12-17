//! Phone reachability planning and crisp BMP QR code rendering for Sessions.

use crate::model::{LanAccess, SessionState, SessionView};
use lpm_common::{LocalScheme, LpmRoot};
use lpm_network::NetworkAddress;
use lpm_network::qr::QrMatrix;
use lpm_runner::dev_session::{DevSessionId, TunnelAccess};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Documentation page for trusting LPM's local HTTPS CA on a phone.
pub const HTTPS_TRUST_DOCS_URL: &str =
    "https://cli.lpm.dev/docs/infra/local-https#use-https-on-another-device";

const MAX_QR_BMP_BYTES: usize = 4 * 1024 * 1024;

/// How a phone reaches a planned destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhoneAccess {
    PublicTunnel {
        domain: String,
    },
    ProtectedTunnel {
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
) -> Result<PhonePlan, String> {
    let snapshot =
        crate::model::snapshot_of(root, id.as_str()).map_err(|error| error.to_string())?;
    let session =
        crate::open::find_exact(&snapshot, id, generation).map_err(|error| error.to_string())?;
    if session.state != SessionState::Ready {
        return Err("The session's server is not ready. Refresh and try again.".to_string());
    }
    if session.preview.as_ref().is_none_or(|p| !p.listening) {
        return Err("The session's server is not listening right now.".to_string());
    }

    let raw_addresses = lpm_network::interfaces::get_network_addresses().unwrap_or_default();
    let addresses: Vec<NetworkAddress> = raw_addresses
        .into_iter()
        .filter(|addr| {
            addr.interface_type != lpm_network::InterfaceType::Loopback
                && addr.interface_type != lpm_network::InterfaceType::Docker
        })
        .collect();

    let mut warnings = Vec::new();
    if let Some(vpn_info) = lpm_network::vpn::detect_vpn(&addresses) {
        warnings.push(format!(
            "VPN active ({vpn_info}) — your phone may not reach local Wi-Fi addresses."
        ));
    }
    if let Some(fw_warning) = lpm_network::firewall::check_firewall() {
        warnings.push(fw_warning);
    }

    Ok(plan_phone_targets(
        session,
        id.clone(),
        generation,
        &addresses,
        warnings,
    ))
}

/// Computes phone-reachable destinations from an already-verified session and
/// discovered network interfaces. Pure and deterministic for unit testing.
pub fn plan_phone_targets(
    session: &SessionView,
    session_id: DevSessionId,
    generation: u64,
    addresses: &[NetworkAddress],
    warnings: Vec<String>,
) -> PhonePlan {
    let mut title = session.title();
    if let Some(service) = &session.service {
        title.push_str(" · ");
        title.push_str(service);
    }
    if let Some(script) = &session.script {
        title.push_str(" · ");
        title.push_str(script);
    }

    let base_path = session
        .preview
        .as_ref()
        .map_or_else(|| "/".to_string(), |p| normalize_base_path(&p.base_path));

    let mut destinations = Vec::new();
    let mut seen_urls = HashSet::new();

    if let Some(lan) = session.lan {
        let matching = matching_lan_addresses(lan, session.preview.as_ref(), addresses);
        let (scheme, port) = match lan {
            LanAccess::Lpm { scheme, port } => (scheme, port),
            LanAccess::Server => match session.preview.as_ref() {
                Some(preview) => (preview.scheme, preview.port),
                None => (LocalScheme::Http, 0),
            },
        };
        if port > 0 {
            for addr in matching {
                let Ok(parsed_ip) = addr.ip.parse::<IpAddr>() else {
                    continue;
                };
                if parsed_ip.is_loopback() || parsed_ip.is_unspecified() {
                    continue;
                }
                let url = format_lan_url(scheme, parsed_ip, port, &base_path);
                if !seen_urls.insert(url.clone()) {
                    continue;
                }
                let label = format!("{} ({})", addr.interface_type, addr.interface_name);
                destinations.push(PhoneDestination {
                    label,
                    url,
                    access: PhoneAccess::Lan {
                        interface_name: addr.interface_name.clone(),
                        interface_type: addr.interface_type.to_string(),
                        ip: addr.ip.clone(),
                        scheme,
                        port,
                    },
                    https_untrusted_hint: scheme == LocalScheme::Https,
                    requires_tunnel_token: false,
                });
            }
        }
    }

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
                TunnelAccess::Protected | TunnelAccess::Unknown => (
                    "Protected tunnel".to_string(),
                    PhoneAccess::ProtectedTunnel {
                        domain: domain.to_string(),
                    },
                    true,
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

    let loopback_only = destinations.is_empty();
    let network_hint_command = loopback_only.then(|| "lpm dev --network".to_string());

    // VPN/firewall warnings only matter for LAN targets.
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

fn matching_lan_addresses<'a>(
    lan: LanAccess,
    preview: Option<&crate::model::Preview>,
    addresses: &'a [NetworkAddress],
) -> Vec<&'a NetworkAddress> {
    let mut usable: Vec<&NetworkAddress> = addresses
        .iter()
        .filter(|addr| {
            addr.interface_type != lpm_network::InterfaceType::Loopback
                && addr.interface_type != lpm_network::InterfaceType::Docker
        })
        .collect();

    match lan {
        LanAccess::Lpm { .. } => {
            // `lpm dev --network` binds IPv4 LAN interfaces (or 0.0.0.0 for HTTPS).
            usable.retain(|addr| !addr.is_ipv6);
        }
        LanAccess::Server => {
            let listeners = preview.map_or(&[][..], |p| p.listeners.as_slice());
            let covers_all_v4 = listeners.contains(&IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            let covers_all_v6 = listeners.contains(&IpAddr::V6(Ipv6Addr::UNSPECIFIED));
            usable.retain(|addr| {
                let Ok(ip) = addr.ip.parse::<IpAddr>() else {
                    return false;
                };
                match ip {
                    IpAddr::V4(_) => covers_all_v4 || listeners.contains(&ip),
                    IpAddr::V6(_) => covers_all_v6 || listeners.contains(&ip),
                }
            });
        }
    }
    usable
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
    !domain.is_empty()
        && domain.len() <= 253
        && !domain.eq_ignore_ascii_case("localhost")
        && !domain.to_ascii_lowercase().ends_with(".localhost")
        && domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
}

/// Encodes `matrix` into a crisp, uncompressed 24-bit BGR BMP with a pure white
/// `quiet_modules` border (dark modules `#000000`, light modules `#FFFFFF`).
///
/// Using an uncompressed BMP lets macOS `NSImage::initWithData` load the QR
/// bitmap with zero extra image crates or CoreImage/AppKit C-symbol linkage.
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
    let row_bytes = img_px.checked_mul(3)?;
    let stride = row_bytes.checked_add(3)? & !3;
    let pixel_bytes = stride.checked_mul(img_px)?;
    let file_size = 54u32.checked_add(pixel_bytes)?;
    if (file_size as usize) > MAX_QR_BMP_BYTES {
        return None;
    }

    let mut bmp = Vec::with_capacity(file_size as usize);
    // BITMAPFILEHEADER (14 bytes)
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes());
    // BITMAPINFOHEADER (40 bytes)
    bmp.extend_from_slice(&40u32.to_le_bytes());
    bmp.extend_from_slice(&img_px.to_le_bytes());
    bmp.extend_from_slice(&img_px.to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes()); // planes
    bmp.extend_from_slice(&24u16.to_le_bytes()); // bits per pixel
    bmp.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB (uncompressed)
    bmp.extend_from_slice(&pixel_bytes.to_le_bytes());
    bmp.extend_from_slice(&2835u32.to_le_bytes()); // ~72 DPI X
    bmp.extend_from_slice(&2835u32.to_le_bytes()); // ~72 DPI Y
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());

    // Start all pixel data pure white (0xFF), with zero padding bytes at end of each row.
    bmp.resize(file_size as usize, 0xFF);
    let stride_usize = stride as usize;
    let row_bytes_usize = row_bytes as usize;
    let img_px_usize = img_px as usize;
    let module_px_usize = module_px as usize;
    let quiet_usize = quiet_modules as usize;

    for bmp_row in 0..img_px_usize {
        let row_start = 54 + bmp_row * stride_usize;
        for pad in row_bytes_usize..stride_usize {
            bmp[row_start + pad] = 0;
        }
    }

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
                let row_start = 54 + bmp_row * stride_usize;
                let px_start = row_start + x0 * 3;
                let px_end = px_start + module_px_usize * 3;
                bmp[px_start..px_end].fill(0x00);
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
    use lpm_network::InterfaceType;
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

    fn wifi_addr(ip: &str) -> NetworkAddress {
        NetworkAddress {
            ip: ip.to_string(),
            interface_name: "en0".to_string(),
            interface_type: InterfaceType::WiFi,
            is_preferred: true,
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
            &[wifi_addr("192.168.1.42")],
            vec!["VPN active".to_string()],
        );
        assert!(plan.loopback_only);
        assert!(plan.destinations.is_empty());
        assert_eq!(
            plan.network_hint_command.as_deref(),
            Some("lpm dev --network")
        );
        assert!(plan.warnings.is_empty());
    }

    #[test]
    fn lan_https_session_builds_lan_url_with_base_path_and_trust_hint() {
        let mut session = base_session();
        session.lan = Some(LanAccess::Lpm {
            scheme: LocalScheme::Https,
            port: 9443,
        });
        let plan = plan_phone_targets(
            &session,
            sample_id(),
            1,
            &[wifi_addr("192.168.1.42"), wifi_addr("fe80::1")],
            vec!["VPN warning".to_string()],
        );
        assert!(!plan.loopback_only);
        assert_eq!(plan.destinations.len(), 1);
        assert_eq!(plan.destinations[0].url, "https://192.168.1.42:9443/app");
        assert!(plan.destinations[0].https_untrusted_hint);
        assert!(!plan.destinations[0].requires_tunnel_token);
        assert_eq!(plan.warnings, vec!["VPN warning"]);
    }

    #[test]
    fn lan_server_respects_specific_listener_family_and_brackets_ipv6() {
        let mut session = base_session();
        session.lan = Some(LanAccess::Server);
        session.preview.as_mut().unwrap().listeners = vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)];
        let plan = plan_phone_targets(
            &session,
            sample_id(),
            1,
            &[wifi_addr("192.168.1.42"), wifi_addr("fd00::12")],
            Vec::new(),
        );
        assert_eq!(plan.destinations.len(), 1);
        assert_eq!(plan.destinations[0].url, "http://[fd00::12]:3000/app");
    }

    #[test]
    fn protected_and_public_tunnels_produce_expected_flags() {
        let mut session = base_session();
        session.tunnel = Some(Tunnel {
            domain: Some("docs.lpm.fyi".to_string()),
            access: TunnelAccess::Protected,
        });
        let plan = plan_phone_targets(&session, sample_id(), 1, &[], Vec::new());
        assert_eq!(plan.destinations.len(), 1);
        assert_eq!(plan.destinations[0].url, "https://docs.lpm.fyi");
        assert!(plan.destinations[0].requires_tunnel_token);
        assert!(!plan.destinations[0].https_untrusted_hint);

        session.tunnel.as_mut().unwrap().access = TunnelAccess::Public;
        let public_plan = plan_phone_targets(&session, sample_id(), 1, &[], Vec::new());
        assert!(!public_plan.destinations[0].requires_tunnel_token);
    }

    #[test]
    fn encode_qr_bmp_writes_valid_header_quiet_zone_and_dark_modules() {
        let matrix = QrMatrix {
            width: 2,
            dark: vec![true, false, false, true],
        };
        let bmp = encode_qr_bmp(&matrix, 2, 1).expect("valid bmp");
        assert_eq!(&bmp[0..2], b"BM");
        // Total modules = 2 + 2*1 = 4; img_px = 4 * 2 = 8; stride = 24 (aligned to 4).
        let file_size = u32::from_le_bytes(bmp[2..6].try_into().unwrap());
        let width = u32::from_le_bytes(bmp[18..22].try_into().unwrap());
        let height = u32::from_le_bytes(bmp[22..26].try_into().unwrap());
        assert_eq!(width, 8);
        assert_eq!(height, 8);
        assert_eq!(file_size as usize, 54 + 24 * 8);
        assert_eq!(bmp.len(), file_size as usize);

        // Top-left pixel (visual x=0, y=0 -> quiet zone -> bmp_row=7) must be pure white.
        let top_row = 54 + 7 * 24;
        assert_eq!(&bmp[top_row..top_row + 3], &[0xFF, 0xFF, 0xFF]);

        // Module (0,0) is dark -> visual x=2..4, y=2..4 -> bmp_row=5, offset 6..12 must be black.
        let mod_row = 54 + 5 * 24;
        assert_eq!(&bmp[mod_row + 6..mod_row + 12], &[0x00; 6]);
        // Module (1,0) is light -> visual x=4..6, y=2..4 -> offset 12..18 must be white.
        assert_eq!(&bmp[mod_row + 12..mod_row + 18], &[0xFF; 6]);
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
                1000,
                4
            )
            .is_none()
        );
    }
}
