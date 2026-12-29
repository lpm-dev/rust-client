//! Renders the Sessions popover with sample data to PNGs for design review:
//! `cargo run -p lpm-sessions --example render_menu --features menu-preview -- <dir>`.

#[cfg(target_os = "macos")]
fn main() {
    use lpm_common::LocalScheme;
    use lpm_runner::dev_session::{DevSessionId, ReadinessEvidence, TunnelAccess};
    use lpm_sessions::{
        BranchLabel, CacheBadge, Discovery, LanAccess, Preview, ProjectLabel, SessionState,
        SessionView, Snapshot, Tunnel, UnverifiedReason,
    };
    use std::path::PathBuf;

    let output = std::env::args()
        .nth(1)
        .map_or_else(|| PathBuf::from("."), PathBuf::from);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64);
    let session = |id: &str, name: &str, branch: &str, folder: &str, port: u16| SessionView {
        id: DevSessionId::try_from(id.repeat(32 / id.len())).ok(),
        generation: Some(1),
        project_dir: PathBuf::from(format!("/Users/dev/code/{folder}")),
        project: ProjectLabel {
            name: name.to_string(),
            branch: Some(BranchLabel::Branch(branch.to_string())),
            folder: folder.to_string(),
            worktree: folder.contains('-'),
        },
        show_folder: false,
        distinct_folder: None,
        service: None,
        services: Vec::new(),
        script: None,
        is_passive_script: false,
        worktree_root: None,
        state: SessionState::Ready,
        readiness: Some(ReadinessEvidence::Listener),
        started_at_ms: Some(now - 42 * 60_000),
        ready_at_ms: Some(now - 41 * 60_000),
        preview: Some(Preview {
            url: format!("https://localhost:{port}/"),
            host: "localhost".to_string(),
            scheme: LocalScheme::Https,
            port,
            base_path: "/".to_string(),
            listening: true,
            listeners: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
            owners: vec![std::process::id()],
        }),
        proxy_hosts: Vec::new(),
        environment: Some("development".to_string()),
        lan: None,
        tunnel: None,
        cache: None,
        log_file: None,
        lpm_pid: std::process::id(),
        lpm_identity: None,
        local_origin: true,
        shared_controller_sessions: 1,
    };
    let mut main = session("a1", "storefront", "main", "shop", 9443);
    main.cache = Some(CacheBadge::Remote {
        provider: "LPM.dev".to_string(),
        checked_at_ms: now - 4 * 60_000,
    });
    main.proxy_hosts = vec!["shop.localhost".to_string()];
    let mut fix = session("b2", "storefront", "checkout-fix", "shop-fix", 9444);
    fix.cache = Some(CacheBadge::LocalOnly {
        provider: "LPM.dev".to_string(),
    });
    fix.lan = Some(LanAccess::Lpm {
        scheme: LocalScheme::Https,
        port: 9444,
    });
    let mut docs = session("c3", "docs", "main", "docs", 3000);
    docs.preview = Some(Preview {
        url: "http://localhost:3000/".to_string(),
        host: "localhost".to_string(),
        scheme: LocalScheme::Http,
        port: 3000,
        base_path: "/".to_string(),
        listening: true,
        listeners: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        owners: vec![std::process::id()],
    });
    docs.tunnel = Some(Tunnel {
        domain: Some("docs.lpm.fyi".to_string()),
        access: TunnelAccess::Protected,
    });
    docs.cache = Some(CacheBadge::Unverified {
        provider: Some("LPM.dev".to_string()),
        reason: UnverifiedReason::Expired,
        last_checked_at_ms: Some(now - 3 * 86_400_000),
    });
    let mut stopped = session("d4", "api", "main", "api", 4000);
    stopped.state = SessionState::NotListening;
    stopped.service = Some("api".to_string());
    let snapshot = Snapshot {
        sessions: vec![main, fix, docs, stopped],
        inactive: Vec::new(),
        discovery: Discovery {
            listener_scan_complete: true,
            ..Discovery::default()
        },
        observed_at_ms: now,
    };
    let many = Snapshot {
        sessions: (0..30u16)
            .map(|index| {
                let folder = format!("app-{index:02}");
                session(
                    &format!("{:02x}", index + 16),
                    &folder,
                    "main",
                    &folder,
                    5000 + index,
                )
            })
            .collect(),
        inactive: Vec::new(),
        discovery: snapshot.discovery,
        observed_at_ms: now,
    };
    // Long names next to every badge: the text gives way, never a badge.
    let mut crowded_row = session(
        "e5",
        "storefront-with-a-very-long-package-name-for-the-checkout",
        "feature/rework-the-checkout-flow-for-guests",
        "shop",
        9443,
    );
    crowded_row.preview = Some(Preview {
        url: "https://localhost:9443/apps/storefront/checkout/guest-flow/".to_string(),
        host: "localhost".to_string(),
        scheme: LocalScheme::Https,
        port: 9443,
        base_path: "/apps/storefront/checkout/guest-flow/".to_string(),
        listening: true,
        listeners: vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        owners: vec![std::process::id()],
    });
    crowded_row.tunnel = Some(Tunnel {
        domain: Some("storefront.lpm.fyi".to_string()),
        access: TunnelAccess::Public,
    });
    crowded_row.lan = Some(LanAccess::Server);
    crowded_row.cache = Some(CacheBadge::Unverified {
        provider: Some("LPM.dev".to_string()),
        reason: UnverifiedReason::NeverChecked,
        last_checked_at_ms: None,
    });
    let crowded = Snapshot {
        sessions: vec![crowded_row],
        inactive: Vec::new(),
        discovery: snapshot.discovery,
        observed_at_ms: now,
    };
    // Two checkouts that differ only by a long folder, each with a protected
    // tunnel: the most a first row carries.
    let crowded_pair = Snapshot {
        sessions: ["f6", "a7"]
            .into_iter()
            .zip([
                "clients/acme-corporation/storefront-guest-checkout",
                "clients/globex-international/storefront-guest-checkout",
            ])
            .map(|(id, folder)| {
                let mut row = session(
                    id,
                    "storefront-with-a-very-long-package-name-for-the-checkout",
                    "feature/rework-the-checkout-flow-for-guests",
                    "storefront-guest-checkout",
                    9445,
                );
                row.project_dir = PathBuf::from(format!("/Users/dev/{folder}"));
                row.show_folder = true;
                row.distinct_folder = Some(folder.split('/').nth(1).unwrap().to_string());
                row.service = Some("web-frontend".to_string());
                row.tunnel = Some(Tunnel {
                    domain: Some("storefront-guest-checkout.lpm.fyi".to_string()),
                    access: TunnelAccess::Protected,
                });
                row.lan = Some(LanAccess::Server);
                row.cache = Some(CacheBadge::Remote {
                    provider: "LPM.dev".to_string(),
                    checked_at_ms: now - 60_000,
                });
                row
            })
            .collect(),
        inactive: Vec::new(),
        discovery: snapshot.discovery,
        observed_at_ms: now,
    };
    let empty = Snapshot {
        sessions: Vec::new(),
        inactive: Vec::new(),
        discovery: snapshot.discovery,
        observed_at_ms: now,
    };
    for (name, snapshot, expanded, dark, legacy_scrollers) in [
        ("menu-light.png", snapshot.clone(), vec![2], false, false),
        ("menu-dark.png", snapshot, vec![], true, false),
        ("menu-empty.png", empty, vec![], false, false),
        ("menu-many.png", many.clone(), vec![], false, false),
        ("menu-many-scrollbar.png", many, vec![], false, true),
        ("menu-crowded.png", crowded, vec![], false, false),
        ("menu-crowded-pair.png", crowded_pair, vec![], false, false),
    ] {
        let path = output.join(name);
        match lpm_sessions::menu::render_preview(snapshot, &expanded, dark, legacy_scrollers, &path)
        {
            Ok(()) => println!("{}", path.display()),
            Err(error) => {
                eprintln!("{name}: {error}");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("The Sessions menu exists only on macOS.");
}
