fn main() {
    if std::env::args()
        .next()
        .is_some_and(|p| p.contains("xcodebuild"))
    {
        xcode();
        return;
    }
    let mut args = std::env::args();
    let via_xcrun = args.next().is_some_and(|name| name.contains("xcrun"));
    if via_xcrun {
        assert_eq!(args.next().as_deref(), Some("swift"));
    }
    let command = args.next();
    let mut leading_flags = Vec::new();
    let mut action = args.next();
    if command.as_deref() == Some("package") {
        while let Some(arg) = action.as_deref() {
            if matches!(
                arg,
                "--config-path" | "--security-path" | "--scratch-path" | "--cache-path"
            ) {
                leading_flags.push(arg.to_string());
                if let Some(val) = args.next() {
                    leading_flags.push(val);
                }
                action = args.next();
            } else if arg == "--disable-dependency-cache" {
                leading_flags.push(arg.to_string());
                action = args.next();
            } else {
                break;
            }
        }
    }
    let command_name = match (command.as_deref(), action.as_deref()) {
        (Some(command), Some(action)) => format!("{command} {action}"),
        (Some(command), None) => command.to_string(),
        _ => String::new(),
    };
    let args = leading_flags.into_iter().chain(args);

    if let Ok(path) = std::env::var("LPM_TEST_SWIFT_COMMAND_LOG") {
        use std::io::Write as _;
        let mut log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open Swift command log");
        writeln!(log, "{command_name}").expect("append Swift command log");
    }
    if let Ok(path) = std::env::var("LPM_TEST_SWIFT_ENV_CAPTURE") {
        const SENSITIVE: &[&str] = &[
            "LPM_TOKEN",
            "GITHUB_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "LD_LIBRARY_PATH",
            "DYLD_LIBRARY_PATH",
        ];
        use std::io::Write as _;
        let mut capture = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open Swift environment capture");
        for key in SENSITIVE {
            writeln!(
                capture,
                "{command_name}\t{key}\t{}",
                std::env::var_os(key).is_some()
            )
            .expect("append Swift environment capture");
        }
    }

    match (command.as_deref(), action.as_deref()) {
        (Some("package"), Some("--version")) => println!(
            "{}Swift Package Manager - Swift {}",
            std::env::var("LPM_TEST_SWIFT_VENDOR").unwrap_or_default(),
            std::env::var(if via_xcrun {
                "LPM_TEST_XCODE_SWIFT_TOOLS_VERSION"
            } else {
                "LPM_TEST_SWIFT_TOOLS_VERSION"
            })
            .unwrap_or_else(|_| "6.4.0".into())
        ),
        (Some("package"), Some("reset")) => {
            if std::env::var_os("LPM_TEST_SWIFT_RESOLVE_PRINTS_CREDENTIALS").is_some() {
                println!(
                    "Removing https://x-access-token:RESET-STDOUT-SECRET@github.com/org/reset.git?token=RESET-QUERY-SECRET"
                );
            }
        }
        (Some("package"), Some("show-dependencies")) => {
            let exit_code = std::env::var("LPM_TEST_SWIFT_GRAPH_EXIT_CODE")
                .ok()
                .and_then(|value| value.parse::<i32>().ok())
                .unwrap_or(0);
            if exit_code != 0 {
                eprintln!("requested product not found in dependency");
            }
            let graph = std::env::var("LPM_TEST_SWIFT_GRAPH")
                .unwrap_or_else(|_| synthesize_graph_from_active_manifest());
            println!("{graph}");
            std::process::exit(exit_code);
        }
        (Some("package"), Some("dump-package")) => {
            if let (Ok(path), Ok(process_id)) = (
                std::env::var("LPM_TEST_SWIFT_INTERVAL_LOG"),
                std::env::var("LPM_TEST_SWIFT_PROCESS_ID"),
            ) {
                use std::io::Write as _;
                let mut log = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .expect("open Swift interval log");
                writeln!(log, "{process_id}:start").expect("append Swift interval start");
                drop(log);
                let delay = std::env::var("LPM_TEST_SWIFT_DUMP_DELAY_MS")
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0);
                std::thread::sleep(std::time::Duration::from_millis(delay));
                let mut log = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .expect("reopen Swift interval log");
                writeln!(log, "{process_id}:end").expect("append Swift interval end");
            }
            let exit_code = std::env::var("LPM_TEST_SWIFT_DUMP_EXIT_CODE")
                .ok()
                .and_then(|value| value.parse::<i32>().ok())
                .unwrap_or(0);
            if exit_code != 0 {
                eprintln!("configured dump-package failure");
                std::process::exit(exit_code);
            }
            let manifest = std::env::var("LPM_TEST_SWIFT_DUMP_PACKAGE")
                .expect("LPM_TEST_SWIFT_DUMP_PACKAGE must be set");
            println!("{manifest}");
        }
        (Some("package"), Some("resolve")) => {
            if let Ok(delay_ms) = std::env::var("LPM_TEST_SWIFT_RESOLVE_SLEEP_MS")
                && let Ok(ms) = delay_ms.parse::<u64>()
            {
                if let Ok(marker) = std::env::var("LPM_TEST_SWIFT_RESOLVE_READY_FILE") {
                    let _ = std::fs::write(marker, "ready");
                }
                std::thread::sleep(std::time::Duration::from_millis(ms));
            }
            if std::env::var_os("LPM_TEST_SWIFT_RESOLVE_CREATE_BUILD_DIR").is_some() {
                let _ = std::fs::create_dir_all(".build/checkouts/sample");
                let _ = std::fs::write(".build/workspace-state.json", "{}");
                let _ = std::fs::create_dir_all(".swiftpm/cache");
                let _ = std::fs::write(".swiftpm/cache/state.json", "{}");
            }
            if let Ok(content) = std::env::var("LPM_TEST_SWIFT_PACKAGE_RESOLVED") {
                std::fs::write("Package.resolved", content)
                    .expect("write Package.resolved fixture");
            }
            let exit_code = std::env::var("LPM_TEST_SWIFT_RESOLVE_EXIT_CODE")
                .expect("LPM_TEST_SWIFT_RESOLVE_EXIT_CODE must be set")
                .parse::<i32>()
                .expect("LPM_TEST_SWIFT_RESOLVE_EXIT_CODE must be an integer");
            if exit_code != 0 {
                if let Ok(custom_stderr) = std::env::var("LPM_TEST_SWIFT_RESOLVE_STDERR") {
                    eprintln!("{custom_stderr}");
                } else {
                    println!("Swift resolve stdout");
                    eprintln!("Swift resolve stderr");
                }
                if std::env::var_os("LPM_TEST_SWIFT_RESOLVE_PRINTS_CREDENTIALS").is_some() {
                    println!(
                        "Fetching https://x-access-token:RESOLVE-STDOUT-SECRET@github.com/org/private.git?token=STDOUT-QUERY-SECRET"
                    );
                    eprintln!(
                        "error: failed to clone https://x-access-token:\u{1b}[31mRESOLVE-STDERR-SECRET\u{1b}[0m@github.com/org/colored.git"
                    );
                }
            }
            std::process::exit(exit_code);
        }
        (Some("package-registry"), Some("set")) => {
            if std::env::var_os("LPM_TEST_SWIFT_SET_STDERR").is_some() {
                use std::io::Write as _;
                std::io::stderr()
                    .write_all(b"SwiftPM setup diagnostic\n")
                    .expect("write SwiftPM diagnostic");
            }
            let remaining: Vec<_> = args.collect();
            let scope = remaining
                .windows(2)
                .find(|pair| pair[0] == "--scope")
                .map(|pair| pair[1].as_str())
                .expect("package-registry set must include --scope");
            let registry_url = remaining
                .last()
                .expect("package-registry set must include a registry URL");
            let config_path = std::path::Path::new(".swiftpm/configuration/registries.json");
            std::fs::create_dir_all(config_path.parent().unwrap())
                .expect("create Swift registry configuration directory");
            std::fs::write(
                config_path,
                serde_json::to_vec(&serde_json::json!({
                    "registries": {
                        (scope): {
                            "url": registry_url
                        }
                    }
                }))
                .unwrap(),
            )
            .expect("write Swift registry configuration");
        }
        (Some("package-registry"), Some("login")) => {
            let remaining: Vec<_> = args.collect();
            if let Ok(path) = std::env::var("LPM_TEST_SWIFT_LOGIN_ARGS_PATH") {
                std::fs::write(
                    path,
                    serde_json::to_vec(&remaining).expect("serialize Swift login arguments"),
                )
                .expect("write Swift login arguments");
            }
            let token_file = remaining
                .windows(2)
                .find(|pair| pair[0] == "--token-file")
                .map(|pair| std::path::PathBuf::from(&pair[1]));
            if let Ok(path) = std::env::var("LPM_TEST_SWIFT_LOGIN_TOKEN_PATH") {
                let token = if let Some(token_file) = token_file.as_deref() {
                    std::fs::read_to_string(token_file).expect("read Swift login token file")
                } else {
                    remaining
                        .windows(2)
                        .find(|pair| pair[0] == "--token")
                        .map(|pair| pair[1].clone())
                        .unwrap_or_default()
                };
                std::fs::write(path, token).expect("write captured Swift login token");
            }
            #[cfg(unix)]
            if let Ok(path) = std::env::var("LPM_TEST_SWIFT_LOGIN_TOKEN_MODE_PATH") {
                use std::os::unix::fs::PermissionsExt;

                let mode = token_file
                    .as_deref()
                    .map(|token_file| {
                        std::fs::metadata(token_file)
                            .expect("read Swift login token file metadata")
                            .permissions()
                            .mode()
                            & 0o777
                    })
                    .map_or_else(|| "argv".to_string(), |mode| format!("{mode:o}"));
                std::fs::write(path, mode).expect("write Swift login token file mode");
            }
            #[cfg(unix)]
            if std::env::var_os("LPM_TEST_SWIFT_LOGIN_LOCKS_TOKEN_DIRECTORY").is_some() {
                use std::os::unix::fs::PermissionsExt;

                let directory = token_file
                    .as_deref()
                    .and_then(std::path::Path::parent)
                    .expect("Swift login must receive a token file");
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o555))
                    .expect("make the token file's directory read-only");
            }
            let exit_code = std::env::var("LPM_TEST_SWIFT_LOGIN_EXIT_CODE")
                .ok()
                .and_then(|value| value.parse::<i32>().ok())
                .unwrap_or(0);
            if exit_code != 0
                && let Ok(custom_stderr) = std::env::var("LPM_TEST_SWIFT_LOGIN_STDERR")
            {
                eprintln!("{custom_stderr}");
            }
            if exit_code == 0
                && std::env::var_os("LPM_TEST_SWIFT_LOGIN_SKIPS_AUTHENTICATION").is_none()
                && let Some(config_path) = remaining
                    .windows(2)
                    .find(|pair| pair[0] == "--config-path")
                    .map(|pair| std::path::Path::new(&pair[1]))
            {
                let address = remaining[0].split_once("://").unwrap().1;
                let (authority, path) = address.split_once('/').unwrap_or((address, ""));
                let login_path = format!("/{path}");
                std::fs::write(config_path.join("registries.json"), serde_json::to_vec(&serde_json::json!({
                        "version":1,"registries":{},"authentication":{authority:{"type":"token","loginAPIPath":login_path}}
                    })).unwrap()).unwrap();
            }
            std::process::exit(exit_code);
        }
        (Some("--version"), None) => println!("Swift version 6.4.0"),
        _ => std::process::exit(64),
    }
}

fn xcode() {
    use std::io::Write as _;
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let Ok(path) = std::env::var("LPM_TEST_XCODE_LOG") {
        writeln!(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap(),
            "{}",
            serde_json::to_string(&args).unwrap()
        )
        .unwrap();
    }
    if args.iter().any(|a| a == "-list") {
        println!(
            "{}",
            serde_json::json!({"workspace":{"schemes":["Custom QA"]},"project":{"schemes":["MyApp"],"configurations":["Debug","Release"]}})
        );
    } else if args.iter().any(|a| a == "-showBuildSettings") {
        let config = args
            .windows(2)
            .find(|a| a[0] == "-configuration")
            .map_or("Debug", |a| a[1].as_str());
        let data: serde_json::Value = std::env::var("LPM_TEST_XCODE_SETTINGS")
            .ok()
            .map(|s| serde_json::from_str(&s).unwrap())
            .unwrap_or(serde_json::json!({}));
        println!(
            "{}",
            serde_json::json!([{"target":"MyApp","buildSettings":data.get(config).cloned().unwrap_or(serde_json::json!({}))}])
        );
    } else if args.iter().any(|a| a == "-resolvePackageDependencies") {
        if let Ok(path) = std::env::var("LPM_TEST_XCODE_LOCKFILE") {
            std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
            std::fs::write(path, r#"{"version":3,"pins":[{"identity":"lpmdev.acme_swift-logger","state":{"version":"1.0.0"}}]}"#).unwrap();
        }
        std::process::exit(
            std::env::var("LPM_TEST_XCODE_EXIT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        );
    } else {
        std::process::exit(64);
    }
}

/// Synthesizes a `swift package show-dependencies --format json` payload from
/// the active Swift manifest in the current directory so tests without an
/// explicit `LPM_TEST_SWIFT_GRAPH` override get realistic direct registry roots.
fn synthesize_graph_from_active_manifest() -> String {
    let tools_version =
        std::env::var("LPM_TEST_SWIFT_TOOLS_VERSION").unwrap_or_else(|_| "6.4.0".to_owned());
    let parts: Vec<&str> = tools_version.split('.').collect();
    let major = parts.first().copied().unwrap_or("6");
    let minor = parts.get(1).copied().unwrap_or("4");
    let patch = parts.get(2).copied().unwrap_or("0");
    let candidates = [
        format!("Package@swift-{major}.{minor}.{patch}.swift"),
        format!("Package@swift-{major}.{minor}.swift"),
        format!("Package@swift-{major}.swift"),
        "Package.swift".to_owned(),
    ];
    let Some(content) = candidates
        .iter()
        .find_map(|name| std::fs::read_to_string(name).ok())
    else {
        return serde_json::json!({"identity": "consumer", "dependencies": []}).to_string();
    };
    let mut deps = Vec::new();
    let mut rest = content.as_str();
    while let Some(pos) = rest.find(".package(") {
        rest = &rest[pos + ".package(".len()..];
        let Some(end) = rest.find(')') else {
            break;
        };
        let args = &rest[..end];
        rest = &rest[end + 1..];
        let Some(id_pos) = args.find("id:") else {
            continue;
        };
        let after_id = &args[id_pos + 3..];
        let Some(id) = extract_first_quoted(after_id) else {
            continue;
        };
        let after_id_str = &after_id[after_id.find(&id).unwrap_or(0) + id.len() + 1..];
        let version = extract_first_quoted(after_id_str).unwrap_or_else(|| "1.0.0".to_owned());
        deps.push(serde_json::json!({
            "identity": id,
            "url": id,
            "version": version,
            "dependencies": [],
        }));
    }
    serde_json::json!({
        "identity": "consumer",
        "dependencies": deps,
    })
    .to_string()
}

fn extract_first_quoted(text: &str) -> Option<String> {
    let start = text.find('"')? + 1;
    let end = text[start..].find('"')?;
    Some(text[start..start + end].to_owned())
}
