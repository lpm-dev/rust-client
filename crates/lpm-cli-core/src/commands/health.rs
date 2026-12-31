use std::time::{Duration, Instant};

use lpm_common::LpmError;
use lpm_registry::RegistryClient;

use crate::install_ui;

const HEALTH_DEADLINE: Duration = Duration::from_secs(5);

pub async fn run(
    client: &RegistryClient,
    registry_url: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    let start = Instant::now();
    let health_result =
        tokio::time::timeout(HEALTH_DEADLINE, client.diagnostic_health_check_once())
            .await
            .unwrap_or_else(|_| {
                Err(LpmError::Network(format!(
                    "registry health check exceeded its {}-second deadline",
                    HEALTH_DEADLINE.as_secs()
                )))
            });
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let display_registry_url = install_ui::safe_url_origin(registry_url);

    match health_result {
        Ok(probe) if probe.ok => {
            if json_output {
                let json = serde_json::json!({
                    "success": true,
                    "healthy": true,
                    "http_status": probe.status,
                    "registry_url": display_registry_url,
                    "response_time_ms": elapsed_ms,
                });
                let output = serde_json::to_string_pretty(&json).map_err(LpmError::Json)?;
                println!("{output}");
            } else {
                print_health_table(&display_registry_url, HealthDisplay::Healthy, elapsed_ms);
                install_ui::done("Registry is reachable");
            }
        }
        Ok(probe) => {
            let (warn_detail, error_message) = if probe.status == 404 {
                (
                    format!(
                        "Registry at {display_registry_url} responded with HTTP 404 — server is reachable, but does not expose /api/registry/health"
                    ),
                    format!(
                        "registry at {display_registry_url} is reachable, but does not expose /api/registry/health"
                    ),
                )
            } else {
                (
                    format!(
                        "Registry at {display_registry_url} responded with HTTP {} on /api/registry/health",
                        probe.status
                    ),
                    format!("registry at {display_registry_url} failed /api/registry/health check"),
                )
            };
            if !json_output {
                print_health_table(
                    &display_registry_url,
                    HealthDisplay::HttpStatus(probe.status),
                    elapsed_ms,
                );
                install_ui::warn_untrusted(&warn_detail);
            }
            return Err(LpmError::Http {
                status: probe.status,
                message: error_message,
            });
        }
        Err(error) => {
            if !json_output {
                print_health_table(
                    &display_registry_url,
                    HealthDisplay::Unreachable,
                    elapsed_ms,
                );
                install_ui::warn_untrusted(&format!(
                    "Registry at {} is unreachable",
                    display_registry_url
                ));
            }
            return Err(error);
        }
    }

    Ok(())
}

enum HealthDisplay {
    Healthy,
    HttpStatus(u16),
    Unreachable,
}

fn print_health_table(registry_url: &str, display: HealthDisplay, elapsed_ms: u64) {
    let status = match display {
        HealthDisplay::Healthy => format!(
            "{} {}",
            install_ui::bullet(true),
            install_ui::status_ok("healthy")
        ),
        HealthDisplay::HttpStatus(code) => format!(
            "{} {}",
            install_ui::bullet(false),
            install_ui::red(&format!("HTTP {code}"))
        ),
        HealthDisplay::Unreachable => format!(
            "{} {}",
            install_ui::bullet(false),
            install_ui::red("unreachable")
        ),
    };

    use std::io::Write as _;
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(
        stderr,
        "  {:<8} {}",
        install_ui::dim("Registry"),
        install_ui::url(registry_url)
    );
    let _ = writeln!(stderr, "  {:<8} {}", install_ui::dim("Status"), status);
    let _ = writeln!(
        stderr,
        "  {:<8} {}",
        install_ui::dim("Response"),
        install_ui::status_ok(&format!("{elapsed_ms} ms"))
    );
}
