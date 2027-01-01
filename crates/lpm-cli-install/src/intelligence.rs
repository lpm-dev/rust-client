//! LPM-Native Intelligence: re-exports AST scanning, phantom dependency
//! detection, and import verification from `lpm-ast`, and retains registry-backed
//! install quality warnings.

use futures::stream::{self, StreamExt};

pub use lpm_ast::{
    ImportVerification, PhantomDepResult, PhantomImport, ProjectAliases, SourceImport,
    SourcePathFilter, UnresolvedImport, analyze_phantom_deps_from_imports,
    detect_browser_polyfill_builtin_phantoms, detect_missing_transitive_types_phantoms,
    detect_phantom_deps, detect_phantom_deps_from_imports, extract_package_name,
    extract_package_name_str, parse_jsonc, scan_dependency_imports_checked, scan_source_imports,
    scan_source_imports_cancellable, scan_source_imports_checked, verify_imports,
    verify_imports_from_imports,
};

const INSTALL_QUALITY_CONCURRENCY: usize = 8;

// ─── Quality & Security Warnings ───────────────────────────────────

/// Warning about a package's quality or security during install.
#[derive(Debug)]
pub struct InstallWarning {
    pub package_name: String,
    pub version: String,
    pub severity: WarningSeverity,
    pub message: String,
}

#[derive(Debug)]
pub enum WarningSeverity {
    Info,
    Warning,
    Critical,
}

async fn fetch_install_quality_warning(
    client: &lpm_registry::RegistryClient,
    name: &str,
    version: &str,
    short: &str,
    quality_threshold: u32,
) -> Option<InstallWarning> {
    let quality = client.get_quality_for_install(short).await.ok()?;
    if quality.available == Some(false) {
        return None;
    }
    let score = quality.score?;
    if score >= quality_threshold {
        return None;
    }
    let severity = if score < 25 {
        WarningSeverity::Critical
    } else if score < 50 {
        WarningSeverity::Warning
    } else {
        WarningSeverity::Info
    };

    Some(InstallWarning {
        package_name: name.to_owned(),
        version: version.to_owned(),
        severity,
        message: format!("Quality score: {score}/100"),
    })
}

/// Generate quality/security warnings for installed packages.
///
/// Queries the registry for quality scores and surfaces any issues.
pub fn check_install_quality<'fut>(
    client: &'fut lpm_registry::RegistryClient,
    packages: &'fut [(String, String)],
    quality_threshold: u32,
) -> lpm_common::BoxFuture<'fut, Vec<InstallWarning>> {
    Box::pin(async move {
        let futs: Vec<_> = packages
            .iter()
            .filter_map(|(name, version)| {
                let short = name.strip_prefix("@lpm.dev/")?;
                Some(fetch_install_quality_warning(
                    client,
                    name.as_str(),
                    version.as_str(),
                    short,
                    quality_threshold,
                ))
            })
            .collect();

        let results: Vec<Option<InstallWarning>> = stream::iter(futs)
            .buffered(INSTALL_QUALITY_CONCURRENCY)
            .collect()
            .await;

        results.into_iter().flatten().collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn check_install_quality_fetches_concurrently_in_input_order() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        for (short, score, delay_ms) in [
            ("owner.alpha", 15, 60u64),
            ("owner.beta", 40, 0),
            ("owner.gamma", 80, 0),
        ] {
            let mut response = ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name": short,
                "available": true,
                "score": score,
            }));
            if delay_ms > 0 {
                response = response.set_delay(std::time::Duration::from_millis(delay_ms));
            }
            Mock::given(method("GET"))
                .and(path("/api/registry/quality"))
                .and(query_param("name", short))
                .respond_with(response)
                .expect(1)
                .mount(&server)
                .await;
        }

        let client = lpm_registry::RegistryClient::new().with_base_url(server.uri());
        let packages = vec![
            ("react".to_string(), "18.0.0".to_string()),
            ("@lpm.dev/owner.alpha".to_string(), "1.0.0".to_string()),
            ("@lpm.dev/owner.beta".to_string(), "2.0.0".to_string()),
            ("@lpm.dev/owner.gamma".to_string(), "3.0.0".to_string()),
        ];

        let warnings = check_install_quality(&client, &packages, 50).await;
        assert_eq!(warnings.len(), 2);
        assert_eq!(warnings[0].package_name, "@lpm.dev/owner.alpha");
        assert!(matches!(warnings[0].severity, WarningSeverity::Critical));
        assert_eq!(warnings[1].package_name, "@lpm.dev/owner.beta");
        assert!(matches!(warnings[1].severity, WarningSeverity::Warning));
    }
}
