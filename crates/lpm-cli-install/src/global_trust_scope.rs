use lpm_workspace::TrustedDependencies;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone)]
struct ScopedGlobalTrust {
    install_root: PathBuf,
    trusted_dependencies: TrustedDependencies,
}

tokio::task_local! {
    static SCOPED_GLOBAL_TRUST: ScopedGlobalTrust;
}

fn normalize_root(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Bind host-global script approvals strictly to `install_root` for the
/// duration of one global install or rebuild invocation.
///
/// Project installs never run inside this scope, and even inside the scope
/// approvals apply only when the evaluated `policy_dir` resolves to the exact
/// synthetic `install_root`.
pub async fn scope_global_trust<F: std::future::Future>(
    install_root: &Path,
    trusted_dependencies: TrustedDependencies,
    fut: F,
) -> F::Output {
    let scoped = ScopedGlobalTrust {
        install_root: normalize_root(install_root),
        trusted_dependencies,
    };
    SCOPED_GLOBAL_TRUST.scope(scoped, fut).await
}

/// Load the effective `SecurityPolicy` for `policy_dir` when a matching
/// invocation-scoped global trust context is active.
///
/// Checks the task-local slot before touching the filesystem so ordinary
/// project installs pay zero syscalls.
pub(crate) fn load_scoped_global_security_policy(
    policy_dir: &Path,
) -> Option<Arc<lpm_security::SecurityPolicy>> {
    SCOPED_GLOBAL_TRUST
        .try_with(|scoped| {
            let normalized = normalize_root(policy_dir);
            if scoped.install_root != normalized {
                return None;
            }
            let mut policy =
                lpm_security::SecurityPolicy::from_package_json(&policy_dir.join("package.json"));
            apply_trusted_entries(&scoped.trusted_dependencies, &mut policy);
            Some(Arc::new(policy))
        })
        .ok()
        .flatten()
}

fn apply_trusted_entries(
    scoped_trusted: &TrustedDependencies,
    policy: &mut lpm_security::SecurityPolicy,
) {
    let TrustedDependencies::Rich(global_entries) = scoped_trusted else {
        return;
    };
    if global_entries.is_empty() {
        return;
    }
    match &mut policy.trusted_dependencies {
        TrustedDependencies::Rich(existing) => {
            for (key, binding) in global_entries {
                existing
                    .entry(key.clone())
                    .or_insert_with(|| binding.clone());
            }
        }
        TrustedDependencies::Legacy(_) => {
            policy.trusted_dependencies = TrustedDependencies::Rich(global_entries.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[tokio::test]
    async fn global_trust_applies_only_to_bound_install_root() {
        let global_root = tempfile::tempdir().unwrap();
        let unrelated_project = tempfile::tempdir().unwrap();
        std::fs::write(
            global_root.path().join("package.json"),
            r#"{"private":true,"name":"@lpm-global/tool"}"#,
        )
        .unwrap();
        std::fs::write(
            unrelated_project.path().join("package.json"),
            r#"{"name":"app","version":"1.0.0"}"#,
        )
        .unwrap();

        let mut entries = HashMap::new();
        entries.insert(
            "esbuild@0.25.0".to_string(),
            lpm_workspace::TrustedDependencyBinding {
                integrity: Some("sha512-abc".into()),
                script_hash: Some("sha256-def".into()),
                ..Default::default()
            },
        );

        assert!(load_scoped_global_security_policy(global_root.path()).is_none());

        scope_global_trust(
            global_root.path(),
            TrustedDependencies::Rich(entries),
            async {
                assert!(load_scoped_global_security_policy(global_root.path()).is_some());
                assert!(load_scoped_global_security_policy(unrelated_project.path()).is_none());

                let global_policy =
                    crate::install::security_policy_with_workspace_denials(global_root.path());
                assert!(matches!(
                    global_policy.can_run_scripts_strict(
                        "esbuild",
                        "0.25.0",
                        Some("sha512-abc"),
                        Some("sha256-def"),
                    ),
                    lpm_workspace::TrustMatch::Strict
                ));
                assert!(!matches!(
                    global_policy.can_run_scripts_strict(
                        "esbuild",
                        "0.25.0",
                        Some("sha512-other"),
                        Some("sha256-def"),
                    ),
                    lpm_workspace::TrustMatch::Strict
                ));

                let project_policy = crate::install::security_policy_with_workspace_denials(
                    unrelated_project.path(),
                );
                assert!(matches!(
                    project_policy.can_run_scripts_strict(
                        "esbuild",
                        "0.25.0",
                        Some("sha512-abc"),
                        Some("sha256-def"),
                    ),
                    lpm_workspace::TrustMatch::NotTrusted
                ));
            },
        )
        .await;

        assert!(load_scoped_global_security_policy(global_root.path()).is_none());
    }
}
