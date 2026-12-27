use std::path::Path;

use crate::doctor_catalog;

use super::check::Check;

/// Run the shared manifest-compat detector against the workspace root
/// manifest and surface each finding as its own coded `Check::warn`.
///
/// Source of truth: [`crate::engine_check::filter_manifest_compat_issues`].
/// The same filtered detector drives the install-time stderr warnings emitted
/// from `engine_check::enforce`, so the human surface and the JSON surface
/// always agree (including byte-identical migrated `pnpm.patchedDependencies`).
///
/// Returns an empty Vec when there are no issues, when there's no
/// workspace root (`lpm add` plain-source-copy edge case), or when the
/// manifest is unreadable / malformed (other doctor checks already
/// flag those — adding a duplicate failure here would be noise).
///
/// Each issue's `code` is preserved verbatim as the `Check.code`, so
/// `lpm doctor --json` consumers can match on `pnpm_overrides_drift`,
/// `engines_pnpm_ignored`, etc.
pub(super) fn check_manifest_compat(
    root_dir: &Path,
    root_package: &lpm_workspace::PackageJson,
) -> Vec<Check> {
    crate::engine_check::filter_manifest_compat_issues(root_dir, root_package)
        .into_iter()
        .filter_map(|issue| {
            let entry = match doctor_catalog::manifest_compat_entry(issue.code) {
                Some(entry) => entry,
                None => {
                    // Orphan code: lpm-workspace declared a new
                    // manifest-compat code without a matching CLI-side
                    // wrapper in `MANIFEST_COMPAT_ENTRIES`. The
                    // cross-crate parity test in `lpm-cli`
                    // (`manifest_compat_entries_cover_workspace_catalog`)
                    // pins this at unit-test time; the `debug_assert!`
                    // here is a runtime tripwire so debug builds fail
                    // loudly if the parity test is ever bypassed.
                    debug_assert!(
                        false,
                        "orphan manifest-compat code `{}` — \
                         `lpm_workspace::MANIFEST_COMPAT_CATALOG` declares it \
                         but `lpm_cli::doctor_catalog::MANIFEST_COMPAT_ENTRIES` \
                         is missing the corresponding `pub static CheckEntry` \
                         wrapper. Add the wrapper or `lpm doctor` will \
                         silently drop the issue.",
                        issue.code,
                    );
                    return None;
                }
            };
            let detail = format!("{}. {}", issue.detail, issue.remediation);
            let check = match issue.severity {
                lpm_workspace::ManifestCompatSeverity::Warn => Check::warn(entry, &detail),
                lpm_workspace::ManifestCompatSeverity::Info => Check::pass(entry, &detail),
            };
            Some(check)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_manifest_compat_suppresses_byte_identical_migrated_pnpm_patches_and_flags_drift() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("vendor-patches")).unwrap();
        std::fs::create_dir_all(dir.path().join("patches")).unwrap();
        let patch_bytes = b"--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-old\n+new\n";
        std::fs::write(
            dir.path().join("vendor-patches/ms-custom.patch"),
            patch_bytes,
        )
        .unwrap();
        std::fs::write(dir.path().join("patches/ms@2.1.3.patch"), patch_bytes).unwrap();
        std::fs::write(
            dir.path().join("pnpm-workspace.yaml"),
            "patchedDependencies:\n  ms@2.1.3: ./vendor-patches/ms-custom.patch\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            serde_json::json!({
                "name": "app",
                "version": "1.0.0",
                "lpm": {
                    "patchedDependencies": {
                        "ms@2.1.3": {
                            "path": "patches/ms@2.1.3.patch",
                            "integrity": "sha256-0000000000000000000000000000000000000000000000000000000000000000"
                        }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let mut pkg = lpm_workspace::read_package_json(&dir.path().join("package.json")).unwrap();
        lpm_workspace::merge_standalone_pnpm_workspace_package_extensions(dir.path(), &mut pkg)
            .unwrap();

        let checks = check_manifest_compat(dir.path(), &pkg);
        let codes: Vec<_> = checks.iter().map(Check::code).collect();
        assert!(
            !codes.contains(&"pnpm_patches_drift"),
            "byte-identical migrated patch must not emit pnpm_patches_drift in doctor: {codes:?}"
        );

        std::fs::write(
            dir.path().join("vendor-patches/ms-custom.patch"),
            b"--- a/index.js\n+++ b/index.js\n+drifted\n",
        )
        .unwrap();
        let drifted_checks = check_manifest_compat(dir.path(), &pkg);
        let drifted_codes: Vec<_> = drifted_checks.iter().map(Check::code).collect();
        assert!(
            drifted_codes.contains(&"pnpm_patches_drift"),
            "drifted patch content must emit pnpm_patches_drift in doctor: {drifted_codes:?}"
        );
    }
}
