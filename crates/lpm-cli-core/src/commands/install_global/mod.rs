//! `lpm install -g <pkg>` — persistent global install pipeline.
//!
//! Three-phase crash-safe transaction:
//!
//! 1. Pre-resolve via registry (no lock) — pick a concrete version,
//!    integrity, source. [`save_spec`] decides what
//!    `saved_spec` to persist. Then **acquire `.tx.lock`**, write
//!    INTENT to WAL, write `[pending.<pkg>]` to manifest with empty
//!    `commands` (the install pipeline discovers commands at step 2),
//!    release lock.
//! 2. Slow work, no global tx lock held. A tx-local in-flight lock
//!    prevents startup recovery from treating this live install as
//!    orphaned while still allowing unrelated global installs to
//!    overlap their fetch/link phases. Self-hosted install via
//!    `commands::install::run_with_options` against the per-package
//!    install root. After install, discover commands from the
//!    installed package's `package.json` `bin` field, then write the
//!    `.lpm-install-ready` marker. Marker is the load-bearing
//!    durability signal: its presence is the boundary between
//!    "rollback" and "roll forward."
//! 3. **Re-acquire `.tx.lock`**. Call [`validate_install_root`] which
//!    returns the marker's authoritative command list. Emit the bin
//!    shim triple for each command. Move `[pending.<pkg>]` into
//!    `[packages.<pkg>]` with the marker's commands. Append COMMIT to
//!    WAL. Release lock.
//!
//! Fresh-install, upgrade, collision resolution, and approve-scripts
//! capture are all supported (WAL-backed, crash-safe).

mod collision_ux;
mod commit;
mod display;
mod inner;
mod prepare;
mod resolve;
mod rollback;

pub use collision_ux::CollisionResolution;
pub(super) use commit::{
    apply_ownership_change_to_manifest, filter_remaining_pending_choices,
    manifest_on_disk_confirmed_uncommitted, merge_prior_pending_resolution, plan_resolution,
    restore_shims_after_failed_commit, validate_extra_aliases,
};
pub use inner::InstallGlobalOverrides;

use super::global_util::{
    GlobalBinClassification, classify_global_bin_commands, load_and_authorize_scoped_global_trust,
    mk_tx_id,
};
use crate::{install_ui, output};
use collision_ux::maybe_prompt_for_collisions;
use commit::{commit_locked, commit_pending_review_locked};
use display::{emit_post_install_blocked_warning, print_success};
use inner::do_install;
use lpm_common::{
    LpmError, LpmRoot, sanitize_for_terminal, with_exclusive_lock, with_exclusive_lock_async,
};
use lpm_registry::RegistryClient;
use prepare::prepare_locked;
use resolve::pre_resolve;
use rollback::{abandon_after_collision_prompt, rollback_after_install_failure};

#[allow(clippy::too_many_arguments)]
pub async fn run(
    client: &RegistryClient,
    spec: &str,
    resolution: CollisionResolution,
    json_output: bool,
    overrides: InstallGlobalOverrides,
) -> Result<(), LpmError> {
    let root = LpmRoot::from_env()?;
    let authorized_global_trust = load_and_authorize_scoped_global_trust(&root, json_output)?;
    // When the user explicitly runs `lpm install -g <tool>@latest`, allow
    // upgrading an existing global installation in-place through this pipeline
    // so every install override (`--before`, `--exact`, `--min-release-age`,
    // sandbox/linker/integrity flags, etc.) and the JSON envelope are preserved.
    let allow_upgrade_existing = matches!(
        crate::save_spec::parse_global_save_intent(spec),
        Ok((_, crate::save_spec::UserSaveIntent::DistTag(tag))) if tag == "latest"
    );
    // Use the injected client so registry flags and session config
    // propagate into the inner project-shaped install.
    let registry = client.clone_with_metadata_memory_cache();
    let release_age_policy =
        crate::release_age_selection::resolver_policy_for_project_with_excludes_and_before(
            &root.global_root(),
            overrides.min_release_age_override,
            &overrides.min_release_age_exclude,
            overrides.allow_new,
            overrides.before_cutoff_nanos,
            json_output,
        )?;

    // ─── Pre-resolve (no lock) ─────────────────────────────────────
    let global_root = root.global_root();
    let resolved = pre_resolve(
        &registry,
        spec,
        &release_age_policy,
        overrides.save_flags,
        &global_root,
    )
    .await?;
    if !json_output {
        let name_safe = sanitize_for_terminal(&resolved.name);
        let version_safe = sanitize_for_terminal(&resolved.version.to_string());
        output::info_line(crate::install_ui::terminal_line!(
            "{} resolved to {}",
            install_ui::bold(&name_safe),
            install_ui::dim(&version_safe)
        ));
    }

    let tx_id = mk_tx_id();
    let inflight_lock = lpm_global::inflight_tx_lock(&root, &tx_id);
    with_exclusive_lock_async(inflight_lock, async {
        // ─── Step 1: prepare under .tx.lock ────────────────────────────
        let prep = with_exclusive_lock(root.global_tx_lock(), || {
            prepare_locked(&root, &resolved, tx_id, allow_upgrade_existing)
        })?;

        // ─── Step 2: slow install (no global tx lock) ──────────────────
        if !json_output {
            let spec_safe = sanitize_for_terminal(spec);
            output::info_line(crate::install_ui::terminal_line!(
                "installing {}...",
                install_ui::bold(&spec_safe)
            ));
        }
        // Step 2 failures (network, resolution, extract, link) are
        // intentionally NOT cleaned up here: recovery's roll-back path on
        // the next `lpm` invocation sees the uncompleted INTENT,
        // validate_install_root returns MissingMarker, and roll-back
        // removes the pending row + cleans the install root. Single
        // cleanup code path, called from one place.
        let firewall_bypassed = do_install(
            &root,
            &registry,
            &prep,
            authorized_global_trust,
            json_output,
            &overrides,
        )
        .await?;
        let classification =
            match classify_global_bin_commands(&root, &prep.install_root, &prep.name) {
                Ok(c) => c,
                Err(e) => {
                    rollback_after_install_failure(&root, &prep, &e.to_string())?;
                    return Err(e);
                }
            };

        let (active, blocked_packages) = match classification {
            GlobalBinClassification::NoDeclaredBins => {
                let name_safe = sanitize_for_terminal(&prep.name);
                let reason = format!(
                    "package '{name_safe}' exposes no bin entries — `lpm install -g` is for executable tools. \
                     Install it as a project dep with `lpm install {name_safe}` and `require()`/`import` it."
                );
                rollback_after_install_failure(&root, &prep, &reason)?;
                return Err(LpmError::Global(reason));
            }
            GlobalBinClassification::InvalidDeclaredBins { invalid } => {
                let name_safe = sanitize_for_terminal(&prep.name);
                let detail: Vec<String> = invalid
                    .iter()
                    .map(|(cmd, why)| format!("{} ({why})", sanitize_for_terminal(cmd)))
                    .collect();
                let reason = format!(
                    "package '{name_safe}' declares only invalid bin entries: {}",
                    detail.join(", ")
                );
                rollback_after_install_failure(&root, &prep, &reason)?;
                return Err(LpmError::Global(reason));
            }
            GlobalBinClassification::NoMaterializedBins { declared } => {
                let name_safe = sanitize_for_terminal(&prep.name);
                let names: Vec<String> = declared
                    .iter()
                    .map(|c| sanitize_for_terminal(c))
                    .collect();
                let reason = format!(
                    "package '{name_safe}' declared command(s) ({}), none of which materialized as executable binaries.",
                    names.join(", ")
                );
                rollback_after_install_failure(&root, &prep, &reason)?;
                return Err(LpmError::Global(reason));
            }
            GlobalBinClassification::PendingScriptReview {
                pending_commands,
                blocked_packages,
            } => {
                if prep
                    .prior_upgrade
                    .as_ref()
                    .is_some_and(|prior| !prior.was_pending_script_review)
                {
                    let reason = format!(
                        "staged upgrade for '{}' has no materialized executable bin entries — keeping the previous working version",
                        sanitize_for_terminal(&prep.name)
                    );
                    rollback_after_install_failure(&root, &prep, &reason)?;
                    return Err(LpmError::Global(reason));
                }
                let effective_resolution = match prep.prior_upgrade.as_ref() {
                    Some(prior) if prior.has_pending_commands => merge_prior_pending_resolution(
                        &resolution,
                        &pending_commands,
                        &prior.pending_aliases,
                        &prior.pending_replace,
                    ),
                    _ => resolution,
                };
                // Snapshot validation, collision planning, finalized Intent,
                // and pending-review marker write all happen under `.tx.lock`.
                let active = with_exclusive_lock(root.global_tx_lock(), || {
                    commit_pending_review_locked(
                        &root,
                        &prep,
                        &pending_commands,
                        &effective_resolution,
                    )
                })?;
                (active, blocked_packages)
            }
            GlobalBinClassification::Ready {
                commands,
                pending_commands,
                blocked_packages,
            } => {
                // Preserve prior pending-review `--alias` / `--replace-bin`
                // choices when reinstalling a pending-review or partly-ready
                // tool, letting explicit CLI flags win. Track whether explicit
                // CLI flags were supplied so saved choices never disable
                // interactive prompting for NEW uncovered collisions.
                let has_explicit_cli_flags = !resolution.is_empty();
                let effective_resolution = match prep.prior_upgrade.as_ref() {
                    Some(prior) if prior.has_pending_commands => merge_prior_pending_resolution(
                        &resolution,
                        &commands,
                        &prior.pending_aliases,
                        &prior.pending_replace,
                    ),
                    _ => resolution,
                };

                // ─── Step 3a: TTY interactive prompt ───────────────────
                let resolution = match maybe_prompt_for_collisions(
                    &root,
                    &prep,
                    &commands,
                    effective_resolution,
                    has_explicit_cli_flags,
                    json_output,
                ) {
                    Ok(resolution) => resolution,
                    Err(outcome) => {
                        abandon_after_collision_prompt(&root, &prep, &outcome)?;
                        return Err(outcome);
                    }
                };

                // ─── Step 3b: validate + finalize Intent + marker + commit ─
                // Do NOT write the Ready marker before collision planning and
                // the finalized Intent are durable inside `commit_locked`.
                let mut active = with_exclusive_lock(root.global_tx_lock(), || {
                    commit_locked(&root, &prep, &commands, &pending_commands, &resolution)
                })?;
                active.pending_commands = pending_commands;
                (active, blocked_packages)
            }
        };

        // ─── Step 4: opportunistic tombstone sweep ─────────────
        crate::commands::global::run_opportunistic_sweep(&root);

        let skills = if overrides.no_skills {
            crate::dependency_skills::ReconcileReport::default()
        } else {
            crate::dependency_skills::reconcile_after_global_change(Some(&registry)).await
        };

        // ─── Step 5: PATH onboarding hint ──────────────────────
        let hint = crate::path_onboarding::maybe_show_path_hint(&root, json_output);

        // ─── Output ────────────────────────────────────────────────────
        print_success(
            &active,
            &blocked_packages,
            &hint,
            &firewall_bypassed,
            &skills,
            json_output,
        );

        // ─── Step 6: post-install blocked-scripts warning ──────
        emit_post_install_blocked_warning(&root, &prep, &active, json_output);

        Ok(())
    })
    .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lpm_global::PackageSource;
    use lpm_registry::RegistryClient;
    use std::path::Path;

    struct TestEnvGuard {
        _env: crate::test_env::ScopedEnv,
    }

    impl TestEnvGuard {
        fn set(home: &Path, lpm_home: &Path, registry_url: &str) -> Self {
            Self {
                _env: crate::test_env::ScopedEnv::set([
                    ("HOME", home.as_os_str().to_owned()),
                    ("LPM_HOME", lpm_home.as_os_str().to_owned()),
                    ("LPM_REGISTRY_URL", registry_url.into()),
                    // This test asserts v1 store-pipeline interactions
                    // such as tarball fetch counts and wrapper layout.
                    ("LPM_STORE_VERSION", "v1".into()),
                ]),
            }
        }
    }

    fn tarball_route(name: &str, version: &str) -> String {
        let sanitized = name.trim_start_matches('@').replace('/', "-");
        format!("/tarballs/{sanitized}-{version}.tgz")
    }

    fn append_tar_entry(
        builder: &mut tar::Builder<flate2::write::GzEncoder<Vec<u8>>>,
        path: &str,
        bytes: &[u8],
        mode: u32,
    ) {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(mode);
        header.set_cksum();
        builder.append_data(&mut header, path, bytes).unwrap();
    }

    fn make_mock_tarball(
        package_name: &str,
        version: &str,
        bin_entries: &[(&str, &str)],
    ) -> Vec<u8> {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        let mut pkg_json = serde_json::json!({
            "name": package_name,
            "version": version,
        });
        if !bin_entries.is_empty() {
            let bin_map = bin_entries
                .iter()
                .map(|(command, path)| {
                    (
                        (*command).to_string(),
                        serde_json::Value::String((*path).to_string()),
                    )
                })
                .collect::<serde_json::Map<String, serde_json::Value>>();
            pkg_json
                .as_object_mut()
                .unwrap()
                .insert("bin".into(), serde_json::Value::Object(bin_map));
        }
        let pkg_json_bytes = serde_json::to_vec(&pkg_json).unwrap();
        append_tar_entry(&mut builder, "package/package.json", &pkg_json_bytes, 0o644);

        for (_, path) in bin_entries {
            append_tar_entry(
                &mut builder,
                &format!("package/{path}"),
                b"#!/usr/bin/env node\nconsole.log('ok')\n",
                0o755,
            );
        }

        let encoder = builder.into_inner().unwrap();
        encoder.finish().unwrap()
    }

    fn sri_for(bytes: &[u8]) -> String {
        use base64::Engine;
        use sha2::Digest;

        let digest = sha2::Sha512::digest(bytes);
        format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode(digest)
        )
    }

    fn make_version_metadata(
        name: &str,
        version: &str,
        dependencies: &[(&str, &str)],
        tarball_url: String,
        integrity: String,
    ) -> lpm_registry::VersionMetadata {
        lpm_registry::VersionMetadata {
            name: name.to_string(),
            version: version.to_string(),
            engines: Default::default(),
            dependencies: dependencies
                .iter()
                .map(|(dep_name, dep_range)| (dep_name.to_string(), dep_range.to_string()))
                .collect(),
            dist: Some(lpm_registry::DistInfo {
                tarball: Some(tarball_url),
                integrity: Some(integrity),
                shasum: None,
                ..Default::default()
            }),
            ..lpm_registry::VersionMetadata::default()
        }
    }

    fn make_package_metadata(
        name: &str,
        versions: Vec<lpm_registry::VersionMetadata>,
    ) -> lpm_registry::PackageMetadata {
        let latest = versions
            .last()
            .map(|version| version.version.clone())
            .expect("mock package metadata must include at least one version");

        lpm_registry::PackageMetadata {
            name: name.to_string(),
            description: None,
            license: None,
            homepage: None,
            dist_tags: std::collections::HashMap::from([("latest".to_string(), latest.clone())]),
            versions: versions
                .into_iter()
                .map(|version| (version.version.clone(), version))
                .collect(),
            time: Default::default(),
            modified: None,
            downloads: None,
            distribution_mode: None,
            package_type: None,
            latest_version: Some(latest),
            latest_hint: Default::default(),
            ecosystem: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn run_installs_cypress_subset_with_real_multiconflict_tree() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path as match_path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        #[derive(Clone)]
        struct ChangingMetadata {
            request_count: Arc<AtomicUsize>,
            original: lpm_registry::PackageMetadata,
            changed: lpm_registry::PackageMetadata,
        }

        impl Respond for ChangingMetadata {
            fn respond(&self, _request: &Request) -> ResponseTemplate {
                let metadata = if self.request_count.fetch_add(1, Ordering::SeqCst) == 0 {
                    &self.original
                } else {
                    &self.changed
                };
                ResponseTemplate::new(200).set_body_json(metadata)
            }
        }

        let server = MockServer::start().await;
        let sandbox = tempfile::tempdir().unwrap();
        let home_dir = sandbox.path().join("home");
        let lpm_home = sandbox.path().join("lpm-home");
        std::fs::create_dir_all(&home_dir).unwrap();
        std::fs::create_dir_all(&lpm_home).unwrap();
        let _env = TestEnvGuard::set(&home_dir, &lpm_home, &server.uri());

        let package_specs = [
            ("cypress", "15.13.1", vec![("cypress", "bin/cypress.js")]),
            ("@cypress/xvfb", "1.2.4", vec![]),
            ("debug", "3.2.7", vec![]),
            ("debug", "4.3.4", vec![]),
            ("chalk", "4.1.2", vec![]),
            ("supports-color", "7.2.0", vec![]),
            ("supports-color", "8.1.1", vec![]),
        ];

        let tarballs: std::collections::HashMap<(String, String), Vec<u8>> = package_specs
            .iter()
            .map(|(name, version, bins)| {
                (
                    ((*name).to_string(), (*version).to_string()),
                    make_mock_tarball(name, version, bins),
                )
            })
            .collect();

        for ((name, version), tarball) in &tarballs {
            Mock::given(method("GET"))
                .and(match_path(tarball_route(name, version)))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(tarball.clone()))
                .expect(1)
                .mount(&server)
                .await;
        }

        let cypress_metadata = make_package_metadata(
            "cypress",
            vec![make_version_metadata(
                "cypress",
                "15.13.1",
                &[
                    ("@cypress/xvfb", "1.2.4"),
                    ("chalk", "4.1.2"),
                    ("debug", "4.3.4"),
                    ("supports-color", "8.1.1"),
                ],
                format!("{}{}", server.uri(), tarball_route("cypress", "15.13.1")),
                sri_for(&tarballs[&("cypress".to_string(), "15.13.1".to_string())]),
            )],
        );
        let xvfb_metadata = make_package_metadata(
            "@cypress/xvfb",
            vec![make_version_metadata(
                "@cypress/xvfb",
                "1.2.4",
                &[("debug", "3.2.7")],
                format!(
                    "{}{}",
                    server.uri(),
                    tarball_route("@cypress/xvfb", "1.2.4")
                ),
                sri_for(&tarballs[&("@cypress/xvfb".to_string(), "1.2.4".to_string())]),
            )],
        );
        let debug_metadata = make_package_metadata(
            "debug",
            vec![
                make_version_metadata(
                    "debug",
                    "3.2.7",
                    &[],
                    format!("{}{}", server.uri(), tarball_route("debug", "3.2.7")),
                    sri_for(&tarballs[&("debug".to_string(), "3.2.7".to_string())]),
                ),
                make_version_metadata(
                    "debug",
                    "4.3.4",
                    &[],
                    format!("{}{}", server.uri(), tarball_route("debug", "4.3.4")),
                    sri_for(&tarballs[&("debug".to_string(), "4.3.4".to_string())]),
                ),
            ],
        );
        let chalk_metadata = make_package_metadata(
            "chalk",
            vec![make_version_metadata(
                "chalk",
                "4.1.2",
                &[("supports-color", "7.2.0")],
                format!("{}{}", server.uri(), tarball_route("chalk", "4.1.2")),
                sri_for(&tarballs[&("chalk".to_string(), "4.1.2".to_string())]),
            )],
        );
        let supports_color_metadata = make_package_metadata(
            "supports-color",
            vec![
                make_version_metadata(
                    "supports-color",
                    "7.2.0",
                    &[],
                    format!(
                        "{}{}",
                        server.uri(),
                        tarball_route("supports-color", "7.2.0")
                    ),
                    sri_for(&tarballs[&("supports-color".to_string(), "7.2.0".to_string())]),
                ),
                make_version_metadata(
                    "supports-color",
                    "8.1.1",
                    &[],
                    format!(
                        "{}{}",
                        server.uri(),
                        tarball_route("supports-color", "8.1.1")
                    ),
                    sri_for(&tarballs[&("supports-color".to_string(), "8.1.1".to_string())]),
                ),
            ],
        );

        // `install_global::run` drives the orchestration in
        // `install.rs::run_with_options`, which builds a `BfsWalker` that
        // reads `RouteMode::from_env_or_default()`. Default in the
        // shipped binary is `Direct` — the walker hits `npm_registry_url`
        // for npm packages, not `base_url/api/registry/{name}`. We mount
        // each per-package metadata response at BOTH the proxy path and
        // the npm-direct path, and point `npm_registry_url` at the same
        // mock so the test is mode-agnostic: Direct hits `/cypress` on
        // the mock, Proxy hits `/api/registry/cypress`, either way the
        // same response lands.
        //
        // We drop the `.expect(1)` counts on individual GETs — the
        // walker may or may not issue a per-package GET depending on
        // the shared-cache + batch-metadata interplay. The install's
        // correctness is asserted by the `run(...)` return + manifest
        // shape below, not by a specific per-mock call count.
        let mut changed_cypress_metadata = cypress_metadata.clone();
        changed_cypress_metadata
            .versions
            .get_mut("15.13.1")
            .and_then(|version| version.dist.as_mut())
            .expect("cypress distribution metadata")
            .integrity = Some("sha512-registry-changed-after-planning".to_string());
        let cypress_metadata_requests = Arc::new(AtomicUsize::new(0));
        for route in ["/cypress", "/api/registry/cypress"] {
            Mock::given(method("GET"))
                .and(match_path(route))
                .respond_with(ChangingMetadata {
                    request_count: Arc::clone(&cypress_metadata_requests),
                    original: cypress_metadata.clone(),
                    changed: changed_cypress_metadata.clone(),
                })
                .mount(&server)
                .await;
        }

        let per_package = [
            ("@cypress/xvfb", &xvfb_metadata),
            ("debug", &debug_metadata),
            ("chalk", &chalk_metadata),
            ("supports-color", &supports_color_metadata),
        ];
        for (name, metadata) in per_package {
            // LPM proxy path (Proxy mode).
            Mock::given(method("GET"))
                .and(match_path(format!("/api/registry/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
                .mount(&server)
                .await;
            // npm-direct path (Direct mode, the shipped default).
            Mock::given(method("GET"))
                .and(match_path(format!("/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
                .mount(&server)
                .await;
            if name.contains('/') {
                let encoded = name.replace('/', "%2f");
                Mock::given(method("GET"))
                    .and(match_path(format!("/{encoded}")))
                    .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
                    .mount(&server)
                    .await;
            }
        }

        let batch_body = serde_json::json!({
            "packages": {
                "cypress": cypress_metadata,
                "@cypress/xvfb": xvfb_metadata,
                "debug": debug_metadata,
                "chalk": chalk_metadata,
                "supports-color": supports_color_metadata,
            }
        });

        Mock::given(method("POST"))
            .and(match_path("/api/registry/batch-metadata"))
            .respond_with(ResponseTemplate::new(200).set_body_json(batch_body))
            .mount(&server)
            .await;

        run(
            &RegistryClient::new()
                .with_base_url(server.uri())
                .with_npm_registry_url(server.uri()),
            "cypress@15.13.1",
            CollisionResolution::default(),
            true,
            InstallGlobalOverrides::default(),
        )
        .await
        .expect("install -g should succeed for the real cypress multi-conflict subset");

        let root = lpm_common::LpmRoot::from_dir(&lpm_home);
        let manifest = lpm_global::read_for(&root).unwrap();
        let entry = manifest
            .packages
            .get("cypress")
            .expect("cypress must be committed to the global manifest");
        assert_eq!(entry.resolved, "15.13.1");
        assert_eq!(entry.saved_spec, "15.13.1");
        assert_eq!(entry.source, PackageSource::UpstreamNpm);
        assert_eq!(entry.commands, vec!["cypress"]);

        let root_metadata_requests = cypress_metadata_requests.load(Ordering::SeqCst);
        assert_eq!(
            root_metadata_requests, 1,
            "the inner resolver must reuse the pinned metadata when the release cooldown is disabled"
        );

        let install_root = root.install_root_for("cypress", "15.13.1");
        let lockfile = lpm_lockfile::Lockfile::read_from_file(&install_root.join("lpm.lock"))
            .expect("read global install lockfile");
        let locked_root = lockfile
            .packages
            .iter()
            .find(|package| package.name == "cypress" && package.version == "15.13.1")
            .expect("root package lock row");
        assert_eq!(
            locked_root.integrity.as_deref(),
            Some(entry.integrity.as_str())
        );
        match lpm_global::validate_install_root(&install_root, Some(&["cypress".into()])).unwrap() {
            lpm_global::InstallRootStatus::Ready { commands } => {
                assert_eq!(commands, vec!["cypress"]);
            }
            other => panic!("expected ready install root, got {other:?}"),
        }
    }
}
