use super::*;

async fn assert_cancelled_blocking_route_retains_extraction_capacity(url_route: bool) {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/archive.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("{}/archive.tgz", server.uri());
    let mut package = if url_route {
        install_package_for_tarball(&url, Some(&integrity))
    } else {
        let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
        package.source = format!("registry+{}", server.uri());
        package.integrity = Some(integrity);
        package.tarball_url = Some(url);
        package
    };
    package.metadata_checked_for_tarball = true;
    let root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(root.path());
    let store_v2 = lpm_store::v2::Store::at(root.path().join("v2"));
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(server.uri()));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let gate = Arc::new(super::super::test_support::BlockingExtractGate {
        started: Mutex::new(Some(started_tx)),
        resume: Mutex::new(resume_rx),
        finished: Mutex::new(Some(finished_tx)),
    });
    let capacity = Arc::new(FetchExtractCapacity::with_worker_gate(1, gate));
    let limiter = Some(Arc::clone(&capacity));
    let task = tokio::spawn(async move {
        if url_route {
            fetch_and_store_tarball_url(
                &client,
                &store,
                Some(&store_v2),
                &package,
                0,
                install_pkg_acquire_permit(),
                &limiter,
            )
            .await
        } else {
            fetch_and_store_streaming(
                &client,
                &RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
                &store,
                StreamTarget::V1,
                &package,
                0,
                ArtifactSelection::LockfileReplay,
                &Arc::new(GateStats::default()),
                install_pkg_acquire_permit(),
                &limiter,
                ManagedInstallAccounting,
                None,
            )
            .await
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), started_rx)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(matches!(task.await, Err(error) if error.is_cancelled()));
    let retained = capacity.available_permits() == 0;
    resume_tx.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), finished_rx)
        .await
        .unwrap()
        .unwrap();
    let permit = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        handoff_file_download_to_extract(
            install_pkg_acquire_permit(),
            &Some(Arc::clone(&capacity)),
            None,
            url_route,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    drop(permit);
    assert_eq!(capacity.available_permits(), 1);
    assert!(
        retained,
        "cancelling a waiter must retain capacity until its blocking extraction finishes"
    );
    server.verify().await;
}

#[tokio::test]
async fn cancelled_url_extraction_retains_capacity_until_worker_finishes() {
    assert_cancelled_blocking_route_retains_extraction_capacity(true).await;
}

#[tokio::test]
async fn cancelled_v1_extraction_retains_capacity_until_worker_finishes() {
    assert_cancelled_blocking_route_retains_extraction_capacity(false).await;
}

#[test]
fn event_link_target_index_preserves_same_artifact_instances() {
    let first_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        "registry+npm",
        "root/first/plugin",
    );
    let second_id = lpm_common::PackageInstanceId::derive(
        "plugin",
        "1.0.0",
        "registry+npm",
        "root/second/plugin",
    );
    let mut first_package = fake_pkg("plugin", "1.0.0", false);
    first_package.instance_id = Some(first_id);
    let mut second_package = first_package.clone();
    second_package.instance_id = Some(second_id);
    let packages = [first_package, second_package];
    let link_target = lpm_linker::LinkTarget {
        name: "plugin".to_string(),
        version: "1.0.0".to_string(),
        store_path: std::path::PathBuf::new(),
        dependencies: Vec::new(),
        aliases: HashMap::new(),
        is_direct: false,
        root_link_names: Some(Vec::new()),
        wrapper_id: None,
        materialization: lpm_linker::Materialization::CasBacked,
        peers: Vec::new(),
        patch_fingerprint: None,
    };
    let targets = [first_id, second_id].map(|instance_id| {
        Arc::new(lpm_linker::v2::V2Target {
            instance_id,
            target: Arc::new(link_target.clone()),
            dependency_targets: HashMap::new(),
            peer_targets: HashMap::new(),
            source_sri: "sha512-fixture".to_string(),
            runtime_abi: None,
            script_scope: None,
            project_scope: None,
            project_scope_writes_beside_only: false,
            verified_object_integrity: None,
            fresh_object: None,
            warm_object_hints: None,
        })
    });

    let indexed = super::super::fetch::event_link_targets_by_instance(&packages, &targets)
        .expect("exact instances must remain addressable");

    assert_eq!(indexed.len(), 2);
}

#[tokio::test]
async fn buffered_tarball_reader_rejects_chunked_body_above_compressed_size_limit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 1024];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\n1234\r\n4\r\n5678\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
    });
    let response = reqwest::get(format!("http://{address}/package.tgz"))
        .await
        .unwrap();

    let error = read_buffered_tarball_body(response, 7)
        .await
        .expect_err("chunked tarball must stop at the compressed-size limit");

    assert!(error.to_string().contains("maximum compressed size"));
    assert!(
        matches!(&error, lpm_registry::TarballBodyError::Fatal(inner) if inner.error_code() == "archive"),
        "{error}"
    );
}

#[test]
fn locked_provenance_name_index_preserves_prefixes_and_scopes() {
    let evidence = lpm_lockfile::LockedProvenance {
        snapshot: lpm_common::ProvenanceSnapshot {
            present: true,
            ..Default::default()
        },
        subject_name: "pkg:npm/foobar@1.0.0".to_string(),
        subject_sha512: "00".repeat(64),
        integrated_time_secs: 1,
        log_id: "log".to_string(),
        log_index: 1,
        bundle_sha256: format!("sha256-{}", "00".repeat(32)),
    };
    let provenance = std::collections::BTreeMap::from([
        (
            "foobar@1.0.0#r-0123456789abcdef".to_string(),
            evidence.clone(),
        ),
        (
            "@scope/widget@2.0.0#r-fedcba9876543210".to_string(),
            evidence,
        ),
    ]);
    let names = locked_provenance_names(&provenance);

    assert!(names.contains("foobar"));
    assert!(names.contains("@scope/widget"));
    assert!(!names.contains("foo"));
    assert!(!names.contains("widget"));
}

#[test]
fn speculative_picker_uses_slim_metadata_for_dist_tags_and_transitive_deps() {
    let slim = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "fixture",
        "description": "large field that speculation does not need",
        "readme": "also intentionally dropped",
        "dist-tags": {
            "latest": "2.0.0"
        },
        "versions": {
            "1.0.0": {
                "name": "fixture",
                "version": "1.0.0",
                "dependencies": {
                    "left-pad": "^1.0.0"
                },
                "dist": {
                    "tarball": "https://registry.example/fixture-1.0.0.tgz",
                    "integrity": "sha512-one"
                }
            },
            "2.0.0": {
                "name": "fixture",
                "version": "2.0.0",
                "dependencies": {
                    "chalk": "^5.0.0"
                },
                "dist": {
                    "tarball": "https://registry.example/fixture-2.0.0.tgz",
                    "integrity": "sha512-two"
                }
            }
        }
    })));

    assert_eq!(
        pick_speculative_version(&slim, "latest"),
        Some((
            "2.0.0".to_string(),
            "https://registry.example/fixture-2.0.0.tgz".to_string(),
            Some("sha512-two".to_string()),
        ))
    );
    assert_eq!(
        pick_speculative_version(&slim, "^1.0.0"),
        Some((
            "1.0.0".to_string(),
            "https://registry.example/fixture-1.0.0.tgz".to_string(),
            Some("sha512-one".to_string()),
        ))
    );
    assert_eq!(
        slim.info
            .dependency("1.0.0", "left-pad")
            .map(|dependency| dependency.range),
        Some("^1.0.0")
    );
}

#[test]
fn speculative_version_picker_skips_versions_blocked_by_min_release_age() {
    let slim = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "fixture",
        "modified": "2025-01-03T00:00:00.000Z",
        "dist-tags": { "latest": "2.0.0" },
        "time": {
            "modified": "2025-01-03T00:00:00.000Z",
            "1.0.0": "2024-12-01T00:00:00.000Z",
            "2.0.0": "2025-01-03T00:00:00.000Z"
        },
        "versions": {
            "1.0.0": {
                "name": "fixture",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://registry.example/fixture-1.0.0.tgz",
                    "integrity": "sha512-one"
                }
            },
            "2.0.0": {
                "name": "fixture",
                "version": "2.0.0",
                "dist": {
                    "tarball": "https://registry.example/fixture-2.0.0.tgz",
                    "integrity": "sha512-two"
                }
            }
        }
    })));
    let policy = lpm_resolver::ResolverPolicy::new_with_release_age_excludes_at_unix(
        86_400,
        Default::default(),
        std::iter::empty(),
        1_735_862_400,
    );

    let picked =
        super::super::fetch::pick_speculative_version_with_policy("fixture", &slim, "*", &policy);
    assert_eq!(
        picked,
        Some((
            "1.0.0".to_string(),
            "https://registry.example/fixture-1.0.0.tgz".to_string(),
            Some("sha512-one".to_string()),
        ))
    );
}

#[test]
fn speculative_dependency_enqueue_rewrites_aliases_and_includes_optional_deps() {
    let slim = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "fixture",
        "dist-tags": {
            "latest": "1.0.0"
        },
        "versions": {
            "1.0.0": {
                "name": "fixture",
                "version": "1.0.0",
                "dependencies": {
                    "plain": "^1.0.0",
                    "alias-local": "npm:alias-target@^2.0.0"
                },
                "optionalDependencies": {
                    "optional-only": "^3.0.0"
                },
                "dist": {
                    "tarball": "https://registry.example/fixture-1.0.0.tgz",
                    "integrity": "sha512-one"
                }
            }
        }
    })));
    let mut queue = Vec::new();

    push_speculative_dependencies(&slim, "1.0.0", 2, &mut queue);

    let actual: std::collections::BTreeSet<_> = queue.into_iter().collect();
    let expected = std::collections::BTreeSet::from([
        ("alias-target".to_string(), "^2.0.0".to_string(), 2, false),
        ("plain".to_string(), "^1.0.0".to_string(), 2, false),
        ("optional-only".to_string(), "^3.0.0".to_string(), 2, false),
    ]);
    assert_eq!(actual, expected);
}

#[test]
fn speculative_dependency_enqueue_skips_bundled_packages() {
    let slim = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "parent",
        "versions": {"1.0.0": {
            "name": "parent", "version": "1.0.0",
            "dependencies": {"bundled": "1.0.0"}, "bundleDependencies": ["bundled"]
        }}
    })));
    let mut queue = Vec::new();
    push_speculative_dependencies(&slim, "1.0.0", 2, &mut queue);
    assert!(
        queue.is_empty(),
        "bundled dependency bytes already belong to the parent tarball"
    );
}

fn speculation_snapshot(
    name: &str,
    versions: &[&str],
    partial: bool,
    dependencies: serde_json::Value,
) -> SpeculativePackageMetadata {
    let versions = versions.iter().map(|version| ((*version).to_string(), serde_json::json!({
        "name": name, "version": version, "dependencies": dependencies,
        "dist": {"tarball": format!("https://example.invalid/{name}-{version}.tgz"), "integrity": "sha512-test"}
    }))).collect::<serde_json::Map<_, _>>();
    let mut snapshot = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": name, "versions": versions
    })));
    Arc::make_mut(&mut snapshot.info).versions_complete = !partial;
    snapshot
}

async fn count_dispatched_speculative_frames(
    dependencies: HashMap<String, String>,
    frames: Vec<(&str, SpeculativePackageMetadata)>,
) -> u64 {
    count_dispatched_speculative_frames_with_policy(
        dependencies,
        frames,
        lpm_resolver::ResolverPolicy::default(),
    )
    .await
}

async fn count_dispatched_speculative_frames_with_policy(
    dependencies: HashMap<String, String>,
    frames: Vec<(&str, SpeculativePackageMetadata)>,
    policy: lpm_resolver::ResolverPolicy,
) -> u64 {
    let store_root = tempfile::tempdir().unwrap();
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    let (dispatcher, counters) = spawn_speculation_dispatcher(
        rx,
        Arc::new(RegistryClient::new().with_cache_dir(None)),
        RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
        PackageStore::at(store_root.path()),
        Arc::new(Semaphore::new(1)),
        Some(Arc::new(Semaphore::new(0))),
        Arc::new(FetchCoordinator::default()),
        dependencies,
        lpm_resolver::OverrideSet::empty(),
        policy,
        Arc::new(
            crate::engine_check::prepare_dependency_policy(store_root.path(), true, true).unwrap(),
        ),
        None,
        SpeculativeKeyTracker::default(),
        None,
        None,
        ManagedInstallAccounting,
    );
    for (name, metadata) in frames {
        tx.send((name.to_string(), metadata)).await.unwrap();
    }
    drop(tx);
    dispatcher.await.unwrap();
    counters
        .dispatched
        .load(std::sync::atomic::Ordering::Relaxed)
}

#[tokio::test]
async fn speculation_dispatches_projected_latest_metadata_without_claiming_complete_history() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};
    let registry = MockServer::start().await;
    for (name, dependencies) in [
        ("parent", serde_json::json!({"child":"^1"})),
        ("child", serde_json::json!({})),
    ] {
        Mock::given(method("GET")).and(path(format!("/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "name":name, "dist-tags":{"latest":"1.0.0"},
                "versions":{"1.0.0":{"name":name,"version":"1.0.0","dependencies":dependencies,
                    "dist":{"tarball":format!("https://example.invalid/{name}.tgz"),"integrity":"sha512-test"}}}
            }))).expect(1).mount(&registry).await;
    }
    let dependencies = HashMap::from([("parent".to_owned(), "^1".to_owned())]);
    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    lpm_resolver::resolve_greedy_fused(
        Arc::new(
            RegistryClient::new()
                .with_npm_registry_url(registry.uri())
                .with_cache_dir(None),
        ),
        dependencies.clone(),
        lpm_resolver::OverrideSet::empty(),
        RouteTable::from_mode_only(lpm_registry::RouteMode::Direct),
        8,
        Some(tx),
        true,
    )
    .await
    .unwrap();
    let mut frames = Vec::new();
    while let Some(frame) = rx.recv().await {
        frames.push(frame);
    }
    assert_eq!(frames.len(), 2);
    for (_, frame) in &frames {
        assert!(!frame.info.versions_complete);
        assert!(
            !frame
                .info
                .needs_metadata_for_range(&lpm_resolver::NpmRange::parse("^1").unwrap()),
            "partial projection should cover the queried range"
        );
        assert!(
            frame
                .info
                .needs_metadata_for_range(&lpm_resolver::NpmRange::parse("^2").unwrap()),
            "partial projection must still require complete history for uncovered ranges"
        );
    }
    let borrowed = frames
        .iter()
        .map(|(name, frame)| (name.as_str(), frame.clone()))
        .collect();
    assert_eq!(
        count_dispatched_speculative_frames(dependencies, borrowed).await,
        2
    );
}

#[tokio::test]
async fn speculation_dispatches_optional_dependencies_when_their_metadata_arrives() {
    let parent = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "parent",
        "versions": {"1.0.0": {
            "name": "parent", "version": "1.0.0",
            "optionalDependencies": {"native": "1.0.0"},
            "dist": {"tarball": "https://example.invalid/parent.tgz", "integrity": "sha512-test"}
        }}
    })));
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("parent".to_string(), "1.0.0".to_string())]),
        vec![
            ("parent", parent),
            (
                "native",
                speculation_snapshot("native", &["1.0.0"], true, serde_json::json!({})),
            ),
        ],
    )
    .await;

    assert_eq!(
        dispatched, 2,
        "optional tarballs must overlap resolution too"
    );
}

#[tokio::test]
async fn speculation_does_not_dispatch_platform_incompatible_packages() {
    let incompatible = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "native",
        "versions": {"1.0.0": {
            "name": "native", "version": "1.0.0", "os": ["unsupported-test-platform"],
            "dist": {"tarball": "https://example.invalid/native.tgz", "integrity": "sha512-test"}
        }}
    })));
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("native".to_string(), "1.0.0".to_string())]),
        vec![("native", incompatible)],
    )
    .await;

    assert_eq!(
        dispatched, 0,
        "platform rejection must precede tarball dispatch"
    );
}

#[tokio::test]
async fn speculation_resolves_scoped_npm_alias_roots() {
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([(
            "local-native".to_string(),
            "npm:@scope/native@1.0.0".to_string(),
        )]),
        vec![(
            "@scope/native",
            speculation_snapshot("@scope/native", &["1.0.0"], true, serde_json::json!({})),
        )],
    )
    .await;

    assert_eq!(
        dispatched, 1,
        "root aliases must wait on the canonical package name"
    );
}

#[tokio::test]
async fn speculation_waits_for_missing_libc_metadata() {
    let incomplete = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "native",
        "versions": {"1.0.0": {
            "name": "native", "version": "1.0.0", "cpu": ["x64", "arm64", "arm"],
            "dist": {"tarball": "https://example.invalid/native.tgz", "integrity": "sha512-test"}
        }}
    })));
    assert!(incomplete.info.needs_platform_metadata());
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("native".to_string(), "1.0.0".to_string())]),
        vec![("native", incomplete)],
    )
    .await;

    assert_eq!(
        dispatched, 0,
        "abbreviated metadata must not guess missing libc restrictions"
    );
}

#[tokio::test]
async fn speculation_does_not_expand_an_incompatible_parent_or_select_an_older_version() {
    let parent = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "parent",
        "versions": {
            "1.0.0": {
                "name": "parent", "version": "1.0.0",
                "dist": {"tarball": "https://example.invalid/old.tgz", "integrity": "sha512-test"}
            },
            "1.1.0": {
                "name": "parent", "version": "1.1.0", "os": ["unsupported-test-platform"],
                "dependencies": {"child": "1.0.0"},
                "dist": {"tarball": "https://example.invalid/new.tgz", "integrity": "sha512-test"}
            }
        }
    })));
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("parent".to_string(), "^1.0.0".to_string())]),
        vec![
            (
                "child",
                speculation_snapshot("child", &["1.0.0"], true, serde_json::json!({})),
            ),
            ("parent", parent),
        ],
    )
    .await;

    assert_eq!(dispatched, 0);
}

#[tokio::test]
async fn speculation_resumes_when_complete_platform_metadata_arrives() {
    let incomplete = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "native",
        "versions": {"1.0.0": {
            "name": "native", "version": "1.0.0", "cpu": ["x64", "arm64", "arm"],
            "dist": {"tarball": "https://example.invalid/native.tgz", "integrity": "sha512-test"}
        }}
    })));
    let mut complete = speculation_snapshot("native", &["1.0.0"], false, serde_json::json!({}));
    Arc::make_mut(&mut complete.info).platform_metadata_complete = true;
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("native".to_string(), "1.0.0".to_string())]),
        vec![("native", incomplete), ("native", complete)],
    )
    .await;

    assert_eq!(dispatched, 1);
}

#[tokio::test]
async fn speculation_parks_and_resumes_when_release_time_metadata_arrives() {
    let recent_modified = "2023-11-14T22:00:00.000Z";
    let incomplete = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "delayed-pkg",
        "modified": recent_modified,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "delayed-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/delayed-pkg-1.0.0.tgz",
                    "integrity": "sha512-test"
                }
            }
        }
    })));
    let complete = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "delayed-pkg",
        "modified": recent_modified,
        "dist-tags": { "latest": "1.0.0" },
        "time": {
            "modified": recent_modified,
            "1.0.0": "2020-01-01T00:00:00.000Z"
        },
        "versions": {
            "1.0.0": {
                "name": "delayed-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/delayed-pkg-1.0.0.tgz",
                    "integrity": "sha512-test"
                }
            }
        }
    })));
    let policy = lpm_resolver::ResolverPolicy::new_with_release_age_excludes_at_unix(
        7 * 86_400,
        lpm_resolver::TrustPolicyMode::Off,
        std::iter::empty(),
        1_700_000_000,
    );
    let dispatched = count_dispatched_speculative_frames_with_policy(
        HashMap::from([("delayed-pkg".to_string(), "^1.0.0".to_string())]),
        vec![("delayed-pkg", incomplete), ("delayed-pkg", complete)],
        policy,
    )
    .await;

    assert_eq!(
        dispatched, 1,
        "unhydrated release-time manifests must park and resume when timestamps arrive"
    );
}

#[tokio::test]
async fn speculation_refuses_version_without_trust_metadata_under_trust_policy() {
    let incomplete = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "trusted-pkg",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "trusted-pkg",
                "version": "1.0.0",
                "dist": {
                    "tarball": "https://example.invalid/trusted-pkg-1.0.0.tgz",
                    "integrity": "sha512-test"
                }
            }
        }
    })));
    let policy = lpm_resolver::ResolverPolicy::new(0, lpm_resolver::TrustPolicyMode::NoDowngrade);
    assert!(
        pick_speculative_version_with_policy("trusted-pkg", &incomplete, "^1.0.0", &policy)
            .is_none()
    );
    let dispatched = count_dispatched_speculative_frames_with_policy(
        HashMap::from([("trusted-pkg".to_string(), "^1.0.0".to_string())]),
        vec![("trusted-pkg", incomplete)],
        policy,
    )
    .await;

    assert_eq!(dispatched, 0);
}

#[test]
fn fetch_phase_trust_downgrade_exempts_excluded_and_aged_packages() {
    use lpm_resolver::{PackagePolicyExclusion, ResolverPolicy, TrustPolicyMode};

    let make_pkg = |name: &str, version: &str, published_at: Option<&str>| InstallPackage {
        instance_id: None,
        name: name.to_string(),
        version: version.to_string(),
        source: "npm".to_string(),
        dependencies: Vec::new(),
        dependency_targets: HashMap::new(),
        aliases: HashMap::new(),
        optional_dependencies: None,
        root_link_names: None,
        is_direct: true,
        is_lpm: false,
        peers: Vec::new(),
        peer_targets: HashMap::new(),
        integrity: None,
        unpacked_size: None,
        registry_signatures: Vec::new(),
        registry_published_at: published_at.map(str::to_string),
        registry_publish_time_old_by_modified: false,
        packument_modified: None,
        platform: None,
        node_engine: None,
        optional: false,
        tarball_url: None,
        metadata_checked_for_tarball: false,
        manifest_fingerprint: None,
    };

    let policy = ResolverPolicy::new(0, TrustPolicyMode::NoDowngrade)
        .with_trust_policy_excludes(vec![
            "legacy-pkg@1.0.0"
                .parse::<PackagePolicyExclusion>()
                .unwrap(),
            "@internal/*".parse::<PackagePolicyExclusion>().unwrap(),
        ])
        .with_trust_policy_ignore_after_secs(Some(86_400), Some(1_735_948_800));

    assert!(!super::fetch::trust_downgrade_applies_to_package(
        &make_pkg("legacy-pkg", "1.0.0", Some("2025-01-05T00:00:00Z")),
        &policy,
    ));
    assert!(super::fetch::trust_downgrade_applies_to_package(
        &make_pkg("legacy-pkg", "2.0.0", Some("2025-01-05T00:00:00Z")),
        &policy,
    ));
    assert!(!super::fetch::trust_downgrade_applies_to_package(
        &make_pkg("@internal/tool", "3.0.0", Some("2025-01-05T00:00:00Z")),
        &policy,
    ));
    assert!(!super::fetch::trust_downgrade_applies_to_package(
        &make_pkg("old-pkg", "1.0.0", Some("2025-01-03T00:00:00Z")),
        &policy,
    ));
    assert!(super::fetch::trust_downgrade_applies_to_package(
        &make_pkg("new-pkg", "1.0.0", Some("2025-01-05T00:00:00Z")),
        &policy,
    ));
    assert!(super::fetch::trust_downgrade_applies_to_package(
        &make_pkg("unknown-age", "1.0.0", None),
        &policy,
    ));

    let off_policy = ResolverPolicy::new(0, TrustPolicyMode::Off);
    assert!(!super::fetch::trust_downgrade_applies_to_package(
        &make_pkg("new-pkg", "1.0.0", Some("2025-01-05T00:00:00Z")),
        &off_policy,
    ));
}

#[tokio::test]
async fn speculation_coalesces_alias_and_canonical_roots_for_the_same_version() {
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([
            ("local".to_string(), "npm:native@1.0.0".to_string()),
            ("native".to_string(), "npm:native@1.0.0".to_string()),
        ]),
        vec![(
            "native",
            speculation_snapshot("native", &["1.0.0"], true, serde_json::json!({})),
        )],
    )
    .await;

    assert_eq!(dispatched, 1);
}

#[tokio::test]
async fn speculation_preserves_history_when_a_partial_snapshot_arrives_later() {
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([
            ("shared".to_string(), "1.0.0".to_string()),
            ("parent".to_string(), "1.0.0".to_string()),
        ]),
        vec![
            (
                "shared",
                speculation_snapshot("shared", &["1.0.0", "2.0.0"], false, serde_json::json!({})),
            ),
            (
                "shared",
                speculation_snapshot("shared", &["1.0.0"], true, serde_json::json!({})),
            ),
            (
                "parent",
                speculation_snapshot(
                    "parent",
                    &["1.0.0"],
                    false,
                    serde_json::json!({"shared": "2.0.0"}),
                ),
            ),
        ],
    )
    .await;
    assert_eq!(
        dispatched, 3,
        "late partial metadata must not erase an undispatched version"
    );
}

#[tokio::test]
async fn speculation_waits_for_an_exact_version_missing_from_a_partial_snapshot() {
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("shared".to_string(), "2.0.0".to_string())]),
        vec![
            (
                "shared",
                speculation_snapshot("shared", &["1.0.0"], true, serde_json::json!({})),
            ),
            (
                "shared",
                speculation_snapshot("shared", &["2.0.0"], true, serde_json::json!({})),
            ),
        ],
    )
    .await;
    assert_eq!(
        dispatched, 1,
        "an uncovered version must stay parked until its metadata arrives"
    );
}

#[tokio::test]
async fn speculation_preserves_disjoint_partial_versions_for_later_dependencies() {
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("parent".to_string(), "1.0.0".to_string())]),
        vec![
            (
                "shared",
                speculation_snapshot("shared", &["1.0.0"], true, serde_json::json!({})),
            ),
            (
                "shared",
                speculation_snapshot("shared", &["2.0.0"], true, serde_json::json!({})),
            ),
            (
                "parent",
                speculation_snapshot(
                    "parent",
                    &["1.0.0"],
                    false,
                    serde_json::json!({"first": "npm:shared@1.0.0", "second": "npm:shared@2.0.0"}),
                ),
            ),
        ],
    )
    .await;
    assert_eq!(dispatched, 3);
}

#[tokio::test]
async fn speculation_retries_an_uncovered_range_when_complete_metadata_arrives() {
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("shared".to_string(), "^2.0.0".to_string())]),
        vec![
            (
                "shared",
                speculation_snapshot("shared", &["1.0.0"], true, serde_json::json!({})),
            ),
            (
                "shared",
                speculation_snapshot("shared", &["1.0.0", "2.0.0"], false, serde_json::json!({})),
            ),
        ],
    )
    .await;
    assert_eq!(dispatched, 1);
}

#[tokio::test]
async fn speculation_does_not_dispatch_versions_outside_a_complete_history() {
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("shared".to_string(), "3.0.0".to_string())]),
        vec![(
            "shared",
            speculation_snapshot("shared", &["1.0.0", "2.0.0"], false, serde_json::json!({})),
        )],
    )
    .await;
    assert_eq!(dispatched, 0);
}

#[tokio::test]
async fn speculation_dispatches_a_covered_dist_tag_from_partial_metadata() {
    let mut snapshot = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "shared",
        "dist-tags": {"beta": "2.0.0-beta.1"},
        "versions": {"2.0.0-beta.1": {
            "name": "shared", "version": "2.0.0-beta.1",
            "dist": {"tarball": "https://example.invalid/shared.tgz", "integrity": "sha512-test"}
        }}
    })));
    Arc::make_mut(&mut snapshot.info).versions_complete = false;
    Arc::make_mut(&mut snapshot.info)
        .covered_ranges
        .insert("beta".to_string());
    let dispatched = count_dispatched_speculative_frames(
        HashMap::from([("shared".to_string(), "beta".to_string())]),
        vec![("shared", snapshot)],
    )
    .await;
    assert_eq!(dispatched, 1);
}

#[tokio::test]
async fn managed_lpm_stale_url_retry_preserves_the_accounting_marker() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let server = MockServer::start().await;
    let stale_url = format!("{}/stale.tgz", server.uri());
    let fresh_url = format!("{}/fresh.tgz", server.uri());

    Mock::given(method("GET"))
        .and(path("/stale.tgz"))
        .and(header(
            lpm_registry::MANAGED_INSTALL_ACCOUNTING_HEADER,
            lpm_registry::MANAGED_INSTALL_ACCOUNTING_VERSION,
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/registry/@lpm.dev/acme.pkg"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "@lpm.dev/acme.pkg",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "@lpm.dev/acme.pkg",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": fresh_url,
                        "integrity": integrity,
                    },
                },
            },
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/fresh.tgz"))
        .and(header(
            lpm_registry::MANAGED_INSTALL_ACCOUNTING_HEADER,
            lpm_registry::MANAGED_INSTALL_ACCOUNTING_VERSION,
        ))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(server.uri())
            .with_token("test-token")
            .with_cache_dir(None),
    );
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let store_root = tempfile::tempdir().expect("store root");
    let store = PackageStore::at(store_root.path());
    let mut package = fake_pkg("@lpm.dev/acme.pkg", "1.0.0", true);
    package.source = format!("registry+{}", server.uri());
    package.is_lpm = true;
    package.integrity = Some(integrity);
    package.tarball_url = Some(stale_url);
    package.metadata_checked_for_tarball = true;
    let gate_stats = Arc::new(GateStats::default());

    let (_, _, final_url, _) = fetch_and_store_legacy(
        &client,
        &route_table,
        &store,
        None,
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &gate_stats,
        install_pkg_acquire_permit(),
        &None,
        ManagedInstallAccounting,
    )
    .await
    .expect("managed stale URL recovery should succeed");

    assert_eq!(final_url, fresh_url);
}

#[tokio::test]
async fn tarball_url_install_trust_on_first_use_lands_in_cas_path() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let expected_sri = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(&server)
        .await;
    let url = format!("{}/foo.tgz", server.uri());

    let store_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let client = Arc::new(RegistryClient::new());
    let pkg = install_package_for_tarball(&url, None);

    let (computed_sri, timings, final_url, fresh_object) = fetch_and_store_tarball_url(
        &client,
        &store,
        None,
        &pkg,
        0,
        install_pkg_acquire_permit(),
        &None,
    )
    .await
    .expect("tarball install must succeed");
    assert!(
        fresh_object.is_none(),
        "v1 tarball install must not report a virtual-store fresh object"
    );

    // Returned SRI matches an independent SHA-512 of the bytes.
    assert_eq!(computed_sri, expected_sri);
    // The URL we actually fetched is what we report back (no
    // redirect rewriting — contract).
    assert_eq!(final_url, url);
    // Tarball is materialized at the CAS path keyed by integrity.
    assert!(store.has_tarball(&computed_sri));
    let cas_path = store.tarball_store_path(&computed_sri).unwrap();
    assert!(cas_path.join("package.json").exists());
    assert!(cas_path.join(".integrity").exists());
    // Timings sanity: url_lookup is exactly 0 (we never round-
    // tripped to a registry — that's the structural guarantee
    // of fetch_and_store_tarball_url).
    assert_eq!(timings.url_lookup_ms, 0);
}

#[tokio::test]
async fn tarball_url_install_match_succeeds() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let expected_sri = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(&server)
        .await;
    let url = format!("{}/foo.tgz", server.uri());

    let store_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let client = Arc::new(RegistryClient::new());
    let pkg = install_package_for_tarball(&url, Some(&expected_sri));

    let (computed_sri, _, _, _) = fetch_and_store_tarball_url(
        &client,
        &store,
        None,
        &pkg,
        0,
        install_pkg_acquire_permit(),
        &None,
    )
    .await
    .expect("matching SRI must succeed");
    assert_eq!(computed_sri, expected_sri);
    assert!(store.has_tarball(&computed_sri));
}

#[tokio::test]
async fn tarball_url_install_v2_extracts_object() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let expected_sri = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(&server)
        .await;
    let url = format!("{}/foo.tgz", server.uri());

    let store_root = tempfile::tempdir().unwrap();
    let store_v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(store_v2_root.path());
    let client = Arc::new(RegistryClient::new());
    let pkg = install_package_for_tarball(&url, Some(&expected_sri));
    let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = semaphore
        .clone()
        .try_acquire_owned()
        .expect("permit must be available in test setup");

    let (computed_sri, _, _, fresh_object) =
        fetch_and_store_tarball_url(&client, &store, Some(&store_v2), &pkg, 0, permit, &None)
            .await
            .expect("virtual-store tarball install must succeed");

    assert_eq!(computed_sri, expected_sri);
    assert!(
        store_v2
            .reusable_object_dir(&computed_sri)
            .unwrap()
            .is_some(),
        "virtual-store tarball install must populate the object store"
    );
    assert!(
        fresh_object.is_some(),
        "virtual-store tarball install must return the freshly extracted object"
    );
    assert_eq!(semaphore.available_permits(), 1);
}

#[tokio::test]
async fn buffered_download_keeps_its_slot_until_extraction_can_start() {
    let download_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let download_permit = download_semaphore
        .clone()
        .acquire_owned()
        .await
        .expect("download semaphore must remain open");
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let held_extract_permit = extract_semaphore
        .clone()
        .acquire_owned()
        .await
        .expect("extract semaphore must remain open");
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        1,
    ));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();

    let handoff = tokio::spawn(async move {
        started_tx
            .send(())
            .expect("handoff test receiver must remain alive");
        handoff_buffered_download_to_extract(download_permit, &limiter).await
    });
    started_rx
        .await
        .expect("handoff task must reach the extraction wait");
    tokio::task::yield_now().await;

    assert_eq!(download_semaphore.available_permits(), 0);

    drop(held_extract_permit);
    let (extract_permit, _) = handoff
        .await
        .expect("handoff task must not panic")
        .expect("handoff must succeed");
    assert_eq!(download_semaphore.available_permits(), 1);
    assert!(extract_permit.is_some());
}

#[tokio::test]
async fn tarball_url_download_releases_network_slot_while_extraction_is_blocked() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("{}/foo.tgz", server.uri());

    let store_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let client = Arc::new(RegistryClient::new());
    let package = install_package_for_tarball(&url, None);
    let download_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let download_permit = download_semaphore.clone().acquire_owned().await.unwrap();
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let held_extract_permit = extract_semaphore.clone().acquire_owned().await.unwrap();
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        1,
    ));

    let fetch = tokio::spawn(async move {
        fetch_and_store_tarball_url(
            &client,
            &store,
            None,
            &package,
            0,
            download_permit,
            &limiter,
        )
        .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if download_semaphore.available_permits() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("a completed file-backed download must release its network slot before extraction");

    drop(held_extract_permit);
    fetch
        .await
        .expect("tarball fetch task must not panic")
        .expect("tarball fetch must finish after extraction unblocks");
}

#[tokio::test(flavor = "current_thread")]
async fn tarball_url_v2_extraction_does_not_block_async_progress() {
    use std::io::Read;

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let size = 128 * 1024 * 1024;
    let mut header = tar::Header::new_gnu();
    header.set_size(size);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(
            &mut header,
            "package/payload.bin",
            std::io::repeat(0).take(size),
        )
        .unwrap();
    let encoder = builder.into_inner().unwrap();
    let body = encoder.finish().unwrap();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/large.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("{}/large.tgz", server.uri());

    let store_root = tempfile::tempdir().unwrap();
    let store_v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(store_v2_root.path());
    let client = Arc::new(RegistryClient::new());
    let package = install_package_for_tarball(&url, None);
    let download_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let download_permit = download_semaphore.clone().acquire_owned().await.unwrap();
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let held_extract_permit = extract_semaphore.clone().acquire_owned().await.unwrap();
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        1,
    ));

    let fetch = tokio::spawn(async move {
        fetch_and_store_tarball_url(
            &client,
            &store,
            Some(&store_v2),
            &package,
            0,
            download_permit,
            &limiter,
        )
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while download_semaphore.available_permits() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("download must finish before the responsiveness check");

    drop(held_extract_permit);
    let yield_start = std::time::Instant::now();
    tokio::task::yield_now().await;
    assert!(
        yield_start.elapsed() < std::time::Duration::from_millis(50),
        "file verification and extraction must leave the async worker responsive"
    );
    fetch
        .await
        .expect("tarball fetch task must not panic")
        .expect("tarball fetch must succeed");
}

#[tokio::test]
async fn selected_v2_registry_download_waits_for_extraction_capacity_and_then_streams() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!(
        "{}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz",
        server.uri()
    );

    let store_root = tempfile::tempdir().unwrap();
    let v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(v2_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(server.uri()));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+{}", server.uri());
    package.integrity = Some(integrity);
    package.tarball_url = Some(url);
    let gate_stats = Arc::new(GateStats::default());
    let download_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let download_permit = download_semaphore.clone().acquire_owned().await.unwrap();
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let held_extract_permit = extract_semaphore.clone().acquire_owned().await.unwrap();
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        1,
    ));

    let fetch = tokio::spawn(async move {
        fetch_and_store_streaming(
            &client,
            &route_table,
            &store,
            StreamTarget::Virtual {
                store: &store_v2,
                lane: &V2StreamingLane::default(),
            },
            &package,
            0,
            ArtifactSelection::LockfileReplay,
            &gate_stats,
            download_permit,
            &limiter,
            ManagedInstallAccounting,
            None,
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        download_semaphore.available_permits(),
        0,
        "the selected response must remain live instead of silently spooling"
    );

    drop(held_extract_permit);
    let (_, timings, _, _) = fetch
        .await
        .expect("registry fetch task must not panic")
        .expect("registry fetch must finish after extraction unblocks");
    assert!(timings.pipeline_wall_recorded);
    assert_eq!(download_semaphore.available_permits(), 1);
}

#[tokio::test]
async fn a_whole_download_keeps_its_package_key_locked_until_the_fetch_returns() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(body)
                .set_delay(std::time::Duration::from_millis(400)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let store_root = tempfile::tempdir().unwrap();
    let v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(v2_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(server.uri()));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+{}", server.uri());
    package.integrity = Some(integrity);
    package.tarball_url = Some(format!(
        "{}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz",
        server.uri()
    ));
    let gate_stats = Arc::new(GateStats::default());
    let key = Arc::new(tokio::sync::Mutex::new(()));
    let key_guard = Arc::clone(&key).lock_owned().await;

    // A virtual-store fetch that isn't a streaming candidate downloads whole.
    let fetch = fetch_and_store_registry(
        true,
        &client,
        &route_table,
        &store,
        Some(&store_v2),
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &gate_stats,
        install_pkg_acquire_permit(),
        &None,
        ManagedInstallAccounting,
        V2StreamingEligibility::Disabled,
        Some(key_guard),
    );
    let probe = async {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        key.try_lock().is_err()
    };
    let (fetched, locked_mid_fetch) = tokio::join!(fetch, probe);

    fetched.expect("the fetch must succeed");
    assert!(
        locked_mid_fetch,
        "the package's key was free while its tarball was still downloading"
    );
    assert!(
        key.try_lock().is_ok(),
        "the package's key stayed locked after the fetch returned"
    );
}

#[tokio::test]
async fn v2_streaming_lane_is_fail_closed_and_losers_release_extraction_capacity() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(4)
        .mount(&server)
        .await;
    let url = format!(
        "{}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz",
        server.uri()
    );
    let store_root = tempfile::tempdir().unwrap();
    let v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(v2_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(server.uri()));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+{}", server.uri());
    package.integrity = Some(integrity);
    package.tarball_url = Some(url);
    let gate_stats = Arc::new(GateStats::default());
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        1,
    ));
    let lane = V2StreamingLane::default();

    let (_, disabled_timings, _, _) = fetch_and_store_registry(
        true,
        &client,
        &route_table,
        &store,
        Some(&store_v2),
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &gate_stats,
        install_pkg_acquire_permit(),
        &limiter,
        ManagedInstallAccounting,
        V2StreamingEligibility::Disabled,
        None,
    )
    .await
    .unwrap();
    assert!(!disabled_timings.pipeline_wall_recorded);

    let (_, streamed_timings, _, _) = fetch_and_store_streaming(
        &client,
        &route_table,
        &store,
        StreamTarget::Virtual {
            store: &store_v2,
            lane: &lane,
        },
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &gate_stats,
        install_pkg_acquire_permit(),
        &limiter,
        ManagedInstallAccounting,
        None,
    )
    .await
    .unwrap();
    assert!(streamed_timings.pipeline_wall_recorded);

    let busy_slots = lane.claim_all_for_test();
    let loser = fetch_and_store_streaming(
        &client,
        &route_table,
        &store,
        StreamTarget::Virtual {
            store: &store_v2,
            lane: &lane,
        },
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &gate_stats,
        install_pkg_acquire_permit(),
        &limiter,
        ManagedInstallAccounting,
        None,
    );
    let (_, loser_timings, _, _) = tokio::time::timeout(std::time::Duration::from_secs(2), loser)
        .await
        .expect("a losing lane claimant must not deadlock on its own extraction permit")
        .unwrap();

    assert!(!loser_timings.pipeline_wall_recorded);
    drop(busy_slots);
    let (_, recovered_timings, _, _) = fetch_and_store_streaming(
        &client,
        &route_table,
        &store,
        StreamTarget::Virtual {
            store: &store_v2,
            lane: &lane,
        },
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &gate_stats,
        install_pkg_acquire_permit(),
        &limiter,
        ManagedInstallAccounting,
        None,
    )
    .await
    .unwrap();
    assert!(
        recovered_timings.pipeline_wall_recorded,
        "releasing rolling streaming slots must let subsequent large packages stream"
    );
    assert_eq!(extract_semaphore.available_permits(), 1);
}

#[tokio::test]
async fn v3_registry_fetch_uses_file_spool_when_offered_the_v2_streaming_lane() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!(
        "{}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz",
        server.uri()
    );
    let store_root = tempfile::tempdir().unwrap();
    let v3_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v3 = lpm_store::v2::Store::at_v3(v3_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(server.uri()));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+{}", server.uri());
    package.integrity = Some(integrity);
    package.tarball_url = Some(url);

    let lane = V2StreamingLane::default();
    let (_, timings, _, fresh_object) = fetch_and_store_registry(
        true,
        &client,
        &route_table,
        &store,
        Some(&store_v3),
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &Arc::new(GateStats::default()),
        install_pkg_acquire_permit(),
        &None,
        ManagedInstallAccounting,
        V2StreamingEligibility::CriticalCandidate(&lane),
        None,
    )
    .await
    .unwrap();

    assert!(!timings.pipeline_wall_recorded);
    assert!(fresh_object.is_some());
}

#[tokio::test]
async fn cancelling_weighted_stream_before_lease_expiry_releases_all_capacity_after_cleanup() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let body_started = Arc::new(tokio::sync::Notify::new());
    let server_resume = Arc::new(tokio::sync::Notify::new());
    let body_started_server = Arc::clone(&body_started);
    let server_resume_server = Arc::clone(&server_resume);
    let partial = body[..body.len() / 2].to_vec();
    let content_length = body.len();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        socket.write_all(&partial).await.unwrap();
        body_started_server.notify_one();
        server_resume_server.notified().await;
    });

    let store_root = tempfile::tempdir().unwrap();
    let v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(v2_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(format!("http://{address}")));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+http://{address}");
    package.integrity = Some(integrity);
    package.unpacked_size = std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES);
    package.tarball_url = Some(format!(
        "http://{address}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"
    ));
    let package_lock = Arc::new(tokio::sync::Mutex::new(()));
    let package_guard = Arc::clone(&package_lock).lock_owned().await;
    let download_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let download_permit = Arc::clone(&download_semaphore)
        .acquire_owned()
        .await
        .unwrap();
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(4));
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        4,
    ));
    let fetch = tokio::spawn(async move {
        let lane = V2StreamingLane::default();
        fetch_and_store_streaming(
            &client,
            &route_table,
            &store,
            StreamTarget::Virtual {
                store: &store_v2,
                lane: &lane,
            },
            &package,
            0,
            ArtifactSelection::LockfileReplay,
            &Arc::new(GateStats::default()),
            download_permit,
            &limiter,
            ManagedInstallAccounting,
            Some(package_guard),
        )
        .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(2), body_started.notified())
        .await
        .expect("the server must start the response body");
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while extract_semaphore.available_permits() != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the weighted streaming task must acquire base and supplemental capacity");
    assert_eq!(extract_semaphore.available_permits(), 2);
    fetch.abort();
    assert!(fetch.await.unwrap_err().is_cancelled());
    let guard = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        Arc::clone(&package_lock).lock_owned(),
    )
    .await
    .expect("stream cancellation must finish staging cleanup before releasing the package lock");

    assert_eq!(download_semaphore.available_permits(), 1);
    assert_eq!(extract_semaphore.available_permits(), 4);
    let objects_root = v2_root.path().join("objects");
    assert!(!objects_root.exists() || std::fs::read_dir(objects_root).unwrap().next().is_none());
    drop(guard);
    server_resume.notify_one();
    server.await.unwrap();
}

#[tokio::test]
async fn streamed_integrity_failure_releases_all_weighted_capacity_and_staging() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let wrong_integrity =
        Integrity::from_bytes(HashAlgorithm::Sha512, b"different tarball").to_string();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(1)
        .mount(&server)
        .await;
    let store_root = tempfile::tempdir().unwrap();
    let v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(v2_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(server.uri()));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+{}", server.uri());
    package.integrity = Some(wrong_integrity);
    package.unpacked_size = std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES);
    package.tarball_url = Some(format!(
        "{}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz",
        server.uri()
    ));
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(4));
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        4,
    ));
    let lane = V2StreamingLane::default();

    let error = fetch_and_store_streaming(
        &client,
        &route_table,
        &store,
        StreamTarget::Virtual {
            store: &store_v2,
            lane: &lane,
        },
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &Arc::new(GateStats::default()),
        install_pkg_acquire_permit(),
        &limiter,
        ManagedInstallAccounting,
        None,
    )
    .await
    .expect_err("the streamed package must reject the wrong registry integrity");

    assert!(matches!(error, LpmError::IntegrityMismatch { .. }));
    assert_eq!(extract_semaphore.available_permits(), 4);
    let objects_root = v2_root.path().join("objects");
    assert!(!objects_root.exists() || std::fs::read_dir(objects_root).unwrap().next().is_none());
}

#[tokio::test]
async fn cancelling_weighted_stream_after_lease_expiry_releases_base_capacity_after_cleanup() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let body_started = Arc::new(tokio::sync::Notify::new());
    let server_resume = Arc::new(tokio::sync::Notify::new());
    let body_started_server = Arc::clone(&body_started);
    let server_resume_server = Arc::clone(&server_resume);
    let split = body.len() / 2;
    let first = body[..split].to_vec();
    let second = body[split..].to_vec();
    let content_length = body.len();
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        socket.write_all(&first).await.unwrap();
        body_started_server.notify_one();
        server_resume_server.notified().await;
        let _ = socket.write_all(&second).await;
    });

    let store_root = tempfile::tempdir().unwrap();
    let v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(v2_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(format!("http://{address}")));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+http://{address}");
    package.integrity = Some(integrity);
    package.unpacked_size = std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES);
    package.tarball_url = Some(format!(
        "http://{address}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"
    ));
    let package_lock = Arc::new(tokio::sync::Mutex::new(()));
    let package_guard = Arc::clone(&package_lock).lock_owned().await;
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(4));
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        4,
    ));
    let fetch = tokio::spawn(async move {
        let lane = V2StreamingLane::default();
        fetch_and_store_streaming(
            &client,
            &route_table,
            &store,
            StreamTarget::Virtual {
                store: &store_v2,
                lane: &lane,
            },
            &package,
            0,
            ArtifactSelection::LockfileReplay,
            &Arc::new(GateStats::default()),
            install_pkg_acquire_permit(),
            &limiter,
            ManagedInstallAccounting,
            Some(package_guard),
        )
        .await
    });

    tokio::time::timeout(std::time::Duration::from_secs(2), body_started.notified())
        .await
        .expect("the server must start the response body");
    tokio::time::sleep(
        V2_STREAMING_SUPPLEMENTAL_PERMIT_LEASE + std::time::Duration::from_millis(100),
    )
    .await;
    assert_eq!(extract_semaphore.available_permits(), 3);
    fetch.abort();
    assert!(fetch.await.unwrap_err().is_cancelled());
    let guard = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        Arc::clone(&package_lock).lock_owned(),
    )
    .await
    .expect("stream cancellation must finish staging cleanup before releasing the package lock");
    assert_eq!(extract_semaphore.available_permits(), 4);
    let objects_root = v2_root.path().join("objects");
    assert!(!objects_root.exists() || std::fs::read_dir(objects_root).unwrap().next().is_none());
    drop(guard);
    server_resume.notify_one();
    server.await.unwrap();
}

#[tokio::test]
async fn v2_streaming_candidate_does_not_reserve_extraction_capacity_during_header_latency() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let request_arrived = Arc::new(tokio::sync::Notify::new());
    let send_response = Arc::new(tokio::sync::Notify::new());
    let request_arrived_server = Arc::clone(&request_arrived);
    let send_response_server = Arc::clone(&send_response);
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        request_arrived_server.notify_one();
        send_response_server.notified().await;
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        socket.write_all(&body).await.unwrap();
    });

    let store_root = tempfile::tempdir().unwrap();
    let v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(v2_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(format!("http://{address}")));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+http://{address}");
    package.integrity = Some(integrity);
    package.tarball_url = Some(format!(
        "http://{address}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"
    ));
    let extract_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&extract_semaphore),
        1,
    ));
    let fetch = tokio::spawn(async move {
        let lane = V2StreamingLane::default();
        fetch_and_store_streaming(
            &client,
            &route_table,
            &store,
            StreamTarget::Virtual {
                store: &store_v2,
                lane: &lane,
            },
            &package,
            0,
            ArtifactSelection::LockfileReplay,
            &Arc::new(GateStats::default()),
            install_pkg_acquire_permit(),
            &limiter,
            ManagedInstallAccounting,
            None,
        )
        .await
    });

    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        request_arrived.notified(),
    )
    .await
    .expect("the delayed response request must reach the server");
    assert_eq!(extract_semaphore.available_permits(), 1);
    send_response.notify_one();
    let (_, timings, _, _) = fetch.await.unwrap().unwrap();

    assert!(timings.pipeline_wall_recorded);
    server.await.unwrap();
}

#[tokio::test]
async fn tarball_url_install_v2_returns_canonical_sri_for_sha256_declaration() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let declared_sri = Integrity::from_bytes(HashAlgorithm::Sha256, &body).to_string();
    let canonical_sri = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(&server)
        .await;
    let url = format!("{}/foo.tgz", server.uri());

    let store_root = tempfile::tempdir().unwrap();
    let store_v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(store_v2_root.path());
    let client = Arc::new(RegistryClient::new());
    let pkg = install_package_for_tarball(&url, Some(&declared_sri));

    let (computed_sri, _, _, fresh_object) = fetch_and_store_tarball_url(
        &client,
        &store,
        Some(&store_v2),
        &pkg,
        0,
        install_pkg_acquire_permit(),
        &None,
    )
    .await
    .expect("virtual-store tarball install must accept matching sha256 declarations");

    assert_eq!(computed_sri, canonical_sri);
    assert!(
        store_v2
            .reusable_object_dir(&computed_sri)
            .unwrap()
            .is_some(),
        "virtual-store object lookups must use the canonical sha512 SRI"
    );
    assert!(
        fresh_object.is_some(),
        "virtual-store sha256-declared tarballs must still produce a fresh object for event-driven linking"
    );
}

#[tokio::test]
async fn tarball_url_install_mismatch_errors_no_extraction() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(&server)
        .await;
    let url = format!("{}/foo.tgz", server.uri());

    // invariant: algo-aware verifier parses the
    // expected SRI before comparing, so the fixture must be a
    // valid sha512 SRI of *different* content (the realistic
    // threat: lockfile drift). used malformed base64
    // which slipped through string-compare.
    let wrong_sri = Integrity::from_bytes(HashAlgorithm::Sha512, b"different content").to_string();

    let store_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let client = Arc::new(RegistryClient::new());
    let pkg = install_package_for_tarball(&url, Some(&wrong_sri));

    let result = fetch_and_store_tarball_url(
        &client,
        &store,
        None,
        &pkg,
        0,
        install_pkg_acquire_permit(),
        &None,
    )
    .await;

    assert!(
        matches!(result, Err(LpmError::IntegrityMismatch { .. })),
        "expected IntegrityMismatch, got {result:?}"
    );

    // Nothing stored: a mismatch must NOT leave a half-written
    // CAS entry. The store dir for the wrong (impossible to
    // compute) SRI doesn't exist; more importantly, no entry
    // exists for the legitimate SRI either, since we never
    // proceeded past the integrity check.
    let store_v1 = store_root.path().join("v1").join("tarball");
    // Either the tarball/ subtree is absent entirely, or it
    // exists but is empty — both are valid post-mismatch states
    // (the parent dir might be created during path computation
    // depending on filesystem semantics, but no CAS entry should
    // be present).
    if store_v1.exists() {
        let entries: Vec<_> = std::fs::read_dir(&store_v1).unwrap().collect();
        assert!(
            entries.is_empty(),
            "no CAS entry must be left after integrity mismatch: {entries:?}"
        );
    }
}

#[tokio::test]
async fn tarball_url_install_cache_hit_skips_redundant_download() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let server = MockServer::start().await;
    // expect(2) — first install fetches; second hits the
    // already-stored CAS path. download_tarball_with_integrity
    // doesn't itself dedupe (the store does), so the network
    // request count actually goes up to 2 here. The win is at
    // the *extract* layer: the second store_tarball_at_cas_path
    // call is a fast-path return. (A future might
    // add a pre-fetch CAS-existence check; not in 5b's scope.)
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(&server)
        .await;
    let url = format!("{}/foo.tgz", server.uri());

    let store_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let client = Arc::new(RegistryClient::new());
    let pkg = install_package_for_tarball(&url, None);

    let (sri1, _, _, _) = fetch_and_store_tarball_url(
        &client,
        &store,
        None,
        &pkg,
        0,
        install_pkg_acquire_permit(),
        &None,
    )
    .await
    .unwrap();
    let cas_path = store.tarball_store_path(&sri1).unwrap();
    let mtime1 = std::fs::metadata(cas_path.join("package.json"))
        .unwrap()
        .modified()
        .unwrap();

    let (sri2, _, _, _) = fetch_and_store_tarball_url(
        &client,
        &store,
        None,
        &pkg,
        0,
        install_pkg_acquire_permit(),
        &None,
    )
    .await
    .unwrap();
    assert_eq!(sri1, sri2);
    let mtime2 = std::fs::metadata(cas_path.join("package.json"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(
        mtime1, mtime2,
        "second install must hit the existing CAS dir, not re-extract"
    );
}

#[tokio::test]
async fn speculative_v2_download_extracts_object() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let body = build_test_tarball();
    let expected_sri = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();

    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let url = format!("{}/foo.tgz", server.uri());

    let store_root = tempfile::tempdir().unwrap();
    let store_v2_root = tempfile::tempdir().unwrap();
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(server.uri()));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(store_v2_root.path());
    let semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let speculation_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let coord = Arc::new(FetchCoordinator::default());

    let outcome = speculative_download_and_store(
        &client,
        &route_table,
        &store,
        Some(&store_v2),
        &semaphore,
        Some(&speculation_semaphore),
        &coord,
        "test-tarball-pkg",
        "1.0.0",
        &url,
        Some(&expected_sri),
        None,
        None,
        &None,
        ManagedInstallAccounting,
    )
    .await
    .expect("speculative virtual-store download must succeed");
    assert_eq!(outcome.0, SpeculativeFetchOutcome::Stored);
    assert!(outcome.1.file_count > 0);

    assert!(
        store_v2
            .reusable_object_dir(&expected_sri)
            .unwrap()
            .is_some(),
        "speculation must populate the virtual-store object store"
    );
    assert_eq!(semaphore.available_permits(), 1);
}

#[test]
fn a_downloaded_speculative_extract_takes_its_turn_on_the_blocking_pool() {
    let held = speculative_extract_with_the_blocking_pool_held(SpeculativeBody::Downloaded);
    assert!(
        !held.finished_while_pool_held,
        "a whole download's extraction started a thread of its own instead of waiting for the pool"
    );
}

#[test]
fn a_streamed_virtual_store_extract_runs_while_the_blocking_pool_is_full() {
    let held = speculative_extract_with_the_blocking_pool_held(SpeculativeBody::Streamed);
    assert!(
        held.finished_while_pool_held,
        "the streamed extraction waited for a blocking-pool thread while its response stayed unread"
    );
}

#[derive(Clone, Copy)]
enum SpeculativeBody {
    Downloaded,
    Streamed,
}

struct HeldPoolSpeculation {
    finished_while_pool_held: bool,
}

/// Runs one speculative virtual-store fetch while the blocking pool's only
/// thread is held, reports whether it finished meanwhile, then lets the
/// pool go and checks the object landed either way.
fn speculative_extract_with_the_blocking_pool_held(body: SpeculativeBody) -> HeldPoolSpeculation {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let finished_while_pool_held = runtime.block_on(async move {
        let tarball = build_test_tarball();
        let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &tarball).to_string();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = socket.read(&mut request).await;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                tarball.len()
            );
            socket.write_all(head.as_bytes()).await.unwrap();
            socket.write_all(&tarball).await.unwrap();
        });
        let root = tempfile::tempdir().unwrap();
        let store = PackageStore::at(root.path());
        let store_v2 = lpm_store::v2::Store::at(root.path().join("objects-store"));
        let inspect_store = store_v2.clone();
        let client =
            Arc::new(RegistryClient::new().with_npm_registry_url(format!("http://{address}")));
        let route = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
        let downloads = Arc::new(Semaphore::new(1));
        let limiter = Some(fetch_extract_limiter_with_semaphore(
            Arc::new(Semaphore::new(4)),
            4,
        ));
        let coord = Arc::new(FetchCoordinator::default());

        let (holding_tx, holding_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let pool_holder = tokio::task::spawn_blocking(move || {
            let _ = holding_tx.send(());
            let _ = release_rx.recv_timeout(std::time::Duration::from_secs(30));
        });
        holding_rx.await.unwrap();

        let expected = integrity.clone();
        let mut fetch = tokio::spawn(async move {
            let lane = V2StreamingLane::default();
            let (unpacked_size, offered_lane) = match body {
                SpeculativeBody::Downloaded => (None, None),
                SpeculativeBody::Streamed => (
                    std::num::NonZeroU64::new(LARGE_V2_STREAMING_OBJECT_BYTES),
                    Some(&lane),
                ),
            };
            speculative_download_and_store(
                &client,
                &route,
                &store,
                Some(&store_v2),
                &downloads,
                None,
                &coord,
                "test-tarball-pkg",
                "1.0.0",
                &format!("http://{address}/pkg.tgz"),
                Some(&expected),
                unpacked_size,
                offered_lane,
                &limiter,
                ManagedInstallAccounting,
            )
            .await
        });
        let finished_while_pool_held =
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut fetch)
                .await
                .is_ok();
        release_tx.send(()).unwrap();
        pool_holder.await.unwrap();
        if !finished_while_pool_held {
            let (outcome, _) = tokio::time::timeout(std::time::Duration::from_secs(10), fetch)
                .await
                .expect("the extraction finished once the pool was free")
                .unwrap()
                .unwrap();
            assert_eq!(outcome, SpeculativeFetchOutcome::Stored);
        }
        server.await.unwrap();
        assert!(
            inspect_store
                .reusable_object_dir(&integrity)
                .unwrap()
                .is_some(),
            "the speculative fetch must store the object"
        );
        drop(root);
        finished_while_pool_held
    });
    runtime.shutdown_background();
    HeldPoolSpeculation {
        finished_while_pool_held,
    }
}

#[tokio::test]
async fn large_speculation_starts_extraction_before_the_response_body_finishes() {
    assert_large_speculation_streams(SpeculationStreamMode::Enabled, false).await;
}

#[tokio::test]
async fn cancelling_large_speculation_releases_capacity_after_stream_cleanup() {
    assert_large_speculation_streams(SpeculationStreamMode::Enabled, true).await;
}

#[tokio::test]
async fn speculative_stream_lane_loser_spools_the_same_response() {
    assert_large_speculation_streams(SpeculationStreamMode::Claimed, false).await;
}

#[tokio::test]
async fn speculation_spools_when_streaming_is_disabled() {
    assert_large_speculation_streams(SpeculationStreamMode::Disabled, false).await;
}

#[tokio::test]
async fn speculative_v3_object_spools_when_offered_a_streaming_lane() {
    assert_large_speculation_streams(SpeculationStreamMode::V3, false).await;
}

#[tokio::test]
async fn medium_speculation_spools_then_streams_with_canonical_sha512_integrity() {
    assert_large_speculation_streams(SpeculationStreamMode::Medium, false).await;
}

#[tokio::test]
async fn medium_speculation_integrity_mismatch_releases_capacity_and_staging() {
    assert_large_speculation_streams(SpeculationStreamMode::MediumMismatch, false).await;
}

#[derive(Clone, Copy)]
enum SpeculationStreamMode {
    Enabled,
    Claimed,
    Disabled,
    V3,
    Medium,
    MediumMismatch,
}

async fn assert_large_speculation_streams(mode: SpeculationStreamMode, cancel: bool) {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let body_started = Arc::new(tokio::sync::Notify::new());
    let server_resume = Arc::new(tokio::sync::Notify::new());
    let started = Arc::clone(&body_started);
    let resume = Arc::clone(&server_resume);
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        let _ = socket.read(&mut request).await;
        socket
            .write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let split = body.len() / 2;
        socket.write_all(&body[..split]).await.unwrap();
        started.notify_one();
        resume.notified().await;
        let _ = socket.write_all(&body[split..]).await;
    });
    let root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(root.path());
    let store_path = root.path().join("objects-store");
    let store_v2 = if matches!(mode, SpeculationStreamMode::V3) {
        lpm_store::v2::Store::at_v3(&store_path)
    } else {
        lpm_store::v2::Store::at(&store_path)
    };
    let inspect_store = store_v2.clone();
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(format!("http://{address}")));
    let route = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let downloads = Arc::new(Semaphore::new(1));
    let capacity = Arc::new(Semaphore::new(4));
    let limiter = Some(fetch_extract_limiter_with_semaphore(
        Arc::clone(&capacity),
        4,
    ));
    let coord = Arc::new(FetchCoordinator::default());
    let key = registry_install_pkg_key("test-tarball-pkg", "1.0.0", &route, client.as_ref());
    let key_lock = coord.lock_for(key).await;
    let medium = matches!(
        mode,
        SpeculationStreamMode::Medium | SpeculationStreamMode::MediumMismatch
    );
    let mismatch = matches!(mode, SpeculationStreamMode::MediumMismatch);
    let expected_integrity = if mismatch {
        Integrity::from_bytes(HashAlgorithm::Sha256, b"different archive").to_string()
    } else if medium {
        Integrity::from_bytes(HashAlgorithm::Sha256, &build_test_tarball()).to_string()
    } else {
        integrity.clone()
    };
    let download_slots = Arc::clone(&downloads);
    let fetch = tokio::spawn(async move {
        let lane = V2StreamingLane::default();
        let _busy_slots =
            matches!(mode, SpeculationStreamMode::Claimed).then(|| lane.claim_all_for_test());
        let offered_lane = (!matches!(mode, SpeculationStreamMode::Disabled)).then_some(&lane);
        let result = speculative_download_and_store(
            &client,
            &route,
            &store,
            Some(&store_v2),
            &download_slots,
            None,
            &coord,
            "test-tarball-pkg",
            "1.0.0",
            &format!("http://{address}/large.tgz"),
            Some(&expected_integrity),
            std::num::NonZeroU64::new(if medium {
                16 * 1024 * 1024
            } else {
                LARGE_V2_STREAMING_OBJECT_BYTES
            }),
            offered_lane,
            &limiter,
            ManagedInstallAccounting,
        )
        .await;
        if medium {
            assert_eq!(
                lane.claims_count(),
                0,
                "medium files must leave the live lane free"
            );
        }
        result
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), body_started.notified())
        .await
        .unwrap();
    let starts_before_eof = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while capacity.available_permits() == 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .is_ok();
    assert!(
        inspect_store
            .reusable_object_dir(&integrity)
            .unwrap()
            .is_none()
    );
    if cancel {
        fetch.abort();
        assert!(fetch.await.unwrap_err().is_cancelled());
        let _guard = tokio::time::timeout(std::time::Duration::from_secs(2), key_lock.lock())
            .await
            .expect("cancelled extraction must release the package lock after cleanup");
        assert_eq!(capacity.available_permits(), 4);
        assert_eq!(downloads.available_permits(), 1);
        let objects_root = store_path.join("objects");
        assert!(
            !objects_root.exists() || std::fs::read_dir(objects_root).unwrap().next().is_none()
        );
        assert!(
            inspect_store
                .reusable_object_dir(&integrity)
                .unwrap()
                .is_none()
        );
    } else {
        server_resume.notify_one();
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), fetch)
            .await
            .unwrap()
            .unwrap();
        if mismatch {
            assert!(matches!(outcome, Err(LpmError::IntegrityMismatch { .. })));
            assert!(
                inspect_store
                    .reusable_object_dir(&integrity)
                    .unwrap()
                    .is_none()
            );
            let objects_root = store_path.join("objects");
            assert!(
                !objects_root.exists() || std::fs::read_dir(objects_root).unwrap().next().is_none()
            );
        } else {
            let (outcome, timings) = outcome.unwrap();
            assert_eq!(outcome, SpeculativeFetchOutcome::Stored);
            assert!(timings.file_count > 0);
            assert!(
                inspect_store
                    .reusable_object_dir(&integrity)
                    .unwrap()
                    .is_some()
            );
        }
        assert_eq!(capacity.available_permits(), 4);
        assert_eq!(downloads.available_permits(), 1);
    }
    server_resume.notify_one();
    server.await.unwrap();
    assert_eq!(
        starts_before_eof,
        matches!(mode, SpeculationStreamMode::Enabled),
        "only an eligible lane winner may begin extraction before download EOF"
    );
}

#[test]
fn registry_speculation_key_matches_install_package_key() {
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = install_package_for_tarball("ignored", None);
    package.name = "react".to_string();
    package.version = "19.0.0".to_string();
    package.source = "registry+https://registry.npmjs.org".to_string();

    assert_eq!(
        registry_install_pkg_key(
            &package.name,
            &package.version,
            &route_table,
            &RegistryClient::new(),
        ),
        install_pkg_key(&package)
    );
}

#[test]
fn canonical_cached_registry_tarball_url_uses_unscoped_archive_name_for_scoped_npm() {
    let client = RegistryClient::new();
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);

    assert_eq!(
        canonical_cached_registry_tarball_url(
            &client,
            &route_table,
            "@types/node",
            "20.0.0",
            false,
        )
        .as_deref(),
        Some("https://registry.npmjs.org/@types/node/-/node-20.0.0.tgz"),
    );
}

#[test]
fn canonical_cached_registry_tarball_url_uses_package_archive_name_for_lpm() {
    let client = RegistryClient::new();
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);

    assert_eq!(
        canonical_cached_registry_tarball_url(
            &client,
            &route_table,
            "@lpm.dev/owner.react",
            "1.0.0",
            true,
        )
        .as_deref(),
        Some("https://lpm.dev/api/registry/@lpm.dev/owner.react/-/react-1.0.0.tgz"),
    );
}

#[tokio::test]
async fn resolve_tarball_url_trusts_canonical_cached_npm_url_without_metadata_lookup() {
    let server = wiremock::MockServer::start().await;
    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let cached_url = format!("{}/left-pad/-/left-pad-1.0.0.tgz", server.uri());

    let resolved = resolve_tarball_url(
        &client,
        &route_table,
        "left-pad",
        "1.0.0",
        false,
        Some(&cached_url),
        false,
    )
    .await
    .expect("canonical cached URL should not need registry metadata");

    assert_eq!(resolved.url, cached_url);
}

#[tokio::test]
async fn resolve_tarball_url_trusts_canonical_cached_lpm_url_without_metadata_lookup() {
    let server = wiremock::MockServer::start().await;
    let client = Arc::new(
        RegistryClient::new()
            .with_base_url(server.uri())
            .with_cache_dir(None),
    );
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let cached_url = format!(
        "{}/api/registry/@lpm.dev/owner.react/-/react-1.0.0.tgz",
        server.uri()
    );

    let resolved = resolve_tarball_url(
        &client,
        &route_table,
        "@lpm.dev/owner.react",
        "1.0.0",
        true,
        Some(&cached_url),
        false,
    )
    .await
    .expect("canonical cached LPM URL should not need registry metadata");

    assert_eq!(resolved.url, cached_url);
}

#[tokio::test]
async fn resolve_tarball_url_verifies_noncanonical_cached_url_against_metadata() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let server = wiremock::MockServer::start().await;
    let metadata_url = format!("{}/left-pad/-/left-pad-1.0.0.tgz", server.uri());
    let cached_url = format!("{}/tarballs/left-pad/-/left-pad-1.0.0.tgz", server.uri());
    Mock::given(method("GET"))
        .and(path("/left-pad"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "name": "left-pad",
            "dist-tags": {
                "latest": "1.0.0"
            },
            "versions": {
                "1.0.0": {
                    "name": "left-pad",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": metadata_url,
                        "integrity": "sha512-test"
                    }
                }
            }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = Arc::new(
        RegistryClient::new()
            .with_npm_registry_url(server.uri())
            .with_cache_dir(None),
    );
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let err = match resolve_tarball_url(
        &client,
        &route_table,
        "left-pad",
        "1.0.0",
        false,
        Some(&cached_url),
        false,
    )
    .await
    {
        Ok(resolved) => panic!(
            "non-canonical cached URL must still be checked against metadata, got {}",
            resolved.url
        ),
        Err(err) => err,
    };

    assert!(
        err.to_string().contains("does not match registry metadata"),
        "metadata mismatch error should be preserved, got: {err}"
    );
}

// ── : redirect handling ────────────────────────────────
// The lockfile records the *declared* URL, not
// the final-redirect target. The integrity is computed from the
// bytes that actually arrive (post-redirect), and that's what
// gets recorded in the source identity.

#[test]
fn fetch_coordinator_does_not_serialize_cross_source_collision() {
    // FetchCoordinator was the highest-impact bookkeeping bug:
    // pre-, two Sources of the same (name, version) shared
    // a fetch lock and serialized for no reason. Post-,
    // distinct keys → distinct locks → parallel fetch.
    let coord = FetchCoordinator::default();

    let mut registry_pkg = install_package_for_tarball("ignored", None);
    registry_pkg.name = "react".to_string();
    registry_pkg.version = "19.0.0".to_string();
    registry_pkg.source = "registry+https://registry.npmjs.org".to_string();

    let mut tarball_pkg = install_package_for_tarball(
        "https://e.com/forks-of-react.tgz",
        Some("sha512-fakeshacontentdoesntmatterforthistest=="),
    );
    tarball_pkg.name = "react".to_string();
    tarball_pkg.version = "19.0.0".to_string();

    // Drive lock acquisition synchronously via a runtime —
    // the coordinator's API is async but the test only needs
    // the per-key Arc ID comparison.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let lock_a = coord.lock_for(install_pkg_key(&registry_pkg)).await;
        let lock_b = coord.lock_for(install_pkg_key(&tarball_pkg)).await;
        // Distinct source-string keys → distinct locks. We compare by
        // pointer identity (Arc::as_ptr) — same key would yield
        // the SAME Arc; different keys yield different Arcs.
        assert!(
            !Arc::ptr_eq(&lock_a, &lock_b),
            "registry react@19.0.0 and tarball react@19.0.0 must NOT share a fetch lock"
        );
    });
}

#[tokio::test]
async fn tarball_url_install_handles_301_redirect() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let body = build_test_tarball();
    let sri = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();

    // /foo.tgz redirects to /actual.tgz.
    Mock::given(method("GET"))
        .and(path("/foo.tgz"))
        .respond_with(
            ResponseTemplate::new(301)
                .insert_header("Location", format!("{}/actual.tgz", server.uri())),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/actual.tgz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body.clone()))
        .mount(&server)
        .await;

    let declared_url = format!("{}/foo.tgz", server.uri());
    let store_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let client = Arc::new(RegistryClient::new());
    let pkg = install_package_for_tarball(&declared_url, None);

    let (computed_sri, _, final_url, _) = fetch_and_store_tarball_url(
        &client,
        &store,
        None,
        &pkg,
        0,
        install_pkg_acquire_permit(),
        &None,
    )
    .await
    .expect("redirect must be followed");

    // Bytes arrived: SRI matches independent calc on the final
    // body (proves redirect was followed and content is right).
    assert_eq!(computed_sri, sri);
    // Identity preserves the DECLARED URL, not the redirect target.
    // Lockfile identity freezes content (via integrity) plus the
    // user-controlled URL, not the redirect path.
    assert_eq!(
        final_url, declared_url,
        "final_url must report the declared URL, not the redirect target"
    );
    // Tarball lands in CAS keyed by the computed SRI of the
    // final-body content.
    assert!(store.has_tarball(&computed_sri));
}

#[test]
fn speculative_picker_prefers_a_satisfying_latest_over_a_higher_version() {
    let metadata = SpeculativePackageMetadata::from(registry_metadata(serde_json::json!({
        "name": "fixture",
        "dist-tags": {"latest": "2.1.0"},
        "versions": {
            "2.1.0": {"name": "fixture", "version": "2.1.0", "dist": {"tarball": "https://registry.example/2.1.0.tgz"}},
            "2.9.0": {"name": "fixture", "version": "2.9.0", "dist": {"tarball": "https://registry.example/2.9.0.tgz"}}
        }
    })));
    assert_eq!(
        pick_speculative_version(&metadata, "^2"),
        Some((
            "2.1.0".into(),
            "https://registry.example/2.1.0.tgz".into(),
            None
        ))
    );
    assert_eq!(
        pick_speculative_version(&metadata, "^2.8"),
        Some((
            "2.9.0".into(),
            "https://registry.example/2.9.0.tgz".into(),
            None
        ))
    );
}

/// Serves `interrupted` responses that close after half of the tarball body,
/// then one complete response, one connection each, and then stops accepting.
async fn interrupted_tarball_server(
    body: Vec<u8>,
    interrupted: usize,
    complete: bool,
) -> (
    String,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let served_by_server = Arc::clone(&served);
    let server = tokio::spawn(async move {
        for connection in 0..interrupted + usize::from(complete) {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            loop {
                line.clear();
                if socket.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            served_by_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let sent = if connection < interrupted {
                &body[..body.len() / 2]
            } else {
                &body[..]
            };
            let socket = socket.get_mut();
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            socket.write_all(sent).await.unwrap();
            let _ = socket.shutdown().await;
        }
    });
    (format!("http://{address}"), served, server)
}

#[derive(Clone, Copy, Debug)]
enum InterruptedFetchLane {
    V1Buffered,
    V2Spooled,
    V2LaneLostToSibling,
    V2Streamed,
}

impl InterruptedFetchLane {
    const ALL: [Self; 4] = [
        Self::V1Buffered,
        Self::V2Spooled,
        Self::V2LaneLostToSibling,
        Self::V2Streamed,
    ];
}

async fn fetch_from_interrupted_server(
    lane: InterruptedFetchLane,
    interrupted: usize,
    complete: bool,
) -> (
    Result<
        (
            String,
            TaskTimings,
            String,
            Option<lpm_store::v2::ExtractedObject>,
        ),
        LpmError,
    >,
    usize,
) {
    use lpm_common::integrity::{HashAlgorithm, Integrity};

    let body = build_test_tarball();
    let integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &body).to_string();
    let (base_url, served, server) = interrupted_tarball_server(body, interrupted, complete).await;

    let store_root = tempfile::tempdir().unwrap();
    let v2_root = tempfile::tempdir().unwrap();
    let store = PackageStore::at(store_root.path());
    let store_v2 = lpm_store::v2::Store::at(v2_root.path());
    let client = Arc::new(RegistryClient::new().with_npm_registry_url(base_url.clone()));
    let route_table = RouteTable::from_mode_only(lpm_registry::RouteMode::Direct);
    let mut package = fake_pkg("test-tarball-pkg", "1.0.0", true);
    package.source = format!("registry+{base_url}");
    package.integrity = Some(integrity);
    package.tarball_url = Some(format!(
        "{base_url}/test-tarball-pkg/-/test-tarball-pkg-1.0.0.tgz"
    ));
    let streaming_lane = V2StreamingLane::default();
    let _busy_slots = matches!(lane, InterruptedFetchLane::V2LaneLostToSibling)
        .then(|| streaming_lane.claim_all_for_test());
    let (store_v2, eligibility) = match lane {
        InterruptedFetchLane::V1Buffered => (None, V2StreamingEligibility::Disabled),
        InterruptedFetchLane::V2Spooled => (Some(&store_v2), V2StreamingEligibility::Disabled),
        InterruptedFetchLane::V2LaneLostToSibling | InterruptedFetchLane::V2Streamed => (
            Some(&store_v2),
            V2StreamingEligibility::CriticalCandidate(&streaming_lane),
        ),
    };

    let result = fetch_and_store_registry(
        true,
        &client,
        &route_table,
        &store,
        store_v2,
        &package,
        0,
        ArtifactSelection::LockfileReplay,
        &Arc::new(GateStats::default()),
        install_pkg_acquire_permit(),
        &None,
        ManagedInstallAccounting,
        eligibility,
        None,
    )
    .await;
    server.abort();
    (result, served.load(std::sync::atomic::Ordering::SeqCst))
}

#[tokio::test]
async fn registry_fetch_requests_the_tarball_again_when_its_body_is_interrupted() {
    for lane in InterruptedFetchLane::ALL {
        let (result, served) = fetch_from_interrupted_server(lane, 1, true).await;
        let (_, timings, _, _) = result.unwrap_or_else(|error| {
            panic!("{lane:?}: an interrupted body must be downloaded again: {error}")
        });
        assert_eq!(served, 2, "{lane:?}");
        if matches!(lane, InterruptedFetchLane::V2Streamed) {
            assert!(
                !timings.pipeline_wall_recorded,
                "the retry after a failed stream must use the file spool"
            );
        }
    }
}

#[tokio::test]
async fn registry_fetch_fails_after_three_interrupted_bodies() {
    for lane in InterruptedFetchLane::ALL {
        let (result, served) = fetch_from_interrupted_server(lane, 3, false).await;
        let error = result.expect_err("a body that keeps failing must fail the fetch");
        assert_eq!(served, 3, "{lane:?}: {error}");
    }
}

/// A download whose body the server cuts off, requested with a URL that
/// carries a token.
async fn cut_off_download() -> (reqwest::Response, tokio::task::JoinHandle<()>) {
    let (base_url, _, server) = interrupted_tarball_server(build_test_tarball(), 1, false).await;
    let response = reqwest::Client::new()
        .get(format!("{base_url}/x.tgz?token=lpm-test-token"))
        .send()
        .await
        .unwrap();
    (response, server)
}

fn assert_body_failure_leaves_the_request_url_out(error: &reqwest::Error) {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    assert!(!message.contains("lpm-test-token"), "{message}");
    assert!(!message.contains("x.tgz"), "{message}");
}

#[tokio::test]
async fn a_streamed_download_body_that_is_cut_off_fails_without_the_request_url() {
    let (response, server) = cut_off_download().await;

    let error = futures::TryStreamExt::try_collect::<Vec<_>>(
        super::super::fetch::body_stream_without_url(response),
    )
    .await
    .expect_err("a body cut off partway must fail");
    server.abort();

    assert_body_failure_leaves_the_request_url_out(&error);
}

#[tokio::test]
async fn a_download_body_read_in_chunks_that_is_cut_off_fails_without_the_request_url() {
    let (mut response, server) = cut_off_download().await;

    let error = loop {
        match super::super::fetch::next_body_chunk(&mut response).await {
            Ok(Some(_)) => {}
            Ok(None) => panic!("a body cut off partway must fail"),
            Err(error) => break error,
        }
    };
    server.abort();

    assert_body_failure_leaves_the_request_url_out(&error);
}

#[test]
fn a_tarball_stream_failure_leaves_the_request_url_out() {
    let url = reqwest::Url::parse(
        "https://lpm-test-user:lpm-test-secret@example.invalid/x.tgz?token=lpm-test-token",
    )
    .unwrap();
    let error = reqwest::Client::new()
        .get("http://[::1")
        .build()
        .unwrap_err()
        .with_url(url);

    let failure = super::super::fetch::tarball_stream_error(error);

    assert!(failure.is_retryable(), "{failure}");
    let message = failure.to_string();
    assert!(message.contains("tarball stream failed"), "{message}");
    for leaked in [
        "example.invalid",
        "lpm-test-user",
        "lpm-test-secret",
        "lpm-test-token",
    ] {
        assert!(!message.contains(leaked), "{message}");
    }
}
