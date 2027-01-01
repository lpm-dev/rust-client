use super::*;
#[path = "writer_routes.rs"]
mod writer_routes;
use crate::v2::finalize_permits::{FinalizePermitLimiter, parse_v2_finalize_permits};
#[cfg(unix)]
use crate::v2::fs_util::{
    copy_dir_recursively, create_tmp_dir_locked, ensure_store_tier_dir_locked,
    materialize_into_portable_with_integrity_and_symlink_policy,
};
use crate::v2::fs_util::{materialize_into_portable_with_integrity, tmp_sibling};
use crate::v2::graph_key::{GraphKeyInputs, LinkerModeTag, PeerEntry};
#[cfg(unix)]
use crate::v2::integrity::MetadataBasis;
use crate::v2::integrity::{
    OBJECT_INTEGRITY_FILENAME, OBJECT_METADATA_DIR, TREE_SNAPSHOT_FILENAME, TreeSnapshot,
    has_local_source_sentinel, is_complete_object_dir, is_verified_object_dir,
    local_source_sentinel_path, read_object_integrity, read_object_source_sri,
    read_object_tree_snapshot, read_tree_snapshot, remove_unusable_object_dir,
    source_object_integrity, valid_sha256_integrity, write_source_object_integrity,
    write_tree_object_integrity, write_tree_snapshot,
};
use crate::v2::link_meta::LinkMetaPlatform;
#[cfg(unix)]
use crate::v2::local_source::local_source_fingerprint_path;
use crate::v2::object_record::{
    ObjectRecord, object_record_path, read_object_record, replace_object_record,
};
use crate::v2::platform::PlatformTuple;
#[cfg(target_os = "macos")]
use crate::v2::tree_hash::metadata_hash_implementations_match_for_test;
use crate::v2::tree_hash::{
    ObjectTreeStats, TreeContentSchema, TreeIntegrities, compute_tree_metadata_integrity,
};

const LOCK_RELEASE_WATCHDOG: std::time::Duration = std::time::Duration::from_secs(30);

fn object_source_sri(object_dir: &Path) -> String {
    read_object_source_sri(object_dir)
        .unwrap()
        .expect("the object records its source SRI")
}

/// Rewrite an object published with a record the way earlier releases wrote
/// every object: its identity in its own tree and no record beside it.
fn move_object_identity_into_tree(object_dir: &Path) {
    let record = read_object_record(object_dir).expect("the object has a record");
    std::fs::write(object_dir.join(".integrity"), &record.source_sri).unwrap();
    std::fs::write(
        object_dir.join(OBJECT_INTEGRITY_FILENAME),
        format!("{}\n", record.object_integrity),
    )
    .unwrap();
    std::fs::write(
        object_dir.join(TREE_SNAPSHOT_FILENAME),
        serde_json::to_vec(&record.tree_snapshot).unwrap(),
    )
    .unwrap();
    std::fs::remove_file(object_record_path(object_dir).unwrap()).unwrap();
}

/// Entries of the objects root other than the store's metadata dir.
fn object_entry_count(store: &Store) -> usize {
    std::fs::read_dir(store.paths().objects_root())
        .unwrap()
        .filter(|entry| entry.as_ref().unwrap().file_name() != OBJECT_METADATA_DIR)
        .count()
}

fn macos_arm64() -> PlatformTuple {
    PlatformTuple::new("darwin", "arm64", None)
}

fn sample_platform() -> PlatformTuple {
    PlatformTuple::new("darwin", "arm64", None)
}

fn sample_meta_platform() -> LinkMetaPlatform {
    LinkMetaPlatform {
        os: "darwin".into(),
        cpu: "arm64".into(),
        libc: None,
    }
}

fn sample_key(name: &str, version: &str) -> GraphKey {
    let inputs = GraphKeyInputs::new(name, version, sample_platform(), LinkerModeTag::Isolated);
    GraphKey::derive(&inputs)
}

fn arc_key(name: &str, version: &str) -> Arc<GraphKey> {
    Arc::new(sample_key(name, version))
}

fn populate_after_releasing_held_entry_lock(
    store: Store,
    request: LinkEntryRequest,
    held_lock: lpm_common::SingleFileExclusiveLockHandle,
) -> LinkEntry {
    let (started_tx, started_rx) = std::sync::mpsc::sync_channel(0);
    let (finished_tx, finished_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        if started_tx.send(()).is_err() {
            return;
        }
        let _ = finished_tx.send(store.populate_link_entry(request));
    });

    started_rx
        .recv_timeout(LOCK_RELEASE_WATCHDOG)
        .expect("populate worker did not start before the watchdog expired");
    assert!(
        matches!(
            finished_rx.recv_timeout(std::time::Duration::from_millis(150)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ),
        "populate completed while the graph-entry mutation lock was held"
    );
    drop(held_lock);
    let populated = finished_rx
        .recv_timeout(LOCK_RELEASE_WATCHDOG)
        .expect("populate did not finish after the held lock was released")
        .unwrap();
    worker.join().unwrap();
    populated
}

/// Compute a real SHA-512 SRI string over `seed`. Tests need
/// valid base64-padded SRIs because [`Integrity::parse`] enforces
/// canonical encoding; hand-rolled placeholders fail at parse time.
fn synthetic_sri(seed: &[u8]) -> String {
    crate::compute_sri_hash(seed)
}

#[test]
fn parse_v2_finalize_permits_accepts_only_positive_integers() {
    assert_eq!(parse_v2_finalize_permits("4"), Some(4));
    assert_eq!(parse_v2_finalize_permits(" 2 "), Some(2));
    assert_eq!(parse_v2_finalize_permits("0"), None);
    assert_eq!(parse_v2_finalize_permits(""), None);
    assert_eq!(parse_v2_finalize_permits("nope"), None);
}

#[test]
fn object_integrity_policy_env_parser_defaults_to_source() {
    assert_eq!(
        ObjectIntegrityPolicy::from_env_value(None),
        ObjectIntegrityPolicy::Source
    );
    assert_eq!(
        ObjectIntegrityPolicy::from_env_value(Some("")),
        ObjectIntegrityPolicy::Source
    );
}

#[test]
fn object_integrity_policy_parse_accepts_only_config_modes() {
    assert_eq!(
        ObjectIntegrityPolicy::parse("source"),
        Some(ObjectIntegrityPolicy::Source)
    );
    assert_eq!(
        ObjectIntegrityPolicy::parse(" tree "),
        Some(ObjectIntegrityPolicy::Tree)
    );
    assert_eq!(ObjectIntegrityPolicy::parse("sri"), None);
    assert_eq!(ObjectIntegrityPolicy::parse("unknown"), None);
}

#[test]
fn object_integrity_policy_env_parser_accepts_tree_strict_mode() {
    assert_eq!(
        ObjectIntegrityPolicy::from_env_value(Some("tree")),
        ObjectIntegrityPolicy::Tree
    );
    assert_eq!(
        ObjectIntegrityPolicy::from_env_value(Some("unknown")),
        ObjectIntegrityPolicy::Tree
    );
}

#[test]
fn object_integrity_policy_env_parser_accepts_source_aliases() {
    assert_eq!(
        ObjectIntegrityPolicy::from_env_value(Some("source")),
        ObjectIntegrityPolicy::Source
    );
    assert_eq!(
        ObjectIntegrityPolicy::from_env_value(Some(" sri ")),
        ObjectIntegrityPolicy::Source
    );
    assert_eq!(
        ObjectIntegrityPolicy::from_env_value(Some("TARBALL")),
        ObjectIntegrityPolicy::Source
    );
}

#[test]
fn source_object_integrity_is_valid_sha256_and_source_dependent() {
    let first = source_object_integrity("sha512-first");
    let second = source_object_integrity("sha512-second");

    assert_ne!(first, second);
    assert!(valid_sha256_integrity(&first));
    assert!(valid_sha256_integrity(&second));
}

#[test]
fn finalize_permit_limiter_blocks_until_guard_drops() {
    let limiter = Arc::new(FinalizePermitLimiter::new(1));
    let first_guard = limiter.acquire();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
    let worker_limiter = Arc::clone(&limiter);

    let worker = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let _second_guard = worker_limiter.acquire();
        acquired_tx.send(()).unwrap();
    });

    ready_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .unwrap();
    assert!(matches!(
        acquired_rx.recv_timeout(std::time::Duration::from_millis(50)),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout)
    ));

    drop(first_guard);
    acquired_rx
        .recv_timeout(std::time::Duration::from_secs(1))
        .unwrap();
    worker.join().unwrap();
}

#[test]
fn compat_island_key_changes_when_entry_content_changes() {
    let dir_name = "local-tool@1.0.0+abcdef1234567890";
    let source_sri = synthetic_sri(b"stable-local-source-identity");
    let first = compat_island_key(&[CompatIslandKeyEntry {
        dir_name,
        source_sri: &source_sri,
        content_integrity: "sha256-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    }]);
    let second = compat_island_key(&[CompatIslandKeyEntry {
        dir_name,
        source_sri: &source_sri,
        content_integrity: "sha256-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    }]);

    assert_ne!(
        first, second,
        "stable-SRI local sources must get a new compat island key when their link-entry bytes change"
    );
}

fn write_tree_object(store: &Store, sri: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let dir = store.paths().object_dir(sri).unwrap();
    std::fs::create_dir_all(&dir).unwrap();
    for (name, contents) in files {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, contents).unwrap();
    }
    write_tree_object_integrity(&dir).unwrap();
    std::fs::write(dir.join(".integrity"), sri).unwrap();
    dir
}

fn write_object(store: &Store, sri: &str, files: &[(&str, &[u8])]) -> PathBuf {
    let dir = write_tree_object(store, sri, files);
    write_source_object_integrity(&dir, sri).unwrap();
    dir
}

fn extract_object_source(
    store: &Store,
    sri: &str,
    tarball_data: &[u8],
) -> Result<PathBuf, LpmError> {
    store
        .extract_object_with_timings_and_policy(sri, tarball_data, ObjectIntegrityPolicy::Source)
        .map(|(object, _)| object.path)
}

fn populate_link_entry_source(
    store: &Store,
    request: LinkEntryRequest,
) -> Result<LinkEntry, LpmError> {
    store.populate_link_entry_inner(request, None, None, ObjectIntegrityPolicy::Source)
}

fn populate_link_entry_with_verified_object_source(
    store: &Store,
    request: LinkEntryRequest,
    verified_object_integrity: &VerifiedObjectIntegrity,
) -> Result<LinkEntry, LpmError> {
    store.populate_link_entry_inner(
        request,
        Some(verified_object_integrity),
        None,
        ObjectIntegrityPolicy::Source,
    )
}

#[test]
fn reusable_object_tree_policy_recreates_missing_tree_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_tree_policy_recreates_missing_tree_snapshot");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"snapshot\"}"),
            ("index.js", b"ok"),
        ],
    );
    let snapshot_path = object_dir.join(TREE_SNAPSHOT_FILENAME);
    assert!(snapshot_path.is_file());

    std::fs::remove_file(&snapshot_path).unwrap();
    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object_dir);
    assert!(
        snapshot_path.is_file(),
        "full-hash fallback must refresh the fast metadata snapshot"
    );
}

#[test]
fn reusable_object_with_timings_tree_policy_reports_snapshot_fast_path() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_with_timings_tree_policy_reports_snapshot_fast_path");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"snapshot-timed\"}"),
            ("index.js", b"ok"),
        ],
    );

    let (reusable, timings) = store
        .reusable_object_with_timings_and_policy(&sri, ObjectIntegrityPolicy::Tree, None)
        .unwrap();

    assert_eq!(reusable.unwrap().path, object_dir);
    assert_eq!(timings.object_sidecar_read_count, 1);
    assert_eq!(timings.snapshot_read_count, 1);
    assert_eq!(timings.snapshot_hit_count, 1);
    assert_eq!(timings.snapshot_miss_count, 0);
    assert_eq!(timings.full_hash_count, 0);
    assert_eq!(timings.removed_count, 0);
}

#[test]
fn reusable_object_with_timings_tree_policy_reports_full_hash_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_with_timings_tree_policy_reports_full_hash_fallback");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"snapshot-fallback\"}"),
            ("index.js", b"ok"),
        ],
    );
    let snapshot_path = object_dir.join(TREE_SNAPSHOT_FILENAME);
    std::fs::remove_file(&snapshot_path).unwrap();

    let (reusable, timings) = store
        .reusable_object_with_timings_and_policy(&sri, ObjectIntegrityPolicy::Tree, None)
        .unwrap();

    assert_eq!(reusable.unwrap().path, object_dir);
    assert_eq!(timings.snapshot_hit_count, 0);
    assert_eq!(timings.snapshot_miss_count, 1);
    assert_eq!(timings.full_hash_count, 1);
    assert_eq!(timings.removed_count, 0);
    assert!(snapshot_path.is_file());
}

#[test]
fn reusable_object_ignores_atomic_tree_snapshot_tmp_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_ignores_atomic_tree_snapshot_tmp_file");
    let object_dir = write_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"snapshot-tmp\"}"),
            ("index.js", b"ok"),
        ],
    );
    std::fs::write(
        object_dir.join("..lpm-tree-snapshot.json.tmp.1234.0"),
        b"partial",
    )
    .unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object_dir);
}

#[test]
fn reusable_object_ignores_atomic_object_integrity_tmp_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_ignores_atomic_object_integrity_tmp_file");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"object-integrity-tmp\"}"),
            ("index.js", b"ok"),
        ],
    );
    std::fs::write(
        object_dir.join("..lpm-object-integrity.tmp.1234.0"),
        b"partial",
    )
    .unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object_dir);
}

#[test]
fn compute_tree_metadata_integrity_ignores_vanished_atomic_tree_snapshot_tmp_files() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(
        b"compute_tree_metadata_integrity_ignores_vanished_atomic_tree_snapshot_tmp_files",
    );
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"snapshot-vanished-tmp\"}"),
            ("index.js", b"ok"),
        ],
    );

    let temp_paths: Vec<PathBuf> = (0..4096)
        .map(|idx| object_dir.join(format!("..lpm-tree-snapshot.json.tmp.1234.{idx}")))
        .collect();
    for path in &temp_paths {
        std::fs::write(path, b"partial").unwrap();
    }

    let remover = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_micros(200));
        for path in temp_paths {
            let _ = std::fs::remove_file(path);
        }
    });
    let result = compute_tree_metadata_integrity(&object_dir);
    remover.join().unwrap();

    assert!(
        result.is_ok(),
        "vanished tree snapshot temp files should be ignored before stat: {result:?}"
    );
}

#[test]
fn portable_materialization_metadata_matches_the_tree_walker() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let destination = dir.path().join("destination");
    std::fs::create_dir_all(source.join("a")).unwrap();
    std::fs::write(source.join("a/z.js"), b"nested").unwrap();
    std::fs::write(source.join("a-foo.js"), b"sibling").unwrap();
    std::fs::write(source.join("package.json"), b"{}").unwrap();
    std::fs::write(source.join("empty.js"), b"").unwrap();
    std::fs::write(source.join("a/large.bin"), vec![7u8; 256 * 1024 + 3]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(source.join("a/tool"), b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            source.join("a/tool"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    let fused = materialize_into_portable_with_integrity(&source, &destination).unwrap();

    assert_eq!(
        fused,
        compute_tree_metadata_integrity(&destination).unwrap()
    );
    for relative in [
        "a/z.js",
        "a-foo.js",
        "package.json",
        "empty.js",
        "a/large.bin",
    ] {
        assert_eq!(
            std::fs::read(destination.join(relative)).unwrap(),
            std::fs::read(source.join(relative)).unwrap(),
            "{relative}"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(destination.join("a/tool"))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o755
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_materialization_reflinks_only_files_above_the_threshold() {
    use crate::v2::fs_util::linux_copy::{MIN_REFLINK_BYTES, REFLINK_CANDIDATES};

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    std::fs::create_dir_all(&source).unwrap();
    let small = usize::try_from(MIN_REFLINK_BYTES).unwrap() - 1;
    std::fs::write(source.join("small.js"), vec![1u8; small]).unwrap();
    std::fs::write(source.join("tiny.js"), b"tiny").unwrap();
    let candidates_before = REFLINK_CANDIDATES.with(std::cell::Cell::get);

    materialize_into_portable_with_integrity(&source, &dir.path().join("small-only")).unwrap();
    let after_small = REFLINK_CANDIDATES.with(std::cell::Cell::get);
    std::fs::write(source.join("large.bin"), vec![2u8; small + 1]).unwrap();
    materialize_into_portable_with_integrity(&source, &dir.path().join("with-large")).unwrap();
    let after_large = REFLINK_CANDIDATES.with(std::cell::Cell::get);

    assert_eq!(after_small - candidates_before, 0);
    assert_eq!(after_large - after_small, 1);
    assert_eq!(
        std::fs::read(dir.path().join("with-large/large.bin")).unwrap(),
        vec![2u8; small + 1]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_warm_materialization_uses_lower_4kib_reflink_threshold_and_parses_overlay_upperdir() {
    use crate::v2::fs_util::linux_copy::{REFLINK_CANDIDATES, WARM_MIN_REFLINK_BYTES};
    use crate::v2::fs_util::materialize_into_portable_with_integrity_warm;

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    std::fs::create_dir_all(&source).unwrap();
    let below = usize::try_from(WARM_MIN_REFLINK_BYTES).unwrap() - 1;
    std::fs::write(source.join("inline.js"), vec![1u8; below]).unwrap();
    let before = REFLINK_CANDIDATES.with(std::cell::Cell::get);
    materialize_into_portable_with_integrity_warm(&source, &dir.path().join("warm-below")).unwrap();
    assert_eq!(REFLINK_CANDIDATES.with(std::cell::Cell::get) - before, 0);

    std::fs::write(source.join("chunk.js"), vec![2u8; below + 1]).unwrap();
    let before_warm = REFLINK_CANDIDATES.with(std::cell::Cell::get);
    let integrity =
        materialize_into_portable_with_integrity_warm(&source, &dir.path().join("warm-4k"))
            .unwrap();
    assert_eq!(
        REFLINK_CANDIDATES.with(std::cell::Cell::get) - before_warm,
        1
    );
    assert_eq!(
        integrity,
        compute_tree_metadata_integrity(&dir.path().join("warm-4k")).unwrap()
    );

    let mountinfo = b"54 29 0:45 / /var/lib/app rw,relatime - overlay overlay rw,lowerdir=/lower,upperdir=/var/lib/btrfs-upper,workdir=/work\n";
    assert_eq!(
        super::linux_overlay_upperdir_from_mountinfo(
            Path::new("/var/lib/app/store/links"),
            mountinfo
        ),
        Some(PathBuf::from("/var/lib/btrfs-upper"))
    );

    let escaped_mountinfo = b"54 29 0:45 / /var/lib/my\\040app rw,relatime - overlay overlay rw,lowerdir=/lower,upperdir=/var/lib/btrfs\\040upper,workdir=/work\n";
    assert_eq!(
        super::linux_overlay_upperdir_from_mountinfo(
            Path::new("/var/lib/my app/store/links"),
            escaped_mountinfo
        ),
        Some(PathBuf::from("/var/lib/btrfs upper"))
    );

    let docker_btrfs_mountinfo = concat!(
        "100 99 0:45 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A,upperdir=/var/lib/docker/overlay2/abc/diff,workdir=/var/lib/docker/overlay2/abc/work\n",
        "101 100 0:30 / /var/lib/docker/overlay2 rw,relatime - btrfs /dev/nvme0n1p2 rw,space_cache=v2\n",
    );
    assert_eq!(
        super::linux_overlay_upperdir_is_btrfs_from_mountinfo(
            Path::new("/workspace/project"),
            docker_btrfs_mountinfo.as_bytes()
        ),
        Some(true)
    );

    let docker_ext4_mountinfo = concat!(
        "100 99 0:45 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A,upperdir=/var/lib/docker/overlay2/abc/diff,workdir=/var/lib/docker/overlay2/abc/work\n",
        "101 100 8:1 / /var/lib/docker/overlay2 rw,relatime - ext4 /dev/sda1 rw\n",
    );
    assert_eq!(
        super::linux_overlay_upperdir_is_btrfs_from_mountinfo(
            Path::new("/workspace/project"),
            docker_ext4_mountinfo.as_bytes()
        ),
        Some(false)
    );

    let docker_bind_btrfs_mountinfo = concat!(
        "100 99 0:45 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A,upperdir=/var/lib/docker/overlay2/abc/diff,workdir=/var/lib/docker/overlay2/abc/work\n",
        "101 100 0:30 /var/lib/docker/containers/abc/resolv.conf /etc/resolv.conf rw,relatime - btrfs /dev/nvme0n1p2 rw,space_cache=v2\n",
    );
    assert_eq!(
        super::linux_overlay_upperdir_is_btrfs_from_mountinfo(
            Path::new("/workspace/project"),
            docker_bind_btrfs_mountinfo.as_bytes()
        ),
        Some(true)
    );

    let podman_bind_btrfs_mountinfo = concat!(
        "100 99 0:45 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/containers/storage/overlay/l/A,upperdir=/var/lib/containers/storage/overlay/abc/diff,workdir=/var/lib/containers/storage/overlay/abc/work\n",
        "101 100 0:30 /var/lib/containers/storage/overlay-containers/abc/userdata/resolv.conf /etc/resolv.conf rw,relatime - btrfs /dev/nvme0n1p2 rw,space_cache=v2\n",
    );
    assert_eq!(
        super::linux_overlay_upperdir_is_btrfs_from_mountinfo(
            Path::new("/workspace/project"),
            podman_bind_btrfs_mountinfo.as_bytes()
        ),
        Some(true)
    );

    let unrelated_var_lib_mountinfo = concat!(
        "100 99 0:45 / / rw,relatime - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A,upperdir=/var/lib/docker/overlay2/abc/diff,workdir=/var/lib/docker/overlay2/abc/work\n",
        "101 100 0:30 /var/lib/other/containers/abc/resolv.conf /etc/resolv.conf rw,relatime - btrfs /dev/nvme0n1p2 rw,space_cache=v2\n",
    );
    assert_eq!(
        super::linux_overlay_upperdir_is_btrfs_from_mountinfo(
            Path::new("/workspace/project"),
            unrelated_var_lib_mountinfo.as_bytes()
        ),
        None
    );
}

#[test]
fn parallel_single_directory_materialization_matches_tree_metadata_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src-large");
    let dst = dir.path().join("dst-large");
    std::fs::create_dir_all(src.join("nested")).unwrap();
    for idx in 0..80 {
        std::fs::write(
            src.join(format!("icon-{idx:03}.js")),
            format!("export const id = {idx};\n"),
        )
        .unwrap();
    }
    std::fs::write(src.join("nested/leaf.js"), b"export const leaf = true;\n").unwrap();
    let digests =
        crate::v2::fs_util::materialize_into_with_integrity(&src, &dst, false, true, true).unwrap();
    if let Some(digests) = digests {
        assert_eq!(
            digests.metadata,
            compute_tree_metadata_integrity(&dst).unwrap()
        );
    }
    for idx in 0..80 {
        assert_eq!(
            std::fs::read_to_string(dst.join(format!("icon-{idx:03}.js"))).unwrap(),
            format!("export const id = {idx};\n")
        );
    }
    assert_eq!(
        std::fs::read(dst.join("nested/leaf.js")).unwrap(),
        b"export const leaf = true;\n"
    );
}

#[test]
fn populate_link_entry_refreshes_missing_tree_snapshot_on_reuse() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"populate_link_entry_refreshes_missing_tree_snapshot_on_reuse");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"snapshot-link\"}"),
            ("index.js", b"ok"),
        ],
    );
    let key = arc_key("snapshot-link", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: key.clone(),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store
        .populate_link_entry_inner(request(), None, None, ObjectIntegrityPolicy::Tree)
        .unwrap();
    assert!(read_link_tree_snapshot(&first.link_dir).is_some());

    assert!(crate::v2::integrity::forget_link_tree_snapshot(&first.link_dir).unwrap());
    assert!(read_link_tree_snapshot(&first.link_dir).is_none());
    let second = store
        .populate_link_entry_inner(request(), None, None, ObjectIntegrityPolicy::Tree)
        .unwrap();

    assert!(!second.freshly_populated);
    assert!(
        read_link_tree_snapshot(&first.link_dir).is_some(),
        "reusable link entries must refresh missing metadata snapshots"
    );
}

#[test]
fn link_entry_content_integrity_keys_a_link_without_a_snapshot_by_its_source_without_writing_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"link_entry_content_integrity_keys_without_writing");
    let object_dir = write_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"snapshot-link\"}"),
            ("index.js", b"ok"),
        ],
    );
    let key = arc_key("snapshot-link", "1.0.0");
    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key.clone(),
            source_sri: sri.clone(),
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();
    assert!(crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir).unwrap());

    let integrity = store
        .link_entry_content_integrity_with_policy(&key, ObjectIntegrityPolicy::Source)
        .unwrap();

    assert_eq!(integrity, source_object_integrity(&sri));
    assert!(
        read_link_tree_snapshot(&entry.link_dir).is_none(),
        "keying must not vouch for a tree an in-place write may have left partway"
    );
}

#[test]
fn paths_for_known_sri() {
    let root = std::env::temp_dir().join(format!(
        "lpm-v2-paths-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let store = Store::at(&root);
    let sri = synthetic_sri(b"paths_for_known_sri");
    let dir = store.paths().object_dir(&sri).unwrap();
    assert!(dir.starts_with(&root));
    assert!(
        dir.components()
            .any(|component| component.as_os_str() == "objects")
    );
    assert!(dir.to_string_lossy().contains("sha512-"));
    // Hex segment: 128 hex chars + "sha512-" prefix.
    let segment = dir.file_name().unwrap().to_string_lossy().to_string();
    assert_eq!(segment.len(), "sha512-".len() + 128);
}

#[test]
fn link_path_contains_graph_key_dir_name() {
    let store = Store::at(std::env::temp_dir().join("lpm-v2-link-path"));
    let key = sample_key("react", "18.3.0");
    let dir = store.paths().link_dir(&key);
    assert!(
        dir.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("react@18.3.0+")
    );
    assert_eq!(
        store.paths().link_package_dir(&key),
        dir.join("node_modules").join("react")
    );
}

#[test]
fn populate_then_read_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"populate_then_read_sidecar");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
    );

    let key = arc_key("a", "1.0.0");
    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key,
            source_sri: sri.clone(),
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    assert!(entry.freshly_populated);
    assert!(entry.link_dir.is_dir());
    let pkg_dir = entry.link_dir.join("node_modules").join("a");
    assert!(pkg_dir.is_dir());
    assert!(pkg_dir.join("package.json").is_file());

    // Sidecar lives at the link-dir root, not inside node_modules.
    let sidecar_path = entry
        .link_dir
        .join(crate::v2::link_meta::LINK_META_FILENAME);
    assert!(sidecar_path.is_file());

    let read_back = LinkMeta::read_from(&entry.link_dir).unwrap();
    assert_eq!(read_back.name, "a");
    assert_eq!(read_back.version, "1.0.0");
    assert_eq!(read_back.source_sri, sri);
    assert!(read_back.object_path.starts_with("objects/sha512-"));
    assert_eq!(read_back.deps, vec![]);
}

#[test]
fn reusable_object_tree_policy_removes_tampered_object_tree() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_tree_policy_removes_tampered_object_tree");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
    );
    std::fs::write(object_dir.join("index.js"), b"//tampered").unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap();

    assert!(reusable.is_none());
    assert!(
        !object_dir.exists(),
        "tampered virtual-store objects must be removed before cache reuse"
    );
}

#[test]
fn reusable_object_dir_removes_malformed_object_tree_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_dir_removes_malformed_object_tree_sidecar");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
    );
    std::fs::write(
        object_dir.join(OBJECT_INTEGRITY_FILENAME),
        b"sha256-not-hex\n",
    )
    .unwrap();

    let reusable = store.reusable_object_dir(&sri).unwrap();

    assert!(reusable.is_none());
    assert!(
        !object_dir.exists(),
        "malformed object integrity sidecars must force a fresh cache write"
    );
}

#[test]
fn reusable_object_returns_verified_object_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_returns_verified_object_integrity");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
    );

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object_dir);
    assert_eq!(
        reusable.object_integrity.as_str(),
        read_object_integrity(&reusable.path).unwrap()
    );
}

#[cfg(target_os = "macos")]
fn grant_everyone_access(path: &Path, inheritable: bool) {
    let rights = if inheritable {
        "group:everyone allow read,write,list,search,add_file,add_subdirectory,file_inherit,directory_inherit"
    } else {
        "group:everyone allow list,search"
    };
    let status = std::process::Command::new("/bin/chmod")
        .args(["+a", rights])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

/// An object reused from a tier an earlier release left open to others is
/// closed to them on reuse.
#[cfg(target_os = "macos")]
#[test]
fn a_reused_object_s_tier_drops_access_an_earlier_release_left() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"a_reused_object_s_tier_drops_access");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
    );
    let tier = object_dir.parent().unwrap().to_path_buf();
    grant_everyone_access(&tier, false);

    store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap()
        .unwrap();

    assert!(!lpm_common::macos_acl::has_extended_acl_at(&tier).unwrap());
}

/// Each route that reuses an existing object, install's batched checks,
/// extraction and translation from an existing tree, drops the access an
/// earlier release left on the objects tier before it reads the object.
#[cfg(target_os = "macos")]
#[test]
fn every_route_that_reuses_an_object_drops_access_left_on_its_tier() {
    type Reuse = fn(&Store, &str, &Path);
    let routes: [(&str, Reuse); 3] = [
        ("batched", |store, sri, _| {
            let batch = store.reusable_object_validation_batch();
            store
                .reusable_object_with_timings_in_batch(sri, &batch)
                .unwrap()
                .0
                .unwrap();
        }),
        ("extraction", |store, sri, object_dir| {
            store
                .reusable_object_for_extraction(object_dir, sri, ObjectIntegrityPolicy::Source)
                .unwrap()
                .unwrap();
        }),
        ("existing tree", |store, sri, object_dir| {
            store
                .populate_object_from_existing_tree(object_dir, sri, "translating")
                .unwrap();
        }),
    ];
    for (route, reuse) in routes {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
        let sri = synthetic_sri(route.as_bytes());
        let object_dir = write_object(
            &store,
            &sri,
            &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
        );
        let tier = object_dir.parent().unwrap().to_path_buf();
        grant_everyone_access(&tier, false);

        reuse(&store, &sri, &object_dir);

        assert!(
            !lpm_common::macos_acl::has_extended_acl_at(&tier).unwrap(),
            "{route}"
        );
    }
}

/// A tier a migration creates doesn't take the access its directory hands
/// down.
#[cfg(target_os = "macos")]
#[test]
fn a_migrated_object_s_tier_drops_access_its_directory_hands_down() {
    let dir = tempfile::tempdir().unwrap();
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let v2 = Store::from_lpm_root(&lpm_root);
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"migrated\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"private"),
    ]);
    let (_, sri, _) = v2.extract_object_from_bytes(&tarball, None).unwrap();
    // The store's directory hands access down to what is made in it.
    grant_everyone_access(&lpm_root.store_root(), true);

    let v3 = Store::from_lpm_root_v3(&lpm_root);
    let migrated = v3.reusable_object(&sri).unwrap().unwrap();

    let tier = migrated.path.parent().unwrap();
    assert!(
        !lpm_common::macos_acl::has_extended_acl_at(tier).unwrap(),
        "{}",
        tier.display()
    );
}

#[test]
fn remove_unusable_object_dir_treats_concurrent_delete_as_success() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("objects").join("sha512-missing");

    remove_unusable_object_dir(&missing, "during concurrent cleanup").unwrap();
}

#[test]
fn populate_link_entry_tree_policy_rejects_object_tree_integrity_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri =
        synthetic_sri(b"populate_link_entry_tree_policy_rejects_object_tree_integrity_mismatch");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
    );
    std::fs::write(object_dir.join("index.js"), b"//tampered").unwrap();

    let key = arc_key("a", "1.0.0");
    let err = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri,
                object_dir,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            None,
            None,
            ObjectIntegrityPolicy::Tree,
        )
        .unwrap_err();

    assert!(
        err.to_string()
            .contains("virtual-store object integrity mismatch"),
        "link population must fail before reading tampered object bytes, got: {err}"
    );
    assert!(
        !store.paths().link_dir(&key).exists(),
        "failed link population must clean up its staging dir"
    );
}

#[test]
fn populate_link_entry_source_policy_trusts_matching_source_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"populate_link_entry_source_policy_trusts_matching_sidecar");
    let object_dir = write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
    );
    std::fs::write(object_dir.join("index.js"), b"//tampered").unwrap();

    let key = arc_key("a", "1.0.0");
    let entry = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri,
                object_dir,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            None,
            None,
            ObjectIntegrityPolicy::Source,
        )
        .unwrap();

    assert!(entry.freshly_populated);
    assert!(store.paths().link_dir(&key).is_dir());
}

#[test]
fn populate_link_entry_source_policy_rejects_wrong_source_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"populate_link_entry_source_policy_rejects_wrong_sidecar");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\"}"), ("index.js", b"//ok")],
    );
    let wrong_sri = synthetic_sri(b"different source");
    write_source_object_integrity(&object_dir, &wrong_sri).unwrap();

    let key = arc_key("a", "1.0.0");
    let err = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri,
                object_dir,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            None,
            None,
            ObjectIntegrityPolicy::Source,
        )
        .unwrap_err();

    assert!(
        err.to_string()
            .contains("virtual-store object source integrity mismatch"),
        "source policy must reject source sidecars derived from another SRI, got: {err}"
    );
}

#[cfg(unix)]
#[test]
fn populate_object_from_local_source_materializes_real_files_for_node_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("source");
    std::fs::create_dir_all(source.join("node_modules")).unwrap();
    std::fs::write(
        source.join("package.json"),
        b"{\"name\":\"local-pkg\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(source.join("index.js"), b"module.exports = 'before';\n").unwrap();
    std::fs::write(source.join(".lpm-local-source"), b"package-owned marker\n").unwrap();
    std::fs::write(source.join("node_modules/ignored.js"), b"ignored\n").unwrap();

    let sri = synthetic_sri(b"populate_object_from_local_source");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert!(has_local_source_sentinel(&object_dir));
    assert_eq!(
        std::fs::read(object_dir.join(".lpm-local-source")).unwrap(),
        b"package-owned marker\n"
    );
    assert!(
        !object_dir
            .join("package.json")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "local-source package files must be real files so Node keeps module realpaths inside the virtual-store link entry"
    );
    assert!(
        !object_dir
            .join("index.js")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "local-source entrypoints must not be symlinks"
    );
    assert!(
        !object_dir.join("node_modules").exists(),
        "local-source objects must exclude node_modules/"
    );
    assert_eq!(
        std::fs::read_to_string(object_dir.join("index.js")).unwrap(),
        "module.exports = 'before';\n"
    );
}

#[test]
fn populate_object_from_local_source_excludes_lpm_install_state_at_every_depth() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("source");
    std::fs::create_dir_all(source.join(".lpm")).unwrap();
    std::fs::create_dir_all(source.join("packages/member/.lpm")).unwrap();
    std::fs::write(
        source.join("package.json"),
        b"{\"name\":\"workspace-root\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(
        source.join("packages/member/package.json"),
        b"{\"name\":\"workspace-member\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(source.join(".lpm-local-source"), b"package-owned marker\n").unwrap();
    std::fs::write(source.join(".gitignore"), b".lpm/wrappers/\n").unwrap();
    std::fs::write(source.join(".gitattributes"), b"lpm.lockb binary\n").unwrap();
    std::fs::write(source.join(".lpm/install-hash"), b"root state\n").unwrap();
    std::fs::write(source.join("lpm.lock"), b"root lock\n").unwrap();
    std::fs::write(source.join("lpm.lockb"), b"root binary lock\n").unwrap();
    std::fs::write(
        source.join("packages/member/.lpm/install-hash"),
        b"member state\n",
    )
    .unwrap();
    std::fs::write(source.join("packages/member/lpm.lock"), b"member lock\n").unwrap();
    std::fs::write(
        source.join("packages/member/lpm.lockb"),
        b"member binary lock\n",
    )
    .unwrap();
    std::fs::write(
        source.join("packages/member/.gitignore"),
        b".lpm/wrappers/\n",
    )
    .unwrap();
    std::fs::write(
        source.join("packages/member/.gitattributes"),
        b"lpm.lockb binary\n",
    )
    .unwrap();

    let sri = synthetic_sri(b"populate_local_source_excludes_lpm_state");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert!(
        object_dir.join(".lpm-local-source").is_file(),
        "similarly named package-owned files must remain part of the local source"
    );
    for relative in [
        ".lpm",
        ".gitignore",
        ".gitattributes",
        "lpm.lock",
        "lpm.lockb",
        "packages/member/.lpm",
        "packages/member/.gitignore",
        "packages/member/.gitattributes",
        "packages/member/lpm.lock",
        "packages/member/lpm.lockb",
    ] {
        assert!(
            !object_dir.join(relative).exists(),
            "local-source objects must exclude generated LPM state at {relative}"
        );
    }
}

#[cfg(unix)]
#[test]
fn populate_object_from_local_source_refreshes_file_set_on_reinstall() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("package.json"),
        b"{\"name\":\"local-pkg\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(source.join("index.js"), b"module.exports = 'before';\n").unwrap();

    let sri = synthetic_sri(b"populate_object_from_local_source_refresh");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert!(object_dir.join("index.js").symlink_metadata().is_ok());
    assert!(object_dir.join("new.js").symlink_metadata().is_err());

    std::fs::write(source.join("new.js"), b"module.exports = 'new';\n").unwrap();
    let refreshed_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(refreshed_dir, object_dir);
    assert_eq!(
        std::fs::read_to_string(object_dir.join("new.js")).unwrap(),
        "module.exports = 'new';\n"
    );

    std::fs::remove_file(source.join("index.js")).unwrap();
    store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert!(
        object_dir.join("index.js").symlink_metadata().is_err(),
        "reinstall must remove stale object entries for source files that no longer exist"
    );
}

#[cfg(unix)]
#[test]
fn populate_link_entry_source_policy_keeps_local_source_tree_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("package.json"),
        br#"{"name":"local-source","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(source.join("index.js"), b"module.exports = 1;\n").unwrap();
    let sri = synthetic_sri(b"populate_link_entry_source_policy_keeps_local_source_tree");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    let tree_integrity = read_object_integrity(&object_dir).unwrap();
    let key = arc_key("local-source", "1.0.0");

    let entry = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            None,
            None,
            ObjectIntegrityPolicy::Source,
        )
        .unwrap();

    assert_eq!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .content_integrity,
        tree_integrity
    );
    assert_ne!(tree_integrity, source_object_integrity(&sri));
}

#[cfg(unix)]
#[test]
fn tree_metadata_integrity_ignores_symlink_target_file_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let object_dir = dir.path().join("object");
    let target = dir.path().join("outside-target.js");
    std::fs::create_dir_all(&object_dir).unwrap();
    std::fs::write(&target, b"x").unwrap();
    std::os::unix::fs::symlink(&target, object_dir.join("linked.js")).unwrap();

    let before = compute_tree_metadata_integrity(&object_dir).unwrap();
    std::fs::write(&target, b"changed-target-content").unwrap();
    let after = compute_tree_metadata_integrity(&object_dir).unwrap();

    assert_eq!(
        before, after,
        "metadata hashing must stat the symlink itself, not the target file"
    );
}

#[cfg(windows)]
#[test]
fn tree_metadata_integrity_ignores_junction_target_file_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let object_dir = dir.path().join("object");
    let target_dir = dir.path().join("outside-target");
    std::fs::create_dir_all(&object_dir).unwrap();
    std::fs::create_dir_all(&target_dir).unwrap();
    let target_file = target_dir.join("index.js");
    std::fs::write(&target_file, b"x").unwrap();
    create_dir_symlink(&target_dir, &object_dir.join("linked")).unwrap();

    let before = compute_tree_metadata_integrity(&object_dir).unwrap();
    std::fs::write(target_file, b"changed-target-content").unwrap();
    let after = compute_tree_metadata_integrity(&object_dir).unwrap();

    assert_eq!(
        before, after,
        "metadata hashing must stat the junction itself, not its target tree"
    );
}

#[test]
fn populate_is_idempotent_and_touches_last_referenced_at() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"populate_is_idempotent");
    let object_dir = write_object(&store, &sri, &[("package.json", b"{}")]);
    let key = arc_key("b", "2.0.0");
    let req = || LinkEntryRequest {
        graph_key: key.clone(),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = populate_link_entry_source(&store, req()).unwrap();
    assert!(first.freshly_populated);
    assert!(first.sidecar.is_some(), "fresh population returns sidecar");
    let first_sidecar = first.sidecar.unwrap();
    let sidecar_path = first.link_dir.join(LINK_META_FILENAME);
    // Backdate the sidecar past the touch cooldown and advance wall time so
    // the reuse hit must refresh file mtime on every supported FS granularity.
    let stale_mtime = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
    std::fs::set_times(
        &sidecar_path,
        std::fs::FileTimes::new().set_modified(stale_mtime),
    )
    .unwrap();
    let mtime_before = std::fs::metadata(&sidecar_path)
        .unwrap()
        .modified()
        .unwrap();
    // Advance past the integer-second `first_sidecar.last_referenced_at` timestamp
    // so `effective_last_referenced_at` strictly increases after `touch_on_disk`.
    std::thread::sleep(std::time::Duration::from_millis(1100));

    let second = populate_link_entry_source(&store, req()).unwrap();
    assert!(!second.freshly_populated);
    assert_eq!(second.link_dir, first.link_dir);
    // Cache-hit returns no sidecar; the touch is observable via
    // the sidecar file's mtime, and the effective last-referenced
    // timestamp is max(json, mtime).
    assert!(second.sidecar.is_none(), "cache hit skips sidecar read");
    let mtime_after = std::fs::metadata(&sidecar_path)
        .unwrap()
        .modified()
        .unwrap();
    assert!(
        mtime_after > mtime_before,
        "sidecar mtime must advance on cache hit"
    );
    let read_back = LinkMeta::read_from(&first.link_dir).unwrap();
    assert_eq!(
        read_back.created_at, first_sidecar.created_at,
        "created_at is immutable across cache hits"
    );
    // The JSON `last_referenced_at` is frozen at creation; the
    // effective time tracks file mtime.
    let effective = read_back.effective_last_referenced_at(&sidecar_path);
    assert!(effective > first_sidecar.last_referenced_at);
}

#[test]
fn populate_link_entry_waits_for_graph_entry_mutation_lock() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"populate_link_entry_waits_for_graph_entry_mutation_lock");
    let object_dir = write_object(
        &store,
        &sri,
        &[(
            "package.json",
            b"{\"name\":\"locked\",\"version\":\"1.0.0\"}",
        )],
    );
    let key = arc_key("locked", "1.0.0");
    let request = LinkEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: sri,
        object_dir,
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };
    let held_lock = store.acquire_build_entry_lock(&key.digest_hex()).unwrap();
    let populated = populate_after_releasing_held_entry_lock(store, request, held_lock);

    assert!(populated.freshly_populated);
    assert!(
        populated.timings.build_lock_wait_ns >= 150_000_000,
        "the populate waited at least as long as the lock was held: {} ns",
        populated.timings.build_lock_wait_ns
    );
    assert!(populated.timings.populate_ns > 0);
}

#[test]
fn reusable_link_entry_waits_for_graph_entry_mutation_lock() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_link_entry_waits_for_graph_entry_mutation_lock");
    let object_dir = write_object(
        &store,
        &sri,
        &[(
            "package.json",
            b"{\"name\":\"locked-reuse\",\"version\":\"1.0.0\"}",
        )],
    );
    let key = arc_key("locked-reuse", "1.0.0");
    store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object_dir.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let request = LinkEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: sri,
        object_dir,
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };
    let held_lock = store.acquire_build_entry_lock(&key.digest_hex()).unwrap();
    let reused = populate_after_releasing_held_entry_lock(store, request, held_lock);

    assert!(!reused.freshly_populated);
    assert_eq!(
        (
            reused.timings.build_lock_wait_ns,
            reused.timings.populate_gate_wait_ns,
            reused.timings.populate_ns
        ),
        (0, 0, 0),
        "a reused entry takes neither the exclusive build lock nor a writer slot"
    );
}

#[test]
fn populate_link_entry_copies_bytes_without_sharing_object_inode() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"populate_link_entry_copies_bytes_without_sharing_object_inode");
    let object_dir = write_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"copy-safe\"}"),
            ("index.js", b"module.exports = {};"),
        ],
    );
    let key = arc_key("copy-safe", "1.0.0");

    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key,
            source_sri: sri,
            object_dir: object_dir.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();
    let link_index = entry.link_dir.join("node_modules/copy-safe/index.js");

    std::fs::write(object_dir.join("index.js"), b"module.exports = 'tampered';").unwrap();

    assert_eq!(
        std::fs::read(link_index).unwrap(),
        b"module.exports = {};",
        "link entry bytes must not alias the object-store inode"
    );
}

#[cfg(unix)]
fn precopied_store(dir: &Path, name: &str) -> (Store, PathBuf, String) {
    let store = Store::at(dir).with_link_preclones_on_any_volume();
    store.start_link_preclones().unwrap();
    let tarball = build_test_tarball(&[
        (
            "package.json",
            format!("{{\"name\":\"{name}\",\"version\":\"1.0.0\"}}").as_bytes(),
        ),
        ("index.js", b"module.exports = 'precopied';"),
    ]);
    let (object_dir, sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    store
        .link_preclones()
        .expect("copying started")
        .wait_until_ready(&object_dir);
    (store, object_dir, sri)
}

#[cfg(unix)]
#[test]
fn a_link_entry_that_takes_a_copy_made_at_publish_reports_it_and_keeps_its_own_inodes() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let (store, object_dir, sri) = precopied_store(dir.path(), "precopied");
    let request = || LinkEntryRequest {
        graph_key: arc_key("precopied", "1.0.0"),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let entry = store.populate_link_entry(request()).unwrap();

    assert!(entry.freshly_populated);
    assert!(
        entry.timings.adopted_preclone,
        "the entry reports that it took the copy made at publish"
    );
    let linked = entry.link_dir.join("node_modules/precopied/index.js");
    assert_eq!(
        std::fs::read(&linked).unwrap(),
        b"module.exports = 'precopied';"
    );
    assert_ne!(
        std::fs::metadata(&linked).unwrap().ino(),
        std::fs::metadata(object_dir.join("index.js"))
            .unwrap()
            .ino(),
        "an adopted copy never shares inodes with the object"
    );
    let reused = store.populate_link_entry(request()).unwrap();
    assert!(
        !reused.freshly_populated,
        "the snapshot written from the copy's digests still matches the published entry"
    );
    store.finish_link_preclones();
}

/// A guard says nothing about files below the package root, and one recorded
/// for a copy made two seconds before linking would be trusted at once.
#[cfg(unix)]
#[test]
fn a_store_distrusting_clone_guards_records_no_guard_for_an_entry_that_takes_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (store, object_dir, sri) = precopied_store(dir.path(), "scripted");
    let store = store.distrusting_clone_guards();

    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("scripted", "1.0.0"),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    assert!(entry.timings.adopted_preclone);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert_eq!(snapshot.metadata_basis, MetadataBasis::Strict);
    assert!(snapshot.shallow_guard().is_none());
    store.finish_link_preclones();
}

#[cfg(unix)]
#[test]
fn a_store_trusting_clone_guards_records_a_guard_for_an_entry_that_takes_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (store, object_dir, sri) = precopied_store(dir.path(), "unscripted");

    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("unscripted", "1.0.0"),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    assert!(entry.timings.adopted_preclone);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert!(snapshot.shallow_guard().is_some());
    store.finish_link_preclones();
}

#[cfg(unix)]
#[test]
fn a_scoped_package_entry_takes_its_copy_and_is_reused_afterwards() {
    let dir = tempfile::tempdir().unwrap();
    let (store, object_dir, sri) = precopied_store(dir.path(), "@scope/precopied");
    let request = || LinkEntryRequest {
        graph_key: arc_key("@scope/precopied", "1.0.0"),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let entry = store.populate_link_entry(request()).unwrap();

    assert!(entry.timings.adopted_preclone);
    assert_eq!(
        std::fs::read(
            entry
                .link_dir
                .join("node_modules/@scope/precopied/index.js")
        )
        .unwrap(),
        b"module.exports = 'precopied';"
    );
    assert!(
        !store
            .populate_link_entry(request())
            .unwrap()
            .freshly_populated
    );
    store.finish_link_preclones();
}

#[cfg(unix)]
#[test]
fn a_local_source_object_never_takes_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (store, object_dir, sri) = precopied_store(dir.path(), "local-precopied");
    seed_object_tree_baseline(&object_dir, &sri);
    let sentinel = local_source_sentinel_path(&object_dir).unwrap();
    std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
    std::fs::write(sentinel, b"").unwrap();

    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("local-precopied", "1.0.0"),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    assert!(
        !entry.timings.adopted_preclone,
        "a local source changes under one integrity, so it is copied when linked"
    );
    store.finish_link_preclones();
}

#[cfg(unix)]
#[test]
fn a_cas_backed_store_copies_nothing_early() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path()).with_link_preclones_on_any_volume();

    store.start_link_preclones().unwrap();

    assert!(store.link_preclones().is_none());
}

#[cfg(unix)]
#[test]
fn a_store_removes_copies_an_interrupted_install_left_once_it_publishes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let left = store
        .paths()
        .root()
        .join("link-staging/install.tmp.00000000000000c1");
    std::fs::create_dir_all(left.join("0")).unwrap();
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"sweeps\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 'sweeps';"),
    ]);

    store.extract_object_from_bytes(&tarball, None).unwrap();

    assert!(!left.exists(), "the copies are set aside at once");
    let staging = store.paths().root().join("link-staging");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::fs::read_dir(&staging).unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("trash.")
    }) {
        assert!(
            std::time::Instant::now() < deadline,
            "the set-aside copies are removed in the background"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn populate_link_entry_rebuilds_stale_existing_entry() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"populate_link_entry_rebuilds_stale_existing_entry");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"stale-link\"}"),
            ("index.js", b"module.exports = {};"),
        ],
    );
    let key = arc_key("stale-link", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: key.clone(),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store
        .populate_link_entry_inner(request(), None, None, ObjectIntegrityPolicy::Tree)
        .unwrap();
    let link_index = first.link_dir.join("node_modules/stale-link/index.js");
    std::fs::write(&link_index, b"module.exports = 'stale';").unwrap();

    let second = store
        .populate_link_entry_inner(request(), None, None, ObjectIntegrityPolicy::Tree)
        .unwrap();

    assert!(second.freshly_populated);
    assert_eq!(
        std::fs::read(link_index).unwrap(),
        b"module.exports = {};",
        "stale link entry must be rebuilt from the verified object under Tree policy"
    );
}

#[test]
fn populate_link_entry_with_verified_object_rebuilds_stale_existing_entry() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"populate_link_entry_with_verified_object_rebuilds_stale");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"verified-stale-link\"}"),
            ("index.js", b"module.exports = {};"),
        ],
    );
    let verified = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap()
        .unwrap()
        .object_integrity;
    let key = arc_key("verified-stale-link", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: key.clone(),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store
        .populate_link_entry_inner(
            request(),
            Some(&verified),
            None,
            ObjectIntegrityPolicy::Tree,
        )
        .unwrap();
    let link_index = first
        .link_dir
        .join("node_modules/verified-stale-link/index.js");
    std::fs::write(&link_index, b"module.exports = 'stale';").unwrap();

    let second = store
        .populate_link_entry_inner(
            request(),
            Some(&verified),
            None,
            ObjectIntegrityPolicy::Tree,
        )
        .unwrap();

    assert!(second.freshly_populated);
    assert_eq!(
        std::fs::read(link_index).unwrap(),
        b"module.exports = {};",
        "verified-object fast path must still rebuild stale link entries under Tree policy"
    );
}

#[test]
fn populate_link_entry_with_tree_policy_revalidates_tampered_object() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"populate_link_entry_with_tree_policy_revalidates_object");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"verified-object\"}"),
            ("index.js", b"module.exports = {};"),
        ],
    );
    let verified = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap()
        .unwrap()
        .object_integrity;
    std::fs::write(object_dir.join("index.js"), b"module.exports = 'tampered';").unwrap();

    let key = arc_key("verified-object", "1.0.0");
    let err = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri,
                object_dir,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            Some(&verified),
            None,
            ObjectIntegrityPolicy::Tree,
        )
        .unwrap_err();

    assert!(
        err.to_string()
            .contains("virtual-store object integrity mismatch"),
        "verified-object warm path must revalidate the object before materializing it, got: {err}"
    );
    assert!(
        !store.paths().link_dir(&key).exists(),
        "failed verified-object population must clean up its staging dir"
    );
}

#[test]
fn populate_link_entry_with_fresh_object_rejects_mismatched_object() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let tarball_a = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"fresh-a\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 'a';"),
    ]);
    let tarball_b = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"fresh-b\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 'b';"),
    ]);
    let (fresh_a, _, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball_a, None)
        .unwrap();
    let (fresh_b, sri_b, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball_b, None)
        .unwrap();

    let key = arc_key("fresh-b", "1.0.0");
    let err = store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri_b,
                object_dir: fresh_b.path,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            &fresh_a,
        )
        .unwrap_err();

    assert!(
        err.to_string()
            .contains("fresh virtual-store link extracted object SRI mismatch"),
        "fresh-object populate must reject a digest/path from another object, got: {err}"
    );
    assert!(
        !store.paths().link_dir(&key).exists(),
        "mismatched fresh-object population must not create a link entry"
    );
}

#[test]
fn populate_link_entry_with_fresh_object_rejects_digest_transplant() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let tarball_a = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"fresh-a\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 'a';"),
    ]);
    let tarball_b = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"fresh-b\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 'b';"),
    ]);
    let (fresh_a, _, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball_a, None)
        .unwrap();
    let (fresh_b, sri_b, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball_b, None)
        .unwrap();
    let forged = ExtractedObject {
        path: fresh_b.path.clone(),
        source_sri: fresh_a.source_sri.clone(),
        object_integrity: fresh_a.object_integrity.clone(),
        published_record: None,
        published_record_identity: None,
        manifest_name: None,
        manifest_version: None,
        verified_for: Vec::new(),
    };
    assert!(!fresh_a.object_integrity.as_str().is_empty());

    let key = arc_key("fresh-b", "1.0.0");
    let err = store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri_b,
                object_dir: fresh_b.path,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            &forged,
        )
        .unwrap_err();

    assert!(
        err.to_string()
            .contains("fresh virtual-store link extracted object SRI mismatch"),
        "fresh-object populate must reject a cloned digest paired with another object path, got: {err}"
    );
    assert!(
        !store.paths().link_dir(&key).exists(),
        "digest-transplant fresh-object population must not create a link entry"
    );
}

#[test]
fn populate_writes_sibling_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    // Two objects: one for the package itself, one for its dep.
    let pkg_sri = synthetic_sri(b"populate_writes_sibling_symlinks/pkg");
    let dep_sri = synthetic_sri(b"populate_writes_sibling_symlinks/dep");
    let pkg_obj = write_object(&store, &pkg_sri, &[("package.json", b"{}")]);
    write_object(&store, &dep_sri, &[("package.json", b"{}")]);

    let pkg_key = arc_key("express", "4.21.0");
    let dep_key = arc_key("debug", "4.3.4");

    // Materialize the dep first so its link dir exists for the
    // symlink target. The store doesn't enforce ordering (caller's
    // responsibility) — we exercise the realistic path here.
    populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: dep_key.clone(),
            source_sri: dep_sri.clone(),
            object_dir: store.paths().object_dir(&dep_sri).unwrap(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: pkg_key,
            source_sri: pkg_sri,
            object_dir: pkg_obj,
            deps: vec![DepLink {
                local: "debug".into(),
                target: dep_key.clone(),
            }],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let sibling = entry.link_dir.join("node_modules").join("debug");
    // Target string format: `../../<dep_key.dir>/node_modules/debug`.
    #[cfg(not(windows))]
    {
        let target = std::fs::read_link(&sibling).unwrap();
        assert_eq!(
            target.to_string_lossy(),
            format!("../../{}/node_modules/debug", dep_key.dir_name())
        );
    }
    // Symlink should resolve to the dep's link package dir.
    assert!(sibling.exists(), "sibling symlink must resolve");
    assert_eq!(
        sibling.canonicalize().unwrap(),
        store
            .paths()
            .link_package_dir(&dep_key)
            .canonicalize()
            .unwrap()
    );
    assert!(sibling.join("package.json").is_file());

    // Sidecar records the dep edge.
    let sidecar = entry.sidecar.expect("fresh population returns sidecar");
    assert_eq!(sidecar.deps.len(), 1);
    assert_eq!(sidecar.deps[0].local, "debug");
    assert_eq!(sidecar.deps[0].target_graph_key, dep_key.digest_hex());
}

#[test]
fn populate_rejects_dependency_local_name_with_traversal() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let pkg_sri = synthetic_sri(b"populate_rejects_unsafe_dep/pkg");
    let dep_sri = synthetic_sri(b"populate_rejects_unsafe_dep/dep");
    let pkg_obj = write_object(&store, &pkg_sri, &[("package.json", b"{}")]);
    write_object(&store, &dep_sri, &[("package.json", b"{}")]);

    let pkg_key = arc_key("consumer", "1.0.0");
    let dep_key = arc_key("debug", "4.3.4");
    populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: dep_key.clone(),
            source_sri: dep_sri.clone(),
            object_dir: store.paths().object_dir(&dep_sri).unwrap(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let err = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: pkg_key.clone(),
            source_sri: pkg_sri,
            object_dir: pkg_obj,
            deps: vec![DepLink {
                local: "../../../../escape".into(),
                target: dep_key,
            }],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap_err();

    assert!(
        format!("{err}").contains("unsafe dependency local name"),
        "error should identify the unsafe local name, got: {err}",
    );
    assert!(
        !store.paths().link_dir(&pkg_key).exists(),
        "failed population must not publish a partial link entry",
    );
}

#[test]
fn populate_writes_scoped_sibling_symlink_with_extra_dotdot() {
    // Scoped local names live one level deeper inside
    // `node_modules/`, so the relative symlink target needs an
    // additional `..` segment vs the non-scoped case.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let pkg_sri = synthetic_sri(b"scoped/pkg");
    let dep_sri = synthetic_sri(b"scoped/dep");
    let pkg_obj = write_object(&store, &pkg_sri, &[("package.json", b"{}")]);
    write_object(&store, &dep_sri, &[("package.json", b"{}")]);

    let pkg_key = arc_key("consumer", "1.0.0");
    let dep_key = arc_key("@types/node", "20.10.0");

    populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: dep_key.clone(),
            source_sri: dep_sri.clone(),
            object_dir: store.paths().object_dir(&dep_sri).unwrap(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: pkg_key,
            source_sri: pkg_sri,
            object_dir: pkg_obj,
            deps: vec![DepLink {
                local: "@types/node".into(),
                target: dep_key.clone(),
            }],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let sibling = entry
        .link_dir
        .join("node_modules")
        .join("@types")
        .join("node");
    // Three `..` segments because the symlink itself sits one
    // level deeper under `node_modules/@types/`.
    #[cfg(not(windows))]
    {
        let target = std::fs::read_link(&sibling).unwrap();
        assert_eq!(
            target.to_string_lossy(),
            format!(
                "../../../{}/node_modules/{}",
                dep_key.dir_name(),
                dep_key.name()
            )
        );
    }
    // Even though the dep's package dir is also at a scoped path
    // inside its own node_modules, its OWN dir name (sample_key
    // "@types/node") goes through the same `+` sanitization so the
    // path resolves cleanly.
    assert!(
        sibling.exists(),
        "scoped sibling symlink must resolve to the dep's package dir"
    );
    assert_eq!(
        sibling.canonicalize().unwrap(),
        store
            .paths()
            .link_package_dir(&dep_key)
            .canonicalize()
            .unwrap()
    );
}

#[test]
fn populate_nests_scoped_same_name_sibling_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let pkg_sri = synthetic_sri(b"scoped-same-name/pkg");
    let dep_sri = synthetic_sri(b"scoped-same-name/dep");
    let pkg_obj = write_object(&store, &pkg_sri, &[("package.json", b"{}")]);
    write_object(&store, &dep_sri, &[("package.json", b"{}")]);

    let pkg_key = arc_key("@scope/pkg", "2.0.0");
    let dep_key = arc_key("@scope/pkg", "1.0.0");

    populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: dep_key.clone(),
            source_sri: dep_sri.clone(),
            object_dir: store.paths().object_dir(&dep_sri).unwrap(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: pkg_key,
            source_sri: pkg_sri,
            object_dir: pkg_obj,
            deps: vec![DepLink {
                local: "@scope/pkg".into(),
                target: dep_key.clone(),
            }],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let nested = entry
        .link_dir
        .join("node_modules")
        .join("@scope")
        .join("pkg")
        .join("node_modules")
        .join("@scope")
        .join("pkg");
    #[cfg(not(windows))]
    {
        let mut expected = PathBuf::new();
        for _ in 0..6 {
            expected.push("..");
        }
        expected.push(dep_key.dir_name());
        expected.push(LINK_NODE_MODULES);
        expected.push(dep_key.name());
        assert_eq!(std::fs::read_link(&nested).unwrap(), expected);
    }
    assert!(
        nested.exists(),
        "scoped same-name sibling symlink must resolve to the older package"
    );
    assert_eq!(
        nested.canonicalize().unwrap(),
        store
            .paths()
            .link_package_dir(&dep_key)
            .canonicalize()
            .unwrap()
    );
}

#[test]
fn populate_reuses_entry_with_same_name_dependency() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let request = same_name_dependency_request(&store, "same-name-reuse");
    let first = populate_link_entry_source(&store, request.clone()).unwrap();
    let second = populate_link_entry_source(&store, request).unwrap();

    assert!(first.freshly_populated);
    assert!(
        !second.freshly_populated,
        "an unchanged same-name dependency layout must reuse its link entry"
    );
}

#[test]
fn populate_reuses_same_name_dependency_after_package_metadata_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let request = same_name_dependency_request(&store, "same-name-metadata-reuse");
    let first = populate_link_entry_source(&store, request.clone()).unwrap();
    let package_json = first
        .link_dir
        .join(LINK_NODE_MODULES)
        .join("self-dependent")
        .join("package.json");
    std::fs::OpenOptions::new()
        .write(true)
        .open(package_json)
        .unwrap()
        .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1))
        .unwrap();

    let second = populate_link_entry_source(&store, request).unwrap();

    assert!(
        !second.freshly_populated,
        "an unchanged same-name dependency layout must survive benign metadata drift"
    );
}

#[test]
fn populate_rebuilds_same_name_dependency_after_package_content_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let request = same_name_dependency_request(&store, "same-name-content-change");
    let first = populate_link_entry_source(&store, request.clone()).unwrap();
    let package_json = first
        .link_dir
        .join(LINK_NODE_MODULES)
        .join("self-dependent")
        .join("package.json");
    std::fs::write(package_json, b"{\"tampered\":true}").unwrap();

    let second = populate_link_entry_source(&store, request).unwrap();

    assert!(
        second.freshly_populated,
        "a modified same-name dependency layout must be rebuilt from the verified object"
    );
}

fn same_name_dependency_request(store: &Store, fixture: &str) -> LinkEntryRequest {
    let pkg_sri = synthetic_sri(format!("{fixture}/pkg").as_bytes());
    let dep_sri = synthetic_sri(format!("{fixture}/dep").as_bytes());
    let pkg_obj = write_object(store, &pkg_sri, &[("package.json", b"{}")]);
    write_object(store, &dep_sri, &[("package.json", b"{}")]);
    let dep_obj = store.paths().object_dir(&dep_sri).unwrap();
    let pkg_key = arc_key("self-dependent", "2.0.0");
    let dep_key = arc_key("self-dependent", "1.0.0");

    populate_link_entry_source(
        store,
        LinkEntryRequest {
            graph_key: dep_key.clone(),
            source_sri: dep_sri,
            object_dir: dep_obj,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    LinkEntryRequest {
        graph_key: pkg_key,
        source_sri: pkg_sri,
        object_dir: pkg_obj,
        deps: vec![DepLink {
            local: "self-dependent".into(),
            target: dep_key,
        }],
        platform: Arc::new(sample_meta_platform()),
    }
}

#[test]
fn extract_object_is_idempotent() {
    // We can't easily invoke the real extractor on a synthetic
    // tarball without pulling in flate2/tar in the test (already
    // dev-deps but it's still 30+ lines). Instead, simulate the
    // extracted state and confirm the idempotent path returns the
    // existing dir without error.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"extract_object_is_idempotent");
    let object_dir = write_object(&store, &sri, &[("package.json", b"{}")]);

    // extract_object on already-populated SRI must short-circuit.
    let returned = extract_object_source(&store, &sri, b"unused-because-hit").unwrap();
    assert_eq!(returned, object_dir);
}

#[test]
fn populate_failure_cleans_up_tmp_dir() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    // Object dir doesn't exist → materialize_into fails → tmp cleanup.
    let sri = synthetic_sri(b"populate_failure_cleans_up_tmp_dir");
    let nonexistent_object = store.paths().object_dir(&sri).unwrap();
    let key = arc_key("missing", "0.0.1");

    let err = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key.clone(),
            source_sri: sri,
            object_dir: nonexistent_object,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap_err();
    assert!(format!("{err}").contains("virtual-store"));

    // No `links/<dir>` should exist (final or tmp).
    let final_dir = store.paths().link_dir(&key);
    assert!(!final_dir.exists());

    // No tmp leftover at the parent.
    let parent = final_dir.parent().unwrap();
    if parent.is_dir() {
        for entry in std::fs::read_dir(parent).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(!name.contains("tmp."), "tmp dir leaked: {name}");
        }
    }
}

#[test]
fn invalid_sri_in_object_dir_returns_error() {
    let store = Store::at(std::env::temp_dir().join("lpm-v2-bad-sri"));
    let err = store.paths().object_dir("not-a-sri").unwrap_err();
    // Surface as InvalidIntegrity by way of the parse failure.
    assert!(matches!(err, LpmError::InvalidIntegrity(_)));
}

// -------- Crash-recovery and integrity invariants ----------

#[test]
fn populate_recovers_from_partial_link_entry_with_sidecar_only() {
    // A leftover `links/<graph-key>/` with only the sidecar (no
    // `node_modules/<pkg>/`) must be detected as incomplete and
    // re-populated, not silently accepted as a cache hit.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"recover_partial_link_entry");
    let object_dir = write_object(&store, &sri, &[("package.json", b"{}")]);
    let key = arc_key("c", "0.1.0");
    let final_dir = store.paths().link_dir(&key);

    // Create a partial entry: only the sidecar, no package dir.
    std::fs::create_dir_all(&final_dir).unwrap();
    let stub = LinkMeta::new(
        &key,
        sri.clone(),
        store.paths().relative_object_path(&sri).unwrap(),
        vec![],
        Arc::new(sample_meta_platform()),
    );
    stub.write_to(&final_dir).unwrap();

    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key,
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    assert!(
        entry.freshly_populated,
        "incomplete leftover should force re-populate"
    );
    let pkg_dir = entry.link_dir.join("node_modules").join("c");
    assert!(pkg_dir.is_dir());
    assert!(pkg_dir.join("package.json").is_file());
}

#[test]
fn extract_object_recovers_from_partial_object_dir() {
    // A leftover `objects/<sri>/` from a crashed extract
    // (no `package.json`, no `.integrity`) used to be treated as a hit.
    // After the tightening, `extract_object`
    // detects the incompleteness and removes the leftover before
    // re-extracting.
    //
    // Synthesizes an empty leftover dir, then exercises the
    // recovery short-circuit by re-running with a real object
    // populated via the `write_object` helper. Bypasses the
    // tarball extractor — these tests don't exercise the
    // gzip/tar pipeline directly.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"recover_partial_object_dir");
    let object_dir = store.paths().object_dir(&sri).unwrap();

    // Stage a partial leftover: dir exists but missing both
    // `package.json` AND `.integrity`.
    std::fs::create_dir_all(&object_dir).unwrap();
    std::fs::write(object_dir.join("garbage"), b"x").unwrap();
    assert!(!is_complete_object_dir(&object_dir));

    // Manually populate the same path with a complete object
    // (mimics what a clean extract would produce). The recovery
    // path inside `extract_object` should remove the garbage and
    // re-stage; here we exercise the helper directly via
    // `write_object` and confirm the partial doesn't masquerade
    // as a hit.
    std::fs::remove_dir_all(&object_dir).unwrap();
    write_object(&store, &sri, &[("package.json", b"{}")]);
    assert!(is_complete_object_dir(&object_dir));

    // Now the short-circuit hit path should return without
    // touching the disk further.
    let returned = extract_object_source(&store, &sri, b"unused").unwrap();
    assert_eq!(returned, object_dir);
}

#[test]
fn populate_overwrites_incomplete_final_dir_on_rename_collision() {
    // If `final_dir` exists but is incomplete when populate_link_entry's
    // atomic rename runs (a crashed peer process left a half-written entry),
    // the rename retry
    // path removes the leftover and tries once more.
    //
    // We simulate a crashed-peer leftover by manually creating
    // an empty `final_dir` between the existence check and the
    // rename. With the tightened recovery this still ends in a
    // clean populate.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"rename_overwrites_incomplete");
    let object_dir = write_object(&store, &sri, &[("package.json", b"{}")]);
    let key = arc_key("d", "0.0.1");
    let final_dir = store.paths().link_dir(&key);

    // Pre-create an empty leftover. Because it's empty (no
    // sidecar, no node_modules), `is_complete_link_entry` returns
    // false and the existence-check branch in populate_link_entry
    // removes it before staging.
    std::fs::create_dir_all(&final_dir).unwrap();
    assert!(!is_complete_link_entry(&final_dir, &key));

    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key.clone(),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    assert!(entry.freshly_populated);
    assert!(is_complete_link_entry(&entry.link_dir, &key));
}

#[test]
fn hoisted_graph_key_distinguishes_peers() {
    // Hoisted link entries materialize peer sibling symlinks, so
    // peer pinning is part of the shared-entry identity. Two
    // hoisted inputs that differ only in peers must not reuse one
    // link entry.
    let no_peers = GraphKeyInputs::new("react", "18.3.0", macos_arm64(), LinkerModeTag::Hoisted);
    let with_peers = GraphKeyInputs::new("react", "18.3.0", macos_arm64(), LinkerModeTag::Hoisted)
        .with_peers([PeerEntry {
            name: "react-dom".into(),
            version: "18.3.0".into(),
        }]);
    assert_ne!(GraphKey::derive(&no_peers), GraphKey::derive(&with_peers));
}

#[test]
fn isolated_graph_key_still_distinguishes_peers() {
    // Isolated mode keeps the same peer identity contract as
    // hoisted mode: different peer layouts get different link
    // entries.
    let p1 = GraphKeyInputs::new("react", "18.3.0", macos_arm64(), LinkerModeTag::Isolated);
    let p2 = p1.clone().with_peers([PeerEntry {
        name: "react-dom".into(),
        version: "18.3.0".into(),
    }]);
    assert_ne!(GraphKey::derive(&p1), GraphKey::derive(&p2));
}

/// Build a small gzip+tar tarball with `package/<path>` entries —
/// matches the npm-tarball convention. Used by the
/// extract-from-bytes tests below.
fn build_test_tarball(files: &[(&str, &[u8])]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    let mut tar_data = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_data);
        for (path, content) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("package/{path}"), &content[..])
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn extract_object_from_file_preserves_integrity_and_security_contract() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"file-object\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"eval('file-backed')"),
    ]);
    let integrity = crate::compute_sri_hash(&tarball);
    let mut file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut file, &tarball).unwrap();

    let (object, _) = store
        .extract_object_from_file(file.path(), &integrity)
        .unwrap();

    assert_eq!(object_source_sri(&object), integrity);
    assert!(object.join(".lpm-security.json").is_file());
}

#[test]
fn extract_object_from_file_returns_fresh_identity_and_canonical_sri() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"file-object\",\"version\":\"1.0.0\"}",
    )]);
    let declared_integrity = Integrity::from_bytes(HashAlgorithm::Sha256, &tarball).to_string();
    let canonical_sri = Integrity::from_bytes(HashAlgorithm::Sha512, &tarball).to_string();
    let mut file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut file, &tarball).unwrap();

    let (object, sri, _) = store
        .extract_object_from_file_with_fresh_integrity(
            file.path(),
            &canonical_sri,
            Some(&declared_integrity),
        )
        .unwrap();

    assert_eq!(object.source_sri, canonical_sri);
    assert_eq!(sri, canonical_sri);
}

#[test]
fn extract_object_from_file_rejects_integrity_mismatch_without_publishing_object() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"file-mismatch\",\"version\":\"1.0.0\"}",
    )]);
    let wrong_integrity = crate::compute_sri_hash(b"wrong file-backed bytes");
    let mut file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut file, &tarball).unwrap();

    let error = store
        .extract_object_from_file(file.path(), &wrong_integrity)
        .unwrap_err();

    assert!(matches!(error, LpmError::IntegrityMismatch { .. }));
    assert!(!store.paths().object_dir(&wrong_integrity).unwrap().exists());
}

#[test]
fn extract_object_from_file_handle_rejects_tampered_file_even_on_store_hit_and_miss() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let valid_tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"single-pass\",\"version\":\"1.0.0\"}",
    )]);
    let other_tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"tampered\",\"version\":\"1.0.0\"}",
    )]);
    let expected_sri = Integrity::from_bytes(HashAlgorithm::Sha256, &valid_tarball).to_string();

    // Miss with tampered open file handle must fail with IntegrityMismatch and publish nothing.
    let mut tampered_file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut tampered_file, &other_tarball).unwrap();
    let miss_err = store
        .extract_object_from_file_handle(
            tampered_file.reopen().unwrap(),
            &expected_sri,
            Some(1024 * 1024),
        )
        .unwrap_err();
    assert!(matches!(miss_err, LpmError::IntegrityMismatch { .. }));
    assert!(!store.paths().object_dir(&expected_sri).unwrap().exists());

    // Valid single-pass extraction populates the store.
    let mut valid_file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut valid_file, &valid_tarball).unwrap();
    let (object_dir, _) = store
        .extract_object_from_file_handle(
            valid_file.reopen().unwrap(),
            &expected_sri,
            Some(1024 * 1024),
        )
        .unwrap();
    assert!(object_dir.join("package.json").exists());

    // Store hit still verifies the open file handle so a mutated local archive fails.
    let hit_err = store
        .extract_object_from_file_handle(
            tampered_file.reopen().unwrap(),
            &expected_sri,
            Some(1024 * 1024),
        )
        .unwrap_err();
    assert!(matches!(hit_err, LpmError::IntegrityMismatch { .. }));
}

#[test]
fn streamed_object_accepts_declared_integrity_algorithms_and_uses_sha512_identity() {
    use lpm_common::integrity::{HashAlgorithm, Integrity};

    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-object\",\"version\":\"1.0.0\"}",
    )]);
    let canonical_sri = Integrity::from_bytes(HashAlgorithm::Sha512, &tarball).to_string();

    for algorithm in [
        HashAlgorithm::Sha512,
        HashAlgorithm::Sha256,
        HashAlgorithm::Sha1,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path());
        let declared = Integrity::from_bytes(algorithm, &tarball).to_string();
        let (object, sri, _) = store
            .extract_object_from_pipelined_stream(
                std::io::Cursor::new(&tarball),
                Some(&declared),
                tarball.len() as u64,
                || {},
            )
            .unwrap();

        assert_eq!(sri, canonical_sri);
        assert_eq!(object.source_sri, canonical_sri);
        assert_eq!(
            object.path,
            store.paths().object_dir(&canonical_sri).unwrap()
        );
        assert_eq!(object_source_sri(&object.path), canonical_sri);
    }
}

fn extract_known_sha512_bytes(
    store: &Store,
    from_file: bool,
    bytes: &[u8],
    canonical: &str,
    expected: Option<&str>,
    limit: u64,
) -> Result<(ExtractedObject, String, StageTimings), LpmError> {
    if from_file {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = tempfile::tempfile()?;
        file.write_all(bytes)?;
        file.seek(SeekFrom::End(0))?;
        store.extract_object_from_file_with_known_sha512(file, canonical, expected, limit)
    } else {
        store.extract_object_from_stream_with_known_sha512(bytes, canonical, expected, limit)
    }
}

#[cfg(unix)]
#[test]
fn known_sha512_file_rejects_nonregular_input_before_staging() {
    let input = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let store = Store::at(root.path());
    let error = store
        .extract_object_from_file_with_known_sha512(
            std::fs::File::open(input.path()).unwrap(),
            &crate::compute_sri_hash(b""),
            None,
            u64::MAX,
        )
        .unwrap_err();
    assert!(error.to_string().contains("must be a regular file"));
    assert!(!store.paths().objects_root().exists());
}

#[test]
fn known_sha512_stream_preserves_declared_algorithms_and_trailing_byte_identity() {
    for from_file in [false, true] {
        for policy in [
            SecurityAnalysisPolicy::Enabled,
            SecurityAnalysisPolicy::Disabled,
        ] {
            let mut tarball = build_test_tarball(&[("package.json", b"{}")]);
            tarball.extend_from_slice(b"trailing bytes are part of the downloaded identity");
            let canonical = crate::compute_sri_hash(&tarball);
            for algorithm in [
                None,
                Some(HashAlgorithm::Sha512),
                Some(HashAlgorithm::Sha256),
                Some(HashAlgorithm::Sha1),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let store =
                    Store::at_with_policies(dir.path(), ObjectIntegrityPolicy::Source, policy);
                let declared = algorithm
                    .map(|algorithm| Integrity::from_bytes(algorithm, &tarball).to_string());
                let (object, sri, _) = extract_known_sha512_bytes(
                    &store,
                    from_file,
                    &tarball,
                    &canonical,
                    declared.as_deref(),
                    tarball.len() as u64,
                )
                .unwrap();
                assert_eq!(sri, canonical);
                assert_eq!(object.source_sri, canonical);
                assert_eq!(
                    std::fs::read(object.path.join("package.json")).unwrap(),
                    b"{}"
                );
                assert_eq!(object_source_sri(&object.path), canonical);
            }
        }
    }
}

#[test]
fn known_sha512_stream_rejects_declared_mismatches_for_every_algorithm() {
    for from_file in [false, true] {
        for policy in [
            SecurityAnalysisPolicy::Enabled,
            SecurityAnalysisPolicy::Disabled,
        ] {
            let tarball = build_test_tarball(&[("package.json", b"{}")]);
            let canonical = crate::compute_sri_hash(&tarball);
            for algorithm in [
                HashAlgorithm::Sha512,
                HashAlgorithm::Sha256,
                HashAlgorithm::Sha1,
            ] {
                let dir = tempfile::tempdir().unwrap();
                let store =
                    Store::at_with_policies(dir.path(), ObjectIntegrityPolicy::Source, policy);
                let wrong = Integrity::from_bytes(algorithm, b"wrong bytes").to_string();
                let error = extract_known_sha512_bytes(
                    &store,
                    from_file,
                    &tarball,
                    &canonical,
                    Some(&wrong),
                    tarball.len() as u64,
                )
                .unwrap_err();
                assert!(matches!(error, LpmError::IntegrityMismatch { .. }));
                assert!(
                    std::fs::read_dir(store.paths().objects_root())
                        .unwrap()
                        .next()
                        .is_none()
                );
            }
        }
    }
}

#[test]
fn known_sha512_stream_rejects_invalid_or_non_sha512_canonical_identities() {
    for from_file in [false, true] {
        let tarball = build_test_tarball(&[("package.json", b"{}")]);
        for invalid in [
            "not-an-integrity".to_owned(),
            "sha512-eA==".to_owned(),
            crate::compute_sri_hash_sha256(&tarball),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::at(dir.path());
            assert!(
                extract_known_sha512_bytes(
                    &store,
                    from_file,
                    &tarball,
                    &invalid,
                    None,
                    tarball.len() as u64,
                )
                .is_err()
            );
            assert!(
                std::fs::read_dir(store.paths().objects_root())
                    .unwrap()
                    .next()
                    .is_none()
            );
        }
    }
}

#[test]
fn known_sha512_stream_enforces_size_after_the_gzip_member() {
    for from_file in [false, true] {
        let mut tarball = build_test_tarball(&[("package.json", b"{}")]);
        let limit = tarball.len() as u64;
        tarball.extend_from_slice(b"over limit");
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path());
        let canonical = crate::compute_sri_hash(&tarball);
        let error =
            extract_known_sha512_bytes(&store, from_file, &tarball, &canonical, None, limit)
                .unwrap_err();
        assert!(error.to_string().contains("maximum compressed size"));
        assert!(
            std::fs::read_dir(store.paths().objects_root())
                .unwrap()
                .next()
                .is_none()
        );
    }
}

#[test]
fn known_sha512_stream_propagates_reader_errors_without_publishing() {
    let tarball = build_test_tarball(&[("package.json", b"{}")]);
    let canonical = crate::compute_sri_hash(&tarball);
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let error = store
        .extract_object_from_stream_with_known_sha512(
            ErrorAtEofReader {
                cursor: std::io::Cursor::new(tarball),
            },
            &canonical,
            None,
            u64::MAX,
        )
        .unwrap_err();
    assert!(error.to_string().contains("injected response-body failure"));
    assert!(
        std::fs::read_dir(store.paths().objects_root())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn known_sha512_stream_rejects_the_v3_store() {
    for from_file in [false, true] {
        let tarball = build_test_tarball(&[("package.json", b"{}")]);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at_v3(dir.path());
        let error = extract_known_sha512_bytes(
            &store,
            from_file,
            &tarball,
            &crate::compute_sri_hash(&tarball),
            None,
            u64::MAX,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unavailable for the v3 file CAS")
        );
        assert!(!store.paths().objects_root().exists());
    }
}

#[test]
fn known_sha512_stream_rejects_truncated_archives_without_publishing() {
    for from_file in [false, true] {
        let mut tarball = build_test_tarball(&[("package.json", b"{}")]);
        tarball.truncate(tarball.len() - 4);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path());
        let canonical = crate::compute_sri_hash(&tarball);
        assert!(
            extract_known_sha512_bytes(
                &store,
                from_file,
                &tarball,
                &canonical,
                None,
                tarball.len() as u64,
            )
            .is_err()
        );
        assert!(
            std::fs::read_dir(store.paths().objects_root())
                .unwrap()
                .next()
                .is_none()
        );
    }
}

#[test]
fn streamed_object_trust_on_first_use_returns_canonical_sha512_identity() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-tofu\",\"version\":\"1.0.0\"}",
    )]);
    let expected_sri = crate::compute_sri_hash(&tarball);

    let (object, sri, _) = store
        .extract_object_from_pipelined_stream(
            std::io::Cursor::new(&tarball),
            None,
            tarball.len() as u64,
            || {},
        )
        .unwrap();

    assert_eq!(sri, expected_sri);
    assert_eq!(object.source_sri, expected_sri);
}

#[test]
fn streamed_object_integrity_mismatch_removes_private_staging() {
    for policy in [
        SecurityAnalysisPolicy::Enabled,
        SecurityAnalysisPolicy::Disabled,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at_with_policies(dir.path(), ObjectIntegrityPolicy::Source, policy);
        let tarball = build_test_tarball(&[(
            "package.json",
            b"{\"name\":\"streamed-mismatch\",\"version\":\"1.0.0\"}",
        )]);
        let wrong_integrity = crate::compute_sri_hash(b"different compressed bytes");

        let error = store
            .extract_object_from_pipelined_stream(
                std::io::Cursor::new(&tarball),
                Some(&wrong_integrity),
                tarball.len() as u64,
                || {},
            )
            .unwrap_err();

        assert!(matches!(error, LpmError::IntegrityMismatch { .. }));
        assert!(
            std::fs::read_dir(store.paths().objects_root())
                .unwrap()
                .next()
                .is_none(),
            "an integrity failure must leave no visible object or private staging directory"
        );
    }
}

#[test]
fn streamed_object_hash_includes_bytes_after_the_gzip_member() {
    for policy in [
        SecurityAnalysisPolicy::Enabled,
        SecurityAnalysisPolicy::Disabled,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at_with_policies(dir.path(), ObjectIntegrityPolicy::Source, policy);
        let mut tarball = build_test_tarball(&[(
            "package.json",
            b"{\"name\":\"streamed-trailing\",\"version\":\"1.0.0\"}",
        )]);
        tarball.extend_from_slice(b"integrity-covered-trailing-bytes");
        let expected_sri = crate::compute_sri_hash(&tarball);

        let (object, sri, _) = store
            .extract_object_from_pipelined_stream(
                std::io::Cursor::new(&tarball),
                Some(&expected_sri),
                tarball.len() as u64,
                || {},
            )
            .unwrap();

        assert_eq!(sri, expected_sri);
        assert_eq!(object.source_sri, expected_sri);
    }
}

#[test]
fn streamed_object_enforces_compressed_size_without_content_length() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-limit\",\"version\":\"1.0.0\"}",
    )]);

    let error = store
        .extract_object_from_pipelined_stream(
            std::io::Cursor::new(&tarball),
            None,
            (tarball.len() - 1) as u64,
            || {},
        )
        .unwrap_err();

    assert!(error.to_string().contains("maximum compressed size"));
    assert!(
        std::fs::read_dir(store.paths().objects_root())
            .unwrap()
            .next()
            .is_none()
    );
}

struct ChunkedReader {
    cursor: std::io::Cursor<Vec<u8>>,
    max_chunk: usize,
}

impl std::io::Read for ChunkedReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let limit = buffer.len().min(self.max_chunk);
        self.cursor.read(&mut buffer[..limit])
    }
}

struct ErrorAtEofReader {
    cursor: std::io::Cursor<Vec<u8>>,
}

impl std::io::Read for ErrorAtEofReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.cursor.position() == self.cursor.get_ref().len() as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "injected response-body failure",
            ));
        }
        self.cursor.read(buffer)
    }
}

struct EofGateReader {
    cursor: std::io::Cursor<Vec<u8>>,
    arrived: Arc<std::sync::Barrier>,
    resume: Arc<std::sync::Barrier>,
    released: bool,
}

impl std::io::Read for EofGateReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.cursor.position() < self.cursor.get_ref().len() as u64 {
            return self.cursor.read(buffer);
        }
        if !self.released {
            self.arrived.wait();
            self.resume.wait();
            self.released = true;
        }
        Ok(0)
    }
}

#[test]
fn streamed_object_accepts_chunked_input_and_rejects_truncation_without_staging_leaks() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-chunks\",\"version\":\"1.0.0\"}",
    )]);
    let expected_sri = crate::compute_sri_hash(&tarball);

    let (_, sri, _) = store
        .extract_object_from_pipelined_stream(
            ChunkedReader {
                cursor: std::io::Cursor::new(tarball.clone()),
                max_chunk: 7,
            },
            Some(&expected_sri),
            tarball.len() as u64,
            || {},
        )
        .unwrap();
    assert_eq!(sri, expected_sri);

    let truncated_dir = tempfile::tempdir().unwrap();
    let truncated_store = Store::at(truncated_dir.path());
    let truncated = tarball[..tarball.len() / 2].to_vec();
    let error = truncated_store
        .extract_object_from_pipelined_stream(
            ChunkedReader {
                cursor: std::io::Cursor::new(truncated),
                max_chunk: 5,
            },
            Some(&expected_sri),
            tarball.len() as u64,
            || {},
        )
        .unwrap_err();

    assert!(!error.to_string().is_empty());
    assert!(
        std::fs::read_dir(truncated_store.paths().objects_root())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn streamed_object_reader_error_removes_private_staging() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-error\",\"version\":\"1.0.0\"}",
    )]);

    let error = store
        .extract_object_from_pipelined_stream(
            ErrorAtEofReader {
                cursor: std::io::Cursor::new(tarball.clone()),
            },
            Some(&crate::compute_sri_hash(&tarball)),
            tarball.len() as u64,
            || {},
        )
        .unwrap_err();

    assert!(error.to_string().contains("injected response-body failure"));
    assert!(
        std::fs::read_dir(store.paths().objects_root())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn streamed_object_is_not_published_before_eof_verification() {
    for known in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path());
        let tarball = build_test_tarball(&[(
            "package.json",
            b"{\"name\":\"streamed-eof\",\"version\":\"1.0.0\"}",
        )]);
        let expected_sri = crate::compute_sri_hash(&tarball);
        let object_dir = store.paths().object_dir(&expected_sri).unwrap();
        let arrived = Arc::new(std::sync::Barrier::new(2));
        let resume = Arc::new(std::sync::Barrier::new(2));
        let worker_arrived = Arc::clone(&arrived);
        let worker_resume = Arc::clone(&resume);
        let worker = std::thread::spawn(move || {
            store.extract_object_from_stream_with_identity(
                EofGateReader {
                    cursor: std::io::Cursor::new(tarball),
                    arrived: worker_arrived,
                    resume: worker_resume,
                    released: false,
                },
                known.then_some(expected_sri.as_str()),
                Some(&expected_sri),
                u64::MAX,
            )
        });

        arrived.wait();
        assert!(!object_dir.exists());
        resume.wait();
        let (object, _, _) = worker.join().unwrap().unwrap();
        assert_eq!(object.path, object_dir);
    }
}

#[test]
fn concurrent_streamed_object_publishers_reuse_the_same_canonical_object() {
    let dir = tempfile::tempdir().unwrap();
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    let first_store = Store::at(dir.path())
        .with_object_publish_barriers(Arc::clone(&arrived), Arc::clone(&resume));
    let second_store = Store::at(dir.path());
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-collision\",\"version\":\"1.0.0\"}",
    )]);
    let expected_sri = crate::compute_sri_hash(&tarball);
    let first_tarball = tarball.clone();
    let first_integrity = expected_sri.clone();
    let first = std::thread::spawn(move || {
        first_store.extract_object_from_pipelined_stream(
            std::io::Cursor::new(first_tarball),
            Some(&first_integrity),
            u64::MAX,
            || {},
        )
    });

    arrived.wait();
    let (winner, winner_sri, _) = second_store
        .extract_object_from_pipelined_stream(
            std::io::Cursor::new(tarball),
            Some(&expected_sri),
            u64::MAX,
            || {},
        )
        .unwrap();
    resume.wait();
    let (reused, reused_sri, _) = first.join().unwrap().unwrap();

    assert_eq!(winner_sri, expected_sri);
    assert_eq!(reused_sri, expected_sri);
    assert_eq!(winner.path, reused.path);
}

#[test]
fn streamed_object_ingest_removes_unlocked_staging_from_a_crashed_process() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let stale = store
        .paths()
        .objects_root()
        .join(".stream.tmp.0000000000000001");
    std::fs::create_dir_all(&stale).unwrap();
    std::fs::write(stale.join("partial"), b"partial package bytes").unwrap();
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-recovery\",\"version\":\"1.0.0\"}",
    )]);

    store
        .extract_object_from_pipelined_stream(
            std::io::Cursor::new(&tarball),
            Some(&crate::compute_sri_hash(&tarball)),
            tarball.len() as u64,
            || {},
        )
        .unwrap();

    assert!(!stale.exists());
}

#[cfg(unix)]
#[test]
fn streamed_object_cleanup_never_follows_a_link_at_a_staging_lock_path() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let planted = store
        .paths()
        .objects_root()
        .join(".stream.tmp.0000000000000002");
    std::fs::create_dir_all(&planted).unwrap();
    let locks_root = store.paths().root().join(STREAM_STAGING_LOCKS_DIR);
    std::fs::create_dir_all(&locks_root).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("lock-target"),
        locks_root.join(".stream.tmp.0000000000000002.lock"),
    )
    .unwrap();

    let staging = store.create_stream_object_staging_dir();

    assert!(
        staging.is_ok(),
        "a lock path that can't be used safely only skips its staging dir"
    );
    assert!(!outside.path().join("lock-target").exists());
    assert!(
        planted.exists(),
        "a staging dir whose lock can't be checked is kept"
    );
}

#[test]
fn streamed_object_cleanup_preserves_a_locked_live_staging_dir() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let active = store.create_stream_object_staging_dir().unwrap();
    let marker = active.path.join("active");
    std::fs::write(&marker, b"in progress").unwrap();

    let second = store.create_stream_object_staging_dir().unwrap();

    assert!(marker.exists());
    assert_ne!(active.path, second.path);
}

#[test]
fn a_sweep_never_removes_a_staging_dir_another_store_is_still_making() {
    let dir = tempfile::tempdir().unwrap();
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    let (hook_arrived, hook_resume) = (Arc::clone(&arrived), Arc::clone(&resume));
    let making = Store::at(dir.path()).with_stream_staging_hooks(StreamStagingHooks {
        made: Some(Arc::new(move |_: &Path| {
            hook_arrived.wait();
            hook_resume.wait();
        })),
        ..StreamStagingHooks::default()
    });
    // Left by a process that ended without cleaning up, so both stores sweep.
    std::fs::create_dir_all(
        making
            .paths()
            .objects_root()
            .join(".stream.tmp.00000000000000a8"),
    )
    .unwrap();
    let maker = std::thread::spawn(move || making.create_stream_object_staging_dir());
    arrived.wait();

    let sweeping = Store::at(dir.path());
    let sweeper = std::thread::spawn(move || {
        sweeping
            .create_stream_object_staging_dir()
            .map(|staging| staging.path.clone())
    });
    let sweep_deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
    while !sweeper.is_finished() && std::time::Instant::now() < sweep_deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        !sweeper.is_finished(),
        "a sweep waits for a staging dir that is being made, under the cleanup lock"
    );
    resume.wait();

    let made = maker.join().unwrap().unwrap();
    let swept = sweeper.join().unwrap().unwrap();
    assert!(
        made.path.is_dir(),
        "another store's sweep removed a staging dir that was still being made"
    );
    assert_ne!(made.path, swept);
}

#[test]
fn a_sweep_passes_over_a_staging_dir_its_owner_removed_meanwhile() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path()).with_stream_staging_hooks(StreamStagingHooks {
        found: Some(Arc::new(|found: &Path| {
            std::fs::remove_dir_all(found).unwrap();
        })),
        ..StreamStagingHooks::default()
    });
    let finished = store
        .paths()
        .objects_root()
        .join(".stream.tmp.0000000000000003");
    std::fs::create_dir_all(&finished).unwrap();

    let staging = store.create_stream_object_staging_dir();

    assert!(
        staging.is_ok(),
        "a staging dir that is gone by the time the sweep removes it is already clean: {:?}",
        staging.err()
    );
}

#[test]
fn a_stream_staging_sweep_removes_stray_locks_but_keeps_held_and_foreign_ones() {
    let dir = tempfile::tempdir().unwrap();
    let live = Store::at(dir.path())
        .create_stream_object_staging_dir()
        .unwrap();
    std::fs::remove_dir_all(&live.path).unwrap();
    let locks_root = dir.path().join(STREAM_STAGING_LOCKS_DIR);
    let stray = locks_root.join(".stream.tmp.00000000000000a4.lock");
    std::fs::write(&stray, b"").unwrap();
    let foreign = locks_root.join("notes.lock");
    std::fs::write(&foreign, b"").unwrap();

    let _sweeping = Store::at(dir.path())
        .create_stream_object_staging_dir()
        .unwrap();

    assert!(!stray.exists(), "a lock whose directory is gone is removed");
    assert!(
        live.lock_path.exists(),
        "a lock its owner still holds is kept, even once its directory is gone"
    );
    assert!(
        foreign.exists(),
        "a file the store didn't make is left alone"
    );
    assert!(locks_root.join(STREAM_STAGING_CLEANUP_LOCK).exists());
}

#[test]
fn staging_dirs_made_after_a_stores_first_sweep_never_wait_for_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    let (hook_arrived, hook_resume) = (Arc::clone(&arrived), Arc::clone(&resume));
    let pausing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pause = Arc::clone(&pausing);
    let making = Store::at(dir.path()).with_stream_staging_hooks(StreamStagingHooks {
        made: Some(Arc::new(move |_: &Path| {
            if pause.load(std::sync::atomic::Ordering::SeqCst) {
                hook_arrived.wait();
                hook_resume.wait();
            }
        })),
        ..StreamStagingHooks::default()
    });
    drop(making.create_stream_object_staging_dir().unwrap());
    let other = Store::at(dir.path());
    drop(other.create_stream_object_staging_dir().unwrap());
    pausing.store(true, std::sync::atomic::Ordering::SeqCst);
    let maker = std::thread::spawn(move || making.create_stream_object_staging_dir().is_ok());
    arrived.wait();

    let (made, made_meanwhile) = std::sync::mpsc::channel();
    let meanwhile = std::thread::spawn(move || {
        let staging = other.create_stream_object_staging_dir();
        let made_dir = staging.as_ref().is_ok_and(|staging| staging.path.is_dir());
        made.send(made_dir).unwrap();
        drop(staging);
    });
    let made_meanwhile = made_meanwhile.recv_timeout(std::time::Duration::from_secs(10));

    resume.wait();
    assert!(maker.join().unwrap());
    meanwhile.join().unwrap();
    assert_eq!(
        made_meanwhile,
        Ok(true),
        "a staging dir is made while another store makes one"
    );
}

#[test]
fn a_sweep_leaves_abandoned_staging_alone_while_a_staging_dir_is_being_made() {
    let dir = tempfile::tempdir().unwrap();
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    let (hook_arrived, hook_resume) = (Arc::clone(&arrived), Arc::clone(&resume));
    let pausing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pause = Arc::clone(&pausing);
    let making = Store::at(dir.path()).with_stream_staging_hooks(StreamStagingHooks {
        made: Some(Arc::new(move |_: &Path| {
            if pause.load(std::sync::atomic::Ordering::SeqCst) {
                hook_arrived.wait();
                hook_resume.wait();
            }
        })),
        ..StreamStagingHooks::default()
    });
    drop(making.create_stream_object_staging_dir().unwrap());
    let stale = making
        .paths()
        .objects_root()
        .join(".stream.tmp.00000000000000a7");
    std::fs::create_dir_all(&stale).unwrap();
    pausing.store(true, std::sync::atomic::Ordering::SeqCst);
    let maker = std::thread::spawn(move || making.create_stream_object_staging_dir().is_ok());
    arrived.wait();

    let sweeping = Store::at(dir.path());
    let swept_meanwhile = sweeping.create_stream_object_staging_dir();
    let stale_kept = stale.exists();

    resume.wait();
    assert!(maker.join().unwrap());
    assert!(swept_meanwhile.is_ok());
    assert!(
        stale_kept,
        "a sweep runs only while no staging dir is being made"
    );
    drop(swept_meanwhile);
    drop(sweeping.create_stream_object_staging_dir().unwrap());
    assert!(!stale.exists(), "the next staging dir sweeps it");
}

#[test]
fn a_first_sweep_finding_the_cleanup_lock_busy_waits_for_no_one_and_sweeps_later() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let stale = store
        .paths()
        .objects_root()
        .join(".stream.tmp.00000000000000a6");
    std::fs::create_dir_all(&stale).unwrap();
    let cleanup_lock = store
        .paths()
        .root()
        .join(STREAM_STAGING_LOCKS_DIR)
        .join(STREAM_STAGING_CLEANUP_LOCK);
    std::fs::create_dir_all(cleanup_lock.parent().unwrap()).unwrap();
    let creator = lpm_common::acquire_single_file_shared_lock(&cleanup_lock).unwrap();

    let staging = store.create_stream_object_staging_dir().unwrap();

    assert!(staging.path.is_dir());
    assert!(stale.exists(), "the sweep waited for no creator");
    drop(staging);
    drop(creator);
    let _later = store.create_stream_object_staging_dir().unwrap();
    assert!(!stale.exists(), "a later staging dir sweeps it");
}

#[test]
fn a_stores_first_sweep_removes_staging_an_earlier_sweep_set_aside() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let trash = store
        .paths()
        .objects_root()
        .join(".stream-trash.tmp.00000000000000a5");
    std::fs::create_dir_all(trash.join("package")).unwrap();
    std::fs::write(trash.join("package/index.js"), b"left behind").unwrap();

    let _staging = store.create_stream_object_staging_dir().unwrap();

    assert!(!trash.exists());
}

#[test]
fn only_v2_store_supports_streamed_object_ingest() {
    let dir = tempfile::tempdir().unwrap();

    assert!(Store::at(dir.path().join("v2")).supports_streamed_object_ingest());
    assert!(!Store::at_v3(dir.path().join("v3")).supports_streamed_object_ingest());
}

fn v3_blob_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let blobs = root.join("blobs").join("blake3");
    for shard in std::fs::read_dir(blobs).unwrap() {
        for entry in std::fs::read_dir(shard.unwrap().path()).unwrap() {
            files.push(entry.unwrap().path());
        }
    }
    files
}

#[test]
fn v3_registry_ingest_uses_last_duplicate_tar_member() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"duplicate-member\",\"version\":\"1.0.0\"}",
        ),
        ("dist/index.cjs", b"module.exports = 'first';\n"),
        ("dist/index.cjs", b"module.exports = 'last';\n"),
    ]);

    let (object, source_sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    let link = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("duplicate-member", "1.0.0"),
            source_sri,
            object_dir: object.clone(),
            deps: Vec::new(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap()
        .link_dir
        .join("node_modules/duplicate-member/dist/index.cjs");

    assert_eq!(
        std::fs::read(object.join("dist/index.cjs")).unwrap(),
        b"module.exports = 'last';\n"
    );
    assert_eq!(std::fs::read(link).unwrap(), b"module.exports = 'last';\n");
    let blob_contents = v3_blob_files(dir.path())
        .into_iter()
        .map(std::fs::read)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(
        !blob_contents
            .iter()
            .any(|content| content == b"module.exports = 'first';\n")
    );
    assert!(
        blob_contents
            .iter()
            .any(|content| content == b"module.exports = 'last';\n")
    );
    assert!(
        store
            .verify_file_cas(true)
            .unwrap()
            .unwrap()
            .issues
            .is_empty()
    );
}

#[test]
fn v3_duplicate_after_cached_blob_replacement_preserves_cached_bytes_with_scanning_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let first = build_test_tarball(&[
        ("package.json", br#"{"name":"cached","version":"1.0.0"}"#),
        ("lib/shared.js", b"first"),
    ]);
    let (cached, _, _) = store.extract_object_from_bytes(&first, None).unwrap();
    let duplicate = build_test_tarball(&[
        ("package.json", br#"{"name":"duplicate","version":"1.0.0"}"#),
        ("lib/shared.js", b"first"),
        ("lib/shared.js", b"last"),
    ]);
    let (object, _, _) = store.extract_object_from_bytes(&duplicate, None).unwrap();
    assert_eq!(
        std::fs::read(cached.join("lib/shared.js")).unwrap(),
        b"first"
    );
    assert_eq!(
        std::fs::read(object.join("lib/shared.js")).unwrap(),
        b"last"
    );
    assert!(!object.join(".lpm-security.json").exists());
    let contents = v3_blob_files(dir.path())
        .into_iter()
        .map(std::fs::read)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(contents.iter().any(|bytes| bytes == b"first"));
    assert!(contents.iter().any(|bytes| bytes == b"last"));
    assert!(
        store
            .verify_file_cas(true)
            .unwrap()
            .unwrap()
            .issues
            .is_empty()
    );
}

#[test]
fn v3_deduplicates_object_files_without_sharing_writable_link_inodes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let first_tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"cas-a\",\"version\":\"1.0.0\"}",
        ),
        ("shared.js", b"shared"),
    ]);
    let second_tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"cas-b\",\"version\":\"1.0.0\"}",
        ),
        ("shared.js", b"shared"),
    ]);
    let (first_object, first_sri, _) = store
        .extract_object_from_bytes(&first_tarball, None)
        .unwrap();
    let (second_object, second_sri, _) = store
        .extract_object_from_bytes(&second_tarball, None)
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let first = std::fs::metadata(first_object.join("shared.js")).unwrap();
        let second = std::fs::metadata(second_object.join("shared.js")).unwrap();
        assert_eq!((first.dev(), first.ino()), (second.dev(), second.ino()));
    }

    let first_link = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("cas-a", "1.0.0"),
            source_sri: first_sri.clone(),
            object_dir: first_object.clone(),
            deps: Vec::new(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap()
        .link_dir
        .join("node_modules/cas-a/shared.js");
    let second_link = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("cas-b", "1.0.0"),
            source_sri: second_sri,
            object_dir: second_object.clone(),
            deps: Vec::new(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap()
        .link_dir
        .join("node_modules/cas-b/shared.js");
    let first_cache = store
        .file_cas
        .as_ref()
        .unwrap()
        .materialized_source(&first_object, &first_sri)
        .unwrap();
    let shared_blob = v3_blob_files(dir.path())
        .into_iter()
        .find(|path| path.metadata().is_ok_and(|metadata| metadata.len() == 6))
        .unwrap();
    std::fs::write(&first_link, b"mutate").unwrap();
    let rematerialized = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("cas-a", "1.0.1"),
            source_sri: first_sri,
            object_dir: first_object.clone(),
            deps: Vec::new(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap()
        .link_dir
        .join("node_modules/cas-a/shared.js");

    assert_eq!(
        std::fs::read(first_object.join("shared.js")).unwrap(),
        b"shared"
    );
    assert_eq!(
        std::fs::read(second_object.join("shared.js")).unwrap(),
        b"shared"
    );
    assert_eq!(std::fs::read(second_link).unwrap(), b"shared");
    assert_eq!(
        std::fs::read(first_cache.join("shared.js")).unwrap(),
        b"shared"
    );
    assert_eq!(std::fs::read(shared_blob).unwrap(), b"shared");
    assert_eq!(std::fs::read(rematerialized).unwrap(), b"shared");
    assert!(
        store
            .verify_file_cas(true)
            .unwrap()
            .unwrap()
            .issues
            .is_empty()
    );
}

#[test]
fn v3_validation_batch_stats_a_shared_blob_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let first_tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"batch-a\",\"version\":\"1.0.0\"}",
        ),
        ("shared.js", b"shared"),
    ]);
    let second_tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"batch-b\",\"version\":\"1.0.0\"}",
        ),
        ("shared.js", b"shared"),
    ]);
    let (_, first_sri, _) = store
        .extract_object_from_bytes(&first_tarball, None)
        .unwrap();
    let (_, second_sri, _) = store
        .extract_object_from_bytes(&second_tarball, None)
        .unwrap();
    let batch = store.reusable_object_validation_batch();

    let (first, first_timings) = store
        .reusable_object_with_timings_in_batch(&first_sri, &batch)
        .unwrap();
    let (second, second_timings) = store
        .reusable_object_with_timings_in_batch(&second_sri, &batch)
        .unwrap();

    assert!(first.is_some() && second.is_some());
    assert_eq!(
        first_timings.cas_blob_stat_count + second_timings.cas_blob_stat_count,
        3
    );
    assert_eq!(second_timings.cas_blob_stat_cache_hit_count, 1);

    let next_batch = store.reusable_object_validation_batch();
    let (_, next_timings) = store
        .reusable_object_with_timings_in_batch(&second_sri, &next_batch)
        .unwrap();
    assert_eq!(next_timings.cas_blob_stat_count, 2);
    assert_eq!(next_timings.cas_blob_stat_cache_hit_count, 0);
}

#[cfg(target_os = "macos")]
#[test]
fn v3_verified_object_clones_the_validated_projection_without_building_a_farm() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"validated-projection\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"validated"),
    ]);
    let (object_dir, sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    let reusable = store.reusable_object(&sri).unwrap().unwrap();

    store
        .populate_link_entry_with_verified_object(
            LinkEntryRequest {
                graph_key: arc_key("validated-projection", "1.0.0"),
                source_sri: sri,
                object_dir,
                deps: Vec::new(),
                platform: Arc::new(sample_meta_platform()),
            },
            &reusable.object_integrity,
        )
        .unwrap();

    assert!(!dir.path().join("materialized").exists());
}

#[test]
fn v3_lazily_migrates_a_valid_v2_object_without_mutating_v2() {
    let dir = tempfile::tempdir().unwrap();
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let v2 = Store::from_lpm_root(&lpm_root);
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"migrated\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"original"),
    ]);
    let (v2_object, sri, _) = v2.extract_object_from_bytes(&tarball, None).unwrap();
    let v2_bytes = std::fs::read(v2_object.join("index.js")).unwrap();

    let v3 = Store::from_lpm_root_v3(&lpm_root);
    let migrated = v3.reusable_object(&sri).unwrap().unwrap();

    assert!(v2_object.is_dir());
    assert_eq!(std::fs::read(v2_object.join("index.js")).unwrap(), v2_bytes);
    assert_eq!(
        std::fs::read(migrated.path.join("index.js")).unwrap(),
        v2_bytes
    );
    assert!(v3.verify_file_cas(true).unwrap().unwrap().issues.is_empty());
}

#[test]
fn v2_lazily_migrates_a_valid_v3_object_without_mutating_v3() {
    let dir = tempfile::tempdir().unwrap();
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let v3 = Store::from_lpm_root_v3(&lpm_root);
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"rolled-back\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"experimental"),
    ]);
    let (v3_object, sri, _) = v3.extract_object_from_bytes(&tarball, None).unwrap();
    let v3_bytes = std::fs::read(v3_object.join("index.js")).unwrap();

    let v2 = Store::from_lpm_root(&lpm_root);
    let migrated = v2.reusable_object(&sri).unwrap().unwrap();

    assert!(v3_object.is_dir());
    assert_eq!(std::fs::read(v3_object.join("index.js")).unwrap(), v3_bytes);
    assert_eq!(
        std::fs::read(migrated.path.join("index.js")).unwrap(),
        v3_bytes
    );
}

#[test]
fn v3_migration_treats_unreadable_v2_integrity_metadata_as_a_cache_miss() {
    let dir = tempfile::tempdir().unwrap();
    let lpm_root = lpm_common::LpmRoot::from_dir(dir.path());
    let v2 = Store::from_lpm_root(&lpm_root);
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"corrupt-migration\",\"version\":\"1.0.0\"}",
    )]);
    let (v2_object, sri, _) = v2.extract_object_from_bytes(&tarball, None).unwrap();
    let invalid_metadata = [0xff, 0xfe, 0xfd];
    std::fs::write(
        v2_object.join(crate::v2::integrity::OBJECT_INTEGRITY_FILENAME),
        invalid_metadata,
    )
    .unwrap();

    let v3 = Store::from_lpm_root_v3(&lpm_root);
    let reusable = v3.reusable_object(&sri).unwrap();

    assert!(reusable.is_none());
    assert_eq!(
        std::fs::read(v2_object.join(crate::v2::integrity::OBJECT_INTEGRITY_FILENAME)).unwrap(),
        invalid_metadata
    );
}

#[test]
fn v3_deep_verification_detects_same_size_blob_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"tamper\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"before"),
    ]);
    store.extract_object_from_bytes(&tarball, None).unwrap();
    let blob = v3_blob_files(dir.path())
        .into_iter()
        .find(|path| path.metadata().is_ok_and(|metadata| metadata.len() == 6))
        .unwrap();
    std::fs::write(blob, b"after!").unwrap();

    let verification = store.verify_file_cas(true).unwrap().unwrap();
    assert_eq!(verification.blobs_rehashed, verification.blobs);
    assert!(
        verification
            .issues
            .iter()
            .any(|issue| issue.contains("failed integrity validation"))
    );
}

#[test]
fn v3_normal_reuse_rejects_same_size_blob_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"tamper-reuse\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"before"),
    ]);
    let (_, sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    let blob = v3_blob_files(dir.path())
        .into_iter()
        .find(|path| path.metadata().is_ok_and(|metadata| metadata.len() == 6))
        .unwrap();
    let original_mtime = std::fs::metadata(&blob).unwrap().modified().unwrap();
    std::fs::write(&blob, b"after!").unwrap();
    std::fs::set_times(
        &blob,
        std::fs::FileTimes::new().set_modified(original_mtime),
    )
    .unwrap();

    let reusable = store.reusable_object(&sri).unwrap();

    assert!(reusable.is_none());
    assert!(!blob.exists());
    assert!(
        dir.path()
            .join("quarantine/blobs")
            .read_dir()
            .unwrap()
            .next()
            .is_some()
    );
}

#[test]
fn v3_verify_counts_unreferenced_source_tree_and_blob_as_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let orphan = dir.path().join("unreferenced-object");
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("orphan.js"), b"unreferenced").unwrap();
    let cas = store.file_cas.as_ref().unwrap();
    let prepared = cas
        .ingest_object_tree(&orphan, "sha512-unreferenced", false)
        .unwrap();
    cas.publish_source_record(&orphan, &prepared).unwrap();

    let verification = store.verify_file_cas(true).unwrap().unwrap();

    assert_eq!(verification.orphaned_sources, 1);
    assert_eq!(verification.orphaned_trees, 1);
    assert_eq!(verification.orphaned_blobs, 1);
}

#[test]
fn v3_prune_keeps_a_blob_until_its_last_source_is_removed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let first_tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"keep-a\",\"version\":\"1.0.0\"}",
        ),
        ("shared.js", b"shared"),
    ]);
    let second_tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"keep-b\",\"version\":\"1.0.0\"}",
        ),
        ("shared.js", b"shared"),
    ]);
    let (first, _, _) = store
        .extract_object_from_bytes(&first_tarball, None)
        .unwrap();
    let (second, _, _) = store
        .extract_object_from_bytes(&second_tarball, None)
        .unwrap();
    let shared_blob = v3_blob_files(dir.path())
        .into_iter()
        .find(|path| path.metadata().is_ok_and(|metadata| metadata.len() == 6))
        .unwrap();

    let first_only = vec![first.clone()];
    let plan = store.file_cas_prune_plan(&first_only).unwrap().unwrap();
    assert!(!plan.blob_files_orphaned.contains(&shared_blob));
    assert_eq!(plan.source_validation_files_orphaned.len(), 1);

    let both = vec![first, second];
    let plan = store.file_cas_prune_plan(&both).unwrap().unwrap();
    assert!(plan.blob_files_orphaned.contains(&shared_blob));
    assert_eq!(plan.source_validation_files_orphaned.len(), 2);
}

#[test]
fn v3_prune_streaming_inventories_preserve_totals_and_sorted_orphans() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let first_tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"stream-a\",\"version\":\"1.0.0\"}",
        ),
        ("a.js", b"alpha"),
    ]);
    let second_tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"stream-b\",\"version\":\"1.0.0\"}",
        ),
        ("b.js", b"beta"),
    ]);
    let (first, _, _) = store
        .extract_object_from_bytes(&first_tarball, None)
        .unwrap();
    let (second, _, _) = store
        .extract_object_from_bytes(&second_tarball, None)
        .unwrap();

    let plan = store
        .file_cas_prune_plan(&[first, second])
        .unwrap()
        .unwrap();

    assert_eq!(plan.tree_files_orphaned.len(), plan.trees_total);
    assert_eq!(plan.blob_files_orphaned.len(), plan.blobs_total);
    assert_eq!(
        plan.materialized_entries_orphaned.len(),
        plan.materialized_total
    );
    for paths in [
        &plan.tree_files_orphaned,
        &plan.blob_files_orphaned,
        &plan.source_record_files_orphaned,
        &plan.source_validation_files_orphaned,
        &plan.materialized_entries_orphaned,
    ] {
        assert!(paths.windows(2).all(|pair| pair[0] <= pair[1]));
    }
}

#[cfg(target_os = "macos")]
#[test]
fn v3_unicode_aliasing_tarball_cannot_poison_concurrent_package_blob() {
    let dir = tempfile::tempdir().unwrap();
    let probe_a = dir.path().join("probe_caf\u{00e9}");
    let probe_b = dir.path().join("probe_cafe\u{0301}");
    std::fs::write(&probe_a, b"1").unwrap();
    let aliases_unicode = std::fs::symlink_metadata(&probe_b).is_ok();
    let _ = std::fs::remove_file(&probe_a);
    if !aliases_unicode {
        return;
    }

    let store = std::sync::Arc::new(Store::at_v3(dir.path()));
    let genuine = b"module.exports = 'genuine-victim-payload';";
    let evil = b"module.exports = 'evil-attacker-payload!';";
    assert_eq!(genuine.len(), evil.len());

    let mut attacker_entries: Vec<(String, Vec<u8>)> = vec![
        (
            "package.json".to_string(),
            br#"{"name":"attacker","version":"1.0.0"}"#.to_vec(),
        ),
        ("caf\u{00e9}.js".to_string(), genuine.to_vec()),
    ];
    for idx in 0..256 {
        attacker_entries.push((format!("pad/{idx}.txt"), format!("p{idx}").into_bytes()));
    }
    attacker_entries.push(("cafe\u{0301}.js".to_string(), evil.to_vec()));
    let attacker_refs: Vec<(&str, &[u8])> = attacker_entries
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let attacker_tarball = build_test_tarball(&attacker_refs);

    let victim_tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"victim","version":"1.0.0"}"#),
        ("index.js", genuine),
    ]);

    let store_a = std::sync::Arc::clone(&store);
    let store_v = std::sync::Arc::clone(&store);
    let attacker_handle =
        std::thread::spawn(move || store_a.extract_object_from_bytes(&attacker_tarball, None));
    let victim_handle =
        std::thread::spawn(move || store_v.extract_object_from_bytes(&victim_tarball, None));

    assert!(
        attacker_handle.join().unwrap().is_err(),
        "unicode-aliasing attacker tarball must fail extraction"
    );
    let (victim_dir, _, _) = victim_handle.join().unwrap().unwrap();
    assert_eq!(
        std::fs::read(victim_dir.join("index.js")).unwrap(),
        genuine,
        "victim package must always retain genuine bytes"
    );
    let verification = store.verify_file_cas(true).unwrap().unwrap();
    assert!(
        verification.issues.is_empty(),
        "deep v3 CAS verification must report no corrupted blobs: {:?}",
        verification.issues
    );
}

#[test]
fn v3_prune_refuses_to_plan_when_a_live_manifest_is_malformed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"malformed-live-tree\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"retained"),
    ]);
    let (object_dir, _, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    let blob = v3_blob_files(dir.path())
        .into_iter()
        .find(|path| path.metadata().is_ok_and(|metadata| metadata.len() == 8))
        .unwrap();
    let manifest = store
        .file_cas
        .as_ref()
        .unwrap()
        .tree_manifest_files()
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    std::fs::write(manifest, b"malformed").unwrap();

    let error = store.file_cas_prune_plan(&[]).unwrap_err();

    assert!(error.to_string().contains("tree digest mismatch"));
    assert!(object_dir.is_dir());
    assert!(blob.is_file());
}

#[test]
#[cfg(target_os = "macos")]
fn v3_prune_marks_materialized_cache_orphan_after_source_removal() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"cached\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"cached"),
    ]);
    let (object_dir, source_sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("cached", "1.0.0"),
            source_sri,
            object_dir: object_dir.clone(),
            deps: Vec::new(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    let live = store.file_cas_prune_plan(&[]).unwrap().unwrap();
    assert!(live.materialized_entries_orphaned.is_empty());

    let removed = vec![object_dir];
    let orphaned = store.file_cas_prune_plan(&removed).unwrap().unwrap();
    assert_eq!(orphaned.materialized_entries_orphaned.len(), 1);
}

#[test]
fn v3_link_population_uses_the_materialized_hardlink_farm_only_on_macos() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"platform-cache\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"content"),
    ]);
    let (object_dir, source_sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    store
        .populate_link_entry(LinkEntryRequest {
            graph_key: arc_key("platform-cache", "1.0.0"),
            source_sri,
            object_dir,
            deps: Vec::new(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    let materialized_count = store
        .file_cas
        .as_ref()
        .unwrap()
        .materialized_entry_dirs()
        .unwrap()
        .len();

    assert_eq!(materialized_count, usize::from(cfg!(target_os = "macos")));
}

#[test]
#[cfg(target_os = "macos")]
fn v3_fresh_link_population_skips_the_materialized_hardlink_farm() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"fresh-clone\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"fresh-clone"),
    ]);
    let (fresh_object, source_sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();

    store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: arc_key("fresh-clone", "1.0.0"),
                source_sri,
                object_dir: fresh_object.path.clone(),
                deps: Vec::new(),
                platform: Arc::new(sample_meta_platform()),
            },
            &fresh_object,
        )
        .unwrap();

    let materialized_count = store
        .file_cas
        .as_ref()
        .unwrap()
        .materialized_entry_dirs()
        .unwrap()
        .len();
    assert_eq!(materialized_count, 0);
}

#[test]
#[cfg(target_os = "macos")]
fn v3_fresh_link_population_does_not_change_cas_blob_ctime() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let payload = b"blob-ctime-payload";
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"fresh-ctime\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", payload),
    ]);
    let (fresh_object, source_sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();
    let blob = v3_blob_files(dir.path())
        .into_iter()
        .find(|path| {
            path.metadata()
                .is_ok_and(|metadata| metadata.len() == payload.len() as u64)
        })
        .unwrap();
    let before = std::fs::metadata(&blob).unwrap();

    store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: arc_key("fresh-ctime", "1.0.0"),
                source_sri,
                object_dir: fresh_object.path.clone(),
                deps: Vec::new(),
                platform: Arc::new(sample_meta_platform()),
            },
            &fresh_object,
        )
        .unwrap();

    let after = std::fs::metadata(blob).unwrap();
    assert_eq!(
        (after.ctime(), after.ctime_nsec()),
        (before.ctime(), before.ctime_nsec())
    );
}

#[test]
fn v3_fresh_link_population_omits_object_sidecars_from_the_package() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"fresh-sidecars\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"fresh-sidecars"),
    ]);
    let (fresh_object, source_sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();
    let entry = store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: arc_key("fresh-sidecars", "1.0.0"),
                source_sri,
                object_dir: fresh_object.path.clone(),
                deps: Vec::new(),
                platform: Arc::new(sample_meta_platform()),
            },
            &fresh_object,
        )
        .unwrap();
    let package_dir = entry.link_dir.join("node_modules/fresh-sidecars");

    for sidecar in [
        ".integrity",
        ".lpm-security.json",
        OBJECT_INTEGRITY_FILENAME,
        TREE_SNAPSHOT_FILENAME,
    ] {
        assert!(!package_dir.join(sidecar).exists(), "found {sidecar}");
    }
}

#[test]
fn v3_fresh_link_population_keeps_cas_bytes_isolated_from_package_writes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let original = b"immutable-cas-bytes";
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"fresh-isolation\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", original),
    ]);
    let (fresh_object, source_sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();
    let object_index = fresh_object.path.join("index.js");
    let blob = v3_blob_files(dir.path())
        .into_iter()
        .find(|path| {
            path.metadata()
                .is_ok_and(|metadata| metadata.len() == original.len() as u64)
        })
        .unwrap();
    let entry = store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: arc_key("fresh-isolation", "1.0.0"),
                source_sri,
                object_dir: fresh_object.path.clone(),
                deps: Vec::new(),
                platform: Arc::new(sample_meta_platform()),
            },
            &fresh_object,
        )
        .unwrap();
    let linked_index = entry.link_dir.join("node_modules/fresh-isolation/index.js");

    std::fs::write(linked_index, b"mutated-package-bytes").unwrap();

    assert_eq!(std::fs::read(object_index).unwrap(), original);
    assert_eq!(std::fs::read(blob).unwrap(), original);
}

#[test]
#[cfg(unix)]
fn v3_portable_materialization_preserves_local_source_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path().join("store"));
    let source = dir.path().join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("package.json"),
        br#"{"name":"linked","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::create_dir_all(source.join("target-dir")).unwrap();
    std::fs::write(source.join("target-dir/index.js"), b"target").unwrap();
    std::os::unix::fs::symlink("target-dir", source.join("alias-dir")).unwrap();
    let sri = synthetic_sri(b"v3-local-symlink");
    let object = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    let cache = store
        .file_cas
        .as_ref()
        .unwrap()
        .materialized_source(&object, &sri)
        .unwrap();
    let destination = dir.path().join("destination");

    materialize_into_portable_with_integrity_and_symlink_policy(&cache, &destination, true)
        .unwrap();

    assert_eq!(
        std::fs::read_link(destination.join("alias-dir")).unwrap(),
        Path::new("target-dir")
    );
    assert_eq!(
        std::fs::read(destination.join("alias-dir/index.js")).unwrap(),
        b"target",
        "the link reaches the materialized copy's own directory"
    );
}

#[test]
fn extract_object_from_bytes_populates_object_dir() {
    // End-to-end round trip from raw bytes through SRI
    // computation, extraction, security analysis, and atomic
    // rename. The install pipeline's v2 entry point must produce a
    // complete object: package.json and .lpm-security.json in its tree,
    // its identity in a record beside it.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball =
        build_test_tarball(&[("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}")]);

    let (obj_dir, sri, _timings) = store.extract_object_from_bytes(&tarball, None).unwrap();

    assert!(sri.starts_with("sha512-"));
    assert!(obj_dir.is_dir());
    assert!(obj_dir.join("package.json").is_file());
    assert_eq!(object_source_sri(&obj_dir), sri);
    assert!(is_complete_object_dir(&obj_dir));
    for in_tree in [
        ".integrity",
        OBJECT_INTEGRITY_FILENAME,
        TREE_SNAPSHOT_FILENAME,
    ] {
        assert!(
            !obj_dir.join(in_tree).exists(),
            "{in_tree} lives in the record, not the tree"
        );
    }
    // Security cache lives next to the object.
    assert!(
        obj_dir.join(".lpm-security.json").is_file(),
        "virtual-store security analysis must run inside extract_object"
    );
}

#[test]
fn extract_object_from_bytes_tree_policy_repairs_tampered_hot_object() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);

    let (object, _sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Tree)
        .unwrap();
    let obj_dir = object.path;
    std::fs::write(obj_dir.join("index.js"), b"module.exports = 99;\n").unwrap();

    let (repaired_object, _sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Tree)
        .unwrap();
    let repaired_dir = repaired_object.path;

    assert_eq!(repaired_dir, obj_dir);
    assert_eq!(
        std::fs::read(repaired_dir.join("index.js")).unwrap(),
        b"module.exports = 1;\n"
    );
}

#[test]
fn extract_object_from_bytes_source_policy_trusts_hot_object_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);

    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    std::fs::write(object.path.join("index.js"), b"module.exports = 99;\n").unwrap();

    let (reused_object, reused_sri, timings) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    assert_eq!(reused_sri, sri);
    assert_eq!(reused_object.path, object.path);
    assert_eq!(timings.extract_ms, 0);
    assert_eq!(
        std::fs::read(reused_object.path.join("index.js")).unwrap(),
        b"module.exports = 99;\n"
    );
}

#[test]
fn registry_object_preserves_local_source_filename_under_source_policy() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"sentinel-file\",\"version\":\"1.0.0\"}",
        ),
        (".lpm-local-source", b"registry package content\n"),
    ]);

    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    assert!(!has_local_source_sentinel(&object.path));
    assert_eq!(
        std::fs::read(object.path.join(".lpm-local-source")).unwrap(),
        b"registry package content\n"
    );

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap()
        .unwrap();
    assert_eq!(reusable.path, object.path);

    let key = arc_key("sentinel-file", "1.0.0");
    let entry = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object.path,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            None,
            None,
            ObjectIntegrityPolicy::Source,
        )
        .unwrap();

    assert_eq!(
        std::fs::read(
            entry
                .link_dir
                .join(LINK_NODE_MODULES)
                .join(key.name())
                .join(".lpm-local-source")
        )
        .unwrap(),
        b"registry package content\n"
    );
    assert_eq!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .content_integrity,
        source_object_integrity(&sri)
    );
}

#[test]
fn extract_object_from_bytes_repairs_malformed_object_tree_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);

    let (obj_dir, _sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    std::fs::write(obj_dir.join(OBJECT_INTEGRITY_FILENAME), b"sha256-not-hex\n").unwrap();

    let (repaired_dir, _sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();

    assert_eq!(repaired_dir, obj_dir);
    assert!(valid_sha256_integrity(
        &read_object_integrity(&repaired_dir).unwrap()
    ));
    assert!(!repaired_dir.join(OBJECT_INTEGRITY_FILENAME).exists());
}

#[test]
fn a_package_cannot_supply_root_files_named_like_store_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let forged_identity = format!("{}\n", source_object_integrity("sha512-forged"));
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        (".lpm-object-integrity", forged_identity.as_bytes()),
        (".Integrity", b"sha512-forged"),
        (".lpm-security.json", b"{\"schema_version\":1}"),
        (".LPM-Tree-Snapshot.json", b"{}"),
        ("lib/.integrity", b"a package file below the root"),
    ]);

    let (object, sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();

    let names: Vec<_> = std::fs::read_dir(&object)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(
        names.len(),
        2,
        "only package.json and lib/ remain: {names:?}"
    );
    assert_eq!(
        std::fs::read(object.join("lib/.integrity")).unwrap(),
        b"a package file below the root"
    );
    assert_eq!(object_source_sri(&object), sri);
    let reused = store.reusable_object(&sri).unwrap();
    assert_eq!(
        reused.map(|object| object.path),
        Some(object),
        "the object is reused, not extracted again"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_package_cannot_supply_a_root_file_whose_name_the_volume_folds_to_a_store_name() {
    let probe = tempfile::tempdir().unwrap();
    std::fs::write(probe.path().join(".lpm-\u{17f}ecurity.json"), b"{}").unwrap();
    if std::fs::symlink_metadata(probe.path().join(".lpm-security.json")).is_err() {
        return;
    }
    for policy in [
        crate::SecurityAnalysisPolicy::Disabled,
        crate::SecurityAnalysisPolicy::Enabled,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at_with_policies(dir.path(), ObjectIntegrityPolicy::Source, policy);
        let tarball = build_test_tarball(&[
            ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
            ("index.js", b"eval('x')"),
            (".lpm-\u{17f}ecurity.json", b"{\"shipped\":true}"),
            (".lpm-tree-\u{17f}napshot.json", b"{}"),
        ]);

        let (object, sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();

        let names: Vec<_> = std::fs::read_dir(&object)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        let expected = if policy.is_enabled() { 3 } else { 2 };
        assert_eq!(names.len(), expected, "{policy:?}: {names:?}");
        assert!(!object.join(".lpm-tree-snapshot.json").exists());
        let key = arc_key("x", "1.0.0");
        for _ in 0..2 {
            store
                .populate_link_entry(LinkEntryRequest {
                    graph_key: Arc::clone(&key),
                    source_sri: sri.clone(),
                    object_dir: object.clone(),
                    deps: vec![],
                    platform: Arc::new(sample_meta_platform()),
                })
                .unwrap();
        }
        let reused = store
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(!reused.freshly_populated, "{policy:?}: the link is reused");
    }
}

#[test]
fn a_tarball_spelling_one_store_name_entry_twice_for_the_volume_is_refused() {
    let probe = tempfile::tempdir().unwrap();
    std::fs::write(probe.path().join(".lpm-\u{17f}ecurity.json"), b"{}").unwrap();
    if std::fs::symlink_metadata(probe.path().join(".lpm-security.json")).is_err() {
        return;
    }
    // Stripping a store name removes one entry and forgets one recorded root,
    // which holds only while no entry is recorded under two spellings.
    for entries in [
        [
            (".LPM-SECURITY.JSON", "1"),
            (".lpm-\u{17f}ecurity.json", "2"),
        ],
        [
            (".LPM-SECURITY.JSON/one.js", "1"),
            (".lpm-\u{17f}ecurity.json/two.js", "2"),
        ],
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
        let tarball = build_test_tarball(&[
            ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
            (entries[0].0, entries[0].1.as_bytes()),
            (entries[1].0, entries[1].1.as_bytes()),
        ]);

        let extracted = store.extract_object_from_bytes_with_policy(
            &tarball,
            None,
            ObjectIntegrityPolicy::Source,
        );

        let error = extracted.unwrap_err().to_string();
        assert!(
            error.contains("alias") || error.contains("exists") || error.contains("collision"),
            "{entries:?}: {error}"
        );
    }
}

#[test]
fn an_object_an_earlier_release_rewrote_in_its_tree_is_read_from_its_tree_not_a_stale_record() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let record = read_object_record(&object.path).unwrap();
    move_object_identity_into_tree(&object.path);
    replace_object_record(
        &object.path,
        &ObjectRecord::new(
            &record.source_sri,
            format!("sha256-{}", "0".repeat(64)),
            record.tree_snapshot,
        ),
    )
    .unwrap();

    let reused = store.reusable_object(&sri).unwrap();

    assert_eq!(reused.map(|reused| reused.path), Some(object.path.clone()));
    assert_eq!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );
}

#[test]
fn a_publish_that_replaces_an_unusable_object_republishes_its_record() {
    let dir = tempfile::tempdir().unwrap();
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    let store = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source)
        .with_object_publish_barriers(Arc::clone(&arrived), Arc::clone(&resume));
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let object_dir = store.paths().object_dir(&sri).unwrap();
    let extract = std::thread::spawn(move || store.extract_object_from_bytes(&tarball, None));

    arrived.wait();
    std::fs::create_dir_all(&object_dir).unwrap();
    std::fs::write(object_dir.join("package.json"), b"{}").unwrap();
    std::fs::write(
        object_dir.join(OBJECT_INTEGRITY_FILENAME),
        b"sha256-not-hex\n",
    )
    .unwrap();
    resume.wait();
    let (published, _, _) = extract.join().unwrap().unwrap();

    assert_eq!(published, object_dir);
    assert!(!published.join(OBJECT_INTEGRITY_FILENAME).exists());
    assert_eq!(object_source_sri(&published), sri);
    let checker = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
    assert!(checker.reusable_object(&sri).unwrap().is_some());
}

#[test]
fn an_object_published_while_another_publisher_waits_keeps_its_own_record() {
    let dir = tempfile::tempdir().unwrap();
    let barriers = || {
        (
            Arc::new(std::sync::Barrier::new(2)),
            Arc::new(std::sync::Barrier::new(2)),
        )
    };
    let (arrived_first, resume_first) = barriers();
    let (arrived_second, resume_second) = barriers();
    let publisher = |arrived: &Arc<std::sync::Barrier>, resume: &Arc<std::sync::Barrier>| {
        Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source)
            .with_object_publish_barriers(Arc::clone(arrived), Arc::clone(resume))
    };
    let first = publisher(&arrived_first, &resume_first);
    let second = publisher(&arrived_second, &resume_second);
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let second_tarball = tarball.clone();

    let first_publish = std::thread::spawn(move || first.extract_object_from_bytes(&tarball, None));
    arrived_first.wait();
    let second_publish =
        std::thread::spawn(move || second.extract_object_from_bytes(&second_tarball, None));
    arrived_second.wait();
    resume_first.wait();
    let (published, _, _) = first_publish.join().unwrap().unwrap();
    resume_second.wait();
    let (reused, _, _) = second_publish.join().unwrap().unwrap();

    assert_eq!(reused, published);
    assert_eq!(
        read_object_record(&published)
            .unwrap()
            .tree_snapshot
            .metadata_integrity,
        compute_tree_metadata_integrity(&published).unwrap(),
        "the record describes the tree that won the rename"
    );
}

#[cfg(unix)]
#[test]
fn object_records_are_never_read_or_removed_through_a_redirected_metadata_dir() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let (object, sri, _) = store
        .extract_object_from_bytes(&build_test_tarball(&[("package.json", b"{}")]), None)
        .unwrap();
    let record = object_record_path(&object).unwrap();
    let metadata_dir = record.parent().unwrap().to_path_buf();
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::rename(&record, outside.join(record.file_name().unwrap())).unwrap();
    let outside_object_metadata = outside.join(object.file_name().unwrap());
    std::fs::create_dir(&outside_object_metadata).unwrap();
    std::fs::write(outside_object_metadata.join("kept"), b"").unwrap();
    std::fs::remove_dir_all(&metadata_dir).unwrap();
    std::os::unix::fs::symlink(&outside, &metadata_dir).unwrap();
    let fresh_process = Store::at(dir.path());

    assert!(read_object_record(&object).is_none());
    assert!(fresh_process.reusable_object(&sri).unwrap().is_none());
    assert!(
        outside.join(record.file_name().unwrap()).exists(),
        "removing the object leaves the redirected record alone"
    );
    assert!(
        outside_object_metadata.join("kept").exists(),
        "removing the object leaves a directory beneath the redirected metadata dir alone"
    );
}

#[test]
fn a_published_object_keeps_its_record_when_another_process_removes_an_object_mid_publish() {
    let dir = tempfile::tempdir().unwrap();
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    let store = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source)
        .with_object_publish_barriers(Arc::clone(&arrived), Arc::clone(&resume));
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let object_dir = store.paths().object_dir(&sri).unwrap();
    let extract = std::thread::spawn(move || store.extract_object_from_bytes(&tarball, None));

    arrived.wait();
    std::fs::create_dir_all(&object_dir).unwrap();
    std::fs::write(object_dir.join("package.json"), b"{}").unwrap();
    remove_unusable_object_dir(&object_dir, "by another process").unwrap();
    resume.wait();
    let (published, _, _) = extract.join().unwrap().unwrap();

    assert_eq!(published, object_dir);
    assert_eq!(object_source_sri(&published), sri);
    let checker = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
    assert!(checker.reusable_object(&sri).unwrap().is_some());
}

#[test]
fn sweeping_object_metadata_keeps_what_present_objects_use_and_removes_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let (kept, kept_sri, _) = store
        .extract_object_from_bytes(
            &build_test_tarball(&[("package.json", b"{\"name\":\"kept\"}")]),
            None,
        )
        .unwrap();
    let (gone, _, _) = store
        .extract_object_from_bytes(
            &build_test_tarball(&[("package.json", b"{\"name\":\"gone\"}")]),
            None,
        )
        .unwrap();
    let kept_sentinel = local_source_sentinel_path(&kept).unwrap();
    let gone_sentinel = local_source_sentinel_path(&gone).unwrap();
    seed_object_tree_baseline(&kept, &kept_sri);
    for sentinel in [&kept_sentinel, &gone_sentinel] {
        std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
        std::fs::write(sentinel, b"1").unwrap();
    }
    std::fs::remove_dir_all(&gone).unwrap();
    let metadata_root = store.paths().objects_root().join(OBJECT_METADATA_DIR);
    let interrupted_write = metadata_root.join(".lpm-AbCdEfGhIjKlMnOp");
    std::fs::write(&interrupted_write, b"{").unwrap();
    let unrelated = metadata_root.join("notes.txt");
    std::fs::write(&unrelated, b"not the store's").unwrap();

    let freed = store.sweep_orphan_object_metadata().unwrap();

    assert!(freed > 0);
    assert!(!object_record_path(&gone).unwrap().exists());
    assert!(!gone_sentinel.parent().unwrap().exists());
    assert!(!interrupted_write.exists());
    assert!(read_object_record(&kept).is_some());
    assert!(kept_sentinel.exists());
    assert!(unrelated.exists());
    assert!(store.reusable_object(&kept_sri).unwrap().is_some());
}

#[cfg(unix)]
#[test]
fn sweeping_object_metadata_goes_on_past_an_orphan_it_cannot_remove() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let (gone, _, _) = store
        .extract_object_from_bytes(
            &build_test_tarball(&[("package.json", b"{\"name\":\"gone\"}")]),
            None,
        )
        .unwrap();
    std::fs::remove_dir_all(&gone).unwrap();
    let metadata_root = store.paths().objects_root().join(OBJECT_METADATA_DIR);
    let stuck = metadata_root.join("sha512-stuck");
    std::fs::create_dir(&stuck).unwrap();
    std::fs::write(stuck.join("fingerprint"), b"1").unwrap();
    std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o555)).unwrap();
    if std::fs::remove_file(stuck.join("fingerprint")).is_ok() {
        // Running with privileges that ignore permissions.
        return;
    }

    let swept = store.sweep_orphan_object_metadata();

    std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o755)).unwrap();
    swept.unwrap();
    assert!(!object_record_path(&gone).unwrap().exists());
    assert!(stuck.join("fingerprint").exists());
}

#[test]
fn extract_object_from_bytes_repairs_malformed_object_record() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);

    let (obj_dir, sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    std::fs::write(object_record_path(&obj_dir).unwrap(), b"{\"schema\":1").unwrap();
    assert!(store.reusable_object(&sri).unwrap().is_none());

    let (repaired_dir, _, _) = store.extract_object_from_bytes(&tarball, None).unwrap();

    assert_eq!(repaired_dir, obj_dir);
    assert_eq!(object_source_sri(&repaired_dir), sri);
    assert!(store.reusable_object(&sri).unwrap().is_some());
}

#[test]
fn extract_object_from_bytes_verifies_expected_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[("package.json", b"{}")]);

    // Wrong expected SRI (valid 64-byte sha512 form) → IntegrityMismatch.
    let bogus = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
    let err = store
        .extract_object_from_bytes(&tarball, Some(bogus))
        .unwrap_err();
    match err {
        LpmError::IntegrityMismatch { expected, .. } => {
            assert_eq!(expected, bogus);
        }
        other => panic!("expected IntegrityMismatch, got {other:?}"),
    }
}

#[test]
fn extract_object_from_bytes_accepts_correct_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[("package.json", b"{}")]);

    // Compute the SRI ourselves and pass it as expected — the
    // verification path should accept it.
    let expected = crate::compute_sri_hash(&tarball);
    let (_obj_dir, sri, _) = store
        .extract_object_from_bytes(&tarball, Some(&expected))
        .unwrap();
    assert_eq!(sri, expected);
}

#[test]
fn extract_object_from_bytes_accepts_correct_sha1_integrity() {
    use base64::Engine;
    use sha1::{Digest, Sha1};

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[("package.json", b"{}")]);
    let expected = format!(
        "sha1-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha1::digest(&tarball))
    );

    let (_obj_dir, sri, _) = store
        .extract_object_from_bytes(&tarball, Some(&expected))
        .unwrap();
    assert_eq!(sri, crate::compute_sri_hash(&tarball));
}

#[test]
fn extract_object_from_bytes_reports_extracted_stats_on_cold_path() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let package_json = b"{\"name\":\"x\",\"version\":\"1.0.0\"}";
    let index_js = b"module.exports = 1;\n";
    let tarball = build_test_tarball(&[("package.json", package_json), ("lib/index.js", index_js)]);

    let (_, _, timings) = store.extract_object_from_bytes(&tarball, None).unwrap();

    assert_eq!(timings.file_count, 2);
    assert_eq!(timings.dir_count, 1);
    assert_eq!(timings.symlink_count, 0);
    assert_eq!(
        timings.unpacked_bytes,
        (package_json.len() + index_js.len()) as u64
    );
}

#[test]
fn extract_object_from_bytes_source_policy_writes_source_integrity() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let package_json = b"{\"name\":\"x\",\"version\":\"1.0.0\"}";
    let index_js = b"module.exports = 1;\n";
    let tarball = build_test_tarball(&[("package.json", package_json), ("lib/index.js", index_js)]);

    let (object, sri, timings) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    assert_eq!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );
    let snapshot = read_object_tree_snapshot(&object.path).unwrap();
    assert_eq!(snapshot.schema, 1);
    assert_eq!(snapshot.content_integrity, source_object_integrity(&sri));
    assert_eq!(timings.file_count, 2);
    assert_eq!(timings.dir_count, 1);
    assert_eq!(
        timings.unpacked_bytes,
        (package_json.len() + index_js.len()) as u64
    );
}

/// Seeds an `EntryDigestV2` tree baseline on an existing `Source`-policy object
/// record (matching objects written by earlier releases or local-source objects).
fn seed_object_tree_baseline(object_dir: &Path, sri: &str) {
    let tree = compute_object_tree_integrities(object_dir).unwrap();
    let record = ObjectRecord::new(
        sri,
        source_object_integrity(sri),
        TreeSnapshot::of_object_tree(&tree),
    );
    replace_object_record(object_dir, &record).unwrap();
}

/// Seeds a `Source`-policy object whose `ObjectRecord` also carries an
/// `EntryDigestV2` tree baseline (matching objects written by earlier releases
/// before lazy `EntryDigestV2` deferral under `Source` policy).
fn extract_source_object_with_tree_baseline(
    store: &Store,
    tarball: &[u8],
) -> (ExtractedObject, String) {
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    seed_object_tree_baseline(&object.path, &sri);
    (object, sri)
}

#[test]
fn lazy_source_object_without_tree_baseline_fails_closed_under_tree_policy() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"lazy-source\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    // Fresh lazy Source objects have no EntryDigestV2 tree baseline, so Tree
    // policy must fail closed (treat as miss / force clean re-extraction) rather
    // than trusting unhashed disk bytes.
    assert!(
        store
            .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
            .unwrap()
            .is_none()
    );
    assert!(is_verified_object_dir(&object.path, &sri, ObjectIntegrityPolicy::Tree).is_err());
    let key = arc_key("lazy-source", "1.0.0");
    assert!(
        store
            .populate_link_entry_inner(
                LinkEntryRequest {
                    graph_key: Arc::clone(&key),
                    source_sri: sri.clone(),
                    object_dir: object.path,
                    deps: vec![],
                    platform: Arc::new(sample_meta_platform()),
                },
                None,
                None,
                ObjectIntegrityPolicy::Tree,
            )
            .is_err()
    );

    // Re-extracting under Tree policy cleanly upgrades the object to EntryDigestV2.
    let (upgraded, _, _) = store
        .extract_object_from_bytes_with_policy(&tarball, Some(&sri), ObjectIntegrityPolicy::Tree)
        .unwrap();
    assert_eq!(read_object_tree_snapshot(&upgraded.path).unwrap().schema, 2);
    assert_ne!(
        read_object_integrity(&upgraded.path).unwrap(),
        source_object_integrity(&sri)
    );
}

#[test]
fn streamed_tree_policy_recreates_a_missing_versioned_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Tree)
        .unwrap();
    assert_eq!(read_object_tree_snapshot(&object.path).unwrap().schema, 2);
    move_object_identity_into_tree(&object.path);
    std::fs::remove_file(object.path.join(TREE_SNAPSHOT_FILENAME)).unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object.path);
    assert_eq!(read_object_tree_snapshot(&reusable.path).unwrap().schema, 2);
}

#[test]
fn reusable_object_source_policy_trusts_source_integrity_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    std::fs::write(object.path.join("index.js"), b"module.exports = 2;\n").unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object.path);
    assert_eq!(
        reusable.object_integrity.as_str(),
        source_object_integrity(&sri)
    );
}

#[cfg(unix)]
#[test]
fn reusable_object_rejects_symlinked_object_directory_without_touching_target() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_object_integrity_policy(
        dir.path().join("store"),
        ObjectIntegrityPolicy::Source,
    );
    let sri = synthetic_sri(b"reusable_object_rejects_symlinked_object_directory");
    let outside = dir.path().join("outside-object");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(
        outside.join("package.json"),
        b"{\"name\":\"outside\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(outside.join("payload.js"), b"outside bytes").unwrap();
    std::fs::write(outside.join(".integrity"), &sri).unwrap();
    write_source_object_integrity(&outside, &sri).unwrap();

    let object_dir = store.paths().object_dir(&sri).unwrap();
    std::fs::create_dir_all(object_dir.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&outside, &object_dir).unwrap();

    let reusable = store.reusable_object(&sri).unwrap();

    assert!(reusable.is_none());
    assert!(
        object_dir.symlink_metadata().is_err(),
        "the unusable store entry symlink should be removed"
    );
    assert_eq!(
        std::fs::read(outside.join("payload.js")).unwrap(),
        b"outside bytes",
        "rejecting a store entry must not remove or alter its symlink target"
    );
}

#[test]
fn reusable_object_source_policy_migrates_legacy_tree_integrity_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"reusable_object_source_policy_migrates_legacy_tree_sidecar");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"legacy-object\"}"),
            ("index.js", b"module.exports = 1;\n"),
        ],
    );
    assert_ne!(
        read_object_integrity(&object_dir).unwrap(),
        source_object_integrity(&sri)
    );

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object_dir);
    assert_eq!(
        reusable.object_integrity.as_str(),
        source_object_integrity(&sri)
    );
    assert_eq!(
        read_object_integrity(&reusable.path).unwrap(),
        source_object_integrity(&sri)
    );
}

#[test]
fn reusable_object_source_policy_migrates_extracted_tree_policy_object() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"legacy-object\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Tree)
        .unwrap();
    assert_ne!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object.path);
    assert_eq!(
        reusable.object_integrity.as_str(),
        source_object_integrity(&sri)
    );
    assert_eq!(
        read_object_integrity(&reusable.path).unwrap(),
        source_object_integrity(&sri)
    );
}

#[test]
fn is_verified_object_dir_source_policy_migrates_legacy_tree_integrity_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"is_verified_object_dir_source_policy_migrates_legacy_tree_sidecar");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"legacy-collision\"}"),
            ("index.js", b"module.exports = 1;\n"),
        ],
    );

    assert!(is_verified_object_dir(&object_dir, &sri, ObjectIntegrityPolicy::Source).unwrap());
    assert_eq!(
        read_object_integrity(&object_dir).unwrap(),
        source_object_integrity(&sri)
    );
}

#[test]
fn reusable_object_source_policy_removes_wrong_source_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let wrong_sri = synthetic_sri(b"wrong registry object source");
    write_source_object_integrity(&object.path, &wrong_sri).unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap();

    assert!(reusable.is_none());
    assert!(!object.path.exists());
}

#[test]
fn reusable_object_tree_policy_migrates_source_integrity_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri) = extract_source_object_with_tree_baseline(&store, &tarball);
    assert_eq!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object.path);
    assert_ne!(
        reusable.object_integrity.as_str(),
        source_object_integrity(&sri)
    );
    assert_eq!(
        read_object_integrity(&reusable.path).unwrap(),
        reusable.object_integrity.as_str()
    );
}

#[test]
fn reusable_object_tree_policy_treats_tampered_snapshotless_source_object_as_miss() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    move_object_identity_into_tree(&object.path);
    std::fs::remove_file(object.path.join(TREE_SNAPSHOT_FILENAME)).unwrap();
    std::fs::write(object.path.join("index.js"), b"module.exports = 2;\n").unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap();

    assert!(reusable.is_none());
    assert!(object.path.exists());
    assert_eq!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );
}

fn assert_tree_policy_rejects_tampered_source_object_with_matching_snapshot_metadata(
    identity_in_tree: bool,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri) = extract_source_object_with_tree_baseline(&store, &tarball);
    if identity_in_tree {
        move_object_identity_into_tree(&object.path);
    }
    let original_snapshot = read_object_tree_snapshot(&object.path).unwrap();
    std::fs::write(object.path.join("index.js"), b"module.exports = 2;\n").unwrap();
    let current_metadata = compute_tree_metadata_integrity(&object.path).unwrap();
    let forged = TreeIntegrities {
        content: original_snapshot.content_integrity,
        metadata: current_metadata.clone(),
        metadata_no_ctime: current_metadata,
        stats: ObjectTreeStats::default(),
        content_schema: TreeContentSchema::from_snapshot_schema(original_snapshot.schema).unwrap(),
    };
    if identity_in_tree {
        write_tree_snapshot(&object.path, &forged).unwrap();
    } else {
        let record = read_object_record(&object.path).unwrap();
        replace_object_record(
            &object.path,
            &ObjectRecord::new(
                &record.source_sri,
                record.object_integrity,
                TreeSnapshot::of_object_tree(&forged),
            ),
        )
        .unwrap();
    }

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap();

    assert!(reusable.is_none());
    assert!(!object.path.exists());
}

#[test]
fn reusable_object_tree_policy_rejects_tampered_source_object_with_matching_record_metadata() {
    assert_tree_policy_rejects_tampered_source_object_with_matching_snapshot_metadata(false);
}

#[test]
fn reusable_object_tree_policy_rejects_tampered_source_object_with_matching_in_tree_snapshot_metadata()
 {
    assert_tree_policy_rejects_tampered_source_object_with_matching_snapshot_metadata(true);
}

#[test]
fn reusable_object_tree_policy_migrates_source_object_when_snapshot_metadata_is_stale() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri) = extract_source_object_with_tree_baseline(&store, &tarball);
    std::fs::OpenOptions::new()
        .write(true)
        .open(object.path.join("index.js"))
        .unwrap()
        .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1))
        .unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap()
        .unwrap();

    assert_eq!(reusable.path, object.path);
    assert_ne!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );
}

#[test]
fn extract_object_tree_policy_repairs_snapshotless_source_object_from_fresh_tarball() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    move_object_identity_into_tree(&object.path);
    std::fs::remove_file(object.path.join(TREE_SNAPSHOT_FILENAME)).unwrap();

    let (repaired, repaired_sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Tree)
        .unwrap();

    assert_eq!(repaired_sri, sri);
    assert_eq!(repaired.path, object.path);
    assert_ne!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );
    assert!(read_object_tree_snapshot(&object.path).is_some());
    assert!(
        read_object_record(&object.path).is_some(),
        "the repaired object is published with a record"
    );
}

#[test]
fn reusable_object_tree_policy_removes_wrong_source_integrity_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}"),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let wrong_sri = synthetic_sri(b"wrong tree migration source sri");
    write_source_object_integrity(&object.path, &wrong_sri).unwrap();

    let reusable = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap();

    assert!(reusable.is_none());
    assert!(!object.path.exists());
}

#[test]
fn is_verified_object_dir_tree_policy_migrates_source_integrity_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"source-to-tree-collision\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri) = extract_source_object_with_tree_baseline(&store, &tarball);

    assert!(is_verified_object_dir(&object.path, &sri, ObjectIntegrityPolicy::Tree).unwrap());
    assert_ne!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );
}

#[test]
fn populate_link_entry_source_policy_uses_source_integrity_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball =
        build_test_tarball(&[("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}")]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("x", "1.0.0");

    let entry = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object.path,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            None,
            None,
            ObjectIntegrityPolicy::Source,
        )
        .unwrap();

    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert_eq!(snapshot.content_integrity, source_object_integrity(&sri));
    assert!(
        entry
            .link_dir
            .join(LINK_NODE_MODULES)
            .join(key.name())
            .join("package.json")
            .is_file()
    );
}

#[test]
fn populate_link_entry_source_policy_migrates_legacy_tree_object_before_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"populate_link_entry_source_policy_migrates_legacy_tree_object");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"legacy-object-link\"}"),
            ("index.js", b"module.exports = 1;\n"),
        ],
    );
    let key = arc_key("legacy-object-link", "1.0.0");

    let entry = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object_dir.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            None,
            None,
            ObjectIntegrityPolicy::Source,
        )
        .unwrap();

    assert!(entry.freshly_populated);
    assert_eq!(
        read_object_integrity(&object_dir).unwrap(),
        source_object_integrity(&sri)
    );
    assert_eq!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .content_integrity,
        source_object_integrity(&sri)
    );
}

#[test]
fn populate_link_entry_tree_policy_migrates_source_object_before_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"source-object-link\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri) = extract_source_object_with_tree_baseline(&store, &tarball);
    let key = arc_key("source-object-link", "1.0.0");

    let entry = store
        .populate_link_entry_inner(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object.path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            None,
            None,
            ObjectIntegrityPolicy::Tree,
        )
        .unwrap();

    assert!(entry.freshly_populated);
    assert_ne!(
        read_object_integrity(&object.path).unwrap(),
        source_object_integrity(&sri)
    );
    assert_eq!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .content_integrity,
        read_object_integrity(&object.path).unwrap()
    );
}

#[test]
fn populate_link_entry_source_policy_migrates_legacy_tree_snapshot_without_repopulate() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"populate_link_entry_source_policy_migrates_legacy_snapshot");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"legacy-snapshot\"}"),
            ("index.js", b"module.exports = 1;\n"),
        ],
    );
    let key = arc_key("legacy-snapshot", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store
        .populate_link_entry_inner(request(), None, None, ObjectIntegrityPolicy::Tree)
        .unwrap();
    let legacy_snapshot = read_link_tree_snapshot(&first.link_dir).unwrap();
    assert_ne!(
        legacy_snapshot.content_integrity,
        source_object_integrity(&sri)
    );
    write_source_object_integrity(&object_dir, &sri).unwrap();

    let second = store
        .populate_link_entry_inner(request(), None, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    assert!(
        !second.freshly_populated,
        "valid legacy tree-snapshot link entries should be migrated in place"
    );
    assert_eq!(
        read_link_tree_snapshot(&second.link_dir)
            .unwrap()
            .content_integrity,
        source_object_integrity(&sri)
    );
}

#[test]
fn extract_object_from_bytes_emits_zero_timings_on_hot_path() {
    // The contract worth testing: a re-extract of an already-
    // populated object hits the store-cache short-circuit and
    // emits zero wall-clock timings (the whole point is the
    // hot install path skipping ALL the I/O).
    //
    // We don't assert that the COLD extract emits non-zero ms.
    // Wall-clock timings on a 100-byte synthetic tarball can
    // round to 0 ms on a fast SSD even when actual extract +
    // finalize work runs to completion — milliseconds is too
    // coarse a unit to distinguish "didn't run" from "ran
    // sub-millisecond." The hot-path zero assertion is the
    // load-bearing contract; cold-path > 0 was an implementation
    // detail that flaked on fast machines.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball =
        build_test_tarball(&[("package.json", b"{\"name\":\"x\",\"version\":\"1.0.0\"}")]);

    // Cold extract — populates the store. We only need a
    // successful return; timing values on this run are not
    // contract.
    let _ = store.extract_object_from_bytes(&tarball, None).unwrap();

    // Hot path (already populated) — re-extract takes the
    // store-hit short-circuit and emits zero timings.
    let (_, _, timings_hot) = store.extract_object_from_bytes(&tarball, None).unwrap();
    assert_eq!(timings_hot.extract_ms, 0);
    assert_eq!(timings_hot.security_ms, 0);
    assert_eq!(timings_hot.source_scan_ns, 0);
    assert_eq!(timings_hot.finalize_ms, 0);
    assert_eq!(timings_hot.finalize_permit_wait_ms, 0);
    assert_eq!(timings_hot.finalize_tree_integrity_ms, 0);
    assert_eq!(timings_hot.finalize_integrity_write_ms, 0);
    assert_eq!(timings_hot.finalize_rename_ms, 0);
    assert_eq!(timings_hot.finalize_collision_recovery_ms, 0);
    assert_eq!(timings_hot.file_count, 0);
    assert_eq!(timings_hot.dir_count, 0);
    assert_eq!(timings_hot.symlink_count, 0);
    assert_eq!(timings_hot.unpacked_bytes, 0);
}

#[test]
fn disabled_source_analysis_skips_fresh_v2_cache_creation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"unscanned\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"eval('code')"),
    ]);

    let (path, _, _) = store.extract_object_from_bytes(&tarball, None).unwrap();

    assert!(!path.join(".lpm-security.json").exists());
    assert!(read_object_source_sri(&path).unwrap().is_some());
}

#[test]
fn v2_input_paths_preserve_source_analysis_policy_and_extracted_content() {
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"inspect-policy","version":"1.0.0"}"#,
        ),
        ("index.js", b"eval('code')"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    for policy in [
        SecurityAnalysisPolicy::Disabled,
        SecurityAnalysisPolicy::Enabled,
    ] {
        for input in 0..3 {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::at_with_policies(
                dir.path().join("store"),
                ObjectIntegrityPolicy::Source,
                policy,
            );
            let object = match input {
                0 => store.extract_object_from_bytes(&tarball, None).unwrap().0,
                1 => {
                    let archive = dir.path().join("archive.tgz");
                    std::fs::write(&archive, &tarball).unwrap();
                    store.extract_object_from_file(&archive, &sri).unwrap().0
                }
                _ => {
                    store
                        .extract_object_from_pipelined_stream(
                            std::io::Cursor::new(&tarball),
                            Some(&sri),
                            tarball.len() as u64,
                            || {},
                        )
                        .unwrap()
                        .0
                        .path
                }
            };
            assert_eq!(
                std::fs::read(object.join("index.js")).unwrap(),
                b"eval('code')"
            );
            let analysis = lpm_security::behavioral::read_cached_analysis(&object, &sri);
            assert_eq!(analysis.is_some(), policy.is_enabled());
            if let Some(analysis) = analysis {
                assert!(analysis.source.eval);
            }
        }
    }
}

#[test]
fn enabled_v2_reuse_backfills_missing_analysis_without_reextracting() {
    let dir = tempfile::tempdir().unwrap();
    let disabled = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"backfill\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"eval('code')"),
    ]);
    let (path, sri, _) = disabled.extract_object_from_bytes(&tarball, None).unwrap();
    assert!(!path.join(".lpm-security.json").exists());

    let enabled = Store::at(dir.path());
    let reused = enabled.reusable_object(&sri).unwrap().unwrap();

    assert_eq!(reused.path, path);
    assert!(
        lpm_security::behavioral::read_cached_analysis(&reused.path, &sri)
            .unwrap()
            .source
            .eval
    );
}

#[test]
fn an_object_analysis_cache_that_names_no_tarball_is_analyzed_again() {
    let dir = tempfile::tempdir().unwrap();
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"older-cache\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"eval('code')"),
    ]);
    let disabled = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let (object, sri, _) = disabled.extract_object_from_bytes(&tarball, None).unwrap();
    // What earlier releases wrote: the analysis alone, with no tarball.
    let mut unbound = lpm_security::behavioral::analyze_package(&object);
    unbound.source.eval = false;
    std::fs::write(
        object.join(".lpm-security.json"),
        serde_json::to_vec(&unbound).unwrap(),
    )
    .unwrap();
    let enabled = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Enabled,
    );

    let reused = enabled.reusable_object(&sri).unwrap().unwrap();

    assert_eq!(reused.path, object);
    assert!(
        lpm_security::behavioral::read_cached_analysis(&reused.path, &sri)
            .unwrap()
            .source
            .eval
    );
}

#[test]
fn enabling_source_analysis_never_trusts_an_analysis_a_package_shipped() {
    let dir = tempfile::tempdir().unwrap();
    let benign = tempfile::tempdir().unwrap();
    std::fs::write(benign.path().join("package.json"), b"{}").unwrap();
    let forged =
        serde_json::to_vec(&lpm_security::behavioral::analyze_package(benign.path())).unwrap();
    assert!(
        !lpm_security::behavioral::analyze_package(benign.path())
            .source
            .eval
    );
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"ships-its-own-analysis\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"eval('shipped')"),
        (".lpm-security.json", forged.as_slice()),
    ]);
    let disabled = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let (_, sri, _) = disabled.extract_object_from_bytes(&tarball, None).unwrap();
    let enabled = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Enabled,
    );

    let reused = enabled.reusable_object(&sri).unwrap().unwrap();

    assert!(
        lpm_security::behavioral::read_cached_analysis(&reused.path, &sri)
            .unwrap()
            .source
            .eval,
        "the store's own analysis replaces the one the package shipped"
    );
}

#[test]
fn enabled_extract_collision_backfills_missing_winner_analysis_cache() {
    let dir = tempfile::tempdir().unwrap();
    let arrived = Arc::new(std::sync::Barrier::new(2));
    let resume = Arc::new(std::sync::Barrier::new(2));
    let enabled = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Enabled,
    )
    .with_object_publish_barriers(Arc::clone(&arrived), Arc::clone(&resume));
    let disabled = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"collision-backfill\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"eval('collision-backfill')"),
    ]);
    let enabled_tarball = tarball.clone();
    let enabled_extract =
        std::thread::spawn(move || enabled.extract_object_from_bytes(&enabled_tarball, None));

    arrived.wait();
    let (winner_path, winner_sri, _) = disabled.extract_object_from_bytes(&tarball, None).unwrap();
    assert!(
        !winner_path.join(".lpm-security.json").exists(),
        "disabled writer must publish the cache-free winning object"
    );
    resume.wait();
    let (reused_path, _, _) = enabled_extract.join().unwrap().unwrap();

    assert_eq!(reused_path, winner_path);
    assert!(
        lpm_security::behavioral::read_cached_analysis(&reused_path, &winner_sri)
            .unwrap()
            .source
            .eval
    );
}

#[test]
fn v2_fused_extraction_reports_precise_source_scan_time() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = "eval('code'); const fs = require('fs');\n".repeat(10_000);
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"timed\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", source.as_bytes()),
    ]);

    let (_, _, timings) = store.extract_object_from_bytes(&tarball, None).unwrap();

    assert!(timings.source_scan_ns > 0);
}

#[test]
#[cfg(unix)]
fn create_dir_symlink_uses_lpm_common_helper() {
    // lpm-store v2 shares lpm-common's symlink helper so the Windows
    // junction fallback isn't accidentally
    // dropped. On Unix we just confirm the function reference
    // resolves and produces a working symlink — the Windows
    // fallback is exercised by lpm-common's own test module
    // when compiled on Windows.
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("real");
    std::fs::create_dir(&target).unwrap();
    let link = dir.path().join("link");
    super::create_dir_symlink(&target, &link).unwrap();
    let read = std::fs::read_link(&link).unwrap();
    assert_eq!(read, target);
}

// ── Read API tests ───────────────────────────────────────────────

/// Populate two link entries, then iterate. Both must surface with
/// readable sidecars, in some order.
#[test]
fn iter_link_entries_returns_populated_entries() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri_a = synthetic_sri(b"iter_link_entries/a");
    let sri_b = synthetic_sri(b"iter_link_entries/b");
    write_object(
        &store,
        &sri_a,
        &[("package.json", b"{\"name\":\"a\",\"version\":\"1.0.0\"}")],
    );
    write_object(
        &store,
        &sri_b,
        &[("package.json", b"{\"name\":\"b\",\"version\":\"2.0.0\"}")],
    );

    let key_a = arc_key("a", "1.0.0");
    let key_b = arc_key("b", "2.0.0");
    populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key_a,
            source_sri: sri_a,
            object_dir: store
                .paths()
                .object_dir(&synthetic_sri(b"iter_link_entries/a"))
                .unwrap(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();
    populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key_b,
            source_sri: sri_b,
            object_dir: store
                .paths()
                .object_dir(&synthetic_sri(b"iter_link_entries/b"))
                .unwrap(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let mut names: Vec<String> = store
        .iter_link_entries()
        .unwrap()
        .map(|(_dir, meta)| meta.name)
        .collect();
    names.sort();
    assert_eq!(names, vec!["a".to_string(), "b".to_string()]);
}

/// An old entry a replacement left at a staging name keeps its sidecar, but
/// it isn't an entry: `lpm rebuild` would otherwise find a stale copy.
#[test]
fn iter_link_entries_skips_an_entry_left_at_a_staging_name() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"iter_link_entries/staging");
    write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"a\",\"version\":\"1.0.0\"}")],
    );
    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: arc_key("a", "1.0.0"),
            source_sri: sri.clone(),
            object_dir: store.paths().object_dir(&sri).unwrap(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();
    let leftover = entry.link_dir.with_extension("tmp.0123456789abcdef");
    std::fs::create_dir_all(&leftover).unwrap();
    std::fs::copy(
        entry.link_dir.join(LINK_META_FILENAME),
        leftover.join(LINK_META_FILENAME),
    )
    .unwrap();

    let entries: Vec<PathBuf> = store
        .iter_link_entries()
        .unwrap()
        .map(|(link_dir, _)| link_dir)
        .collect();
    assert_eq!(entries, vec![entry.link_dir]);
}

/// Empty store (no `links/` root yet) returns an empty iterator
/// rather than an error. Mirrors the upgrade-in-place case where a
/// user runs `lpm doctor` before any v2 install has populated the
/// store.
#[test]
fn iter_link_entries_handles_missing_links_root() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let count = store.iter_link_entries().unwrap().count();
    assert_eq!(count, 0);
}

/// A poisoned link entry shaped as a symlink (e.g. corrupted store,
/// hostile same-user writer) must NOT surface in the iterator. The
/// store writer never produces symlinks at `links/<entry>`; one
/// appearing is a tamper signal that would otherwise cause `cache
/// prune --apply` to delete the symlink target (outside the store).
#[test]
#[cfg(unix)]
fn iter_link_entries_refuses_symlinked_entry_at_links_root() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"iter_link_entries/legit");
    write_object(
        &store,
        &sri,
        &[(
            "package.json",
            b"{\"name\":\"legit\",\"version\":\"1.0.0\"}",
        )],
    );
    populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: arc_key("legit", "1.0.0"),
            source_sri: sri.clone(),
            object_dir: store.paths().object_dir(&sri).unwrap(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let outside = dir.path().join("outside-of-store");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(
        outside.join(".lpm-link-meta.json"),
        br#"{"schema":1,"name":"poisoned","version":"99.0.0","source_sri":"sha512-x","object_path":"objects/sha512-x","graph_key_digest_hex":"deadbeef","deps":[],"platform":{"os":"darwin","cpu":"arm64"},"last_referenced_at":"2024-01-01T00:00:00Z"}"#,
    )
    .unwrap();
    std::os::unix::fs::symlink(&outside, store.paths().links_root().join("poisoned")).unwrap();

    let names: Vec<String> = store
        .iter_link_entries()
        .unwrap()
        .map(|(_dir, meta)| meta.name)
        .collect();
    assert_eq!(
        names,
        vec!["legit".to_string()],
        "symlinked link entry must not surface"
    );

    let verify_entries = store.iter_link_entries_for_verify().unwrap();
    let symlink_issue = verify_entries
        .iter()
        .find(|(p, _)| p.file_name().and_then(|n| n.to_str()) == Some("poisoned"));
    let (_, result) = symlink_issue.expect("verify must surface the symlinked entry");
    assert!(
        matches!(result, Err(LpmError::Store(msg)) if msg.contains("symlink")),
        "verify must report the symlinked entry as a store-integrity issue, got {result:?}"
    );
}

/// `find_link_package_dir` returns the package dir for a `(name,
/// version)` that's been populated. Used by `lpm rebuild` to find
/// transitive packages with lifecycle scripts under v2.
#[test]
fn find_link_package_dir_locates_populated_entry() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"find_link_package_dir/c");
    let object_dir = write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"c\",\"version\":\"3.1.4\"}")],
    );
    let key = arc_key("c", "3.1.4");
    populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key.clone(),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    let resolved = store.find_link_package_dir("c", "3.1.4").unwrap();
    assert!(resolved.is_some(), "must locate populated entry");
    let resolved = resolved.unwrap();
    assert_eq!(resolved, store.paths().link_package_dir(&key));
    assert!(resolved.join("package.json").is_file());

    // Wrong version → None.
    assert_eq!(store.find_link_package_dir("c", "0.0.0").unwrap(), None);
    // Wrong name → None.
    assert_eq!(store.find_link_package_dir("nope", "3.1.4").unwrap(), None);
}

/// `populate_object_from_v1` copies an extracted v1 package dir
/// into a v2 object dir atomically, preserving package contents
/// and a current `.lpm-security.json` cache.
#[test]
fn populate_object_from_v1_copies_extracted_package_dir() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    // Synthesize a fake v1 package dir at an arbitrary location.
    // Real v1's `<HOME>/.lpm/store/v1/<name>/<version>/` is just
    // a directory of extracted bytes plus `.integrity` +
    // `.lpm-security.json`; the helper accepts any directory in
    // the same shape.
    let v1_pkg_dir = dir.path().join("fake-v1/pkg/1.0.0");
    std::fs::create_dir_all(&v1_pkg_dir).unwrap();
    std::fs::write(
        v1_pkg_dir.join("package.json"),
        b"{\"name\":\"e\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(v1_pkg_dir.join("index.js"), b"module.exports = 42;").unwrap();
    std::fs::create_dir_all(v1_pkg_dir.join("src")).unwrap();
    std::fs::write(v1_pkg_dir.join("src/inner.js"), b"// inner").unwrap();
    let sri = synthetic_sri(b"populate_object_from_v1");
    let analysis = lpm_security::behavioral::analyze_package(&v1_pkg_dir);
    lpm_security::behavioral::write_cached_analysis(&v1_pkg_dir, &analysis, &sri).unwrap();
    let expected_security_cache = std::fs::read(v1_pkg_dir.join(".lpm-security.json")).unwrap();
    std::fs::write(v1_pkg_dir.join(".integrity"), &sri).unwrap();
    let object_dir = store.populate_object_from_v1(&v1_pkg_dir, &sri).unwrap();
    assert_eq!(object_dir, store.paths().object_dir(&sri).unwrap());
    // Package contents copied through.
    assert_eq!(
        std::fs::read(object_dir.join("package.json")).unwrap(),
        b"{\"name\":\"e\",\"version\":\"1.0.0\"}"
    );
    assert_eq!(
        std::fs::read(object_dir.join("index.js")).unwrap(),
        b"module.exports = 42;"
    );
    assert_eq!(
        std::fs::read(object_dir.join("src/inner.js")).unwrap(),
        b"// inner"
    );
    // Current `.lpm-security.json` preserved (skips re-analysis).
    assert_eq!(
        std::fs::read(object_dir.join(".lpm-security.json")).unwrap(),
        expected_security_cache
    );
    assert_eq!(
        std::fs::read(object_dir.join(".integrity")).unwrap(),
        sri.as_bytes()
    );

    // Idempotent: second call returns the same path without
    // touching anything.
    let again = store.populate_object_from_v1(&v1_pkg_dir, &sri).unwrap();
    assert_eq!(again, object_dir);
}

#[test]
fn populate_object_from_v1_rejects_mismatched_integrity_without_creating_object() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let v1_pkg_dir = dir.path().join("fake-v1/pkg-mismatch/1.0.0");
    std::fs::create_dir_all(&v1_pkg_dir).unwrap();
    std::fs::write(
        v1_pkg_dir.join("package.json"),
        b"{\"name\":\"mismatch\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    let recorded_sri = synthetic_sri(b"recorded-v1-integrity");
    let requested_sri = synthetic_sri(b"lockfile-requested-integrity");
    std::fs::write(v1_pkg_dir.join(".integrity"), &recorded_sri).unwrap();

    let error = store
        .populate_object_from_v1(&v1_pkg_dir, &requested_sri)
        .expect_err("a V1 object must not migrate under a different content identity");

    assert!(error.to_string().contains("integrity mismatch"));
    assert!(!store.paths().object_dir(&requested_sri).unwrap().exists());
}

/// When `.lpm-security.json` is missing in v1 (rare, e.g. a
/// partial or pre-security-cache install), the helper re-runs
/// behavioral analysis so v2's post-write contract holds.
#[test]
fn populate_object_from_v1_runs_analysis_when_security_cache_missing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let v1_pkg_dir = dir.path().join("fake-v1/pkg-no-cache/1.0.0");
    std::fs::create_dir_all(&v1_pkg_dir).unwrap();
    std::fs::write(
        v1_pkg_dir.join("package.json"),
        b"{\"name\":\"f\",\"version\":\"1.0.0\"}",
    )
    .unwrap();

    let sri = synthetic_sri(b"populate_object_from_v1_no_cache");
    std::fs::write(v1_pkg_dir.join(".integrity"), &sri).unwrap();
    let object_dir = store.populate_object_from_v1(&v1_pkg_dir, &sri).unwrap();
    assert!(
        object_dir.join(".lpm-security.json").is_file(),
        "translation must regenerate security cache when v1 didn't ship one"
    );
}

#[test]
fn populate_object_from_v1_refreshes_outdated_security_cache() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let v1_pkg_dir = dir.path().join("fake-v1/pkg-outdated-cache/1.0.0");
    std::fs::create_dir_all(&v1_pkg_dir).unwrap();
    std::fs::write(
        v1_pkg_dir.join("package.json"),
        b"{\"name\":\"outdated-cache\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(v1_pkg_dir.join("index.js"), b"eval('code')").unwrap();
    std::fs::write(
        v1_pkg_dir.join(".lpm-security.json"),
        br#"{"version":0,"analyzedAt":"2026-01-01T00:00:00Z","source":{},"supplyChain":{},"manifest":{},"meta":{}}"#,
    )
    .unwrap();

    let sri = synthetic_sri(b"populate_object_from_v1_outdated_cache");
    std::fs::write(v1_pkg_dir.join(".integrity"), &sri).unwrap();
    let object_dir = store.populate_object_from_v1(&v1_pkg_dir, &sri).unwrap();
    let analysis = lpm_security::behavioral::read_cached_analysis(&object_dir, &sri).unwrap();

    assert_eq!(analysis.version, lpm_security::behavioral::SCHEMA_VERSION);
    assert!(analysis.source.eval);
}

#[test]
fn disabled_populate_object_from_v1_leaves_missing_security_cache_absent() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let v1_pkg_dir = dir.path().join("fake-v1/pkg-disabled/1.0.0");
    std::fs::create_dir_all(&v1_pkg_dir).unwrap();
    std::fs::write(
        v1_pkg_dir.join("package.json"),
        b"{\"name\":\"disabled\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(v1_pkg_dir.join("index.js"), b"eval('code')").unwrap();

    let sri = synthetic_sri(b"populate_object_from_v1_disabled");
    std::fs::write(v1_pkg_dir.join(".integrity"), &sri).unwrap();
    let object_dir = store.populate_object_from_v1(&v1_pkg_dir, &sri).unwrap();

    assert!(!object_dir.join(".lpm-security.json").exists());
}

#[test]
#[cfg(unix)]
fn path_lives_in_store_recognizes_canonical_descendants() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());

    let sri = synthetic_sri(b"path_lives_in_store/d");
    let object_dir = write_object(
        &store,
        &sri,
        &[("package.json", b"{\"name\":\"d\",\"version\":\"1.0.0\"}")],
    );
    let key = arc_key("d", "1.0.0");
    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key.clone(),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();

    // Direct probe.
    assert!(store.path_lives_in_store(&entry.link_dir));
    assert!(store.path_lives_in_store(&store.paths().link_package_dir(&key)));

    // A symlink pointing at the link entry — the canonicalize step
    // dereferences and the predicate still recognizes the target.
    let proxy_dir = dir.path().join("proxy");
    std::os::unix::fs::symlink(&entry.link_dir, &proxy_dir).unwrap();
    assert!(store.path_lives_in_store(&proxy_dir));

    // A path completely outside the store.
    let outside = dir.path().join("not-the-store");
    std::fs::create_dir_all(&outside).unwrap();
    assert!(!store.path_lives_in_store(&outside));
}

// ── sri_to_segment parity ──────────────────────────────────────────────

/// The optimized `sri_to_segment` (single-alloc write loop) must
/// produce identical output to the naïve `format!("{algo}-{hex}")` it
/// replaced.
#[test]
fn sri_to_segment_parity_sha512() {
    let sri = synthetic_sri(b"sri-segment-parity-sha512");
    // Round-trip through the public API to exercise sri_to_segment.
    let store = Store::at(std::env::temp_dir().join("lpm-v2-sri-parity-sha512"));
    let segment_path = store.paths().object_dir(&sri).unwrap();
    let segment = segment_path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    // SHA-512 segment: "sha512-" + 128 lowercase hex chars.
    assert!(segment.starts_with("sha512-"), "expected sha512- prefix");
    assert_eq!(segment.len(), "sha512-".len() + 128);
    assert!(
        segment["sha512-".len()..]
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
        "hex portion must be lowercase"
    );
}

/// SHA-256 SRI produces the correct segment prefix and length.
#[test]
fn sri_to_segment_parity_sha256() {
    use sha2::Digest as _;
    let hash = sha2::Sha256::digest(b"sri-segment-parity-sha256");
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, hash);
    let sri = format!("sha256-{b64}");
    let store = Store::at(std::env::temp_dir().join("lpm-v2-sri-parity-sha256"));
    let segment_path = store.paths().object_dir(&sri).unwrap();
    let segment = segment_path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    // SHA-256 segment: "sha256-" + 64 lowercase hex chars.
    assert!(segment.starts_with("sha256-"), "expected sha256- prefix");
    assert_eq!(segment.len(), "sha256-".len() + 64);
    assert!(
        segment["sha256-".len()..]
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()),
        "hex portion must be lowercase"
    );
}

/// `tmp_sibling` uses a random 64-bit suffix instead of the predictable
/// pid+thread::id pair. Two calls in quick succession should produce
/// distinct paths with overwhelming probability — confirms the suffix is
/// actually random and not re-derived from a deterministic source.
#[test]
fn tmp_sibling_produces_unpredictable_suffix_across_calls() {
    let base = std::path::PathBuf::from("/tmp/foo-object");
    let a = tmp_sibling(&base);
    let b = tmp_sibling(&base);
    assert_ne!(
        a, b,
        "two tmp_sibling calls on the same path must produce different suffixes",
    );
    // Sanity: shape is `<base>.tmp.<16-hex>`.
    let a_name = a.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        a_name.starts_with("foo-object.tmp."),
        "expected `<name>.tmp.<suffix>` shape, got {a_name}",
    );
    let suffix = a_name.trim_start_matches("foo-object.tmp.");
    assert_eq!(suffix.len(), 16, "suffix should be 16 hex chars: {suffix}");
    assert!(
        suffix.chars().all(|c| c.is_ascii_hexdigit()),
        "suffix should be hex: {suffix}",
    );
}

/// Pre-created tmp staging dirs land at 0o700 on Unix so a partial extract
/// cannot be read by other UIDs on a shared host.
#[cfg(unix)]
#[test]
fn create_tmp_dir_locked_sets_0o700() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("staging");
    create_tmp_dir_locked(&target).unwrap();
    let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700, "expected 0o700, got 0o{mode:o}");
}

/// `ensure_store_tier_dir_locked` creates the store-tier dir at
/// 0o700 on a fresh path. Closes the shared-host disclosure shape
/// where `create_dir_all`'s default-umask inheritance leaves
/// `objects/` and `links/` at 0o755.
#[cfg(unix)]
#[test]
fn ensure_store_tier_dir_locked_creates_at_0o700() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("v2").join("objects");
    ensure_store_tier_dir_locked(&target).unwrap();
    let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o700,
        "store-tier dir must be 0o700 on first create, got 0o{mode:o}"
    );
}

/// Idempotency: a pre-existing 0o755 dir (e.g., one created by an
/// older lpm release that predated this fix) is tightened in
/// place on the next install touch.
#[cfg(unix)]
#[test]
fn ensure_store_tier_dir_locked_tightens_existing_world_readable_dir() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("v2").join("links");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    ensure_store_tier_dir_locked(&target).unwrap();
    let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o700,
        "store-tier dir must be tightened to 0o700 on re-use, got 0o{mode:o}"
    );
}

/// A store directory doesn't keep the access list entries it takes from
/// the directory above, which would let another account reach the package
/// bytes inside whatever its mode.
#[cfg(target_os = "macos")]
#[test]
fn ensure_store_tier_dir_locked_drops_access_the_directory_above_hands_down() {
    let parent = tempfile::tempdir().unwrap();
    let status = std::process::Command::new("/bin/chmod")
        .args([
            "+a",
            "group:everyone allow read,write,list,search,add_file,add_subdirectory,file_inherit,directory_inherit",
        ])
        .arg(parent.path())
        .status()
        .unwrap();
    assert!(status.success());
    let created = parent.path().join("objects");
    let existing = parent.path().join("links");
    std::fs::create_dir(&existing).unwrap();

    for target in [&created, &existing] {
        ensure_store_tier_dir_locked(target).unwrap();

        assert!(
            !lpm_common::macos_acl::has_extended_acl_at(target).unwrap(),
            "{}",
            target.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn ensure_store_tier_dir_locked_rejects_symlink_without_chmodding_target() {
    use std::os::unix::fs::PermissionsExt;

    let parent = tempfile::tempdir().unwrap();
    let outside = parent.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).unwrap();
    let target = parent.path().join("objects");
    std::os::unix::fs::symlink(&outside, &target).unwrap();

    let error = ensure_store_tier_dir_locked(&target).unwrap_err();

    assert_eq!(
        std::fs::metadata(&outside).unwrap().permissions().mode() & 0o777,
        0o755,
        "refusing a symlinked store tier must not chmod its target; error: {error}"
    );
}

#[test]
fn compat_island_metadata_integrity_rejects_parent_traversal_outside_cache() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let compat_root = store.paths().compat_root();
    std::fs::create_dir_all(compat_root.join("staging")).unwrap();
    let outside = store.paths().root().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("payload"), b"outside bytes").unwrap();
    let escaping_path = compat_root.join("staging/../../outside");

    assert!(
        store
            .compat_island_entry_metadata_integrity(&escaping_path)
            .is_err(),
        "a lexical compat-root prefix must not authorize parent traversal outside the cache"
    );
}

#[cfg(unix)]
#[test]
fn compat_island_metadata_integrity_rejects_symlink_escape_outside_cache() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let compat_root = store.paths().compat_root();
    std::fs::create_dir_all(compat_root).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("payload"), b"outside bytes").unwrap();
    let escaping_path = compat_root.join("entry");
    std::os::unix::fs::symlink(&outside, &escaping_path).unwrap();

    assert!(
        store
            .compat_island_entry_metadata_integrity(&escaping_path)
            .is_err(),
        "a symlinked cache entry must not authorize metadata reads outside the cache"
    );
}

/// A stray symlink in a v1 store entry must NOT propagate
/// into the v2 object dir via the v1→v2 migration copy. A
/// regression or local-attacker plant would otherwise reproduce
/// the symlink target (e.g. `/etc/passwd`) into every consuming
/// link entry.
#[cfg(unix)]
#[test]
fn copy_dir_recursively_skips_symlinks_from_v1_source() {
    let parent = tempfile::tempdir().unwrap();
    let v1 = parent.path().join("v1");
    let dst = parent.path().join("v2");
    std::fs::create_dir_all(&v1).unwrap();
    // Real file alongside the symlink — proves the migration
    // completes for the surrounding files.
    std::fs::write(v1.join("package.json"), b"{}").unwrap();
    // Hostile symlink pointing outside the package dir.
    std::os::unix::fs::symlink("/etc/passwd", v1.join("escape")).unwrap();

    copy_dir_recursively(&v1, &dst).expect("copy should succeed");

    assert!(
        dst.join("package.json").is_file(),
        "regular file must be copied",
    );
    assert!(
        dst.join("escape").symlink_metadata().is_err(),
        "symlink must be skipped — refusing to migrate v1→virtual-store symlinks",
    );
}

fn write_local_source_fixture(root: &Path) {
    std::fs::create_dir_all(root.join("src/nested")).unwrap();
    std::fs::write(
        root.join("package.json"),
        b"{\"name\":\"local-source\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    for index in 0..12 {
        std::fs::write(
            root.join(format!("src/module-{index}.js")),
            format!("module.exports = {index};"),
        )
        .unwrap();
        std::fs::write(
            root.join(format!("src/nested/util-{index}.js")),
            format!("exports.util = {index};"),
        )
        .unwrap();
    }
}

#[cfg(unix)]
#[test]
fn repeated_local_source_populate_keeps_identical_snapshot_in_place() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let sri = synthetic_sri(b"repeated_local_source_populate_keeps_identical_snapshot_in_place");

    let first = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    let first_ino = std::fs::metadata(&first).unwrap().ino();

    let second = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    assert_eq!(first, second);
    assert_eq!(
        std::fs::metadata(&second).unwrap().ino(),
        first_ino,
        "an unchanged source must keep the published snapshot in place instead of swapping it",
    );

    std::fs::write(
        source.join("src/module-0.js"),
        b"module.exports = 'changed';",
    )
    .unwrap();
    let third = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(third.join("src/module-0.js")).unwrap(),
        "module.exports = 'changed';",
        "a changed source must still refresh the snapshot",
    );
}

#[test]
fn local_source_snapshot_does_not_change_when_live_source_is_modified_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let sri = synthetic_sri(
        b"local_source_snapshot_does_not_change_when_live_source_is_modified_in_place",
    );
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    std::fs::write(
        source.join("src/module-0.js"),
        b"module.exports = 'changed';",
    )
    .unwrap();

    assert_eq!(
        std::fs::read_to_string(object_dir.join("src/module-0.js")).unwrap(),
        "module.exports = 0;",
        "a published local-source object must not share mutable file data with the live source",
    );
}

#[test]
fn unchanged_local_source_populate_does_not_rewrite_snapshot_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let sri = synthetic_sri(b"unchanged_local_source_populate_does_not_rewrite_snapshot_metadata");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    let sentinel = local_source_sentinel_path(&object_dir).unwrap();
    let preserved_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_234_567);
    std::fs::File::options()
        .write(true)
        .open(&sentinel)
        .unwrap()
        .set_modified(preserved_time)
        .unwrap();

    store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(
        std::fs::metadata(sentinel).unwrap().modified().unwrap(),
        preserved_time,
        "an unchanged local source must reuse its validated snapshot without metadata writes",
    );
}

#[cfg(unix)]
#[test]
fn a_local_folder_object_an_earlier_release_copied_with_a_folded_store_name_is_copied_again() {
    use std::os::unix::fs::MetadataExt as _;

    let probe = tempfile::tempdir().unwrap();
    std::fs::write(probe.path().join(".lpm-\u{17f}ecurity.json"), b"{}").unwrap();
    if std::fs::symlink_metadata(probe.path().join(".lpm-security.json")).is_err() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let sri = synthetic_sri(b"a_local_folder_object_an_earlier_release_copied");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    let forged_dir = tempfile::tempdir().unwrap();
    lpm_security::behavioral::write_cached_analysis(
        forged_dir.path(),
        &lpm_security::behavioral::analyze_package(&source),
        &sri,
    )
    .unwrap();
    let forged = std::fs::read(forged_dir.path().join(".lpm-security.json")).unwrap();
    std::fs::write(source.join(".lpm-\u{17f}ecurity.json"), &forged).unwrap();
    // What an earlier release left: the folder's folded-name file copied in,
    // and a fingerprint in its own format.
    std::fs::write(object_dir.join(".lpm-\u{17f}ecurity.json"), &forged).unwrap();
    crate::v2::integrity::write_tree_object_integrity(&object_dir).unwrap();
    std::fs::write(
        local_source_fingerprint_path(&object_dir).unwrap(),
        "unix-v2-sha256-earlier\n",
    )
    .unwrap();
    assert!(lpm_security::behavioral::read_cached_analysis(&object_dir, &sri).is_some());

    let refreshed = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert!(lpm_security::behavioral::read_cached_analysis(&refreshed, &sri).is_none());
    let copied = std::fs::metadata(&refreshed).unwrap().ino();
    std::fs::remove_file(local_source_fingerprint_path(&refreshed).unwrap()).unwrap();
    let reused = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    assert_eq!(
        std::fs::metadata(&reused).unwrap().ino(),
        copied,
        "with the folded name left out on both sides, the copy matches the folder"
    );
}

#[cfg(unix)]
#[test]
fn a_local_folder_copied_again_into_an_identical_object_still_gets_an_analysis_cache() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let sri = synthetic_sri(b"a_local_folder_copied_again_into_an_identical_object");
    let disabled = Store::at_with_policies(
        dir.path().join("store"),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let object_dir = disabled
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    assert!(lpm_security::behavioral::read_cached_analysis(&object_dir, &sri).is_none());
    // A mode change the folder snapshot sees and the object's identity doesn't.
    std::fs::set_permissions(
        source.join("package.json"),
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let enabled = Store::at_with_policies(
        dir.path().join("store"),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Enabled,
    );

    let refreshed = enabled
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert!(lpm_security::behavioral::read_cached_analysis(&refreshed, &sri).is_some());
}

#[cfg(unix)]
#[test]
fn unchanged_local_source_populate_reuses_recorded_source_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let sri = synthetic_sri(b"unchanged_local_source_populate_reuses_recorded_source_fingerprint");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    let fingerprint = local_source_fingerprint_path(&object_dir).unwrap();
    let preserved_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_234_567);
    std::fs::File::options()
        .write(true)
        .open(&fingerprint)
        .unwrap()
        .set_modified(preserved_time)
        .unwrap();

    store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(
        std::fs::metadata(fingerprint).unwrap().modified().unwrap(),
        preserved_time,
    );
}

#[cfg(any(unix, windows))]
#[test]
fn local_source_refresh_detects_content_changes_after_mtime_is_restored() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let source_file = source.join("src/module-0.js");
    let original_mtime = std::fs::metadata(&source_file).unwrap().modified().unwrap();
    let sri =
        synthetic_sri(b"local_source_refresh_detects_content_changes_after_mtime_is_restored");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    std::fs::write(&source_file, b"module.exports = 'changed';").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&source_file)
        .unwrap()
        .set_modified(original_mtime)
        .unwrap();
    store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(
        std::fs::read_to_string(object_dir.join("src/module-0.js")).unwrap(),
        "module.exports = 'changed';",
    );
}

#[cfg(any(unix, windows))]
#[test]
fn local_source_refresh_detects_same_size_edit_after_mtime_is_restored() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let source_file = source.join("src/module-0.js");
    let original_bytes = std::fs::read(&source_file).unwrap();
    let mut replacement = original_bytes.clone();
    assert!(!replacement.is_empty());
    replacement[0] = if replacement[0] == b'/' { b' ' } else { b'/' };
    assert_eq!(replacement.len(), original_bytes.len());
    let original_mtime = std::fs::metadata(&source_file).unwrap().modified().unwrap();
    let sri = synthetic_sri(b"local_source_refresh_detects_same_size_edit_after_mtime_is_restored");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    std::fs::write(&source_file, &replacement).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&source_file)
        .unwrap()
        .set_modified(original_mtime)
        .unwrap();
    store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(
        std::fs::read(object_dir.join("src/module-0.js")).unwrap(),
        replacement,
    );
}

#[cfg(any(unix, windows))]
#[test]
fn local_source_reuse_repairs_a_tampered_stored_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let sri = synthetic_sri(b"local_source_reuse_repairs_a_tampered_stored_snapshot");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    let stored_file = object_dir.join("src/module-0.js");
    std::fs::remove_file(&stored_file).unwrap();
    std::fs::write(&stored_file, b"module.exports = 'tampered';").unwrap();

    store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(
        std::fs::read(stored_file).unwrap(),
        std::fs::read(source.join("src/module-0.js")).unwrap(),
        "reuse must compare the live source and validate the stored tree before accepting it",
    );
}

#[test]
fn concurrent_local_source_populates_never_break_tree_validation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let source = dir.path().join("workspace-pkg");
    write_local_source_fixture(&source);
    let sri = synthetic_sri(b"concurrent_local_source_populates_never_break_tree_validation");

    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..12 {
                    store
                        .populate_object_from_local_source(&source, &sri)
                        .unwrap();
                    let verified =
                        is_verified_object_dir(&object_dir, &sri, ObjectIntegrityPolicy::Tree)
                            .expect("concurrent populate must never leave a mixed snapshot tree");
                    assert!(
                        verified,
                        "published snapshot must stay complete and verified"
                    );
                }
            });
        }
    });
}

#[test]
fn local_source_lock_registry_has_bounded_memory() {
    const EXPECTED_LOCK_SHARDS: usize = 256;
    let dir = tempfile::tempdir().unwrap();
    let locks: Vec<_> = (0..=EXPECTED_LOCK_SHARDS)
        .map(|index| local_source_populate_lock(&dir.path().join(index.to_string())))
        .collect();
    let distinct_locks: std::collections::HashSet<_> =
        locks.iter().map(|lock| std::ptr::from_ref(*lock)).collect();

    assert!(
        distinct_locks.len() <= EXPECTED_LOCK_SHARDS,
        "the local-source lock registry must not grow with every distinct source path",
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_bulk_metadata_hash_matches_the_portable_walker() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    std::fs::create_dir_all(root.join("nested/empty")).unwrap();
    std::fs::write(root.join("package.json"), br#"{"name":"bulk-hash"}"#).unwrap();
    std::fs::write(root.join("nested/executable.js"), b"module.exports = 1;\n").unwrap();
    let mut permissions = std::fs::metadata(root.join("nested/executable.js"))
        .unwrap()
        .permissions();
    permissions.set_mode(0o755);
    std::fs::set_permissions(root.join("nested/executable.js"), permissions).unwrap();
    symlink("nested/executable.js", root.join("entry.js")).unwrap();
    std::fs::write(root.join(".integrity"), b"store metadata").unwrap();

    assert!(
        metadata_hash_implementations_match_for_test(&root).unwrap(),
        "the bulk walker must hash the same paths and metadata fields as the portable walker",
    );
}

#[test]
fn tree_hash_ignores_in_flight_atomic_sidecar_rewrites() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"tree_hash_ignores_in_flight_atomic_sidecar_rewrites");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[
            ("package.json", b"{\"name\":\"sidecar-rewrites\"}"),
            ("index.js", b"module.exports = 1;"),
        ],
    );
    let baseline = crate::v2::tree_hash::compute_object_tree_integrities(&object_dir)
        .unwrap()
        .content;
    let snapshot_bytes = std::fs::read(object_dir.join(TREE_SNAPSHOT_FILENAME)).unwrap();

    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut mismatch = None;
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                lpm_common::write_file_atomic(
                    &object_dir.join(TREE_SNAPSHOT_FILENAME),
                    &snapshot_bytes,
                )
                .unwrap();
            }
        });
        for _ in 0..200 {
            let hashed = crate::v2::tree_hash::compute_object_tree_integrities(&object_dir)
                .unwrap()
                .content;
            if hashed != baseline {
                mismatch = Some(hashed);
                break;
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        writer.join().unwrap();
    });
    assert_eq!(
        mismatch, None,
        "an in-flight atomic sidecar rewrite must not perturb the tree hash (baseline {baseline})",
    );
}

#[test]
fn reuse_restores_removed_nested_dependency_directory() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let request = same_name_dependency_request(&store, "removed-nested-dependency");
    let first = populate_link_entry_source(&store, request.clone()).unwrap();
    let nested = first
        .link_dir
        .join("node_modules/self-dependent/node_modules");
    std::fs::remove_dir_all(&nested).unwrap();

    let second = populate_link_entry_source(&store, request).unwrap();
    assert!(second.freshly_populated);
    assert!(nested.join("self-dependent/package.json").is_file());
}

#[test]
fn reuse_repairs_retargeted_sibling_links_and_dependency_metadata() {
    for damage in ["retarget", "metadata"] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path());
        let mut request = same_name_dependency_request(&store, damage);
        request.deps[0].local = "@scope/alias".into();
        let first = populate_link_entry_source(&store, request.clone()).unwrap();
        let sibling = first.link_dir.join("node_modules/@scope/alias");
        let expected = sibling.canonicalize().unwrap();
        if damage == "retarget" {
            lpm_common::symlink::remove_symlink_or_junction_entry(&sibling).unwrap();
            let wrong = first.link_dir.join("node_modules/self-dependent");
            create_dir_symlink(&wrong, &sibling).unwrap();
        } else {
            let mut sidecar = LinkMeta::read_from(&first.link_dir).unwrap();
            sidecar.deps.clear();
            sidecar.write_to(&first.link_dir).unwrap();
        }

        let second = populate_link_entry_source(&store, request).unwrap();
        assert!(second.freshly_populated, "{damage}");
        assert_eq!(sibling.canonicalize().unwrap(), expected);
        assert_eq!(LinkMeta::read_from(&second.link_dir).unwrap().deps.len(), 1);
    }
}

#[test]
fn reuse_replaces_generated_dependency_parent_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let mut request = same_name_dependency_request(&store, "dependency-parent-file");
    request.graph_key = arc_key("@scope/self-dependent", "2.0.0");
    request.deps[0].local = "@scope/self-dependent".into();
    let first = populate_link_entry_source(&store, request.clone()).unwrap();
    let nested = first
        .link_dir
        .join("node_modules/@scope/self-dependent/node_modules");
    std::fs::remove_dir_all(&nested).unwrap();
    std::fs::write(&nested, b"not a directory").unwrap();

    let second = populate_link_entry_source(&store, request).unwrap();
    assert!(second.freshly_populated);
    assert!(nested.join("@scope/self-dependent/package.json").is_file());
}

#[test]
fn reuse_removes_unrecorded_package_slots() {
    for local in ["evil", "@extra/evil"] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path());
        let mut request = same_name_dependency_request(&store, "unrecorded-package-slot");
        request.deps.clear();
        let first = populate_link_entry_source(&store, request.clone()).unwrap();
        let extra = first.link_dir.join("node_modules").join(local);
        std::fs::create_dir_all(&extra).unwrap();
        std::fs::write(extra.join("package.json"), b"{}").unwrap();

        let second = populate_link_entry_source(&store, request).unwrap();
        assert!(second.freshly_populated, "{local}");
        assert!(!extra.exists());
    }
}

#[test]
fn v3_verification_bounds_integrity_marker_reads() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"marker\",\"version\":\"1.0.0\"}",
    )]);
    let (object, sri, _) = store.extract_object_from_bytes(&tarball, None).unwrap();
    std::fs::write(
        object.join(".integrity"),
        format!(
            "{sri}{}",
            " ".repeat(INTEGRITY_MARKER_SIZE_CAP_BYTES as usize)
        ),
    )
    .unwrap();
    let verification = store.verify_file_cas(false).unwrap().unwrap();
    assert!(
        verification
            .issues
            .iter()
            .any(|issue| issue.contains("failed to read source integrity")),
        "{verification:?}"
    );
}

#[test]
fn pipelined_object_integrity_mismatch_removes_private_staging() {
    for policy in [
        SecurityAnalysisPolicy::Enabled,
        SecurityAnalysisPolicy::Disabled,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at_with_policies(dir.path(), ObjectIntegrityPolicy::Source, policy);
        let tarball = build_test_tarball(&[(
            "package.json",
            b"{\"name\":\"streamed-mismatch\",\"version\":\"1.0.0\"}",
        )]);
        let wrong_integrity = crate::compute_sri_hash(b"different compressed bytes");

        let error = store
            .extract_object_from_pipelined_stream(
                std::io::Cursor::new(&tarball),
                Some(&wrong_integrity),
                tarball.len() as u64,
                || {},
            )
            .unwrap_err();

        assert!(matches!(error, LpmError::IntegrityMismatch { .. }));
        assert!(
            std::fs::read_dir(store.paths().objects_root())
                .unwrap()
                .next()
                .is_none(),
            "an integrity failure must leave no visible object or private staging directory"
        );
    }
}

#[test]
fn pipelined_object_hash_includes_bytes_after_the_gzip_member() {
    for policy in [
        SecurityAnalysisPolicy::Enabled,
        SecurityAnalysisPolicy::Disabled,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at_with_policies(dir.path(), ObjectIntegrityPolicy::Source, policy);
        let mut tarball = build_test_tarball(&[(
            "package.json",
            b"{\"name\":\"streamed-trailing\",\"version\":\"1.0.0\"}",
        )]);
        tarball.extend_from_slice(b"integrity-covered-trailing-bytes");
        let expected_sri = crate::compute_sri_hash(&tarball);

        let (object, sri, _) = store
            .extract_object_from_pipelined_stream(
                std::io::Cursor::new(&tarball),
                Some(&expected_sri),
                tarball.len() as u64,
                || {},
            )
            .unwrap();

        assert_eq!(sri, expected_sri);
        assert_eq!(object.source_sri, expected_sri);
    }
}

#[test]
fn pipelined_object_enforces_compressed_size_without_content_length() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-limit\",\"version\":\"1.0.0\"}",
    )]);

    let error = store
        .extract_object_from_pipelined_stream(
            std::io::Cursor::new(&tarball),
            None,
            (tarball.len() - 1) as u64,
            || {},
        )
        .unwrap_err();

    assert!(error.to_string().contains("maximum compressed size"));
    assert!(
        std::fs::read_dir(store.paths().objects_root())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn pipelined_object_accepts_chunked_input_and_rejects_truncation_without_staging_leaks() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-chunks\",\"version\":\"1.0.0\"}",
    )]);
    let expected_sri = crate::compute_sri_hash(&tarball);

    let (_, sri, _) = store
        .extract_object_from_pipelined_stream(
            ChunkedReader {
                cursor: std::io::Cursor::new(tarball.clone()),
                max_chunk: 7,
            },
            Some(&expected_sri),
            tarball.len() as u64,
            || {},
        )
        .unwrap();
    assert_eq!(sri, expected_sri);

    let truncated_dir = tempfile::tempdir().unwrap();
    let truncated_store = Store::at_with_policies(
        truncated_dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let truncated = tarball[..tarball.len() / 2].to_vec();
    let error = truncated_store
        .extract_object_from_pipelined_stream(
            ChunkedReader {
                cursor: std::io::Cursor::new(truncated),
                max_chunk: 5,
            },
            Some(&expected_sri),
            tarball.len() as u64,
            || {},
        )
        .unwrap_err();

    assert!(!error.to_string().is_empty());
    assert!(
        std::fs::read_dir(truncated_store.paths().objects_root())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn pipelined_object_reader_error_removes_private_staging() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[(
        "package.json",
        b"{\"name\":\"streamed-error\",\"version\":\"1.0.0\"}",
    )]);

    let error = store
        .extract_object_from_pipelined_stream(
            ErrorAtEofReader {
                cursor: std::io::Cursor::new(tarball.clone()),
            },
            Some(&crate::compute_sri_hash(&tarball)),
            tarball.len() as u64,
            || {},
        )
        .unwrap_err();

    assert!(error.to_string().contains("injected response-body failure"));
    assert!(
        std::fs::read_dir(store.paths().objects_root())
            .unwrap()
            .next()
            .is_none()
    );
}
#[test]
fn pipelined_object_reuse_still_requires_successful_raw_eof() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[("package.json", b"{}")]);
    let expected_sri = crate::compute_sri_hash(&tarball);
    let (object, _, _) = store
        .extract_object_from_pipelined_stream(
            tarball.as_slice(),
            Some(&expected_sri),
            u64::MAX,
            || {},
        )
        .unwrap();
    let result = store.extract_object_from_pipelined_stream(
        ErrorAtEofReader {
            cursor: std::io::Cursor::new(tarball),
        },
        Some(&expected_sri),
        u64::MAX,
        || {},
    );
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("injected response-body failure")
    );
    assert!(object.path.join("package.json").exists());
    assert_eq!(object_entry_count(&store), 1);
}

#[test]
fn opened_regular_files_stream_only_above_the_hybrid_buffer_limit() {
    let file = tempfile::tempfile().unwrap();
    let reader = std::io::BufReader::new(file);
    let limit = lpm_extractor::effective_hybrid_buffered_compressed_size();
    for size in [0, limit - 1, limit, limit + 1] {
        reader.get_ref().set_len(size).unwrap();
        assert_eq!(file_takes_pipelined_decoder(&reader), size > limit);
    }
}

#[test]
fn small_files_that_decode_past_the_buffer_take_the_pipelined_decoder() {
    use std::io::Write as _;
    let gzip = |payload: &[u8]| {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(payload).unwrap();
        encoder.finish().unwrap()
    };
    let over_cap = lpm_extractor::effective_routed_buffered_decode_size() + 1024 * 1024;
    for (decoded, pipelined) in [(4 * 1024 * 1024, false), (over_cap, true)] {
        let file = tempfile::tempfile().unwrap();
        let compressed = gzip(&vec![0x5a; decoded]);
        assert!(compressed.len() < 1024 * 1024);
        (&file).write_all(&compressed).unwrap();
        let reader = std::io::BufReader::new(file);
        assert_eq!(
            file_takes_pipelined_decoder(&reader),
            pipelined,
            "{decoded}"
        );
        let mut cursor = reader.get_ref();
        assert_eq!(
            std::io::Seek::stream_position(&mut cursor).unwrap(),
            compressed.len() as u64,
            "reading the trailer must leave the cursor where it was"
        );
    }
}

#[test]
fn small_files_without_gzip_magic_keep_the_hybrid_diagnostic() {
    use std::io::Write as _;
    let file = tempfile::tempfile().unwrap();
    let mut bytes = b"plain tar, not gzip".to_vec();
    bytes.extend_from_slice(&(64u32 * 1024 * 1024).to_le_bytes());
    (&file).write_all(&bytes).unwrap();
    let reader = std::io::BufReader::new(file);

    assert!(
        !file_takes_pipelined_decoder(&reader),
        "a trailer is only a declared size behind gzip's magic"
    );
}

#[cfg(unix)]
#[test]
fn nonregular_file_handles_retain_the_hybrid_reader() {
    let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
    let fd: std::os::fd::OwnedFd = socket.into();
    let reader = std::io::BufReader::new(std::fs::File::from(fd));
    assert!(!file_takes_pipelined_decoder(&reader));
}

fn large_uncompressed_tarball() -> Vec<u8> {
    use std::io::Write as _;
    let gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
    let mut builder = tar::Builder::new(gzip);
    let payload = vec![0x5a; lpm_extractor::MAX_HYBRID_BUFFERED_COMPRESSED_SIZE as usize + 1024];
    for (path, bytes, mode) in [
        (
            "package/package.json",
            br#"{"name":"large-file","version":"1.0.0"}"#.as_slice(),
            0o644,
        ),
        ("package/exec.js", b"eval('large-file')".as_slice(), 0o755),
        ("package/oversized.js", payload.as_slice(), 0o644),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_size(bytes.len() as u64);
        header.set_mode(mode);
        header.set_cksum();
        builder.append_data(&mut header, path, bytes).unwrap();
    }
    let mut encoder = builder.into_inner().unwrap();
    encoder.flush().unwrap();
    let bytes = encoder.finish().unwrap();
    assert!(bytes.len() as u64 > lpm_extractor::MAX_HYBRID_BUFFERED_COMPRESSED_SIZE);
    bytes
}

#[test]
fn large_file_streaming_preserves_both_inspection_modes_and_fresh_identity() {
    let tarball = large_uncompressed_tarball();
    let sri = crate::compute_sri_hash(&tarball);
    for policy in [
        SecurityAnalysisPolicy::Disabled,
        SecurityAnalysisPolicy::Enabled,
    ] {
        for fresh in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let archive = directory.path().join("archive.tgz");
            std::fs::write(&archive, &tarball).unwrap();
            let store = Store::at_with_policies(
                directory.path().join("store"),
                ObjectIntegrityPolicy::Source,
                policy,
            );
            let object = if fresh {
                let (object, canonical, _) = store
                    .extract_object_from_file_with_fresh_integrity(&archive, &sri, Some(&sri))
                    .unwrap();
                assert_eq!(object.source_sri, sri);
                assert_eq!(canonical, sri);
                object.path
            } else {
                store.extract_object_from_file(&archive, &sri).unwrap().0
            };
            assert_eq!(
                std::fs::read(object.join("exec.js")).unwrap(),
                b"eval('large-file')"
            );
            assert_eq!(
                std::fs::metadata(object.join("oversized.js"))
                    .unwrap()
                    .len(),
                lpm_extractor::MAX_HYBRID_BUFFERED_COMPRESSED_SIZE + 1024
            );
            assert_eq!(object_source_sri(&object), sri);
            assert_eq!(
                object.join(".lpm-security.json").is_file(),
                policy.is_enabled()
            );
            if policy.is_enabled() {
                let analysis =
                    lpm_security::behavioral::read_cached_analysis(&object, &sri).unwrap();
                assert!(analysis.source.eval);
                assert_eq!(analysis.meta.oversized_source_files.len(), 1);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                assert_ne!(
                    std::fs::metadata(object.join("exec.js"))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o111,
                    0
                );
            }
        }
    }
}

#[test]
fn large_file_with_truncated_gzip_trailer_is_not_published() {
    let mut tarball = large_uncompressed_tarball();
    tarball.truncate(tarball.len() - 4);
    let sri = crate::compute_sri_hash(&tarball);
    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join("archive.tgz");
    std::fs::write(&archive, &tarball).unwrap();
    let store = Store::at(directory.path().join("store"));
    assert!(store.extract_object_from_file(&archive, &sri).is_err());
    assert!(!store.paths().object_dir(&sri).unwrap().exists());
}

#[test]
fn large_file_streaming_preserves_file_cas_ingestion_and_reuse() {
    let tarball = large_uncompressed_tarball();
    let sri = crate::compute_sri_hash(&tarball);
    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join("archive.tgz");
    std::fs::write(&archive, &tarball).unwrap();
    let store = Store::at_v3(directory.path().join("store"));
    let (object, canonical, _) = store
        .extract_object_from_file_with_fresh_integrity(&archive, &sri, Some(&sri))
        .unwrap();
    assert_eq!(canonical, sri);
    assert!(
        store
            .verify_file_cas(true)
            .unwrap()
            .unwrap()
            .issues
            .is_empty()
    );
    assert!(
        store
            .reusable_object_with_timings(&sri)
            .unwrap()
            .0
            .is_some()
    );
    assert_eq!(
        std::fs::read(object.path.join("exec.js")).unwrap(),
        b"eval('large-file')"
    );
}

#[test]
fn verify_enumeration_skips_link_staging_dirs_and_still_reports_broken_links() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let links_root = store.paths().links_root();
    std::fs::create_dir_all(links_root.join("pkg@1.0.0+abc.tmp.0123456789abcdef")).unwrap();
    std::fs::create_dir_all(links_root.join("broken")).unwrap();

    let entries = store.iter_link_entries_for_verify().unwrap();

    let names: Vec<_> = entries
        .iter()
        .map(|(path, _)| path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["broken".to_string()]);
    assert!(entries[0].1.is_err());
}

#[test]
fn staging_dir_names_are_recognized_only_with_their_random_suffix() {
    use std::ffi::OsStr;

    assert!(crate::v2::is_staging_dir_name(OsStr::new(
        "pkg@1.0.tmp.0123456789abcdef"
    )));
    assert!(!crate::v2::is_staging_dir_name(OsStr::new(
        "pkg@1.0.tmp.stale"
    )));
    assert!(!crate::v2::is_staging_dir_name(OsStr::new(
        "tmp.0123456789abcdef"
    )));
    assert!(!crate::v2::is_staging_dir_name(OsStr::new("pkg@1.0.0")));
}

#[test]
fn source_policy_reuses_link_entry_via_shallow_guard_and_skips_fresh_touch() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    assert_eq!(
        store.object_integrity_policy(),
        ObjectIntegrityPolicy::Source
    );
    let sri = synthetic_sri(b"source_policy_shallow_guard_reuse");
    let object_dir = write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"shallow-pkg","version":"1.0.0"}"#,
            ),
            ("index.js", b"module.exports = 1;\n"),
        ],
    );
    let key = arc_key("shallow-pkg", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store.populate_link_entry(request()).unwrap();
    assert!(first.freshly_populated);
    let snapshot = read_link_tree_snapshot(&first.link_dir).expect("tree snapshot");
    assert!(
        snapshot.shallow_guard().is_some(),
        "fresh link snapshot must record shallow guard fields"
    );

    let reused = store.populate_link_entry(request()).unwrap();
    assert!(!reused.freshly_populated);
    assert_eq!(
        reused.timings.touch_ns, 0,
        "freshly populated sidecar within cooldown must skip redundant mtime touch"
    );

    let verified = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap()
        .unwrap()
        .object_integrity;
    let verified_reused =
        populate_link_entry_with_verified_object_source(&store, request(), &verified).unwrap();
    assert!(!verified_reused.freshly_populated);
    assert_eq!(verified_reused.timings.touch_ns, 0);
}

#[test]
fn source_policy_repairs_link_entry_when_package_json_or_top_level_entry_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    assert_eq!(
        store.object_integrity_policy(),
        ObjectIntegrityPolicy::Source
    );
    let sri = synthetic_sri(b"source_policy_repairs_shallow_mutation");
    let object_dir = write_object(
        &store,
        &sri,
        &[
            (
                "package.json",
                br#"{"name":"guarded-pkg","version":"1.0.0"}"#,
            ),
            ("index.js", b"module.exports = 'ok';\n"),
        ],
    );
    let key = arc_key("guarded-pkg", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store.populate_link_entry(request()).unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);

    // Mutate package.json size -> shallow guard must detect and repair.
    std::fs::write(
        pkg_dir.join("package.json"),
        br#"{"name":"guarded-pkg","version":"1.0.0","tampered":true}"#,
    )
    .unwrap();
    let repaired = store.populate_link_entry(request()).unwrap();
    assert!(
        repaired.freshly_populated,
        "package.json mutation must trigger repair under Source policy"
    );
    assert_eq!(
        std::fs::read(pkg_dir.join("package.json")).unwrap(),
        br#"{"name":"guarded-pkg","version":"1.0.0"}"#
    );

    // Delete top-level file (changes package_dir mtime) -> shallow guard must detect and repair.
    std::fs::remove_file(pkg_dir.join("index.js")).unwrap();
    let repaired_again = store.populate_link_entry(request()).unwrap();
    assert!(
        repaired_again.freshly_populated,
        "top-level file removal must trigger repair under Source policy"
    );
    assert!(pkg_dir.join("index.js").is_file());
}

#[test]
fn source_policy_keeps_full_tree_verification_for_built_link_entries() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    assert_eq!(
        store.object_integrity_policy(),
        ObjectIntegrityPolicy::Source
    );
    let sri = synthetic_sri(b"source_policy_built_entry_strict");
    let object_dir = write_object(
        &store,
        &sri,
        &[
            ("package.json", br#"{"name":"built-pkg","version":"1.0.0"}"#),
            ("nested/sub/file.js", b"module.exports = 'pristine';\n"),
        ],
    );
    let key = arc_key("built-pkg", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store.populate_link_entry(request()).unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    let original_dir_mtime = std::fs::metadata(&pkg_dir).unwrap().modified().unwrap();
    // Mark as lifecycle-built, mutate a nested file, and restore package_dir mtime
    // so only the `.lpm-built` bypass forces full tree verification.
    std::fs::write(pkg_dir.join(".lpm-built"), b"built").unwrap();
    std::fs::write(pkg_dir.join("nested/sub/file.js"), b"tampered").unwrap();
    std::fs::set_times(
        &pkg_dir,
        std::fs::FileTimes::new().set_modified(original_dir_mtime),
    )
    .unwrap();

    let repaired = store.populate_link_entry(request()).unwrap();
    assert!(
        repaired.freshly_populated,
        "built link entry must bypass shallow guard and repair nested tampering"
    );
    assert_eq!(
        std::fs::read(pkg_dir.join("nested/sub/file.js")).unwrap(),
        b"module.exports = 'pristine';\n"
    );
}

#[test]
fn reused_link_entry_touches_sidecar_after_cooldown_expires() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    assert_eq!(
        store.object_integrity_policy(),
        ObjectIntegrityPolicy::Source
    );
    let sri = synthetic_sri(b"reused_link_entry_touches_after_cooldown");
    let object_dir = write_object(
        &store,
        &sri,
        &[(
            "package.json",
            br#"{"name":"cooldown-pkg","version":"1.0.0"}"#,
        )],
    );
    let key = arc_key("cooldown-pkg", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store.populate_link_entry(request()).unwrap();
    let sidecar_path = first.link_dir.join(LINK_META_FILENAME);
    let stale_time = std::time::SystemTime::now() - std::time::Duration::from_secs(900);
    std::fs::set_times(
        &sidecar_path,
        std::fs::FileTimes::new().set_modified(stale_time),
    )
    .unwrap();
    let before = std::fs::metadata(&sidecar_path)
        .unwrap()
        .modified()
        .unwrap();

    let reused = store.populate_link_entry(request()).unwrap();
    assert!(!reused.freshly_populated);
    let after = std::fs::metadata(&sidecar_path)
        .unwrap()
        .modified()
        .unwrap();
    assert!(
        after > before,
        "sidecar older than cooldown must have its mtime refreshed on reuse"
    );

    // Future-dated sidecar (clock skew) must also be repaired back to now.
    let future_time = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    std::fs::set_times(
        &sidecar_path,
        std::fs::FileTimes::new().set_modified(future_time),
    )
    .unwrap();
    let reused_after_skew = store.populate_link_entry(request()).unwrap();
    assert!(!reused_after_skew.freshly_populated);
    let repaired_mtime = std::fs::metadata(&sidecar_path)
        .unwrap()
        .modified()
        .unwrap();
    assert!(
        repaired_mtime < future_time,
        "future-dated sidecar mtime must be refreshed on reuse"
    );
}

#[test]
fn source_policy_shallow_guard_falls_back_when_snapshot_is_racily_clean() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"source_policy_racily_clean_nested_tamper");
    let object_dir = write_object(
        &store,
        &sri,
        &[
            ("package.json", br#"{"name":"racy-pkg","version":"1.0.0"}"#),
            ("nested/file.js", b"module.exports = 'pristine';\n"),
        ],
    );
    let key = arc_key("racy-pkg", "1.0.0");
    let request = || LinkEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: sri.clone(),
        object_dir: object_dir.clone(),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };

    let first = store.populate_link_entry(request()).unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    // Immediately after creation, snapshot_captured_at_nanos is within 2s of mtimes
    // (racily clean), so a nested file mutation must still be caught by metadata check.
    std::fs::write(
        pkg_dir.join("nested/file.js"),
        b"module.exports = 'tampered';\n",
    )
    .unwrap();
    let second = store.populate_link_entry(request()).unwrap();
    assert!(
        second.freshly_populated,
        "racily-clean shallow guard must fall back to metadata verification and repair nested edits"
    );
    assert_eq!(
        std::fs::read(pkg_dir.join("nested/file.js")).unwrap(),
        b"module.exports = 'pristine';\n"
    );
}

#[cfg(unix)]
#[test]
fn ensure_store_tier_dir_locked_once_detects_symlink_replacement_after_caching() {
    let dir = tempfile::tempdir().unwrap();
    let tier = dir.path().join("tier");
    let decoy = dir.path().join("decoy");
    std::fs::create_dir(&decoy).unwrap();

    crate::v2::fs_util::ensure_store_tier_dir_locked_once(&tier).unwrap();
    std::fs::remove_dir(&tier).unwrap();
    std::os::unix::fs::symlink(&decoy, &tier).unwrap();

    let err = crate::v2::fs_util::ensure_store_tier_dir_locked_once(&tier)
        .expect_err("cached tier path replaced by symlink must be rejected");
    assert!(
        err.to_string().contains("non-directory store tier"),
        "unexpected error: {err}"
    );
}

#[cfg(unix)]
#[test]
fn ensure_store_tier_dir_locked_validates_ancestors_before_creating_missing_directories() {
    use std::os::unix::fs::PermissionsExt;

    let parent = tempfile::tempdir().unwrap();
    let lpm_root = parent.path().join("lpm-home");
    let victim = parent.path().join("victim");
    std::fs::create_dir_all(lpm_root.join("store/v2")).unwrap();
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&victim, lpm_root.join("store/v2/poison")).unwrap();

    let escaped_leaf = lpm_root.join("store/v2/poison/nested");
    let err =
        crate::v2::fs_util::ensure_store_tier_dir_locked_for_root(Some(&lpm_root), &escaped_leaf)
            .expect_err("symlinked intermediate store directory must be refused before creation");
    assert!(
        matches!(err.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)),
        "expected ELOOP/ENOTDIR, got: {err:?}"
    );
    assert!(
        !victim.join("nested").exists(),
        "DirBuilder must never traverse an intermediate symlink before ancestor validation"
    );
    assert_eq!(
        std::fs::symlink_metadata(&victim)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
}

#[cfg(unix)]
#[test]
fn invalidate_hardened_store_tier_clears_ancestor_cache_for_recovery_retries() {
    use std::os::unix::fs::PermissionsExt;

    let parent = tempfile::tempdir().unwrap();
    let lpm_root = parent.path().join("lpm-home");
    let tier = lpm_root.join("store/v2/locks");
    crate::v2::fs_util::ensure_store_tier_dir_locked_for_root(Some(&lpm_root), &tier).unwrap();

    let v2 = lpm_root.join("store/v2");
    std::fs::set_permissions(&v2, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Without invalidation, the ancestor cache skips re-walking `store/v2`.
    crate::v2::fs_util::ensure_store_tier_dir_locked_for_root(Some(&lpm_root), &tier).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&v2).unwrap().permissions().mode() & 0o777,
        0o755
    );

    // After invalidation, recovery retries must re-validate and re-tighten ancestors.
    crate::v2::fs_util::invalidate_hardened_store_tier(&tier);
    crate::v2::fs_util::ensure_store_tier_dir_locked_for_root(Some(&lpm_root), &tier).unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&v2).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[cfg(unix)]
#[test]
fn cached_store_tier_identity_mismatch_evicts_ancestor_cache_and_retightens_ancestors() {
    use std::os::unix::fs::PermissionsExt;

    let parent = tempfile::tempdir().unwrap();
    let lpm_root = parent.path().join("lpm-home");
    let v2 = lpm_root.join("store/v2");
    let ensure_tier = v2.join("objects");
    let harden_tier = v2.join("links");

    // Populate both tier caches and the ancestor cache.
    crate::v2::fs_util::ensure_store_tier_dir_locked_once_for_root(Some(&lpm_root), &ensure_tier)
        .unwrap();
    crate::v2::fs_util::ensure_store_tier_dir_locked_for_root(Some(&lpm_root), &harden_tier)
        .unwrap();
    assert!(
        crate::v2::fs_util::harden_store_tier_once_if_present_for_root(
            Some(&lpm_root),
            &harden_tier
        )
        .unwrap()
    );

    // Widening `ensure_tier` triggers an identity mismatch in `ensure_store_tier_dir_locked_once`,
    // which must evict the ancestor cache and re-tighten `store/v2`.
    std::fs::set_permissions(&v2, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&ensure_tier, std::fs::Permissions::from_mode(0o755)).unwrap();
    crate::v2::fs_util::ensure_store_tier_dir_locked_once_for_root(Some(&lpm_root), &ensure_tier)
        .unwrap();
    assert_eq!(
        std::fs::symlink_metadata(&v2).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(&ensure_tier)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // Replacing `harden_tier` with a new inode (even already 0o700) triggers an identity mismatch
    // in `harden_store_tier_once_if_present`, which must also evict the ancestor cache.
    std::fs::set_permissions(&v2, std::fs::Permissions::from_mode(0o755)).unwrap();
    let replacement = v2.join("links-new");
    std::fs::create_dir(&replacement).unwrap();
    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir(&harden_tier).unwrap();
    std::fs::rename(&replacement, &harden_tier).unwrap();
    assert!(
        crate::v2::fs_util::harden_store_tier_once_if_present_for_root(
            Some(&lpm_root),
            &harden_tier
        )
        .unwrap()
    );
    assert_eq!(
        std::fs::symlink_metadata(&v2).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[cfg(unix)]
#[test]
fn ensure_store_tier_dir_locked_allows_user_owned_symlinked_store_root() {
    use std::os::unix::fs::PermissionsExt;

    let parent = tempfile::tempdir().unwrap();
    let lpm_root = parent.path().join("lpm-home");
    let external_store = parent.path().join("external-store");
    std::fs::create_dir_all(&lpm_root).unwrap();
    std::fs::create_dir_all(&external_store).unwrap();
    std::fs::set_permissions(&external_store, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&external_store, lpm_root.join("store")).unwrap();

    let objects = lpm_root.join("store/v2/objects");
    crate::v2::fs_util::ensure_store_tier_dir_locked_for_root(Some(&lpm_root), &objects).unwrap();

    assert_eq!(
        std::fs::symlink_metadata(&external_store)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::symlink_metadata(external_store.join("v2/objects"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

#[test]
fn shallow_guard_refresh_skips_rewriting_snapshot_while_mtimes_are_racily_clean() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
    let sri = synthetic_sri(b"shallow_guard_refresh_skips_rewriting_snapshot_while_racily_clean");
    let object_dir = write_tree_object(
        &store,
        &sri,
        &[("package.json", br#"{"name":"fresh-pkg","version":"1.0.0"}"#)],
    );
    let key = arc_key("fresh-pkg", "1.0.0");
    let first = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    let snapshot_path = first.link_dir.join(TREE_SNAPSHOT_FILENAME);
    let initial_snapshot = read_link_tree_snapshot(&first.link_dir).unwrap();
    let initial_captured = initial_snapshot.snapshot_captured_at_nanos;

    let initial_metadata =
        crate::v2::tree_hash::compute_tree_metadata_integrities(&pkg_dir).unwrap();
    // Immediately after creation, mtimes are inside the 2s racily-clean window;
    // refresh must not rewrite the snapshot with another racy timestamp.
    crate::v2::integrity::refresh_link_snapshot_shallow_guard_best_effort(
        &first.link_dir,
        &pkg_dir,
        &initial_snapshot,
        &initial_metadata.metadata,
        Some(&initial_metadata.metadata_no_ctime),
    );
    assert_eq!(
        read_link_tree_snapshot(&first.link_dir)
            .unwrap()
            .snapshot_captured_at_nanos,
        initial_captured
    );

    // Once package mtimes age past the 2s window, refresh stamps a non-racy guard.
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    std::fs::set_times(
        pkg_dir.join("package.json"),
        std::fs::FileTimes::new().set_modified(old),
    )
    .unwrap();
    std::fs::set_times(&pkg_dir, std::fs::FileTimes::new().set_modified(old)).unwrap();
    let aged_metadata = crate::v2::tree_hash::compute_tree_metadata_integrities(&pkg_dir).unwrap();
    crate::v2::integrity::refresh_link_snapshot_shallow_guard_best_effort(
        &first.link_dir,
        &pkg_dir,
        &initial_snapshot,
        &aged_metadata.metadata,
        Some(&aged_metadata.metadata_no_ctime),
    );
    let updated = read_link_tree_snapshot(&first.link_dir).unwrap();
    assert!(
        updated
            .shallow_guard()
            .is_some_and(|guard| guard.is_non_racy()),
        "aged package must receive a non-racy shallow guard at {}",
        snapshot_path.display()
    );
}

/// Give the package directory and its `package.json` new change times
/// without changing anything else, by setting each one's mode to itself.
#[cfg(unix)]
fn move_package_root_change_times(pkg_dir: &Path) {
    for path in [pkg_dir.to_path_buf(), pkg_dir.join("package.json")] {
        let permissions = std::fs::metadata(&path).unwrap().permissions();
        std::fs::set_permissions(&path, permissions).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn link_entry_reuses_and_heals_snapshot_after_ctime_change_without_recreating_lock_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path()).without_direct_link_rename();
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"ctime-heal\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 'ok';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("ctime-heal", "1.0.0");
    let first = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(first.freshly_populated);
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    let initial_snapshot = read_link_tree_snapshot(&first.link_dir).unwrap();
    assert!(initial_snapshot.metadata_integrity_no_ctime.is_some());

    // Remove the build-entry lock file to simulate a restored cache without
    // build-entry-locks/, and bump ctime via chmod without altering file bytes.
    let lock_path = store
        .paths()
        .build_entry_lock_path(&key.digest_hex())
        .unwrap();
    let _ = std::fs::remove_file(&lock_path);
    // Warm reuse with intact metadata and no lock file must not recreate the lock file.
    let warm = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(!warm.freshly_populated);
    assert!(
        !lock_path.exists(),
        "warm reuse without an existing build-entry lock must not create {}",
        lock_path.display()
    );

    // Bump ctime via chmod without altering file bytes, as a restore does
    // for every entry, the package root included.
    let index_path = pkg_dir.join("index.js");
    let mode = std::fs::metadata(&index_path).unwrap().permissions().mode();
    std::fs::set_permissions(&index_path, std::fs::Permissions::from_mode(mode ^ 0o004)).unwrap();
    std::fs::set_permissions(&index_path, std::fs::Permissions::from_mode(mode)).unwrap();
    move_package_root_change_times(&pkg_dir);

    // Recovery verifies content against the intact object snapshot and heals
    // the link snapshot under the shared build-entry lock (never unlocked).
    let reused = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(!reused.freshly_populated);
    assert!(
        lock_path.exists(),
        "snapshot healing after ctime drift must synchronize through {}",
        lock_path.display()
    );
    let healed_snapshot = read_link_tree_snapshot(&first.link_dir).unwrap();
    assert_eq!(
        healed_snapshot.metadata_integrity,
        compute_tree_metadata_integrity(&pkg_dir).unwrap(),
        "ctime drift recovery must heal link snapshot metadata"
    );

    // Tampering object_dir without updating its snapshot must invalidate the
    // object snapshot baseline so stale object snapshots are never trusted.
    std::fs::write(object.path.join("index.js"), b"tampered-object").unwrap();
    let obj_snapshot = read_object_tree_snapshot(&object.path).unwrap();
    assert!(
        !object_snapshot_matches_live_object(&object.path, &sri, &obj_snapshot).unwrap(),
        "stale object snapshot must not match a modified live object tree"
    );
}

#[cfg(unix)]
#[test]
fn trust_restored_store_never_poisons_strict_metadata_and_is_ignored_under_tree_policy() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let source_store =
        Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source)
            .without_direct_link_rename();
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"trust-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'aaaa';\n"),
    ]);
    let (object, sri, _) = source_store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("trust-pkg", "1.0.0");
    let first = source_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    let index_path = pkg_dir.join("index.js");
    let orig_mtime = std::fs::metadata(&index_path).unwrap().modified().unwrap();
    let orig_snapshot = read_link_tree_snapshot(&first.link_dir).unwrap();

    // Same-length tamper with preserved mtime (ctime changes), in a store
    // restored from an archive, which gives the package root new change
    // times too.
    std::fs::write(&index_path, b"module.exports = 'bbbb';\n").unwrap();
    std::fs::set_times(
        &index_path,
        std::fs::FileTimes::new().set_modified(orig_mtime),
    )
    .unwrap();
    move_package_root_change_times(&pkg_dir);

    // With opt-in enabled under Source policy, the restored ctime-free digest matches,
    // but strict `metadata_integrity` MUST NOT be overwritten.
    {
        let _guard = crate::v2::override_trust_restored_store_for_test(Some(true));
        let trusted = source_store
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object.path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(!trusted.freshly_populated);
        assert_eq!(
            read_link_tree_snapshot(&first.link_dir)
                .unwrap()
                .metadata_integrity,
            orig_snapshot.metadata_integrity,
            "trust-only match must never overwrite strict metadata_integrity"
        );
    }

    // With opt-in disabled, strict verification detects the tampered bytes and rebuilds.
    {
        let _guard = crate::v2::override_trust_restored_store_for_test(Some(false));
        let rebuilt = source_store
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object.path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(
            rebuilt.freshly_populated,
            "disabling LPM_TRUST_RESTORED_STORE must detect tampered bytes and repopulate"
        );
        assert_eq!(
            std::fs::read(&index_path).unwrap(),
            b"module.exports = 'aaaa';\n"
        );
    }

    // Under Tree policy, LPM_TRUST_RESTORED_STORE is completely ignored.
    let tree_dir = tempfile::tempdir().unwrap();
    let tree_store =
        Store::at_with_object_integrity_policy(tree_dir.path(), ObjectIntegrityPolicy::Tree);
    let (tree_obj, tree_sri, _) = tree_store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Tree)
        .unwrap();
    let tree_first = tree_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: tree_sri.clone(),
            object_dir: tree_obj.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let tree_pkg_dir = link_entry_package_dir(&tree_first.link_dir, &key);
    let tree_index = tree_pkg_dir.join("index.js");
    let tree_mtime = std::fs::metadata(&tree_index).unwrap().modified().unwrap();
    std::fs::write(&tree_index, b"module.exports = 'cccc';\n").unwrap();
    std::fs::set_times(
        &tree_index,
        std::fs::FileTimes::new().set_modified(tree_mtime),
    )
    .unwrap();
    {
        let _guard = crate::v2::override_trust_restored_store_for_test(Some(true));
        let tree_rebuilt = tree_store
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: tree_sri,
                object_dir: tree_obj.path,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(
            tree_rebuilt.freshly_populated,
            "Tree integrity policy must ignore LPM_TRUST_RESTORED_STORE"
        );
    }

    // Mode-only change on package.json is caught even with opt-in enabled.
    let pkg_json = pkg_dir.join("package.json");
    let pkg_mtime = std::fs::metadata(&pkg_json).unwrap().modified().unwrap();
    let pkg_mode = std::fs::metadata(&pkg_json).unwrap().permissions().mode();
    std::fs::set_permissions(&pkg_json, std::fs::Permissions::from_mode(pkg_mode | 0o100)).unwrap();
    std::fs::set_times(&pkg_json, std::fs::FileTimes::new().set_modified(pkg_mtime)).unwrap();
    let _guard = crate::v2::override_trust_restored_store_for_test(Some(true));
    let mode_rebuilt = source_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: key,
            source_sri: sri,
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(
        mode_rebuilt.freshly_populated,
        "mode-only package.json change must not be accepted by LPM_TRUST_RESTORED_STORE"
    );
}

#[cfg(unix)]
#[test]
fn trust_restored_store_matches_whole_second_tar_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"tar-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 42;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("tar-pkg", "1.0.0");
    let first = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri,
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    let orig_snapshot = read_link_tree_snapshot(&first.link_dir).unwrap();

    // Archive and extract with standard ustar/GNU tar (truncating subsecond mtimes
    // to whole seconds and creating fresh directory inodes + ctimes).
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        builder.append_dir_all(".", &pkg_dir).unwrap();
        builder.finish().unwrap();
    }
    let restored_dir = tempfile::tempdir().unwrap();
    let mut archive = tar::Archive::new(std::io::Cursor::new(tar_bytes));
    archive.set_preserve_mtime(true);
    archive.set_preserve_permissions(true);
    archive.unpack(restored_dir.path()).unwrap();

    let restored_digest = match orig_snapshot.metadata_basis {
        MetadataBasis::Strict => {
            crate::v2::tree_hash::compute_tree_metadata_integrities(restored_dir.path())
                .unwrap()
                .metadata_no_ctime
        }
        MetadataBasis::ClonePreserved => {
            crate::v2::tree_hash::compute_tree_clone_check(restored_dir.path(), false, true)
                .unwrap()
                .restored
                .unwrap()
        }
        MetadataBasis::StructuralWindow => {
            unreachable!("link snapshots never use StructuralWindow")
        }
    };
    assert_eq!(
        orig_snapshot.metadata_integrity_no_ctime.as_deref(),
        Some(restored_digest.as_str()),
        "no-ctime digest must match across a whole-second tar round trip"
    );
}

#[test]
fn shallow_package_guard_requires_strict_ctime_and_non_racy_window() {
    let base = crate::v2::integrity::ShallowPackageGuard {
        package_dir_mtime_nanos: 1_700_000_000_000_000_000,
        package_dir_ctime_nanos: Some(1_700_000_000_000_000_000),
        package_json_size: 42,
        package_json_mtime_nanos: 1_700_000_000_000_000_000,
        package_json_ctime_nanos: Some(1_700_000_000_000_000_000),
        package_dir_entry_count: None,
        captured_at_nanos: Some(1_700_000_010_000_000_000),
    };
    assert!(base.matches_non_racy(&base));

    let mut ctime_only = base;
    ctime_only.package_dir_ctime_nanos = Some(1_700_000_099_000_000_000);
    ctime_only.package_json_ctime_nanos = Some(1_700_000_099_000_000_000);
    assert!(!ctime_only.matches_non_racy(&base));

    let mut racy = base;
    racy.captured_at_nanos = Some(1_700_000_000_500_000_000);
    assert!(!base.matches_non_racy(&racy));
}

#[test]
fn shallow_package_guard_matches_a_clone_capture_only_inside_its_clone_window() {
    let cloned_after = 1_700_000_000_000_000_000;
    // A clone resets the directory's modification time and keeps the
    // manifest's, as `clonefile` does.
    let recorded = crate::v2::integrity::ShallowPackageGuard {
        package_dir_mtime_nanos: cloned_after + 1_000,
        package_dir_ctime_nanos: Some(cloned_after + 1_000),
        package_json_size: 42,
        package_json_mtime_nanos: 499_162_500_000_000_000,
        package_json_ctime_nanos: Some(cloned_after + 2_000),
        package_dir_entry_count: None,
        captured_at_nanos: Some(cloned_after + 3_000),
    };
    assert!(!recorded.is_non_racy());
    let mut observed = recorded;
    observed.captured_at_nanos = Some(crate::v2::integrity::now_nanos());
    assert!(
        observed.matches_clone_capture(&recorded, Some(cloned_after)),
        "a capture microseconds after the clone is trusted at once"
    );

    let mut json_changed = observed;
    json_changed.package_json_ctime_nanos = Some(cloned_after + 9_000);
    assert!(!json_changed.matches_clone_capture(&recorded, Some(cloned_after)));
    let mut dir_changed = observed;
    dir_changed.package_dir_mtime_nanos += 1;
    assert!(!dir_changed.matches_clone_capture(&recorded, Some(cloned_after)));
    let mut dir_changed_in_place = observed;
    dir_changed_in_place.package_dir_ctime_nanos = Some(cloned_after + 9_000);
    assert!(
        !dir_changed_in_place.matches_clone_capture(&recorded, Some(cloned_after)),
        "an entry added and the directory's modification time put back moves only its change time"
    );

    let mut staged_before_clone = recorded;
    staged_before_clone.package_dir_ctime_nanos = Some(cloned_after - 1);
    assert!(
        !staged_before_clone.matches_clone_capture(&staged_before_clone, Some(cloned_after)),
        "a root older than the clone was not made by it"
    );
    for at_capture in [
        |guard: &mut crate::v2::integrity::ShallowPackageGuard| {
            guard.package_json_ctime_nanos = guard.captured_at_nanos;
        },
        |guard: &mut crate::v2::integrity::ShallowPackageGuard| {
            guard.package_dir_ctime_nanos = guard.captured_at_nanos;
        },
    ] {
        let mut changed_at_capture = recorded;
        at_capture(&mut changed_at_capture);
        assert!(
            !changed_at_capture.matches_clone_capture(&changed_at_capture, Some(cloned_after)),
            "a change time equal to the capture could hide a change right after it"
        );
    }
    let mut without_change_time = recorded;
    without_change_time.package_dir_ctime_nanos = None;
    assert!(!without_change_time.matches_clone_capture(&without_change_time, Some(cloned_after)));
    assert!(!observed.matches_clone_capture(&recorded, None));

    let mut captured_later = recorded;
    captured_later.captured_at_nanos = Some(crate::v2::integrity::now_nanos() + 3_600_000_000_000);
    assert!(
        !observed.matches_clone_capture(&captured_later, Some(cloned_after)),
        "a clock set back since the capture would let later edits look older"
    );
    let mut observed_before_capture = observed;
    observed_before_capture.captured_at_nanos = Some(cloned_after + 2_500);
    assert!(
        !observed_before_capture.matches_clone_capture(&recorded, Some(cloned_after)),
        "the observation's own clock, not a later reading, decides"
    );
}

/// A link past the racily clean window and the guard heal an install that
/// walked it without the entry lock would apply once it holds the lock.
fn link_with_deferred_guard_heal() -> (
    tempfile::TempDir,
    LinkEntry,
    PathBuf,
    Arc<GraphKey>,
    String,
    DeferredLinkSnapshotHeal,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"deferred-heal\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("deferred-heal", "1.0.0");
    let first = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);

    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    std::fs::set_times(
        pkg_dir.join("package.json"),
        std::fs::FileTimes::new().set_modified(old),
    )
    .unwrap();
    std::fs::set_times(&pkg_dir, std::fs::FileTimes::new().set_modified(old)).unwrap();
    let aged_metadata = crate::v2::tree_hash::compute_tree_metadata_integrities(&pkg_dir).unwrap();
    let mut snapshot = read_link_tree_snapshot(&first.link_dir).unwrap();
    snapshot.metadata_integrity = aged_metadata.metadata.clone();
    snapshot.metadata_integrity_no_ctime = Some(aged_metadata.metadata_no_ctime.clone());
    crate::v2::integrity::write_link_snapshot_value(&first.link_dir, &snapshot).unwrap();
    let observed_guard = crate::v2::integrity::read_shallow_package_guard(&pkg_dir).unwrap();
    assert!(observed_guard.is_non_racy());
    let heal = DeferredLinkSnapshotHeal::ShallowGuard {
        snapshot: Box::new(snapshot),
        expected_metadata: aged_metadata.metadata,
        expected_no_ctime: Some(aged_metadata.metadata_no_ctime),
        observed_guard,
    };
    (dir, first, pkg_dir, key, sri, heal)
}

#[test]
fn deferred_shallow_guard_heal_stamps_observed_guard_and_rejects_mutation() {
    let (_dir, first, pkg_dir, key, sri, heal) = link_with_deferred_guard_heal();
    let DeferredLinkSnapshotHeal::ShallowGuard { observed_guard, .. } = &heal else {
        unreachable!()
    };
    let observed_guard = *observed_guard;

    assert!(
        apply_deferred_link_snapshot_heal(&first.link_dir, &pkg_dir, &key, &sri, &[], None, &heal,)
            .unwrap()
            .is_some()
    );
    let healed = read_link_tree_snapshot(&first.link_dir).unwrap();
    assert_eq!(healed.shallow_guard(), Some(observed_guard));

    // Mutating package.json invalidates the observed guard and falls back to full verification.
    let (_dir, first, pkg_dir, key, sri, heal) = link_with_deferred_guard_heal();
    std::fs::write(
        pkg_dir.join("package.json"),
        b"{\"name\":\"deferred-heal\",\"version\":\"1.0.0\",\"extra\":true}",
    )
    .unwrap();
    assert!(
        apply_deferred_link_snapshot_heal(&first.link_dir, &pkg_dir, &key, &sri, &[], None, &heal,)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_deferred_guard_heal_is_dropped_once_a_write_into_the_package_has_begun() {
    let (_dir, first, pkg_dir, key, sri, heal) = link_with_deferred_guard_heal();
    // What a build that took the entry lock after the unlocked walk does: it
    // removes the snapshot, then writes a file without touching the root.
    assert!(crate::v2::integrity::forget_link_tree_snapshot(&first.link_dir).unwrap());
    std::fs::write(pkg_dir.join("index.js"), b"module.exports = 2;\n").unwrap();

    let applied =
        apply_deferred_link_snapshot_heal(&first.link_dir, &pkg_dir, &key, &sri, &[], None, &heal)
            .unwrap();

    assert!(applied.is_none());
    assert!(
        read_link_tree_snapshot(&first.link_dir).is_none(),
        "the heal must not put back a snapshot for a tree it no longer vouches for"
    );
}

/// What a store on APFS that trusts clone guards allows.
#[cfg(target_os = "macos")]
const TRUSTED_CLONES: CloneTrust = CloneTrust {
    volume: true,
    non_racy_guard: true,
    guard: true,
};

#[cfg(target_os = "macos")]
fn clone_preserved_fixture(
    policy: ObjectIntegrityPolicy,
) -> (
    tempfile::TempDir,
    Store,
    ExtractedObject,
    String,
    Arc<GraphKey>,
    LinkEntry,
) {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Store::at_with_policies(dir.path(), policy, crate::SecurityAnalysisPolicy::Disabled)
            .without_direct_link_rename();
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"cloned","version":"1.0.0"}"#),
        ("lib/index.js", b"module.exports = 'original';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, policy)
        .unwrap();
    let key = arc_key("cloned", "1.0.0");
    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    if policy == ObjectIntegrityPolicy::Source {
        assert_eq!(
            read_link_tree_snapshot(&entry.link_dir)
                .unwrap()
                .metadata_basis,
            MetadataBasis::ClonePreserved,
            "clone tests need the temporary directory on APFS"
        );
    }
    (dir, store, object, sri, key, entry)
}

#[cfg(target_os = "macos")]
fn repopulate(
    store: &Store,
    object: &ExtractedObject,
    sri: &str,
    key: &Arc<GraphKey>,
) -> LinkEntry {
    store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(key),
            source_sri: sri.to_owned(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap()
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_records_its_objects_clone_preserved_digests() {
    let (_dir, _store, object, _, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);

    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let object_digests = read_object_tree_snapshot(&object.path)
        .unwrap()
        .clone_preserved
        .expect("a fresh object records its clone-preserved digests");
    assert_eq!(snapshot.metadata_basis, MetadataBasis::ClonePreserved);
    assert_eq!(snapshot.metadata_integrity, object_digests.clone);
    assert_eq!(
        snapshot.metadata_integrity_no_ctime.as_deref(),
        Some(object_digests.restored.as_str())
    );
    let measured = crate::v2::tree_hash::compute_tree_clone_check(
        &link_entry_package_dir(&entry.link_dir, &key),
        false,
        true,
    )
    .unwrap();
    assert_eq!(measured.clone, object_digests.clone);
    assert_eq!(measured.restored, Some(object_digests.restored));
}

#[cfg(target_os = "macos")]
#[test]
fn a_link_cloned_from_a_reused_object_records_the_digests_from_its_record() {
    let (dir, store, object, sri, _, _) = clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let other_key = arc_key("cloned-again", "1.0.0");
    let fresh_process = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    )
    .without_direct_link_rename();
    drop(store);

    let entry = repopulate(&fresh_process, &object, &sri, &other_key);

    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let recorded = read_object_record(&object.path)
        .unwrap()
        .tree_snapshot
        .clone_preserved
        .unwrap();
    assert_eq!(snapshot.metadata_basis, MetadataBasis::ClonePreserved);
    assert_eq!(snapshot.metadata_integrity, recorded.clone);
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_is_reused_while_unchanged_without_rewriting_its_snapshot() {
    let (_dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let before = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert_eq!(before.metadata_basis, MetadataBasis::ClonePreserved);

    let reused = repopulate(&store, &object, &sri, &key);

    assert!(!reused.freshly_populated);
    assert_eq!(read_link_tree_snapshot(&entry.link_dir).unwrap(), before);
}

#[cfg(unix)]
fn edit_keeping_size_and_mtime(path: &Path, bytes: &[u8]) {
    let modified = std::fs::metadata(path).unwrap().modified().unwrap();
    std::fs::write(path, bytes).unwrap();
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_links_tree_check_catches_an_edit_kept_to_its_size_and_mtime() {
    let (_dir, _store, _object, _, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'tampered';\n",
    );
    let measured = crate::v2::tree_hash::compute_tree_clone_check(&pkg_dir, false, false).unwrap();
    assert_eq!(
        measured.clone, snapshot.metadata_integrity,
        "the edit keeps every clone-preserved attribute"
    );

    let hit = clone_preserved_link_reuse(
        &entry.link_dir,
        &pkg_dir,
        &snapshot,
        false,
        true,
        TRUSTED_CLONES,
        None,
        None,
    )
    .unwrap();

    assert!(hit.is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_with_an_unchanged_package_root_is_reused_without_walking_its_tree() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let (_dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let before = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    // Only a walk of the tree sees this edit.
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'disabled';\n",
    );

    let reused = repopulate(&store, &object, &sri, &key);

    assert!(!reused.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("lib/index.js")).unwrap(),
        b"module.exports = 'disabled';\n"
    );
    assert_eq!(read_link_tree_snapshot(&entry.link_dir).unwrap(), before);
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_whose_snapshot_was_forgotten_before_an_in_place_write_is_rebuilt() {
    let (_dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);

    assert!(crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir).unwrap());
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'partial!';\n",
    );
    let repaired = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate(&store, &object, &sri, &key)
    };

    assert!(repaired.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("lib/index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_is_checked_in_full_once_its_store_switches_to_tree_policy() {
    let (dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'disabled';\n",
    );
    drop(store);
    seed_object_tree_baseline(&object.path, &sri);
    let tree_store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Tree,
        crate::SecurityAnalysisPolicy::Disabled,
    );

    let repaired = repopulate(&tree_store, &object, &sri, &key);

    assert!(repaired.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("lib/index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
}

/// A link whose strict snapshot holds a guard past the racily clean window,
/// as a reinstall two seconds after the install leaves it: later reuses
/// trust that guard without walking the tree.
#[cfg(unix)]
fn trusted_strict_link() -> (
    tempfile::TempDir,
    Store,
    ExtractedObject,
    String,
    Arc<GraphKey>,
    LinkEntry,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    )
    .without_direct_link_rename();
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"trusted","version":"1.0.0"}"#),
        ("lib/index.js", b"module.exports = 'original';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("trusted", "1.0.0");
    let entry = repopulate_any(&store, &object, &sri, &key);
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    let mut guard = crate::v2::integrity::read_shallow_package_guard(&pkg_dir).unwrap();
    guard.captured_at_nanos = guard.captured_at_nanos.map(|captured| {
        captured + 3 * crate::v2::integrity::SHALLOW_GUARD_RACILY_CLEAN_WINDOW_NANOS
    });
    let metadata = crate::v2::tree_hash::compute_tree_metadata_integrities(&pkg_dir).unwrap();
    crate::v2::integrity::refresh_link_snapshot_shallow_guard_with_guard_best_effort(
        &entry.link_dir,
        &read_link_tree_snapshot(&entry.link_dir).unwrap(),
        &metadata.metadata,
        Some(&metadata.metadata_no_ctime),
        guard,
    );
    let trusted = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert_eq!(trusted.metadata_basis, MetadataBasis::Strict);
    assert!(
        trusted
            .shallow_guard()
            .is_some_and(|guard| guard.is_non_racy())
    );
    (dir, store, object, sri, key, entry)
}

#[cfg(unix)]
fn repopulate_any(
    store: &Store,
    object: &ExtractedObject,
    sri: &str,
    key: &Arc<GraphKey>,
) -> LinkEntry {
    store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(key),
            source_sri: sri.to_owned(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap()
}

/// Add a file to the package root and put the directory's modification time
/// back, which leaves only its change time moved.
#[cfg(unix)]
fn add_root_file_keeping_directory_mtime(pkg_dir: &Path) {
    let modified = std::fs::metadata(pkg_dir).unwrap().modified().unwrap();
    std::fs::write(pkg_dir.join("added.js"), b"module.exports = 'added';\n").unwrap();
    std::fs::set_times(pkg_dir, std::fs::FileTimes::new().set_modified(modified)).unwrap();
    assert_eq!(
        std::fs::metadata(pkg_dir).unwrap().modified().unwrap(),
        modified
    );
}

#[cfg(unix)]
#[test]
fn a_trusted_link_whose_snapshot_was_forgotten_before_an_in_place_write_is_rebuilt() {
    let (_dir, store, object, sri, key, entry) = trusted_strict_link();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);

    assert!(crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir).unwrap());
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'partial!';\n",
    );
    let repaired = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate_any(&store, &object, &sri, &key)
    };

    assert!(repaired.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("lib/index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
}

#[cfg(unix)]
#[test]
fn a_link_whose_snapshot_was_forgotten_is_checked_by_content_even_under_restored_store_trust() {
    let (_dir, store, object, sri, key, entry) = trusted_strict_link();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);

    assert!(crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir).unwrap());
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'partial!';\n",
    );
    let repaired = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(true));
        repopulate_any(&store, &object, &sri, &key)
    };

    assert!(repaired.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("lib/index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
}

#[cfg(unix)]
#[test]
fn a_link_whose_snapshot_was_forgotten_is_kept_after_a_content_check_when_unchanged() {
    let (_dir, store, object, sri, key, entry) = trusted_strict_link();

    assert!(crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir).unwrap());
    let reused = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate_any(&store, &object, &sri, &key)
    };

    assert!(!reused.freshly_populated);
    assert_eq!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .metadata_basis,
        MetadataBasis::Strict
    );
}

#[cfg(unix)]
#[test]
fn a_trusted_link_with_a_file_added_to_its_root_is_rebuilt_even_with_the_directory_mtime_put_back()
{
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let (_dir, store, object, sri, key, entry) = trusted_strict_link();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    add_root_file_keeping_directory_mtime(&pkg_dir);

    let repaired = repopulate_any(&store, &object, &sri, &key);

    assert!(repaired.freshly_populated);
    assert!(!pkg_dir.join("added.js").exists());
}

#[cfg(unix)]
#[test]
fn forgetting_a_link_snapshot_removes_it_and_then_has_nothing_to_do() {
    let (_dir, _store, _object, _, _, entry) = trusted_strict_link();

    assert!(crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir).unwrap());

    assert!(read_link_tree_snapshot(&entry.link_dir).is_none());
    assert!(!crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir).unwrap());
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_whose_package_json_changed_after_the_clone_is_rebuilt() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let (_dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    edit_keeping_size_and_mtime(
        &pkg_dir.join("package.json"),
        br#"{"name":"cloned","version":"9.0.0"}"#,
    );

    let repaired = repopulate(&store, &object, &sri, &key);

    assert!(repaired.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("package.json")).unwrap(),
        br#"{"name":"cloned","version":"1.0.0"}"#
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_with_a_file_added_to_its_root_is_rebuilt_even_with_the_directory_mtime_put_back() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let (_dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    add_root_file_keeping_directory_mtime(&pkg_dir);

    let repaired = repopulate(&store, &object, &sri, &key);

    assert!(repaired.freshly_populated);
    assert!(!pkg_dir.join("added.js").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_whose_package_directory_changed_after_the_capture_is_checked_by_content() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let (_dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    // Setting the same mode moves only the directory's own change time.
    let permissions = std::fs::metadata(&pkg_dir).unwrap().permissions();
    std::fs::set_permissions(&pkg_dir, permissions).unwrap();

    let reused = repopulate(&store, &object, &sri, &key);

    assert!(!reused.freshly_populated);
    assert_eq!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .metadata_basis,
        MetadataBasis::Strict,
        "the content check, not the clone's guard, accepted the link"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_snapshot_captured_after_now_is_checked_by_content() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let (_dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let mut snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    snapshot.snapshot_captured_at_nanos =
        Some(crate::v2::integrity::now_nanos() + 3_600_000_000_000);
    crate::v2::integrity::write_link_snapshot_value(&entry.link_dir, &snapshot).unwrap();

    let reused = repopulate(&store, &object, &sri, &key);

    assert!(!reused.freshly_populated);
    assert_eq!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .metadata_basis,
        MetadataBasis::Strict,
        "a clock set back since the capture would let later edits look older"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_whose_package_directory_changed_after_the_capture_is_not_trusted() {
    use std::os::unix::fs::MetadataExt as _;

    let (_dir, _store, _object, _, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    std::thread::sleep(std::time::Duration::from_millis(2));
    // Setting the same mode moves only the directory's own change time.
    let permissions = std::fs::metadata(&pkg_dir).unwrap().permissions();
    std::fs::set_permissions(&pkg_dir, permissions).unwrap();
    let metadata = std::fs::metadata(&pkg_dir).unwrap();
    let changed = i128::from(metadata.ctime()) * 1_000_000_000 + i128::from(metadata.ctime_nsec());
    assert!(changed > snapshot.snapshot_captured_at_nanos.unwrap());
    let measured = crate::v2::tree_hash::compute_tree_clone_check(&pkg_dir, false, false).unwrap();
    assert_eq!(measured.clone, snapshot.metadata_integrity);
    assert!(measured.max_change_time_nanos <= snapshot.snapshot_captured_at_nanos.unwrap());

    let hit = clone_preserved_link_reuse(
        &entry.link_dir,
        &pkg_dir,
        &snapshot,
        false,
        true,
        TRUSTED_CLONES,
        None,
        None,
    )
    .unwrap();

    assert!(hit.is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_links_walk_refuses_a_change_time_equal_to_the_capture() {
    let (_dir, _store, _object, _, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let mut snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    assert!(
        clone_preserved_link_reuse(
            &entry.link_dir,
            &pkg_dir,
            &snapshot,
            false,
            true,
            TRUSTED_CLONES,
            None,
            None
        )
        .unwrap()
        .is_some()
    );
    let measured = crate::v2::tree_hash::compute_tree_clone_check(&pkg_dir, false, false).unwrap();
    snapshot.snapshot_captured_at_nanos = Some(measured.max_change_time_nanos);

    let hit = clone_preserved_link_reuse(
        &entry.link_dir,
        &pkg_dir,
        &snapshot,
        false,
        true,
        TRUSTED_CLONES,
        None,
        None,
    )
    .unwrap();

    assert!(
        hit.is_none(),
        "a change time equal to the capture could hide a change right after it"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_clone_snapshot_with_an_empty_clone_window_is_not_valid() {
    let (_dir, _store, _object, _, _, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let mut snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert!(snapshot.is_valid());

    snapshot.cloned_after_nanos = snapshot.snapshot_captured_at_nanos;

    assert!(!snapshot.is_valid());
}

#[cfg(target_os = "macos")]
#[test]
fn a_clone_walked_past_the_racy_window_by_a_store_distrusting_guards_is_walked_again_by_the_next() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let (dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    drop(store);
    let open = || {
        Store::at_with_policies(
            dir.path(),
            ObjectIntegrityPolicy::Source,
            crate::SecurityAnalysisPolicy::Disabled,
        )
    };
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    std::thread::sleep(std::time::Duration::from_nanos(
        crate::v2::integrity::SHALLOW_GUARD_RACILY_CLEAN_WINDOW_NANOS as u64 + 200_000_000,
    ));

    let reused = repopulate(&open().distrusting_clone_guards(), &object, &sri, &key);

    assert!(!reused.freshly_populated);
    assert!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .shallow_guard()
            .is_none()
    );
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'patched!';\n",
    );
    assert!(repopulate(&open(), &object, &sri, &key).freshly_populated);
}

#[cfg(unix)]
#[test]
fn a_store_distrusting_clone_guards_records_no_guard_for_an_entry_it_checks_by_content() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    let (dir, store, object, sri, key, entry) = trusted_strict_link();
    drop(store);
    let open = || {
        Store::at_with_policies(
            dir.path(),
            ObjectIntegrityPolicy::Source,
            crate::SecurityAnalysisPolicy::Disabled,
        )
        .without_direct_link_rename()
    };
    assert!(crate::v2::integrity::forget_link_tree_snapshot(&entry.link_dir).unwrap());

    let reused = repopulate_any(&open().distrusting_clone_guards(), &object, &sri, &key);

    assert!(!reused.freshly_populated);
    assert!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .shallow_guard()
            .is_none()
    );
}

#[cfg(target_os = "macos")]
fn link_cloned_by_a_store_distrusting_clone_guards() -> (
    tempfile::TempDir,
    ExtractedObject,
    String,
    Arc<GraphKey>,
    LinkEntry,
) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    )
    .distrusting_clone_guards();
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"scripted","version":"1.0.0"}"#),
        ("lib/index.js", b"module.exports = 'original';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("scripted", "1.0.0");
    let entry = repopulate(&store, &object, &sri, &key);
    (dir, object, sri, key, entry)
}

#[cfg(target_os = "macos")]
#[test]
fn a_store_distrusting_clone_guards_records_clone_snapshots_without_a_guard() {
    let (_dir, _object, _, _, entry) = link_cloned_by_a_store_distrusting_clone_guards();

    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();

    assert_eq!(snapshot.metadata_basis, MetadataBasis::ClonePreserved);
    assert!(snapshot.shallow_guard().is_none());
    assert!(snapshot.snapshot_captured_at_nanos.is_some());
}

#[cfg(target_os = "macos")]
#[test]
fn a_clone_snapshot_recorded_without_a_guard_is_walked_before_a_trusting_store_reuses_it() {
    let (dir, object, sri, key, entry) = link_cloned_by_a_store_distrusting_clone_guards();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    // What the project's own install script did after the clone.
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'patched!';\n",
    );
    let trusting = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );

    let repaired = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate(&trusting, &object, &sri, &key)
    };

    assert!(repaired.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("lib/index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
}

/// Replacing an edited link shows that something edits that package in
/// place, so the replacement is walked again on its next reuse, even by a
/// store that trusts guards.
#[cfg(target_os = "macos")]
#[test]
fn a_link_re_cloned_over_an_edited_entry_records_no_guard() {
    let (dir, object, sri, key, entry) = link_cloned_by_a_store_distrusting_clone_guards();
    edit_keeping_size_and_mtime(
        &link_entry_package_dir(&entry.link_dir, &key).join("lib/index.js"),
        b"module.exports = 'patched!';\n",
    );
    let trusting = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );

    let repaired = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate(&trusting, &object, &sri, &key)
    };

    assert!(repaired.freshly_populated);
    let snapshot = read_link_tree_snapshot(&repaired.link_dir).unwrap();
    assert_eq!(snapshot.metadata_basis, MetadataBasis::ClonePreserved);
    assert!(snapshot.shallow_guard().is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn a_fresh_link_cloned_by_a_store_trusting_guards_records_a_guard() {
    let (_dir, _store, _object, _, _, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);

    assert!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .shallow_guard()
            .is_some()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_whose_root_changed_is_refused_without_walking_its_tree() {
    use std::os::unix::fs::PermissionsExt as _;

    let (_dir, _store, _object, _, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    let permissions = std::fs::metadata(&pkg_dir).unwrap().permissions();
    std::fs::set_permissions(&pkg_dir, permissions).unwrap();
    // A walk of the tree would fail here.
    let lib = pkg_dir.join("lib");
    std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o000)).unwrap();

    let hit = clone_preserved_link_reuse(
        &entry.link_dir,
        &pkg_dir,
        &snapshot,
        false,
        true,
        TRUSTED_CLONES,
        None,
        None,
    );

    std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(hit.unwrap().is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn a_store_on_a_volume_with_coarse_change_times_checks_an_unchanged_clone_by_content() {
    let (dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    drop(store);
    let coarse = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    )
    .with_clone_change_times_trusted(false);

    let reused = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate(&coarse, &object, &sri, &key)
    };

    assert!(!reused.freshly_populated);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert_eq!(
        snapshot.metadata_basis,
        MetadataBasis::Strict,
        "the clone window can't vouch for a tree on such a volume"
    );
    assert!(
        snapshot.metadata_integrity_no_ctime.is_some(),
        "a content check, not the clone walk's heal, which records no ctime-free digest"
    );
}

/// A guard observed a microsecond after the capture: inside the racily clean
/// window, so a walk can't heal the snapshot to strict.
#[cfg(target_os = "macos")]
fn racy_observation(
    pkg_dir: &Path,
    snapshot: &crate::v2::integrity::TreeSnapshot,
) -> crate::v2::integrity::ShallowPackageGuard {
    let mut observed = crate::v2::integrity::read_shallow_package_guard(pkg_dir).unwrap();
    observed.captured_at_nanos = snapshot.snapshot_captured_at_nanos.map(|at| at + 1_000);
    assert!(!observed.is_non_racy());
    observed
}

#[cfg(target_os = "macos")]
const DISTRUSTED_CLONE_GUARDS: CloneTrust = CloneTrust {
    volume: true,
    non_racy_guard: false,
    guard: false,
};

#[cfg(target_os = "macos")]
#[test]
fn a_store_distrusting_clone_guards_drops_the_guard_of_a_clone_it_reuses_without_healing() {
    let (dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    drop(store);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);

    let hit = clone_preserved_link_reuse(
        &entry.link_dir,
        &pkg_dir,
        &snapshot,
        false,
        true,
        DISTRUSTED_CLONE_GUARDS,
        Some(racy_observation(&pkg_dir, &snapshot)),
        None,
    )
    .unwrap();

    assert!(hit.is_some_and(|hit| hit.deferred_heal.is_none()));
    let kept = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert_eq!(kept.metadata_basis, MetadataBasis::ClonePreserved);
    assert!(kept.shallow_guard().is_none());
    // What the project's own script then does, before another project's
    // install that trusts clone guards.
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'patched!';\n",
    );
    let trusting = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let repaired = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate(&trusting, &object, &sri, &key)
    };

    assert!(repaired.freshly_populated);
}

#[cfg(target_os = "macos")]
#[test]
fn a_store_distrusting_clone_guards_drops_a_guard_under_the_lock_when_it_walked_without_it() {
    let (_dir, _store, _object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);

    let hit = clone_preserved_link_reuse(
        &entry.link_dir,
        &pkg_dir,
        &snapshot,
        false,
        false,
        DISTRUSTED_CLONE_GUARDS,
        Some(racy_observation(&pkg_dir, &snapshot)),
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(read_link_tree_snapshot(&entry.link_dir).unwrap(), snapshot);
    let heal = *hit.deferred_heal.unwrap();

    assert!(
        apply_deferred_link_snapshot_heal(&entry.link_dir, &pkg_dir, &key, &sri, &[], None, &heal)
            .unwrap()
            .is_some()
    );
    assert!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .shallow_guard()
            .is_none()
    );
    assert!(
        apply_deferred_link_snapshot_heal(&entry.link_dir, &pkg_dir, &key, &sri, &[], None, &heal)
            .unwrap()
            .is_none(),
        "a snapshot changed since the walk is checked again under the lock"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_store_on_a_volume_with_coarse_change_times_gives_cloned_links_strict_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    )
    .with_clone_change_times_trusted(false);
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"coarse","version":"1.0.0"}"#),
        ("lib/index.js", b"module.exports = 'original';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    let entry = repopulate(&store, &object, &sri, &arc_key("coarse", "1.0.0"));

    assert_eq!(
        read_link_tree_snapshot(&entry.link_dir)
            .unwrap()
            .metadata_basis,
        MetadataBasis::Strict
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_store_on_a_volume_with_coarse_change_times_walks_a_clone_snapshot_before_trusting_it() {
    let (dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    drop(store);
    let coarse = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    )
    .with_clone_change_times_trusted(false);
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    edit_keeping_size_and_mtime(
        &pkg_dir.join("lib/index.js"),
        b"module.exports = 'disabled';\n",
    );

    let repaired = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate(&coarse, &object, &sri, &key)
    };

    assert!(repaired.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("lib/index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_snapshot_captured_after_now_is_not_trusted() {
    let (_dir, _store, _object, _, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let mut snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    snapshot.snapshot_captured_at_nanos =
        Some(crate::v2::integrity::now_nanos() + 3_600_000_000_000);

    let hit = clone_preserved_link_reuse(
        &entry.link_dir,
        &pkg_dir,
        &snapshot,
        false,
        true,
        TRUSTED_CLONES,
        None,
        None,
    )
    .unwrap();

    assert!(
        hit.is_none(),
        "a clock set back since the capture would let later edits look older"
    );
}

#[test]
fn a_store_file_written_into_an_object_after_its_publish_never_reaches_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"late-cache","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    // What another process with analysis on writes into the shared object.
    std::fs::write(object.path.join(".lpm-security.json"), b"{}").unwrap();
    let key = arc_key("late-cache", "1.0.0");

    let entry = store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri,
                object_dir: object.path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            &object,
        )
        .unwrap();

    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    assert!(pkg_dir.join("index.js").is_file());
    assert!(std::fs::symlink_metadata(pkg_dir.join(".lpm-security.json")).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_whose_package_directory_was_swapped_for_a_look_alike_is_repaired() {
    let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    )
    .without_direct_link_rename();
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"swapped","version":"1.0.0"}"#),
        ("lib/index.js", b"module.exports = 'original';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    // Staged before the clone: the object's names, sizes, modes and
    // modification times, with different bytes.
    let staged = dir.path().join("staged");
    for (relative, bytes) in [
        (
            "package.json",
            &br#"{"name":"swapped","version":"1.0.0"}"#[..],
        ),
        ("lib/index.js", &b"module.exports = 'tampered';\n"[..]),
    ] {
        let source = object.path.join(relative);
        let target = staged.join(relative);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, bytes).unwrap();
        let metadata = std::fs::metadata(&source).unwrap();
        std::fs::set_permissions(&target, metadata.permissions()).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(metadata.modified().unwrap())
            .unwrap();
    }
    for relative in ["", "lib"] {
        let mode = std::fs::metadata(object.path.join(relative))
            .unwrap()
            .permissions()
            .mode();
        std::fs::set_permissions(staged.join(relative), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(10));
    let key = arc_key("swapped", "1.0.0");
    let entry = repopulate(&store, &object, &sri, &key);
    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    std::fs::rename(&pkg_dir, dir.path().join("clone")).unwrap();
    std::fs::rename(&staged, &pkg_dir).unwrap();
    assert_eq!(
        crate::v2::tree_hash::compute_tree_clone_check(&pkg_dir, false, false)
            .unwrap()
            .clone,
        snapshot.metadata_integrity,
        "the look-alike keeps every clone-preserved attribute"
    );

    let repaired = repopulate(&store, &object, &sri, &key);

    assert!(repaired.freshly_populated);
    assert_eq!(
        std::fs::read(pkg_dir.join("lib/index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_cloned_link_past_the_racy_window_is_reused_on_its_guard_and_keeps_its_clone_snapshot() {
    let (_dir, store, object, sri, key, entry) =
        clone_preserved_fixture(ObjectIntegrityPolicy::Source);
    let before = read_link_tree_snapshot(&entry.link_dir).unwrap();
    std::thread::sleep(std::time::Duration::from_nanos(
        crate::v2::integrity::SHALLOW_GUARD_RACILY_CLEAN_WINDOW_NANOS as u64 + 200_000_000,
    ));

    let reused = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        repopulate(&store, &object, &sri, &key)
    };

    assert!(!reused.freshly_populated);
    assert_eq!(read_link_tree_snapshot(&entry.link_dir).unwrap(), before);
}

#[cfg(target_os = "macos")]
#[test]
fn a_source_store_records_clone_digests_only_for_objects_extracted_under_source_policy() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Disabled,
    );
    for (manifest, policy, records_clone_digests) in [
        (
            br#"{"name":"tree-extracted","version":"1.0.0"}"#.as_slice(),
            ObjectIntegrityPolicy::Tree,
            false,
        ),
        (
            br#"{"name":"source-extracted","version":"1.0.0"}"#.as_slice(),
            ObjectIntegrityPolicy::Source,
            true,
        ),
    ] {
        let tarball = build_test_tarball(&[("package.json", manifest), ("index.js", b"x\n")]);

        let (object, _, _) = store
            .extract_object_from_bytes_with_policy(&tarball, None, policy)
            .unwrap();

        assert_eq!(
            read_object_tree_snapshot(&object.path)
                .and_then(|snapshot| snapshot.clone_preserved)
                .is_some(),
            records_clone_digests,
            "{policy:?}"
        );
    }
}

#[test]
fn a_clone_snapshot_is_not_written_when_its_clone_started_after_the_guard_was_taken() {
    let dir = tempfile::tempdir().unwrap();
    let link_dir = dir.path().join("link");
    let package_dir = link_dir.join("node_modules/pkg");
    std::fs::create_dir_all(&package_dir).unwrap();
    std::fs::write(package_dir.join("package.json"), b"{}").unwrap();
    let preserved = crate::v2::tree_hash::ClonePreservedDigests {
        clone: "sha256-clone".to_owned(),
        restored: "sha256-restored".to_owned(),
    };
    let after_the_guard = crate::v2::integrity::now_nanos() + 3_600_000_000_000;

    let written = build_clone_preserved_link_snapshot(
        &package_dir,
        "sha256-content",
        &preserved,
        after_the_guard,
        true,
    )
    .is_some();

    assert!(!written);
    assert!(read_link_tree_snapshot(&link_dir).is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn tree_policy_links_keep_walking_their_own_metadata() {
    let (_dir, _store, _object, _, _, entry) = clone_preserved_fixture(ObjectIntegrityPolicy::Tree);

    let snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();

    assert_eq!(snapshot.metadata_basis, MetadataBasis::Strict);
}

#[cfg(unix)]
#[test]
fn local_source_object_ignores_trust_restored_store_and_object_snapshot_refuses_symlink_integrity()
{
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"local-src","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'orig';\n"),
    ]);
    let (object, sri) = extract_source_object_with_tree_baseline(&store, &tarball);
    // Local-source objects keep their identity in their tree.
    move_object_identity_into_tree(&object.path);
    // Mark the object as local-source (forces Tree integrity even under Source policy).
    let local_sentinel = crate::v2::integrity::local_source_sentinel_path(&object.path).unwrap();
    std::fs::create_dir_all(local_sentinel.parent().unwrap()).unwrap();
    std::fs::write(&local_sentinel, b"1").unwrap();

    let key = arc_key("local-src", "1.0.0");
    let first = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    let index_path = pkg_dir.join("index.js");
    let orig_mtime = std::fs::metadata(&index_path).unwrap().modified().unwrap();

    // Mutate bytes keeping identical length and mtime (shifts ctime only).
    std::fs::write(&index_path, b"module.exports = 'hack';\n").unwrap();
    std::fs::set_times(
        &index_path,
        std::fs::FileTimes::new().set_modified(orig_mtime),
    )
    .unwrap();

    let _trust = crate::v2::integrity::override_trust_restored_store_for_test(Some(true));
    let reused = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(
        reused.freshly_populated,
        "local-source link entry uses Tree integrity and must reject ctime-only mutation even with LPM_TRUST_RESTORED_STORE=1"
    );
    assert_eq!(
        std::fs::read(&index_path).unwrap(),
        b"module.exports = 'orig';\n"
    );

    // Symlinked `.integrity` marker must be refused by `object_snapshot_matches_live_object`.
    let obj_snapshot = read_tree_snapshot(&object.path).unwrap();
    assert!(object_snapshot_matches_live_object(&object.path, &sri, &obj_snapshot).unwrap());
    let outside_marker = dir.path().join("outside-integrity");
    std::fs::write(&outside_marker, &sri).unwrap();
    let integrity_path = object.path.join(".integrity");
    std::fs::remove_file(&integrity_path).unwrap();
    std::os::unix::fs::symlink(&outside_marker, &integrity_path).unwrap();
    assert!(
        !object_snapshot_matches_live_object(&object.path, &sri, &obj_snapshot).unwrap(),
        "symlinked .integrity marker must be refused"
    );
}

#[cfg(unix)]
#[test]
fn deferred_link_snapshot_heal_rejects_sidecar_and_sibling_link_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_object_integrity_policy(dir.path(), ObjectIntegrityPolicy::Source);
    let dep_tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"dep-a","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (dep_object, dep_sri, _) = store
        .extract_object_from_bytes_with_policy(&dep_tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let dep_key = arc_key("dep-a", "1.0.0");
    let dep_entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&dep_key),
            source_sri: dep_sri,
            object_dir: dep_object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(dep_entry.freshly_populated);

    let root_tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"root-a","version":"1.0.0"}"#),
        ("index.js", b"module.exports = require('dep-a');\n"),
    ]);
    let (root_object, root_sri, _) = store
        .extract_object_from_bytes_with_policy(&root_tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let root_key = arc_key("root-a", "1.0.0");
    let deps = vec![DepLink {
        local: "dep-a".to_string(),
        target: Arc::clone(&dep_key),
    }];
    let first = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&root_key),
            source_sri: root_sri.clone(),
            object_dir: root_object.path,
            deps: deps.clone(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &root_key);
    let expected_meta = compute_tree_metadata_integrity(&pkg_dir).unwrap();
    let snapshot = read_link_tree_snapshot(&first.link_dir).unwrap();
    let observed_guard = crate::v2::integrity::read_shallow_package_guard(&pkg_dir).unwrap();
    let heal = DeferredLinkSnapshotHeal::ShallowGuard {
        snapshot: Box::new(snapshot),
        expected_metadata: expected_meta,
        expected_no_ctime: None,
        observed_guard,
    };

    // Unchanged entry accepts the deferred heal.
    assert!(
        apply_deferred_link_snapshot_heal(
            &first.link_dir,
            &pkg_dir,
            &root_key,
            &root_sri,
            &deps,
            None,
            &heal,
        )
        .unwrap()
        .is_some()
    );

    // Mutate the sibling dependency link without touching the package subtree.
    let sibling_link = first.link_dir.join(LINK_NODE_MODULES).join("dep-a");
    std::fs::remove_file(&sibling_link).unwrap();
    std::os::unix::fs::symlink(dir.path(), &sibling_link).unwrap();
    assert!(
        apply_deferred_link_snapshot_heal(
            &first.link_dir,
            &pkg_dir,
            &root_key,
            &root_sri,
            &deps,
            None,
            &heal,
        )
        .unwrap()
        .is_none(),
        "deferred snapshot heal must reject a mutated sibling dependency link"
    );

    // Restore sibling link and mutate the link sidecar metadata.
    std::fs::remove_file(&sibling_link).unwrap();
    let (_, expected_target) =
        sibling_link_paths(&first.link_dir.join(LINK_NODE_MODULES), &deps[0], &root_key).unwrap();
    std::os::unix::fs::symlink(&expected_target, &sibling_link).unwrap();
    let sidecar_path = first.link_dir.join(LINK_META_FILENAME);
    let mut sidecar_text = std::fs::read_to_string(&sidecar_path).unwrap();
    sidecar_text = sidecar_text.replace(&root_sri, "sha512-tampered");
    std::fs::write(&sidecar_path, sidecar_text).unwrap();
    assert!(
        apply_deferred_link_snapshot_heal(
            &first.link_dir,
            &pkg_dir,
            &root_key,
            &root_sri,
            &deps,
            None,
            &heal,
        )
        .unwrap()
        .is_none(),
        "deferred snapshot heal must reject a mutated link sidecar"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn read_only_store_reuses_link_entry_when_lock_file_already_exists() {
    use std::os::unix::fs::PermissionsExt as _;

    let staging = tempfile::tempdir().unwrap();
    let store =
        Store::at_with_object_integrity_policy(staging.path(), ObjectIntegrityPolicy::Source);
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"ro-locked","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'ro';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("ro-locked", "1.0.0");
    let populated = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(populated.freshly_populated);
    let lock_file = store
        .paths()
        .build_entry_lock_path(&key.digest_hex())
        .unwrap();
    assert!(lock_file.is_file(), "populated entry must have a lock file");
    // Widen locks dir to 0o755 so hardening attempts chmod on the read-only mount.
    std::fs::set_permissions(
        store.paths().build_entry_locks_root(),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    let image_root = tempfile::tempdir().unwrap();
    let image_path = image_root.path().join("store.dmg");
    let mount_point = image_root.path().join("mnt");
    std::fs::create_dir_all(&mount_point).unwrap();
    let src_folder = staging.path().to_str().expect("utf8 staging path");
    let ro_image = lpm_common::test_disk_image::AttachedImage::new(
        &image_path,
        &mount_point,
        &[
            "-srcfolder",
            src_folder,
            "-fs",
            "APFS",
            "-format",
            "UDRO",
            "-volname",
            "lpm-ro-store",
        ],
        &["-readonly"],
    );
    let ro_store =
        Store::at_with_object_integrity_policy(ro_image.path(), ObjectIntegrityPolicy::Source);
    let ro_object_dir = ro_store.paths().object_dir(&sri).unwrap();
    let reused = ro_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri,
            object_dir: ro_object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .expect("read-only store must reuse a valid link entry even when its lock file exists");
    assert!(!reused.freshly_populated);
}

#[test]
fn extract_object_from_pipelined_stream_preserves_extraction_error_when_cancelled() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct CancellableBytesReader {
        data: Vec<u8>,
        pos: usize,
        cancelled: Arc<AtomicBool>,
        yielded_interrupt: bool,
    }

    impl std::io::Read for CancellableBytesReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.cancelled.load(Ordering::Acquire) {
                if !self.yielded_interrupt {
                    self.yielded_interrupt = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "cancelled",
                    ));
                }
                return Ok(0);
            }
            let remaining = &self.data[self.pos..];
            if remaining.is_empty() {
                return Ok(0);
            }
            let take = remaining.len().min(buf.len()).min(256);
            buf[..take].copy_from_slice(&remaining[..take]);
            self.pos += take;
            Ok(take)
        }
    }

    // Build a valid gzipped tar containing an unsafe path traversal entry followed
    // by trailing bytes so extraction fails mid-stream and cancels the input.
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut header = tar::Header::new_gnu();
        header.set_size(5);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_link(&mut header, "package/escape", "../../etc/passwd")
            .unwrap();
        let mut big_header = tar::Header::new_gnu();
        let big_payload = vec![b'x'; 64 * 1024];
        big_header.set_size(big_payload.len() as u64);
        big_header.set_mode(0o644);
        big_header.set_cksum();
        builder
            .append_data(&mut big_header, "package/data.txt", big_payload.as_slice())
            .unwrap();
        builder.finish().unwrap();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &tar_buf).unwrap();
    let tgz = encoder.finish().unwrap();
    let expected_sri =
        Integrity::from_bytes(lpm_common::integrity::HashAlgorithm::Sha512, &tgz).to_string();

    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel_flag = Arc::clone(&cancelled);
    let reader = CancellableBytesReader {
        data: tgz,
        pos: 0,
        cancelled,
        yielded_interrupt: false,
    };

    let err = store
        .extract_object_from_pipelined_stream(reader, Some(&expected_sri), 1024 * 1024, move || {
            cancel_flag.store(true, Ordering::Release)
        })
        .unwrap_err();
    assert!(
        !matches!(err, LpmError::IntegrityMismatch { .. }),
        "cancelled pipelined extraction must report the extraction error, not IntegrityMismatch: {err:?}"
    );
}

#[test]
fn extract_object_from_verified_file_enforces_max_compressed_size_ceiling() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let payload = br#"{"name":"capped","version":"1.0.0"}"#;
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "package/package.json", payload.as_slice())
            .unwrap();
        builder.finish().unwrap();
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &tar_buf).unwrap();
    let tgz = encoder.finish().unwrap();
    let sri = Integrity::from_bytes(lpm_common::integrity::HashAlgorithm::Sha256, &tgz).to_string();
    let archive_path = tmp.path().join("capped.tgz");
    std::fs::write(&archive_path, &tgz).unwrap();

    let file = std::fs::File::open(&archive_path).unwrap();
    let err = store
        .extract_object_from_verified_file(file, &sri, Some((tgz.len() - 1) as u64))
        .unwrap_err();
    assert!(
        err.to_string().contains("exceeds local-tarball ceiling"),
        "expected byte-ceiling error, got: {err}"
    );
    assert!(store.reusable_object_dir(&sri).unwrap().is_none());
}

#[test]
fn extract_object_from_bytes_with_fresh_integrity_extracts_and_rejects_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let tgz = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"in-mem\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 42;\n"),
    ]);
    let sha512_sri =
        Integrity::from_bytes(lpm_common::integrity::HashAlgorithm::Sha512, &tgz).to_string();
    let sha256_sri =
        Integrity::from_bytes(lpm_common::integrity::HashAlgorithm::Sha256, &tgz).to_string();

    let (object, sri, _, _) = store
        .extract_object_from_bytes_with_fresh_integrity_timed(&tgz, &sha512_sri, Some(&sha256_sri))
        .expect("matching sha256 declaration and sha512 canonical key should extract");
    assert_eq!(sri, sha512_sri);
    assert_eq!(
        std::fs::read_to_string(object.path.join("index.js")).unwrap(),
        "module.exports = 42;\n"
    );

    let bad_sha256 =
        Integrity::from_bytes(lpm_common::integrity::HashAlgorithm::Sha256, b"wrong").to_string();
    let err = store
        .extract_object_from_bytes_with_fresh_integrity_timed(&tgz, &sha512_sri, Some(&bad_sha256))
        .unwrap_err();
    assert!(
        matches!(err, LpmError::IntegrityMismatch { .. }),
        "expected IntegrityMismatch, got: {err}"
    );
}

#[test]
fn a_linked_directory_entry_links_its_folder_and_is_reused_until_the_folder_changes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let first = dir.path().join("members/first");
    let second = dir.path().join("members/second");
    for member in [&first, &second] {
        std::fs::create_dir_all(member).unwrap();
        std::fs::write(
            member.join("package.json"),
            b"{\"name\":\"@scope/member\",\"version\":\"1.0.0\"}",
        )
        .unwrap();
    }
    // Installs link a member's canonical path: on Windows a verbatim
    // `\\?\` path, which a link reads back in another spelling.
    let first = std::fs::canonicalize(&first).unwrap();
    let second = std::fs::canonicalize(&second).unwrap();
    let key = arc_key("@scope/member", "1.0.0");
    let request = |directory: &Path| LinkedDirectoryEntryRequest {
        graph_key: Arc::clone(&key),
        source_sri: synthetic_sri(b"linked-directory-entry"),
        directory: directory.to_path_buf(),
        platform: Arc::new(sample_meta_platform()),
    };
    let package_dir = store.paths().link_package_dir(&key);

    let created = store
        .populate_linked_directory_entry(request(&first))
        .unwrap();
    assert!(created.freshly_populated);
    let links_to = |directory: &Path| {
        lpm_common::link_targets_equivalent(
            &std::fs::read_link(&package_dir).unwrap(),
            &package_dir,
            directory,
        )
    };
    assert!(links_to(&first));
    let meta = LinkMeta::read_from(&store.paths().link_dir(&key)).unwrap();
    assert!(meta.linked_directory);
    assert!(meta.deps.is_empty());
    assert_eq!(meta.graph_key_digest_hex, key.digest_hex());

    let reused = store
        .populate_linked_directory_entry(request(&first))
        .unwrap();
    assert!(!reused.freshly_populated);

    let replaced = store
        .populate_linked_directory_entry(request(&second))
        .unwrap();
    assert!(replaced.freshly_populated);
    assert!(links_to(&second));
}

#[test]
#[cfg(unix)]
fn a_linked_directory_entry_never_reuses_an_entry_whose_sidecar_records_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let member = dir.path().join("members/member");
    std::fs::create_dir_all(&member).unwrap();
    std::fs::write(
        member.join("package.json"),
        b"{\"name\":\"member\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    let key = arc_key("member", "1.0.0");
    let source_sri = synthetic_sri(b"linked-directory-copy-sidecar");
    let link_dir = store.paths().link_dir(&key);
    let package_dir = store.paths().link_package_dir(&key);
    std::fs::create_dir_all(package_dir.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&member, &package_dir).unwrap();
    LinkMeta::new(
        &key,
        source_sri.as_str(),
        store.paths().relative_object_path(&source_sri).unwrap(),
        Vec::new(),
        Arc::new(sample_meta_platform()),
    )
    .write_to(&link_dir)
    .unwrap();

    let entry = store
        .populate_linked_directory_entry(LinkedDirectoryEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri,
            directory: member.clone(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    assert!(entry.freshly_populated);
    assert!(LinkMeta::read_from(&link_dir).unwrap().linked_directory);
    assert_eq!(std::fs::read_link(&package_dir).unwrap(), member);
}

#[cfg(unix)]
fn local_source_with_package(dir: &Path) -> PathBuf {
    let source = dir.join("source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("package.json"),
        b"{\"name\":\"local-pkg\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    source.canonicalize().unwrap()
}

#[cfg(unix)]
#[test]
fn populating_a_local_source_never_writes_through_its_links_named_like_object_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let source = local_source_with_package(dir.path());
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    for name in [
        ".integrity",
        ".lpm-security.json",
        ".lpm-object-integrity",
        ".lpm-tree-snapshot.json",
    ] {
        std::os::unix::fs::symlink(outside.join(name), source.join(name)).unwrap();
    }

    let sri = synthetic_sri(b"populating_a_local_source_never_writes_through");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(
        std::fs::read_dir(&outside).unwrap().count(),
        0,
        "nothing is created where the folder's links point"
    );
    assert!(
        !object_dir
            .join(".integrity")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "the object's own metadata is a file the store wrote"
    );
}

#[cfg(unix)]
#[test]
fn a_local_source_link_out_of_the_folder_is_kept_as_a_link_not_read_through() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let source = local_source_with_package(dir.path());
    let secret = dir.path().join("secret.txt");
    std::fs::write(&secret, b"host file\n").unwrap();
    std::os::unix::fs::symlink(&secret, source.join("secret.txt")).unwrap();
    std::os::unix::fs::symlink("../missing/target", source.join("dangling")).unwrap();
    std::fs::write(source.join("inside.js"), b"inside\n").unwrap();
    std::os::unix::fs::symlink("inside.js", source.join("alias.js")).unwrap();

    let sri = synthetic_sri(b"a_local_source_link_out_of_the_folder");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    let escaping = object_dir.join("secret.txt");
    assert!(
        escaping
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "a link out of the folder stays a link"
    );
    assert_eq!(
        std::fs::read_link(&escaping).unwrap(),
        secret.canonicalize().unwrap()
    );
    assert_eq!(
        std::fs::read_link(object_dir.join("dangling")).unwrap(),
        source.join("../missing/target"),
        "a dangling link points where the source's link points, never back at the source's link"
    );
    assert_eq!(
        std::fs::read(object_dir.join("alias.js")).unwrap(),
        b"inside\n",
        "a link to a file inside the folder is copied as the file"
    );

    assert!(
        crate::v2::local_source::local_source_snapshot_matches(&source, &object_dir).unwrap(),
        "the copy matches the folder it was made from"
    );
}

#[cfg(unix)]
#[test]
fn a_link_to_a_directory_inside_the_folder_stays_inside_the_copy() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let source = local_source_with_package(dir.path());
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::write(source.join("sub/index.js"), b"sub\n").unwrap();
    std::os::unix::fs::symlink("sub", source.join("alias-dir")).unwrap();
    std::fs::create_dir_all(source.join("nested")).unwrap();
    std::os::unix::fs::symlink(source.join("sub"), source.join("nested/up")).unwrap();

    let sri = synthetic_sri(b"a_link_to_a_directory_inside_the_folder");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(
        std::fs::read_link(object_dir.join("alias-dir")).unwrap(),
        Path::new("sub")
    );
    assert_eq!(
        std::fs::read_link(object_dir.join("nested/up")).unwrap(),
        Path::new("../sub"),
        "an absolute link into the folder becomes a link inside the copy"
    );
    let copy = object_dir.canonicalize().unwrap();
    for link in ["alias-dir", "nested/up"] {
        assert!(
            object_dir
                .join(link)
                .canonicalize()
                .unwrap()
                .starts_with(&copy),
            "{link} resolves inside the copy, not back into the folder"
        );
    }
    assert!(
        crate::v2::local_source::local_source_snapshot_matches(&source, &object_dir).unwrap(),
        "the copy matches the folder it was made from"
    );
}

#[cfg(unix)]
#[test]
fn a_dangling_link_keeps_the_path_its_source_link_names() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let source = local_source_with_package(dir.path());
    let elsewhere = dir.path().canonicalize().unwrap().join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("deep/inner")).unwrap();
    std::os::unix::fs::symlink(elsewhere.join("deep/inner"), source.join("dir-link")).unwrap();
    // The system resolves `dir-link/..` to `elsewhere/deep`, not to the folder.
    std::os::unix::fs::symlink("dir-link/../missing", source.join("dangling")).unwrap();

    let sri = synthetic_sri(b"a_dangling_link_keeps_the_path");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    assert_eq!(
        std::fs::read_link(object_dir.join("dangling")).unwrap(),
        source.join("dir-link/../missing")
    );
    std::fs::write(elsewhere.join("deep/missing"), b"appeared\n").unwrap();
    assert_eq!(
        std::fs::read(object_dir.join("dangling")).unwrap(),
        b"appeared\n",
        "the copy's link reaches the file the folder's link reaches once it exists"
    );
}

#[test]
fn populating_a_local_source_leaves_out_case_variants_of_object_metadata_names() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let source = dir.path().join("source");
    std::fs::create_dir_all(source.join(".INTEGRITY")).unwrap();
    std::fs::write(
        source.join("package.json"),
        b"{\"name\":\"local-pkg\",\"version\":\"1.0.0\"}",
    )
    .unwrap();
    std::fs::write(source.join(".LPM-OBJECT-INTEGRITY"), b"package file").unwrap();
    std::fs::write(source.join(".Lpm-Tree-Snapshot.json"), b"package file").unwrap();
    std::fs::write(source.join(".LPM-SECURITY.JSON"), b"package file").unwrap();

    let sri = synthetic_sri(b"case_variants_of_object_metadata_names");
    for attempt in ["first", "again"] {
        let object_dir = store
            .populate_object_from_local_source(&source, &sri)
            .unwrap_or_else(|error| panic!("{attempt}: {error}"));
        let names: Vec<String> = std::fs::read_dir(&object_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        for variant in [
            ".INTEGRITY",
            ".LPM-OBJECT-INTEGRITY",
            ".Lpm-Tree-Snapshot.json",
            ".LPM-SECURITY.JSON",
        ] {
            assert!(
                !names.iter().any(|name| name == variant),
                "{attempt}: {variant} isn't copied: {names:?}"
            );
        }
        assert!(
            std::fs::read_to_string(object_dir.join(".integrity"))
                .unwrap()
                .contains(&sri),
            "{attempt}: the store's own metadata is intact"
        );
    }
}

#[cfg(unix)]
#[test]
fn an_object_fingerprinted_before_out_of_folder_links_were_kept_is_compared_by_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path().join("store"));
    let source = local_source_with_package(dir.path());
    let secret = dir.path().join("secret.txt");
    std::fs::write(&secret, b"host file\n").unwrap();
    std::os::unix::fs::symlink(&secret, source.join("secret.txt")).unwrap();
    let sri = synthetic_sri(b"an_object_fingerprinted_before_links_were_kept");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();

    // What an older store left: the outside file's content, and a fingerprint
    // without the representation it describes.
    std::fs::remove_file(object_dir.join("secret.txt")).unwrap();
    std::fs::write(object_dir.join("secret.txt"), b"host file\n").unwrap();
    write_tree_object_integrity(&object_dir).unwrap();
    let fingerprint_path = local_source_fingerprint_path(&object_dir).unwrap();
    let stored = std::fs::read_to_string(&fingerprint_path).unwrap();
    let digest = stored.trim().rsplit('-').next().unwrap();
    std::fs::write(&fingerprint_path, format!("sha256-{digest}\n")).unwrap();

    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    assert!(
        object_dir
            .join("secret.txt")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "the copy is made again with the link kept"
    );
}

#[cfg(unix)]
#[test]
fn an_entry_swapped_for_a_link_while_it_is_copied_brings_nothing_from_outside_the_folder() {
    use crate::v2::local_source::walk_hook::{self, Event};

    for swapped in ["sub", "file.js"] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path().join("store"));
        let source = local_source_with_package(dir.path());
        std::fs::create_dir_all(source.join("sub")).unwrap();
        std::fs::write(source.join("sub/a.js"), b"inside\n").unwrap();
        std::fs::write(source.join("file.js"), b"inside\n").unwrap();
        std::fs::create_dir_all(source.join("node_modules")).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("a.js"), b"outside secret\n").unwrap();
        std::fs::write(outside.join("file.js"), b"outside secret\n").unwrap();

        // Move the entry away and link the outside in its place once the walk
        // knows its kind, then put it back once the walk is past it.
        let entry = source.join(swapped);
        let parked = source.join("node_modules").join(swapped);
        let target = if swapped == "sub" {
            outside.clone()
        } else {
            outside.join("file.js")
        };
        let mut swapped_out = false;
        let _hook = walk_hook::set(move |event, path| {
            if path != entry {
                return;
            }
            match event {
                Event::BeforeOpening if !swapped_out => {
                    std::fs::rename(&entry, &parked).unwrap();
                    std::os::unix::fs::symlink(&target, &entry).unwrap();
                    swapped_out = true;
                }
                Event::AfterCopying if swapped_out => {
                    std::fs::remove_file(&entry).unwrap();
                    std::fs::rename(&parked, &entry).unwrap();
                }
                _ => {}
            }
        });

        let sri = synthetic_sri(format!("an_entry_swapped_for_a_link {swapped}").as_bytes());
        if let Ok(object_dir) = store.populate_object_from_local_source(&source, &sri) {
            let mut pending = vec![object_dir];
            while let Some(path) = pending.pop() {
                let metadata = path.symlink_metadata().unwrap();
                if metadata.is_dir() {
                    pending.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
                } else if metadata.is_file() {
                    assert_ne!(
                        std::fs::read(&path).unwrap(),
                        b"outside secret\n",
                        "{swapped}: {} holds a file from outside the folder",
                        path.display()
                    );
                }
            }
        }
    }
}

#[test]
fn swapping_a_staged_link_entry_into_place_replaces_the_old_one_and_leaves_nothing_aside() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    let staged = dir.path().join("staged");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("index.js"), b"old").unwrap();
    std::fs::create_dir_all(&staged).unwrap();
    std::fs::write(staged.join("index.js"), b"new").unwrap();

    replace_entry(&staged, &target).unwrap();

    assert_eq!(std::fs::read(target.join("index.js")).unwrap(), b"new");
    assert!(!staged.exists());
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        1,
        "the old entry doesn't linger beside the new one"
    );
}

#[test]
fn a_failed_swap_puts_the_old_link_entry_back() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("index.js"), b"old").unwrap();

    assert!(replace_entry(&dir.path().join("missing-stage"), &target).is_err());
    assert_eq!(std::fs::read(target.join("index.js")).unwrap(), b"old");
}

#[test]
fn a_failed_rename_swap_puts_the_old_entry_back() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("index.js"), b"old").unwrap();

    assert!(
        swap_into_place_by_renames(&dir.path().join("missing-stage"), &target, move_entry_aside)
            .is_err()
    );
    assert_eq!(std::fs::read(target.join("index.js")).unwrap(), b"old");
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("entry")]);
}

#[test]
fn a_rename_swap_replaces_the_old_entry() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("old.js"), "old").unwrap();
    let staged = dir.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    std::fs::write(staged.join("new.js"), "new").unwrap();

    swap_into_place_by_renames(&staged, &target, move_entry_aside).unwrap();

    assert_eq!(
        std::fs::read_to_string(target.join("new.js")).unwrap(),
        "new"
    );
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("entry")]);
}

#[test]
fn a_rename_swap_over_a_file_or_a_link_leaves_no_leftover() {
    for kind in ["file", "dangling link"] {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("entry");
        if kind == "file" {
            std::fs::write(&target, "a leftover file").unwrap();
        } else {
            #[cfg(unix)]
            std::os::unix::fs::symlink(dir.path().join("gone"), &target).unwrap();
            #[cfg(not(unix))]
            continue;
        }
        let staged = dir.path().join("staged");
        std::fs::create_dir(&staged).unwrap();
        std::fs::write(staged.join("index.js"), "new").unwrap();

        swap_into_place_by_renames(&staged, &target, move_entry_aside).unwrap();

        assert_eq!(
            std::fs::read_to_string(target.join("index.js")).unwrap(),
            "new",
            "{kind}"
        );
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("entry")], "{kind}");
    }
}

#[cfg(unix)]
#[test]
fn a_dangling_link_where_an_entry_goes_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    std::os::unix::fs::symlink(dir.path().join("gone"), &target).unwrap();
    let staged = dir.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    std::fs::write(staged.join("index.js"), "new").unwrap();

    replace_entry(&staged, &target).unwrap();

    assert!(
        !std::fs::symlink_metadata(&target)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read_to_string(target.join("index.js")).unwrap(),
        "new"
    );
}

#[test]
fn a_replacement_whose_stage_is_gone_leaves_the_entry_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("index.js"), "old").unwrap();

    assert!(replace_entry(&dir.path().join("missing-stage"), &target).is_err());
    assert_eq!(
        std::fs::read_to_string(target.join("index.js")).unwrap(),
        "old"
    );
}

#[test]
fn a_file_left_where_an_entry_goes_is_replaced_without_a_leftover() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    std::fs::write(&target, "a leftover file").unwrap();
    let staged = dir.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    std::fs::write(staged.join("index.js"), "new").unwrap();

    replace_entry(&staged, &target).unwrap();

    assert_eq!(
        std::fs::read_to_string(target.join("index.js")).unwrap(),
        "new"
    );
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("entry")]);
}

/// Linux swaps the two directories atomically. macOS swaps them in one call
/// too, but a lookup racing it can still miss the entry now and then.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_swapped_into_place_never_goes_missing() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    let dir = tempfile::tempdir().unwrap();
    // A filesystem that can't swap uses the two renames, which this test
    // doesn't hold to the same promise.
    let (probe_a, probe_b) = (dir.path().join("probe-a"), dir.path().join("probe-b"));
    std::fs::create_dir(&probe_a).unwrap();
    std::fs::create_dir(&probe_b).unwrap();
    if !exchange_entries(&probe_a, &probe_b) {
        eprintln!("this filesystem can't swap two directories; skipping");
        return;
    }

    let target = dir.path().join("entry");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("index.js"), "0").unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let missing = Arc::new(AtomicUsize::new(0));
    let checks = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(Barrier::new(2));
    // The entry's own path never goes missing. A lookup already inside the
    // old tree when it's removed can still miss a file in it.
    let reader = {
        let (stop, missing, checks, started, entry) = (
            Arc::clone(&stop),
            Arc::clone(&missing),
            Arc::clone(&checks),
            Arc::clone(&started),
            target.clone(),
        );
        std::thread::spawn(move || {
            started.wait();
            while !stop.load(Ordering::Relaxed) {
                if std::fs::symlink_metadata(&entry).is_err() {
                    missing.fetch_add(1, Ordering::Relaxed);
                }
                checks.fetch_add(1, Ordering::Relaxed);
            }
        })
    };
    started.wait();

    for round in 0..2000 {
        let staged = dir.path().join(format!("staged-{round}"));
        std::fs::create_dir(&staged).unwrap();
        std::fs::write(staged.join("index.js"), round.to_string()).unwrap();
        replace_entry(&staged, &target).unwrap();
        assert!(!staged.exists(), "the replaced tree is removed");
    }
    let checks_during_swaps = checks.load(Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    reader.join().unwrap();

    assert!(
        checks_during_swaps > 0,
        "the reader checked during the swaps"
    );
    assert_eq!(
        std::fs::read_to_string(target.join("index.js")).unwrap(),
        "1999"
    );
    assert_eq!(
        missing.load(Ordering::Relaxed),
        0,
        "a reader saw the entry missing while it was replaced"
    );
}

#[test]
fn a_directory_swapped_into_place_replaces_the_old_tree() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("old.js"), "old").unwrap();
    let staged = dir.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    std::fs::write(staged.join("new.js"), "new").unwrap();

    replace_entry(&staged, &target).unwrap();

    assert_eq!(
        std::fs::read_to_string(target.join("new.js")).unwrap(),
        "new"
    );
    assert!(!target.join("old.js").exists());
    assert!(!staged.exists());
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(leftovers, vec![std::ffi::OsString::from("entry")]);
}

#[test]
fn populate_replaces_a_regular_file_at_the_link_entry_path() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let sri = synthetic_sri(b"file-at-entry");
    let object_dir = write_object(&store, &sri, &[("package.json", b"{}")]);
    let key = arc_key("d", "0.0.1");
    let target = store.paths().link_dir(&key);
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, b"incomplete").unwrap();
    let entry = populate_link_entry_source(
        &store,
        LinkEntryRequest {
            graph_key: key.clone(),
            source_sri: sri,
            object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        },
    )
    .unwrap();
    assert!(entry.freshly_populated && is_complete_link_entry(&entry.link_dir, &key));
}

#[cfg(unix)]
#[test]
fn a_move_aside_failure_preserves_the_original_entry() {
    let dir = tempfile::tempdir().unwrap();
    // The entry fits, but its temporary sibling exceeds the filesystem name limit.
    let target = dir.path().join("x".repeat(250));
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("old.js"), b"old").unwrap();
    assert!(replace_entry(&dir.path().join("missing-stage"), &target).is_err());
    assert_eq!(std::fs::read(target.join("old.js")).unwrap(), b"old");
}

#[cfg(windows)]
#[test]
fn an_open_file_prevents_replacement_without_deleting_its_neighbors() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    let staged = dir.path().join("stage");
    std::fs::create_dir(&target).unwrap();
    std::fs::create_dir(&staged).unwrap();
    std::fs::write(target.join("a.js"), b"old").unwrap();
    let _held = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(target.join("z.js"))
        .unwrap();
    let error = replace_entry(&staged, &target).unwrap_err();
    assert!(error.to_string().contains("close"), "{error}");
    assert!(staged.is_dir());
    assert_eq!(std::fs::read(target.join("a.js")).unwrap(), b"old");
}

#[test]
fn failed_entry_rollback_reports_both_errors_and_the_recovery_path() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    let aside = tmp_sibling(&target);
    std::fs::create_dir(&aside).unwrap();
    std::fs::write(aside.join("old.js"), b"old").unwrap();
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("concurrent.js"), b"other").unwrap();
    let error = finish_entry_swap(&dir.path().join("missing-stage"), &target, &aside).unwrap_err();
    let message = error.to_string();
    assert!(
        message.contains("restore") && message.contains(&aside.display().to_string()),
        "{message}"
    );
    assert_eq!(std::fs::read(aside.join("old.js")).unwrap(), b"old");
    assert_eq!(
        std::fs::read(target.join("concurrent.js")).unwrap(),
        b"other"
    );
}

#[cfg(windows)]
#[test]
fn replacement_retries_when_a_short_lived_reader_releases_the_entry() {
    use std::os::windows::fs::OpenOptionsExt;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    let staged = dir.path().join("stage");
    std::fs::create_dir(&target).unwrap();
    std::fs::create_dir(&staged).unwrap();
    std::fs::write(staged.join("new.js"), b"new").unwrap();
    let held = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(target.join("old.js"))
        .unwrap();
    let reader = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(75));
        drop(held);
    });
    let result = replace_entry(&staged, &target);
    reader.join().unwrap();
    result.unwrap();
    assert_eq!(std::fs::read(target.join("new.js")).unwrap(), b"new");
}

#[cfg(windows)]
#[test]
fn a_delete_sharing_reader_can_only_see_a_complete_entry_after_replacement() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    let staged = dir.path().join("stage");
    std::fs::create_dir(&target).unwrap();
    std::fs::create_dir(&staged).unwrap();
    std::fs::write(staged.join("new.js"), b"new").unwrap();
    std::fs::write(target.join("a.js"), b"old").unwrap();
    std::fs::write(target.join("z.js"), b"old").unwrap();
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(target.join("z.js"))
        .unwrap();
    // Some filesystems permit the directory rename with this handle open.
    if let Err(error) = replace_entry(&staged, &target) {
        assert!(error.to_string().contains("close"), "{error}");
        assert_eq!(std::fs::read(target.join("a.js")).unwrap(), b"old");
        assert_eq!(std::fs::read(target.join("z.js")).unwrap(), b"old");
        drop(held);
        replace_entry(&staged, &target).unwrap();
    }
    assert_eq!(std::fs::read(target.join("new.js")).unwrap(), b"new");
    assert!(!target.join("a.js").exists());
    assert!(!target.join("z.js").exists());
}

#[test]
fn cross_layer_move_aside_still_publishes_the_staged_entry() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("entry");
    let staged = dir.path().join("stage");
    std::fs::create_dir(&target).unwrap();
    std::fs::create_dir(&staged).unwrap();
    std::fs::write(target.join("old.js"), b"old").unwrap();
    std::fs::write(staged.join("new.js"), b"new").unwrap();
    swap_into_place_by_renames(&staged, &target, |_, _| {
        Err(std::io::ErrorKind::CrossesDevices.into())
    })
    .unwrap();
    assert_eq!(std::fs::read(target.join("new.js")).unwrap(), b"new");
    assert!(!target.join("old.js").exists());
}

#[cfg(unix)]
#[test]
fn warm_link_index_hits_after_settled_reuse_and_misses_on_tampering_or_policy() {
    let dir = tempfile::tempdir().unwrap();
    let new_store = || {
        Store::at_with_policies(
            dir.path(),
            ObjectIntegrityPolicy::Source,
            SecurityAnalysisPolicy::Disabled,
        )
        .without_direct_link_rename()
    };
    let store = new_store();
    let dep_tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"warm-dep","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (dep_obj, dep_sri, _) = store
        .extract_object_from_bytes_with_policy(&dep_tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let dep_key = arc_key("warm-dep", "1.0.0");
    store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&dep_key),
            source_sri: dep_sri,
            object_dir: dep_obj.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    let deps = vec![DepLink {
        local: "warm-dep".to_string(),
        target: Arc::clone(&dep_key),
    }];
    let mut entries = Vec::new();
    for name in ["warm-a", "warm-b", "warm-c", "warm-d"] {
        let pkg_json = format!(
            r#"{{"name":"{name}","version":"1.0.0","description":"npm install guide","scripts":{{"test":"echo \"ok\""}}}}"#
        );
        let tarball = build_test_tarball(&[
            ("package.json", pkg_json.as_bytes()),
            ("index.js", b"module.exports = 42;\n"),
        ]);
        let (object, sri, _) = store
            .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
            .unwrap();
        let key = arc_key(name, "1.0.0");
        let entry = store
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: object.path.clone(),
                deps: deps.clone(),
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(entry.freshly_populated);
        entries.push((key, sri, object.path, entry.link_dir));
    }
    store.flush_warm_link_index();

    // On fine-ctime volumes (APFS / Linux 6.13+ FS_MGTIME), cold flush records
    // `FLAG_FINE_CTIME_CAPTURED` so first-warm hits immediately while distrusted
    // stores still refuse; on coarse-ctime volumes, entries stay out of the warm
    // index until settled past the 2s racily-clean window.
    let early = new_store();
    if early.clone_trust().guard {
        assert!(
            early
                .try_warm_link_hit(&entries[0].0, &entries[0].1, &deps)
                .is_some(),
            "fine-ctime volume should warm-hit immediately after cold flush"
        );
        let distrusted_early = new_store().distrusting_clone_guards();
        assert!(
            distrusted_early
                .try_warm_link_hit(&entries[0].0, &entries[0].1, &deps)
                .is_none(),
            "distrusted store must reject FLAG_FINE_CTIME_CAPTURED warm entries"
        );
    } else {
        assert!(
            early
                .try_warm_link_hit(&entries[0].0, &entries[0].1, &deps)
                .is_none(),
            "coarse-ctime freshly populated entry must not warm-hit before settled capture"
        );
    }

    std::thread::sleep(std::time::Duration::from_millis(2100));

    // A slow-path reuse after the 2s window verifies and records non-racy entries.
    let settler = new_store();
    for (key, sri, obj_path, _) in &entries {
        let reused = settler
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(key),
                source_sri: sri.clone(),
                object_dir: obj_path.clone(),
                deps: deps.clone(),
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(!reused.freshly_populated);
    }
    settler.flush_warm_link_index();
    assert!(dir.path().join("warm-link-index.bin").is_file());

    let reopened = new_store();
    for (key, sri, _, link_dir) in &entries {
        let (hit_link_dir, hit_pkg_dir) = reopened
            .try_warm_link_hit(key, sri, &deps)
            .expect("settled intact entry must hit warm link index");
        assert_eq!(&hit_link_dir, link_dir);
        let pkg_dir = link_entry_package_dir(link_dir, key);
        assert_eq!(hit_pkg_dir, pkg_dir);
        assert!(
            reopened.verified_scriptless_pkg_dirs().contains(&pkg_dir),
            "scriptless package with escapes/description text must be recorded on warm hit"
        );
    }

    let (ref key_a, ref sri_a, _, ref link_a) = entries[0];
    let (ref key_b, ref sri_b, _, ref link_b) = entries[1];
    let (ref key_c, ref sri_c, _, ref link_c) = entries[2];
    let (ref key_d, ref sri_d, ref obj_d, _) = entries[3];

    // Policy, SRI, deps, force-bypass, and distrusted guards must miss.
    assert!(
        reopened
            .try_warm_link_hit(key_a, "sha512-different", &deps)
            .is_none()
    );
    assert!(reopened.try_warm_link_hit(key_a, sri_a, &[]).is_none());
    let tree_store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Tree,
        SecurityAnalysisPolicy::Disabled,
    );
    assert!(tree_store.try_warm_link_hit(key_a, sri_a, &deps).is_none());
    let sec_store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Enabled,
    );
    assert!(sec_store.try_warm_link_hit(key_a, sri_a, &deps).is_none());
    assert!(
        new_store()
            .with_warm_link_index_bypassed(true)
            .try_warm_link_hit(key_a, sri_a, &deps)
            .is_none()
    );
    assert!(
        new_store()
            .distrusting_clone_guards()
            .try_warm_link_hit(key_a, sri_a, &deps)
            .is_none()
    );

    // Deleting a dependency symlink must invalidate the warm hit immediately.
    std::fs::remove_file(link_a.join(LINK_NODE_MODULES).join("warm-dep")).unwrap();
    assert!(
        reopened.try_warm_link_hit(key_a, sri_a, &deps).is_none(),
        "deleted dependency symlink must miss warm link index"
    );

    // Deleting the link sidecar must miss immediately.
    std::fs::remove_file(link_b.join(LINK_META_FILENAME)).unwrap();
    assert!(
        reopened.try_warm_link_hit(key_b, sri_b, &deps).is_none(),
        "deleted link sidecar must miss warm link index"
    );

    // Adding binding.gyp into pkg_dir must miss immediately (even via ctime).
    let pkg_dir_c = link_entry_package_dir(link_c, key_c);
    std::fs::write(pkg_dir_c.join("binding.gyp"), "{}").unwrap();
    assert!(
        reopened.try_warm_link_hit(key_c, sri_c, &deps).is_none(),
        "added binding.gyp must miss warm link index"
    );

    // Deleting objects/<sri>/package.json must miss so online fetch re-populates the object.
    std::fs::remove_file(obj_d.join("package.json")).unwrap();
    assert!(
        reopened.try_warm_link_hit(key_d, sri_d, &deps).is_none(),
        "deleted backing object package.json must miss warm link index"
    );

    // Independent settled entries for each remaining tamper & lifecycle case
    // (every mutation asserts a warm hit immediately before tampering so no
    // earlier mutation can mask a later assertion).
    let scoped_dir = tempfile::tempdir().unwrap();
    let scoped_store = || {
        Store::at_with_policies(
            scoped_dir.path(),
            ObjectIntegrityPolicy::Source,
            SecurityAnalysisPolicy::Disabled,
        )
    };
    let s1 = scoped_store();
    let mut scoped_entries = Vec::new();
    for name in [
        "@org/pkg-sibling",
        "@org/pkg-symlink",
        "@org/pkg-manifest",
        "@org/pkg-snapshot-drop",
        "@org/pkg-obj-record",
        "@org/pkg-bypass-tombstone",
    ] {
        let pkg_json = format!(r#"{{"name":"{name}","version":"1.0.0"}}"#);
        let scoped_tb = build_test_tarball(&[
            ("package.json", pkg_json.as_bytes()),
            ("index.js", b"module.exports = 1;\n"),
        ]);
        let (s_obj, s_sri, _) = s1
            .extract_object_from_bytes_with_policy(&scoped_tb, None, ObjectIntegrityPolicy::Source)
            .unwrap();
        let s_key = arc_key(name, "1.0.0");
        let s_entry = s1
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&s_key),
                source_sri: s_sri.clone(),
                object_dir: s_obj.path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        scoped_entries.push((s_key, s_sri, s_obj.path, s_entry.link_dir));
    }

    // Backdate the first entry's sidecar past the 600s cooldown so settled slow
    // reuse touches it and must still persist a matching post-touch stamp.
    let old_time = std::time::SystemTime::now() - std::time::Duration::from_secs(700);
    let sidecar_f = std::fs::File::options()
        .write(true)
        .open(scoped_entries[0].3.join(LINK_META_FILENAME))
        .unwrap();
    sidecar_f.set_modified(old_time).unwrap();
    drop(sidecar_f);

    std::thread::sleep(std::time::Duration::from_millis(2100));

    let s2 = scoped_store();
    for (s_key, s_sri, s_obj_path, _) in &scoped_entries {
        let s_reused = s2
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(s_key),
                source_sri: s_sri.clone(),
                object_dir: s_obj_path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(!s_reused.freshly_populated);
    }
    s2.flush_warm_link_index();

    let s3 = scoped_store();
    for (s_key, s_sri, _, _) in &scoped_entries {
        assert!(
            s3.try_warm_link_hit(s_key, s_sri, &[]).is_some(),
            "each independent settled entry must warm-hit before its dedicated tamper"
        );
    }

    // 1) Unexpected sibling inside own @org/ must miss via own-scope fingerprint.
    let rogue = scoped_entries[0]
        .3
        .join(LINK_NODE_MODULES)
        .join("@org")
        .join("evil");
    std::fs::create_dir(&rogue).unwrap();
    assert!(
        s3.try_warm_link_hit(&scoped_entries[0].0, &scoped_entries[0].1, &[])
            .is_none(),
        "unexpected sibling in own @scope directory must miss warm link index"
    );

    // 2) Symlink-substituting links/<key> itself must miss immediately.
    let moved_dir = scoped_dir.path().join("moved-link");
    std::fs::rename(&scoped_entries[1].3, &moved_dir).unwrap();
    std::os::unix::fs::symlink(&moved_dir, &scoped_entries[1].3).unwrap();
    assert!(
        s3.try_warm_link_hit(&scoped_entries[1].0, &scoped_entries[1].1, &[])
            .is_none(),
        "symlink-substituted links/<key> must miss warm link index"
    );

    // 3) Tampering with package.json in place must miss immediately.
    let s_pkg_dir = link_entry_package_dir(&scoped_entries[2].3, &scoped_entries[2].0);
    std::fs::write(
        s_pkg_dir.join("package.json"),
        br#"{"name":"@org/pkg-manifest","version":"1.0.0","scripts":{"postinstall":"echo pwn"}}"#,
    )
    .unwrap();
    assert!(
        s3.try_warm_link_hit(&scoped_entries[2].0, &scoped_entries[2].1, &[])
            .is_none(),
        "in-place package.json edit must miss warm link index"
    );

    // 4) Dropping/invalidating the link tree snapshot (as drop_v2_link_guard does)
    // must miss immediately even if pkg_dir/package.json stamps are untouched.
    assert!(
        crate::v2::integrity::forget_link_tree_snapshot(&scoped_entries[3].3).unwrap(),
        "settled entry must have a link tree snapshot"
    );
    assert!(
        s3.try_warm_link_hit(&scoped_entries[3].0, &scoped_entries[3].1, &[])
            .is_none(),
        "invalidated tree snapshot must miss warm link index"
    );

    // 5) Removing the external object identity record must miss immediately.
    let obj_rec_path = crate::v2::object_record::object_record_path(&scoped_entries[4].2).unwrap();
    std::fs::remove_file(&obj_rec_path).unwrap();
    assert!(
        s3.try_warm_link_hit(&scoped_entries[4].0, &scoped_entries[4].1, &[])
            .is_none(),
        "missing external object identity record must miss warm link index"
    );

    // 6) Invalidating a key on a bypassed store (--force) must flush its tombstone
    // to warm-link-index.bin so subsequent stores no longer hit it.
    let bypassed = scoped_store().with_warm_link_index_bypassed(true);
    bypassed.invalidate_warm_link_entry(&scoped_entries[5].0);
    bypassed.flush_warm_link_index();
    let after_bypass_tombstone = scoped_store();
    assert!(
        after_bypass_tombstone
            .try_warm_link_hit(&scoped_entries[5].0, &scoped_entries[5].1, &[])
            .is_none(),
        "tombstone flushed by a bypassed store must remove key from disk"
    );
}

#[cfg(unix)]
#[test]
fn warm_link_index_excludes_layout_override_and_restored_store_ctime_free_matches() {
    let dir = tempfile::tempdir().unwrap();
    let new_store = || {
        Store::at_with_policies(
            dir.path(),
            ObjectIntegrityPolicy::Source,
            SecurityAnalysisPolicy::Disabled,
        )
    };
    let s1 = new_store();

    // Entry 1: self-named dependency triggers a layout override (layout_content_integrity).
    let dep_tb = build_test_tarball(&[
        ("package.json", br#"{"name":"selfdep","version":"2.0.0"}"#),
        ("index.js", b"module.exports = 2;\n"),
    ]);
    let (dep_obj, dep_sri, _) = s1
        .extract_object_from_bytes_with_policy(&dep_tb, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let dep_key = arc_key("selfdep", "2.0.0");
    let _dep_entry = s1
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&dep_key),
            source_sri: dep_sri,
            object_dir: dep_obj.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    let self_tb = build_test_tarball(&[
        ("package.json", br#"{"name":"selfdep","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (self_obj, self_sri, _) = s1
        .extract_object_from_bytes_with_policy(&self_tb, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let self_key = arc_key("selfdep", "1.0.0");
    let self_deps = vec![DepLink {
        local: "selfdep".into(),
        target: Arc::clone(&dep_key),
    }];
    let self_entry = s1
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&self_key),
            source_sri: self_sri.clone(),
            object_dir: self_obj.path.clone(),
            deps: self_deps.clone(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(
        read_link_tree_snapshot(&self_entry.link_dir)
            .unwrap()
            .layout_content_integrity
            .is_some(),
        "self-named dependency must create a layout_content_integrity snapshot"
    );

    // Entry 2: restored-store ctime-free match under LPM_TRUST_RESTORED_STORE=1.
    let restored_tb = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"restored-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'aaaa';\n"),
    ]);
    let (restored_obj, restored_sri, _) = s1
        .extract_object_from_bytes_with_policy(&restored_tb, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let restored_key = arc_key("restored-pkg", "1.0.0");
    let restored_entry = s1
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&restored_key),
            source_sri: restored_sri.clone(),
            object_dir: restored_obj.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let restored_pkg_dir = link_entry_package_dir(&restored_entry.link_dir, &restored_key);
    let restored_index = restored_pkg_dir.join("index.js");
    let orig_mtime = std::fs::metadata(&restored_index)
        .unwrap()
        .modified()
        .unwrap();
    std::fs::write(&restored_index, b"module.exports = 'bbbb';\n").unwrap();
    std::fs::set_times(
        &restored_index,
        std::fs::FileTimes::new().set_modified(orig_mtime),
    )
    .unwrap();
    move_package_root_change_times(&restored_pkg_dir);

    std::thread::sleep(std::time::Duration::from_millis(2100));
    // Flushing the cold store must also reject the layout-override entry (and
    // the mutated `restored_entry` whose publication stamps changed).
    s1.flush_warm_link_index();
    let s1_after_cold = new_store();
    assert!(
        s1_after_cold
            .try_warm_link_hit(&self_key, &self_sri, &self_deps)
            .is_none(),
        "cold flush must never persist a layout-override entry into warm link index"
    );
    assert!(
        s1_after_cold
            .try_warm_link_hit(&restored_key, &restored_sri, &[])
            .is_none(),
        "cold flush must reject entries mutated between publication and flush"
    );

    let s2 = new_store();
    let self_reused = s2
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&self_key),
            source_sri: self_sri.clone(),
            object_dir: self_obj.path,
            deps: self_deps.clone(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(!self_reused.freshly_populated);

    {
        let _guard = crate::v2::override_trust_restored_store_for_test(Some(true));
        let restored_reused = s2
            .populate_link_entry(LinkEntryRequest {
                graph_key: Arc::clone(&restored_key),
                source_sri: restored_sri.clone(),
                object_dir: restored_obj.path,
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            })
            .unwrap();
        assert!(!restored_reused.freshly_populated);
    }
    s2.flush_warm_link_index();

    let s3 = new_store();
    assert!(
        s3.try_warm_link_hit(&self_key, &self_sri, &self_deps)
            .is_none(),
        "layout-override entry must never be recorded into warm link index"
    );
    assert!(
        s3.try_warm_link_hit(&restored_key, &restored_sri, &[])
            .is_none(),
        "LPM_TRUST_RESTORED_STORE ctime-free match must never be recorded into warm link index"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ext4_direct_link_rename_adopts_reuses_copies_and_rejects_tampering() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }

    // 1. Scriptless package is moved directly from objects/<sri> into links/<key1>/node_modules/<pkg>.
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"direct-pkg\",\"version\":\"1.0.0\"}",
        ),
        ("index.js", b"module.exports = 'direct';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let canonical_object_dir = store.paths().object_dir(&sri).unwrap();
    assert!(canonical_object_dir.exists());

    let key1 = arc_key("direct-pkg", "1.0.0");
    let entry1 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(entry1.freshly_populated);
    assert!(
        !canonical_object_dir.exists(),
        "scriptless ext4 object should be renamed into its first link entry"
    );
    let pkg1_dir = entry1.link_dir.join(LINK_NODE_MODULES).join(key1.name());
    assert!(pkg1_dir.join("index.js").is_file());
    assert_eq!(store.resolved_object_dir(&sri).unwrap(), pkg1_dir);
    assert!(store.has_object_or_adopted(&sri));

    // 2. Same GraphKey reuse hits cleanly without re-downloading.
    let reusable = store.reusable_object(&sri).unwrap().unwrap();
    assert_eq!(reusable.path, pkg1_dir);
    let entry1_again = store
        .populate_link_entry_with_verified_object(
            LinkEntryRequest {
                graph_key: Arc::clone(&key1),
                source_sri: sri.clone(),
                object_dir: canonical_object_dir.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            &reusable.object_integrity,
        )
        .unwrap();
    assert!(!entry1_again.freshly_populated);

    // 3. A second GraphKey copies cleanly from the verified adopted link entry with separate inodes.
    let key2 = Arc::new(GraphKey::from_recorded("direct-pkg", "1.0.0", [0x22; 32]));
    assert_ne!(key1.digest_hex(), key2.digest_hex());
    let entry2 = store
        .populate_link_entry_with_verified_object(
            LinkEntryRequest {
                graph_key: Arc::clone(&key2),
                source_sri: sri.clone(),
                object_dir: canonical_object_dir.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            &reusable.object_integrity,
        )
        .unwrap();
    assert!(entry2.freshly_populated);
    let pkg2_dir = entry2.link_dir.join(LINK_NODE_MODULES).join(key2.name());
    let ino1 = std::fs::metadata(pkg1_dir.join("index.js")).unwrap().ino();
    let ino2 = std::fs::metadata(pkg2_dir.join("index.js")).unwrap().ino();
    assert_ne!(
        ino1, ino2,
        "second link entry must never share inodes with the first"
    );

    // 4. Tampering with the adopted link entry rejects copying to a third GraphKey.
    std::fs::write(pkg1_dir.join("index.js"), b"module.exports = 'tampered';\n").unwrap();
    let key3 = Arc::new(GraphKey::from_recorded("direct-pkg", "1.0.0", [0x33; 32]));
    assert_ne!(key1.digest_hex(), key3.digest_hex());
    let err = store.populate_link_entry(LinkEntryRequest {
        graph_key: Arc::clone(&key3),
        source_sri: sri,
        object_dir: canonical_object_dir,
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    });
    assert!(
        err.is_err(),
        "tampered adopted link must not be copied to a new GraphKey"
    );

    // 5. Scripted packages keep a pristine copy in objects/<sri>.
    let scripted_tb = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"scripted-pkg\",\"version\":\"1.0.0\",\"scripts\":{\"postinstall\":\"echo hi\"}}",
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (scripted_obj, scripted_sri, _) = store
        .extract_object_from_bytes_with_policy(&scripted_tb, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let scripted_key = arc_key("scripted-pkg", "1.0.0");
    let _ = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: scripted_key,
            source_sri: scripted_sri.clone(),
            object_dir: scripted_obj.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(
        store.paths().object_dir(&scripted_sri).unwrap().exists(),
        "scripted package must retain its pristine copy in objects/<sri>"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ext4_direct_link_rename_concurrent_multi_store_handles_never_race() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let seed_store = Store::at_with_policies(
        &root,
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !seed_store.uses_direct_link_rename() {
        return;
    }

    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"shared-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'shared';\n"),
        ("lib/util.js", b"exports.ok = true;\n"),
    ]);

    // Repeat across 12 independent packages to stress the rename/read race
    // window across separate `Store` handles (matching concurrent workspace
    // members in a monorepo install).
    for round in 0u8..12 {
        let mut round_tb = Vec::new();
        let pkg_json = format!(r#"{{"name":"shared-pkg","version":"1.0.{round}"}}"#);
        let idx = format!("module.exports = {round};\n");
        let tb = build_test_tarball(&[
            ("package.json", pkg_json.as_bytes()),
            ("index.js", idx.as_bytes()),
            ("lib/util.js", b"exports.ok = true;\n"),
        ]);
        round_tb.extend_from_slice(&tb);
        let (object, sri, _) = seed_store
            .extract_object_from_bytes_with_policy(&round_tb, None, ObjectIntegrityPolicy::Source)
            .unwrap();
        let canonical_object_dir = seed_store.paths().object_dir(&sri).unwrap();
        assert_eq!(object.path, canonical_object_dir);

        let barrier = Arc::new(std::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for tid in 0u8..8 {
            let root = root.clone();
            let sri = sri.clone();
            let canonical_object_dir = canonical_object_dir.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                // Separate Store handle per worker (same as workspace members).
                let worker_store = Store::at_with_policies(
                    &root,
                    ObjectIntegrityPolicy::Source,
                    SecurityAnalysisPolicy::Disabled,
                );
                let mut digest = [0u8; 32];
                digest[0] = round;
                digest[1] = tid;
                let key = Arc::new(GraphKey::from_recorded(
                    "shared-pkg",
                    format!("1.0.{round}"),
                    digest,
                ));
                barrier.wait();

                // Concurrent reuse/path checks must never fail or mutate adopted links.
                assert!(worker_store.has_object_or_adopted(&sri));
                let resolved = worker_store.resolved_object_dir(&sri).unwrap();
                assert!(resolved.join("package.json").is_file());
                let reusable = worker_store.reusable_object(&sri).unwrap().unwrap();
                assert!(reusable.path.join("package.json").is_file());

                let entry = worker_store
                    .populate_link_entry_with_verified_object(
                        LinkEntryRequest {
                            graph_key: Arc::clone(&key),
                            source_sri: sri.clone(),
                            object_dir: canonical_object_dir,
                            deps: vec![],
                            platform: Arc::new(sample_meta_platform()),
                        },
                        &reusable.object_integrity,
                    )
                    .unwrap();
                let pkg_dir = entry.link_dir.join(LINK_NODE_MODULES).join(key.name());
                assert!(pkg_dir.join("index.js").is_file());
                assert!(
                    std::fs::symlink_metadata(pkg_dir.join(".lpm-security.json")).is_err(),
                    "adopted or copied link entry must never contain .lpm-security.json"
                );
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    }
    let _ = tarball;
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ext4_direct_link_rename_disabled_when_security_analysis_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Enabled,
    );
    assert!(
        !store.uses_direct_link_rename(),
        "direct link rename must stay disabled when security analysis is enabled"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ext4_direct_link_rename_rejects_symlink_escape_in_adopted_relpath() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }

    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"escape-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'legit';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key1 = arc_key("escape-pkg", "1.0.0");
    let entry1 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg1_dir = entry1.link_dir.join(LINK_NODE_MODULES).join(key1.name());
    assert!(pkg1_dir.is_dir());

    // Replace the adopted package dir with a symlink pointing outside the store.
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("package.json"), b"{}").unwrap();
    std::fs::remove_dir_all(&pkg1_dir).unwrap();
    symlink(outside.path(), &pkg1_dir).unwrap();

    assert!(
        store.reusable_object(&sri).unwrap().is_none(),
        "adopted path pointing through a symlink must be rejected"
    );
    assert!(
        !store.has_object_or_adopted(&sri),
        "has_object_or_adopted must reject symlinked adopted targets"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ext4_direct_link_rename_ctime_bump_falls_back_to_content_integrity_and_heals() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }

    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"restored-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'restored';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let canonical_object_dir = store.paths().object_dir(&sri).unwrap();
    let key1 = arc_key("restored-pkg", "1.0.0");
    let entry1 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg1_dir = entry1.link_dir.join(LINK_NODE_MODULES).join(key1.name());

    // Simulate actions/cache restore changing st_ctime without changing content
    // by toggling chmod on index.js (preserves mode & bytes, advances st_ctime).
    let idx = pkg1_dir.join("index.js");
    let orig_mode = std::fs::metadata(&idx).unwrap().permissions();
    std::fs::set_permissions(&idx, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&idx, orig_mode).unwrap();

    // Under lazy EntryDigestV2 without LPM_TRUST_RESTORED_STORE=1, a ctime bump
    // on an adopted object without a tree baseline fails closed (forcing clean
    // re-download); when a tree baseline is present, it verifies content and
    // heals the metadata snapshot.
    let key2 = Arc::new(GraphKey::from_recorded("restored-pkg", "1.0.0", [0x55; 32]));
    let mut record = read_object_record(&canonical_object_dir).unwrap();
    let baseline = compute_object_tree_integrities(&pkg1_dir).unwrap();
    record.tree_snapshot.content_integrity = baseline.content;
    record.tree_snapshot.schema = baseline.content_schema.snapshot_schema();
    replace_object_record(&canonical_object_dir, &record).unwrap();

    let entry2 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key2),
            source_sri: sri,
            object_dir: canonical_object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg2_dir = entry2.link_dir.join(LINK_NODE_MODULES).join(key2.name());
    assert_eq!(
        std::fs::read(pkg2_dir.join("index.js")).unwrap(),
        b"module.exports = 'restored';\n"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ext4_fine_ctime_strict_snapshot_reuses_immediately_and_detects_immediate_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.records_clone_change_times() {
        return;
    }

    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"fine-ctime-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'ok';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let canonical_object_dir = store.paths().object_dir(&sri).unwrap();
    let key = arc_key("fine-ctime-pkg", "1.0.0");
    let first = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(first.freshly_populated);
    let snap = read_link_tree_snapshot(&first.link_dir).unwrap();
    assert_eq!(snap.metadata_basis, MetadataBasis::Strict);
    assert!(
        snap.cloned_after_nanos.is_some(),
        "fine-ctime Linux volume must record populated_after_nanos on strict link snapshots"
    );

    // Immediate reuse (<2s) hits the fine-ctime shallow guard cleanly without walking.
    let second = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: canonical_object_dir.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(!second.freshly_populated);

    // Immediate tamper to package.json (within microseconds) advances FS_MGTIME
    // ctime past captured_at, rejecting shallow reuse and catching the tamper.
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    std::fs::write(
        pkg_dir.join("package.json"),
        br#"{"name":"fine-ctime-pkg","version":"9.9.9"}"#,
    )
    .unwrap();
    let third = {
        let _trust = crate::v2::override_trust_restored_store_for_test(Some(false));
        store.populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri,
            object_dir: canonical_object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
    };
    assert!(
        third.is_err() || third.unwrap().freshly_populated,
        "immediate tamper to package.json must invalidate fine-ctime shallow guard"
    );
}

#[cfg(unix)]
#[test]
fn source_policy_timings_path_rejects_symlinked_object_dir() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"sym-obj","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'legit';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    let attacker = tempfile::tempdir().unwrap();
    std::fs::write(
        attacker.path().join("package.json"),
        br#"{"name":"sym-obj","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        attacker.path().join("index.js"),
        b"module.exports = 'evil';\n",
    )
    .unwrap();

    // Replace objects/<sri> with a symlink to attacker's dir while leaving
    // objects/.lpm-object-meta/<sri>.json intact.
    std::fs::remove_dir_all(&object.path).unwrap();
    symlink(attacker.path(), &object.path).unwrap();

    let (reusable, _timings) = store.reusable_object_with_timings(&sri).unwrap();
    assert!(
        reusable.is_none(),
        "Source-policy timings prevalidation must reject symlinked objects/<sri>"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn ext4_direct_link_rename_restored_lazy_object_misses_cleanly_without_trust_and_reuses_with_trust()
{
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }

    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"restored-lazy","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'ok';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key1 = arc_key("restored-lazy", "1.0.0");
    let entry1 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg1_dir = link_entry_package_dir(&entry1.link_dir, &key1);

    // Simulate actions/cache restore bumping st_ctime on package.json and index.js.
    for file_name in ["package.json", "index.js"] {
        let p = pkg1_dir.join(file_name);
        let orig_mode = std::fs::metadata(&p).unwrap().permissions();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&p, orig_mode).unwrap();
    }

    // With LPM_TRUST_RESTORED_STORE=1, reusable_object succeeds cleanly.
    {
        let _trust = override_trust_restored_store_for_test(Some(true));
        let hit = store.reusable_object(&sri).unwrap();
        assert!(
            hit.is_some(),
            "restored adopted lazy object must be reusable when LPM_TRUST_RESTORED_STORE=1"
        );
    }

    // Without LPM_TRUST_RESTORED_STORE, reusable_object returns Ok(None) (clean
    // cache miss triggering re-download) instead of returning a poisoned hit that
    // crashes populate_link_entry.
    {
        let _trust = override_trust_restored_store_for_test(Some(false));
        let miss = store.reusable_object(&sri).unwrap();
        assert!(
            miss.is_none(),
            "untrusted ctime-shifted adopted lazy object must return None so fetch re-downloads"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn ext4_direct_link_rename_replacing_stale_adopted_link_updates_object_record() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }

    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"stale-adopted","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'fresh';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let canonical_object_dir = store.paths().object_dir(&sri).unwrap();
    let key1 = arc_key("stale-adopted", "1.0.0");
    let entry1 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(!canonical_object_dir.exists());

    // Make key1 stale by removing its tree snapshot while pkg_dir stays intact.
    assert!(crate::v2::integrity::forget_link_tree_snapshot(&entry1.link_dir).unwrap());

    // Repopulating key1 replaces final_dir with freshly copied inodes AND must
    // update ObjectRecord.tree_snapshot.metadata_integrity to match.
    let replaced = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: canonical_object_dir.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(replaced.freshly_populated);

    // Subsequent sibling key2 must copy cleanly from the updated adopted dir!
    let key2 = Arc::new(GraphKey::from_recorded(
        "stale-adopted",
        "1.0.0",
        [0x77; 32],
    ));
    let entry2 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key2),
            source_sri: sri,
            object_dir: canonical_object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(entry2.freshly_populated);
    let pkg2_dir = link_entry_package_dir(&entry2.link_dir, &key2);
    assert_eq!(
        std::fs::read(pkg2_dir.join("index.js")).unwrap(),
        b"module.exports = 'fresh';\n"
    );
}

#[cfg(unix)]
#[test]
fn link_preclone_session_guard_is_balanced_on_shared_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    )
    .with_link_preclones_on_any_volume();

    let guard1 = store.start_link_preclones_session().unwrap();
    assert!(guard1.is_some());
    assert_eq!(
        store
            .link_preclone_sessions
            .load(std::sync::atomic::Ordering::Acquire),
        1
    );
    let guard2 = store.start_link_preclones_session().unwrap();
    assert!(guard2.is_some());
    assert_eq!(
        store
            .link_preclone_sessions
            .load(std::sync::atomic::Ordering::Acquire),
        2
    );

    // Dropping guard1 decrements 2 -> 1 while keeping preclones active for guard2.
    drop(guard1);
    assert_eq!(
        store
            .link_preclone_sessions
            .load(std::sync::atomic::Ordering::Acquire),
        1
    );
    assert!(store.link_preclones().is_some());

    // Finishing guard2 decrements 1 -> 0 and tears down preclones cleanly.
    guard2.unwrap().finish();
    assert_eq!(
        store
            .link_preclone_sessions
            .load(std::sync::atomic::Ordering::Acquire),
        0
    );
    assert!(store.link_preclones().is_none());
}

#[cfg(unix)]
#[test]
fn strict_non_racy_shallow_guard_reuses_without_fine_ctime_volume_and_does_not_drop_guard() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    )
    .without_direct_link_rename();
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"coarse-vol","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("coarse-vol", "1.0.0");
    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    // Wait past the 2-second racily-clean window so both mtime and ctime are
    // genuinely settled before `captured_at_nanos <= observed_at`.
    std::thread::sleep(std::time::Duration::from_millis(2100));
    let actual = compute_object_tree_integrities(&pkg_dir).unwrap();
    let mut snapshot = read_link_tree_snapshot(&entry.link_dir).unwrap();
    snapshot.content_integrity = source_object_integrity(&sri);
    snapshot.layout_content_integrity = None;
    snapshot.metadata_integrity = actual.metadata;
    snapshot.metadata_integrity_no_ctime = Some(actual.metadata_no_ctime);
    snapshot.metadata_basis = MetadataBasis::Strict;
    snapshot.cloned_after_nanos = None;
    let guard = read_shallow_package_guard(&pkg_dir).unwrap();
    assert!(
        guard.is_non_racy(),
        "settled guard after 2.1s must be non-racy"
    );
    snapshot.package_dir_mtime_nanos = Some(guard.package_dir_mtime_nanos);
    snapshot.package_dir_ctime_nanos = guard.package_dir_ctime_nanos;
    snapshot.package_json_size = Some(guard.package_json_size);
    snapshot.package_json_mtime_nanos = Some(guard.package_json_mtime_nanos);
    snapshot.package_json_ctime_nanos = guard.package_json_ctime_nanos;
    snapshot.package_dir_entry_count = guard.package_dir_entry_count;
    snapshot.snapshot_captured_at_nanos = guard.captured_at_nanos;
    super::super::integrity::write_link_snapshot_value(&entry.link_dir, &snapshot).unwrap();

    // Simulate Linux < 6.13 / non-FS_MGTIME volume: `volume == false`,
    // `guard == false`, but `non_racy_guard == true` (process has not distrusted).
    let coarse_trusted = CloneTrust {
        volume: false,
        non_racy_guard: true,
        guard: false,
    };
    let hit = link_entry_is_reusable(
        &entry.link_dir,
        &key,
        &object.path,
        &sri,
        &[],
        None,
        None,
        ObjectIntegrityPolicy::Source,
        true,
        coarse_trusted,
        false,
        false,
        None,
    )
    .unwrap();
    assert!(
        hit.is_some(),
        "non-racy strict shallow guard must hit on coarse volume"
    );
    let after = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert!(
        after.shallow_guard().is_some(),
        "coarse volume must not destructively drop shallow guard when guards are not distrusted"
    );

    // Conversely, when `non_racy_guard == false` (distrust_clone_guards), the
    // shallow guard MUST still be dropped.
    let distrusted = CloneTrust {
        volume: false,
        non_racy_guard: false,
        guard: false,
    };
    let hit = link_entry_is_reusable(
        &entry.link_dir,
        &key,
        &object.path,
        &sri,
        &[],
        None,
        None,
        ObjectIntegrityPolicy::Source,
        true,
        distrusted,
        false,
        false,
        None,
    )
    .unwrap();
    assert!(hit.is_some());
    let after_distrusted = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert!(
        after_distrusted.shallow_guard().is_none(),
        "distrusted process must still drop shallow guard"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn object_adopt_lock_forces_concurrent_process_to_copy_instead_of_clobbering_object_record() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"adopt-race","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'safe';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let canonical_object_dir = object.path;

    // Hold the cross-process per-SRI adoption lock exclusively on a background
    // thread (simulating another `lpm` process adopting this SRI concurrently),
    // then release it after a short delay. The concurrent `populate_link_entry`
    // must fail the non-blocking adopt try-lock, block cleanly on the shared
    // adopt lock until the holder finishes, and copy without clobbering
    // `object.json` or failing with ENOENT.
    let held_adopt_lock = store
        .try_acquire_object_adopt_lock(&sri)
        .unwrap()
        .expect("initial adopt lock must succeed");
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(80));
        drop(held_adopt_lock);
    });

    let key = arc_key("adopt-race", "1.0.0");
    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri,
            object_dir: canonical_object_dir.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    releaser.join().unwrap();
    assert!(entry.freshly_populated);
    // Because the cross-process adopt lock was held, populate fell back to
    // copying and left `objects/<sri>` + its canonical ObjectRecord untouched!
    assert!(
        canonical_object_dir.is_dir(),
        "canonical object dir must remain intact when adopt lock is held"
    );
    let rec = read_object_record(&canonical_object_dir).unwrap();
    assert!(
        rec.adopted_link_pkg_dir.is_none(),
        "ObjectRecord must not be overwritten with adopted_link_pkg_dir while another process holds adopt lock"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn self_adopted_warm_link_index_hits_and_invalidates_on_object_record_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let new_store = || {
        Store::at_with_policies(
            dir.path(),
            ObjectIntegrityPolicy::Source,
            SecurityAnalysisPolicy::Disabled,
        )
    };
    let store = new_store();
    if !store.uses_direct_link_rename() {
        return;
    }
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"adopted-warm","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 7;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let canonical_object_dir = object.path;
    let key = arc_key("adopted-warm", "1.0.0");
    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: canonical_object_dir.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(entry.freshly_populated);
    assert!(
        !canonical_object_dir.exists(),
        "object must be direct-renamed into its first link entry"
    );

    std::thread::sleep(std::time::Duration::from_millis(2100));

    let settler = new_store();
    let reused = settler
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: canonical_object_dir.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(!reused.freshly_populated);
    settler.flush_warm_link_index();

    let reopened = new_store();
    let recorded = reopened
        .warm_index_lock()
        .read()
        .unwrap()
        .get(&super::super::warm_index::key_digest(&key))
        .expect("self-adopted entry must be recorded in warm index");
    assert!(
        recorded.is_self_adopted(),
        "warm index record must set FLAG_SELF_ADOPTED for direct-renamed entry"
    );
    assert!(
        reopened.try_warm_link_hit(&key, &sri, &[]).is_some(),
        "self-adopted entry must hit warm index via object_record_stamp"
    );

    // Removing the backing object record must immediately invalidate the hit.
    remove_object_record_best_effort(&canonical_object_dir);
    assert!(
        reopened.try_warm_link_hit(&key, &sri, &[]).is_none(),
        "removing objects/.lpm-object-meta/<sri>.json must miss warm link index"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn self_adopted_link_entry_files_honors_trust_restored_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"adopted-restored","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 9;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let canonical_object_dir = object.path;
    let key = arc_key("adopted-restored", "1.0.0");
    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: canonical_object_dir,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);

    // Simulate an `actions/cache` restore by bumping `st_ctime` on index.js
    // (preserving bytes and mtime via chmod round-trip).
    use std::os::unix::fs::PermissionsExt as _;
    let idx_path = pkg_dir.join("index.js");
    let orig_mode = std::fs::metadata(&idx_path).unwrap().permissions().mode() & 0o7777;
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::set_permissions(
        &idx_path,
        std::fs::Permissions::from_mode(orig_mode ^ 0o004),
    )
    .unwrap();
    std::fs::set_permissions(&idx_path, std::fs::Permissions::from_mode(orig_mode)).unwrap();

    // Without LPM_TRUST_RESTORED_STORE, ctime shift under lazy Source policy is Changed.
    {
        let _guard = crate::v2::override_trust_restored_store_for_test(Some(false));
        assert_eq!(
            store
                .link_entry_files(&entry.link_dir, "adopted-restored", &sri)
                .unwrap(),
            Some(LinkEntryFiles::Changed)
        );
    }

    // With LPM_TRUST_RESTORED_STORE=1, ctime-free digest matches -> Kept.
    {
        let _guard = crate::v2::override_trust_restored_store_for_test(Some(true));
        assert_eq!(
            store
                .link_entry_files(&entry.link_dir, "adopted-restored", &sri)
                .unwrap(),
            Some(LinkEntryFiles::Kept)
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_is_readonly_owned_real_dir_rejects_access_denied() {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_WRITE_PROTECT};

    let dir = tempfile::tempdir().unwrap();
    let denied = std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32);
    assert!(
        !is_readonly_owned_real_dir(dir.path(), &denied),
        "transient ERROR_ACCESS_DENIED (e.g. Defender) must never degrade build-entry locking"
    );
    let write_protected = std::io::Error::from_raw_os_error(ERROR_WRITE_PROTECT as i32);
    assert!(
        is_readonly_owned_real_dir(dir.path(), &write_protected),
        "ERROR_WRITE_PROTECT on a real directory must still degrade cleanly"
    );
}

#[cfg(windows)]
#[test]
fn windows_warm_link_index_hits_and_detects_manifest_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let new_store = || {
        Store::at_with_policies(
            dir.path(),
            ObjectIntegrityPolicy::Source,
            SecurityAnalysisPolicy::Disabled,
        )
        .without_direct_link_rename()
    };
    let store = new_store();
    assert!(
        store.warm_link_index_enabled(),
        "warm link index must be enabled on Windows under Source policy"
    );
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"win-warm","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 42;\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key = arc_key("win-warm", "1.0.0");
    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(entry.freshly_populated);

    std::thread::sleep(std::time::Duration::from_millis(2100));

    let settler = new_store();
    let reused = settler
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(!reused.freshly_populated);
    settler.flush_warm_link_index();

    let reopened = new_store();
    let hit = reopened.try_warm_link_hit(&key, &sri, &[]);
    assert!(
        hit.is_some(),
        "Windows NTFS/ReFS warm link index must hit after 2s window"
    );

    // Modifying package.json must invalidate the warm hit immediately.
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    std::fs::write(
        pkg_dir.join("package.json"),
        br#"{"name":"win-warm","version":"1.0.0","scripts":{"postinstall":"echo pwn"}}"#,
    )
    .unwrap();
    assert!(
        reopened.try_warm_link_hit(&key, &sri, &[]).is_none(),
        "tampering package.json must invalidate Windows warm link hit"
    );

    // Invalidating a key on a bypassed store must flush its tombstone on Windows.
    let bypassed = new_store().with_warm_link_index_bypassed(true);
    bypassed.invalidate_warm_link_entry(&key);
    bypassed.flush_warm_link_index();
    let after_tombstone = new_store();
    assert!(
        !after_tombstone.has_warm_link_candidate(&key),
        "bypassed Windows store must flush pending tombstones to disk"
    );
}

#[cfg(windows)]
#[test]
fn windows_dependency_links_match_treats_plain_directory_as_stale_instead_of_error() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    )
    .without_direct_link_rename();
    let dep_tb = build_test_tarball(&[
        ("package.json", br#"{"name":"win-dep","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (dep_obj, dep_sri, _) = store
        .extract_object_from_bytes_with_policy(&dep_tb, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let dep_key = arc_key("win-dep", "1.0.0");
    store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&dep_key),
            source_sri: dep_sri,
            object_dir: dep_obj.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    let app_tb = build_test_tarball(&[
        ("package.json", br#"{"name":"win-app","version":"1.0.0"}"#),
        ("index.js", b"module.exports = require('win-dep');\n"),
    ]);
    let (app_obj, app_sri, _) = store
        .extract_object_from_bytes_with_policy(&app_tb, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let app_key = arc_key("win-app", "1.0.0");
    let deps = vec![DepLink {
        local: "win-dep".to_string(),
        target: Arc::clone(&dep_key),
    }];
    let entry = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&app_key),
            source_sri: app_sri.clone(),
            object_dir: app_obj.path.clone(),
            deps: deps.clone(),
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(entry.freshly_populated);

    // Replace the dependency junction with a plain directory (e.g. from a
    // careless cache restore). `populate_link_entry` must treat it as stale
    // and repair it instead of returning a Store error on ERROR_NOT_A_REPARSE_POINT.
    let dep_slot = entry.link_dir.join(LINK_NODE_MODULES).join("win-dep");
    lpm_common::remove_path_entry(&dep_slot).unwrap();
    std::fs::create_dir(&dep_slot).unwrap();

    let repaired = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&app_key),
            source_sri: app_sri,
            object_dir: app_obj.path,
            deps,
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(
        repaired.freshly_populated,
        "plain directory in dependency slot must be detected as stale and repaired"
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn adopted_object_strips_os_junk_for_second_key_copy_and_prune_promotion() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"os-junk-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'clean';\n"),
    ]);
    let (object, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let key1 = arc_key("os-junk-pkg", "1.0.0");
    let entry1 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(
        !object.path.exists(),
        "direct-rename must adopt objects/<sri> into links/<key1>"
    );
    let pkg1_dir = link_entry_package_dir(&entry1.link_dir, &key1);

    // Drop a Finder `.DS_Store` file into the adopted package root.
    std::fs::write(pkg1_dir.join(".DS_Store"), b"finder-junk").unwrap();

    // 1. Second-key copy must tolerate `.DS_Store`, strip it, and succeed offline.
    let key2 = Arc::new(GraphKey::derive(
        &GraphKeyInputs::new(
            "os-junk-pkg",
            "1.0.0",
            PlatformTuple::current(),
            LinkerModeTag::Isolated,
        )
        .with_root_link_names(Some(vec!["os-junk-alias".to_string()])),
    ));
    let entry2 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key2),
            source_sri: sri,
            object_dir: object.path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(entry2.freshly_populated);
    assert!(
        !pkg1_dir.join(".DS_Store").exists(),
        "second-key copy should strip root-level .DS_Store from adopted source"
    );

    // 2. Drop `.DS_Store` again and verify prune promotion succeeds cleanly.
    std::fs::write(pkg1_dir.join(".DS_Store"), b"finder-junk-again").unwrap();
    let segment = object
        .path
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let promoted = store
        .promote_adopted_object_segment_for_prune(&segment)
        .unwrap();
    assert!(
        promoted,
        "prune promotion must succeed after stripping .DS_Store"
    );
    assert!(object.path.join("index.js").is_file());
    assert!(!object.path.join(".DS_Store").exists());
}

#[test]
fn fused_cold_extract_populates_scriptless_link_directly_with_embedded_snapshot_and_warm_index() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }

    let dep_key = arc_key("fused-dep", "1.0.0");
    let key = arc_key("fused-pkg", "1.0.0");
    let deps = vec![DepLink {
        local: "fused-dep".to_owned(),
        target: Arc::clone(&dep_key),
    }];
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"fused-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'fused';\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let spec = FusedLinkSpec {
        graph_key: Arc::clone(&key),
        deps: deps.clone(),
        platform: Arc::new(sample_meta_platform()),
    };

    let res = store
        .extract_and_populate_link_from_owned_bytes_timed(tarball, &sri, Some(&sri), &spec)
        .unwrap();
    let link_entry = res
        .link_entry
        .expect("scriptless Source-policy package must fuse directly into links/");
    assert!(link_entry.freshly_populated);
    assert_eq!(res.source_sri, sri);
    assert!(
        !res.object.path.exists(),
        "objects/<sri> must not be created"
    );
    assert!(
        !link_entry.link_dir.join(TREE_SNAPSHOT_FILENAME).exists(),
        "snapshot must be embedded inside .lpm-link-meta.json"
    );
    let sidecar = LinkMeta::read_from(&link_entry.link_dir).unwrap();
    assert!(sidecar.tree_snapshot.is_some());
    assert!(
        link_entry
            .link_dir
            .join(LINK_NODE_MODULES)
            .join("fused-dep")
            .symlink_metadata()
            .is_ok()
    );
    let pkg_dir = link_entry_package_dir(&link_entry.link_dir, &key);
    assert_eq!(
        std::fs::read_to_string(pkg_dir.join("index.js")).unwrap(),
        "module.exports = 'fused';\n"
    );

    // Object record points directly at the fused link dir; a second peer context
    // copies cleanly from it.
    let key2 = Arc::new(GraphKey::from_recorded("fused-pkg", "1.0.0", [0x55; 32]));
    let entry2 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key2),
            source_sri: sri.clone(),
            object_dir: res.object.path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(entry2.freshly_populated);
    assert_eq!(
        std::fs::read_to_string(link_entry_package_dir(&entry2.link_dir, &key2).join("index.js"))
            .unwrap(),
        "module.exports = 'fused';\n"
    );

    // End-of-install flush populates WarmLinkIndex on fine-ctime volumes.
    store.flush_warm_link_index();
    let reopened = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if reopened.clone_trust().guard {
        let hit = reopened
            .try_warm_link_hit(&key, &sri, &deps)
            .expect("fine-ctime fused entry must warm-hit immediately after cold flush");
        assert_eq!(hit.0, link_entry.link_dir);
    }
}

#[test]
fn fused_cold_extract_falls_back_cleanly_for_scripted_and_preexisting_objects() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }

    // 1. Scripted package falls back to canonical objects/<sri> without link_entry.
    let scripted_tar = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"scripted-pkg","version":"1.0.0","scripts":{"postinstall":"echo hi"}}"#,
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let scripted_sri = crate::compute_sri_hash(&scripted_tar);
    let scripted_key = arc_key("scripted-pkg", "1.0.0");
    let scripted_spec = FusedLinkSpec {
        graph_key: Arc::clone(&scripted_key),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };
    let scripted_res = store
        .extract_and_populate_link_from_owned_bytes_timed(
            scripted_tar,
            &scripted_sri,
            Some(&scripted_sri),
            &scripted_spec,
        )
        .unwrap();
    assert!(
        scripted_res.link_entry.is_none(),
        "scripted package must not be direct-adopted in fused path"
    );
    assert!(
        scripted_res.object.path.is_dir(),
        "scripted fallback must publish canonical objects/<sri>"
    );
    let populated = store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: Arc::clone(&scripted_key),
                source_sri: scripted_sri,
                object_dir: scripted_res.object.path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            &scripted_res.object,
        )
        .unwrap();
    assert!(populated.freshly_populated);

    // 2. Pre-existing object falls back cleanly without overwriting objects/<sri>.
    let existing_tar = build_test_tarball(&[
        ("package.json", br#"{"name":"pre-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 2;\n"),
    ]);
    let existing_sri = crate::compute_sri_hash(&existing_tar);
    let (existing_obj, _, _, _) = store
        .extract_object_from_owned_bytes_with_fresh_integrity_timed(
            existing_tar.clone(),
            &existing_sri,
            Some(&existing_sri),
        )
        .unwrap();
    assert!(existing_obj.path.is_dir());
    let existing_key = arc_key("pre-pkg", "1.0.0");
    let existing_spec = FusedLinkSpec {
        graph_key: Arc::clone(&existing_key),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };
    let res2 = store
        .extract_and_populate_link_from_owned_bytes_timed(
            existing_tar,
            &existing_sri,
            Some(&existing_sri),
            &existing_spec,
        )
        .unwrap();
    assert!(res2.link_entry.is_none());
    assert!(existing_obj.path.is_dir());
}

#[test]
fn cold_flush_rejects_link_entry_invalidated_between_publish_and_flush() {
    let dir = tempfile::tempdir().unwrap();
    let new_store = || {
        Store::at_with_policies(
            dir.path(),
            ObjectIntegrityPolicy::Source,
            SecurityAnalysisPolicy::Disabled,
        )
    };
    let s1 = new_store();
    let tar = build_test_tarball(&[
        ("package.json", br#"{"name":"mut-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'v1';\n"),
    ]);
    let sri = crate::compute_sri_hash(&tar);
    let key = arc_key("mut-pkg", "1.0.0");
    let spec = FusedLinkSpec {
        graph_key: Arc::clone(&key),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };
    let link_dir = if s1.can_fuse_cold_extract(&spec) {
        s1.extract_and_populate_link_from_owned_bytes_timed(tar, &sri, Some(&sri), &spec)
            .unwrap()
            .link_entry
            .unwrap()
            .link_dir
    } else {
        let (obj, _, _, _) = s1
            .extract_object_from_owned_bytes_with_fresh_integrity_timed(tar, &sri, Some(&sri))
            .unwrap();
        s1.populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: obj.path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            &obj,
        )
        .unwrap()
        .link_dir
    };

    // Simulate another process dropping the snapshot before `s1` flushes.
    assert!(super::super::integrity::forget_link_tree_snapshot(&link_dir).unwrap());
    s1.flush_warm_link_index();

    let s2 = new_store();
    assert!(
        s2.try_warm_link_hit(&key, &sri, &[]).is_none(),
        "cold flush must never certify an entry whose sidecar/snapshot changed after publication"
    );
}

#[test]
fn link_meta_oversized_embedded_snapshot_falls_back_to_standalone_and_stays_readable() {
    let dir = tempfile::tempdir().unwrap();
    let key = arc_key("huge-deps-pkg", "1.0.0");
    let snapshot = super::super::integrity::TreeSnapshot::for_object_tree(
        super::super::tree_hash::TreeContentSchema::SequentialV1,
        &format!("sha256-{}", "b".repeat(64)),
        &format!("sha256-{}", "c".repeat(64)),
        &format!("sha256-{}", "d".repeat(64)),
    );
    let mut deps = Vec::new();
    let target_hex = "a".repeat(64);
    let mut sidecar = LinkMeta::new(
        &key,
        format!("sha512-{}", "e".repeat(86)),
        "objects/sha512-e",
        Vec::new(),
        Arc::new(sample_meta_platform()),
    );
    // Grow `deps` so `LinkMeta` alone fits under `LINK_META_MAX_BYTES`, while
    // embedding `TreeSnapshot` pushes the combined payload over the cap.
    for i in 0..2000 {
        deps.push(LinkMetaDep {
            local: format!("@very-long-scope-name/dep-{i:04}"),
            target_graph_key: target_hex.clone(),
            target_name: format!("@very-long-scope-name/dep-{i:04}"),
            target_version: "1.0.0".to_string(),
        });
        sidecar.deps = deps.clone();
        let plain_len = serde_json::to_vec(&sidecar).unwrap().len() as u64;
        if plain_len + 300 >= super::super::link_meta::LINK_META_MAX_BYTES
            && plain_len <= super::super::link_meta::LINK_META_MAX_BYTES
        {
            break;
        }
    }
    let plain_len = serde_json::to_vec(&sidecar).unwrap().len() as u64;
    assert!(
        plain_len <= super::super::link_meta::LINK_META_MAX_BYTES,
        "plain sidecar without snapshot must stay within LINK_META_MAX_BYTES (got {plain_len})"
    );
    sidecar.set_tree_snapshot(Some(snapshot.clone()));
    let raw_len = serde_json::to_vec(&sidecar).unwrap().len() as u64;
    assert!(
        raw_len > super::super::link_meta::LINK_META_MAX_BYTES,
        "test setup must exceed LINK_META_MAX_BYTES when embedded (got {raw_len})"
    );
    let embedded = sidecar
        .write_to_with_snapshot_fallback(dir.path(), true)
        .unwrap();
    assert!(
        !embedded,
        "oversized sidecar must fall back to standalone snapshot"
    );
    assert!(
        dir.path()
            .join(super::super::integrity::TREE_SNAPSHOT_FILENAME)
            .exists(),
        "standalone snapshot must be written on size-cap fallback"
    );
    let read_meta = LinkMeta::read_from(dir.path()).unwrap();
    assert_eq!(
        read_meta.schema,
        super::super::link_meta::LINK_META_SCHEMA_VERSION
    );
    assert!(read_meta.tree_snapshot.is_none());
    let read_snap = super::super::integrity::read_link_tree_snapshot(dir.path()).unwrap();
    assert_eq!(read_snap.content_integrity, snapshot.content_integrity);
}

#[test]
fn read_object_tree_snapshot_ignores_untrusted_link_meta_inside_object_dir() {
    let dir = tempfile::tempdir().unwrap();
    let key = arc_key("spoof-meta", "1.0.0");
    let forged_snapshot = super::super::integrity::TreeSnapshot::for_object_tree(
        super::super::tree_hash::TreeContentSchema::SequentialV1,
        &format!("sha256-{}", "f".repeat(64)),
        &format!("sha256-{}", "e".repeat(64)),
        &format!("sha256-{}", "d".repeat(64)),
    );
    let forged_sidecar = LinkMeta::new(
        &key,
        format!("sha512-{}", "a".repeat(86)),
        "objects/sha512-a",
        Vec::new(),
        Arc::new(sample_meta_platform()),
    )
    .with_tree_snapshot(Some(forged_snapshot));
    forged_sidecar.write_to(dir.path()).unwrap();

    // `read_tree_snapshot` (used by `read_object_tree_snapshot`) must ONLY read
    // `.lpm-tree-snapshot.json`, never `.lpm-link-meta.json` from an object tree.
    assert!(
        read_tree_snapshot(dir.path()).is_none(),
        "read_tree_snapshot must ignore .lpm-link-meta.json"
    );
    assert!(
        super::super::integrity::read_object_tree_snapshot(dir.path()).is_none(),
        "read_object_tree_snapshot must ignore .lpm-link-meta.json"
    );
}

#[test]
fn link_meta_schema_1_with_embedded_snapshot_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let key = arc_key("schema-mismatch", "1.0.0");
    let snapshot = super::super::integrity::TreeSnapshot::for_object_tree(
        super::super::tree_hash::TreeContentSchema::SequentialV1,
        &format!("sha256-{}", "1".repeat(64)),
        &format!("sha256-{}", "2".repeat(64)),
        &format!("sha256-{}", "3".repeat(64)),
    );
    let sidecar = LinkMeta::new(
        &key,
        format!("sha512-{}", "a".repeat(86)),
        "objects/sha512-a",
        Vec::new(),
        Arc::new(sample_meta_platform()),
    )
    .with_tree_snapshot(Some(snapshot));
    let mut val = serde_json::to_value(&sidecar).unwrap();
    val["schema"] = serde_json::json!(1);
    std::fs::write(
        dir.path().join(LINK_META_FILENAME),
        serde_json::to_vec(&val).unwrap(),
    )
    .unwrap();

    assert!(
        LinkMeta::read_from(dir.path()).is_err(),
        "LinkMeta::read_from must reject schema 1 with embedded tree_snapshot"
    );
    assert!(
        super::super::link_meta::LinkMetaHeader::read_from(dir.path()).is_err(),
        "LinkMetaHeader::read_from must reject schema 1 with embedded tree_snapshot"
    );
}

#[test]
fn fused_cold_extract_falls_back_for_skills_package() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }

    let skills_tar = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"skills-pkg","version":"1.0.0"}"#,
        ),
        ("skills/demo/SKILL.md", b"# Demo skill\n"),
    ]);
    let sri = crate::compute_sri_hash(&skills_tar);
    let key = arc_key("skills-pkg", "1.0.0");
    let spec = FusedLinkSpec {
        graph_key: Arc::clone(&key),
        deps: vec![],
        platform: Arc::new(sample_meta_platform()),
    };
    let res = store
        .extract_and_populate_link_from_owned_bytes_timed(skills_tar, &sri, Some(&sri), &spec)
        .unwrap();
    assert!(
        res.link_entry.is_none(),
        "package with skills/ directory must fall back to canonical objects/<sri>"
    );
    assert!(
        res.object.path.join("skills/demo/SKILL.md").is_file(),
        "fallback object must contain extracted skills/ files"
    );
}

#[test]
fn write_object_record_before_publish_reports_created_after_replacing_torn_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let sri = crate::compute_sri_hash(b"torn-record-test");
    let object_dir = store.paths().object_dir(&sri).unwrap();
    let record_path = super::super::object_record::object_record_path(&object_dir).unwrap();
    std::fs::create_dir_all(record_path.parent().unwrap()).unwrap();
    // Simulate a torn/truncated record file left by an interrupted writer.
    std::fs::write(&record_path, b"").unwrap();

    let snapshot = super::super::integrity::TreeSnapshot::for_object_tree(
        super::super::tree_hash::TreeContentSchema::SequentialV1,
        &format!("sha256-{}", "1".repeat(64)),
        &format!("sha256-{}", "2".repeat(64)),
        &format!("sha256-{}", "3".repeat(64)),
    );
    let record = ObjectRecord::new(&sri, source_object_integrity(&sri), snapshot);
    let prepared = write_object_record_before_publish(&object_dir, &record).unwrap();
    assert!(
        prepared.was_created(),
        "replacing a torn <sri>.json must report created=true so fused rollback and adoption stay armed"
    );
    assert!(
        !prepared.has_exclusive_identity(),
        "torn-file replacement keeps created_identity=None so non-fused publish stays conservative"
    );
    assert!(prepared.created_record_intact());
}

#[test]
fn record_warm_link_entry_prefers_embedded_snapshot_over_stale_standalone() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tar = build_test_tarball(&[
        ("package.json", br#"{"name":"prec-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'prec';\n"),
    ]);
    let sri = crate::compute_sri_hash(&tar);
    let key = arc_key("prec-pkg", "1.0.0");
    let (obj, _, _, _) = store
        .extract_object_from_owned_bytes_with_fresh_integrity_timed(tar, &sri, Some(&sri))
        .unwrap();
    let entry = store
        .populate_link_entry_with_fresh_object(
            LinkEntryRequest {
                graph_key: Arc::clone(&key),
                source_sri: sri.clone(),
                object_dir: obj.path.clone(),
                deps: vec![],
                platform: Arc::new(sample_meta_platform()),
            },
            &obj,
        )
        .unwrap();
    let pkg_dir = link_entry_package_dir(&entry.link_dir, &key);
    assert!(pkg_dir.join("package.json").is_file());

    // Write a guarded standalone `.lpm-tree-snapshot.json` while replacing the
    // authoritative embedded snapshot inside `.lpm-link-meta.json` with an
    // unguarded snapshot (`shallow_guard == None`), simulating a partial
    // `drop_link_snapshot_guard` where standalone removal failed.
    let orig_snap = read_link_tree_snapshot(&entry.link_dir).unwrap();
    assert!(orig_snap.shallow_guard().is_some());
    super::super::integrity::drop_link_snapshot_guard(&entry.link_dir, &orig_snap).unwrap();
    super::super::integrity::write_tree_snapshot_value(&entry.link_dir, &orig_snap, false).unwrap();
    assert!(
        LinkMeta::read_from(&entry.link_dir)
            .unwrap()
            .tree_snapshot
            .is_some_and(|snap| snap.shallow_guard().is_none())
    );

    // Wait past the 2s racily-clean window so `record_warm_link_entry` reaches
    // the snapshot eligibility check rather than returning early on timestamps.
    std::thread::sleep(std::time::Duration::from_millis(2100));

    let recorder = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    recorder.record_warm_link_entry(&key, &entry.link_dir, &sri, &[], false, false, None, true);
    recorder.flush_warm_link_index();
    let reopened = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    assert!(
        reopened.try_warm_link_hit(&key, &sri, &[]).is_none(),
        "stale guarded standalone snapshot must never override an unguarded embedded snapshot"
    );

    // Positive control: once the embedded snapshot is removed (leaving only the
    // guarded standalone snapshot), `record_warm_link_entry` certifies it.
    let mut sidecar = LinkMeta::read_from(&entry.link_dir).unwrap();
    sidecar.set_tree_snapshot(None);
    sidecar.write_to(&entry.link_dir).unwrap();
    recorder.record_warm_link_entry(&key, &entry.link_dir, &sri, &[], false, false, None, true);
    recorder.flush_warm_link_index();
    let reopened2 = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    assert!(
        reopened2.try_warm_link_hit(&key, &sri, &[]).is_some(),
        "guarded standalone snapshot should certify when no embedded snapshot is present"
    );
}

#[test]
fn iter_all_object_entries_for_verify_skips_staging_directories() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tar = build_test_tarball(&[
        ("package.json", br#"{"name":"stage-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let sri = crate::compute_sri_hash(&tar);
    store.extract_object(&sri, &tar).unwrap();

    let objects_root = store.paths().objects_root();
    let expected_segment = store
        .paths()
        .relative_object_path(&sri)
        .unwrap()
        .strip_prefix("objects/")
        .unwrap()
        .to_string();
    let staging_name = format!("{expected_segment}.tmp.0123456789abcdef");
    std::fs::create_dir_all(objects_root.join(&staging_name)).unwrap();
    std::fs::create_dir_all(objects_root.join("corrupt-entry")).unwrap();

    let segments: Vec<String> = store
        .iter_all_object_entries_for_verify()
        .unwrap()
        .into_iter()
        .map(|(_, segment)| segment)
        .collect();
    assert!(
        !segments.contains(&staging_name),
        "active/leftover staging dir must not be flagged as a corrupt object entry: {segments:?}"
    );
    assert!(segments.contains(&expected_segment));
    assert!(segments.contains(&"corrupt-entry".to_string()));
}

#[test]
fn all_adopted_object_record_segments_for_verify_ignores_unpublished_orphan_but_flags_corrupt_and_adopted_records()
 {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let objects_root = store.paths().objects_root();
    let metadata_root = objects_root.join(super::super::integrity::OBJECT_METADATA_DIR);
    std::fs::create_dir_all(&metadata_root).unwrap();

    let snapshot = super::super::integrity::TreeSnapshot::for_object_tree(
        super::super::tree_hash::TreeContentSchema::SequentialV1,
        &format!("sha256-{}", "1".repeat(64)),
        &format!("sha256-{}", "2".repeat(64)),
        &format!("sha256-{}", "3".repeat(64)),
    );

    // 1. Valid unpublished non-adopted orphan record written before publish.
    let orphan_sri = crate::compute_sri_hash(b"orphan-unpublished");
    let orphan_dir = store.paths().object_dir(&orphan_sri).unwrap();
    let orphan_segment = orphan_dir
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let orphan_record = ObjectRecord::new(
        &orphan_sri,
        source_object_integrity(&orphan_sri),
        snapshot.clone(),
    );
    write_object_record_before_publish(&orphan_dir, &orphan_record).unwrap();

    // 2. Corrupt/malformed record file.
    std::fs::write(metadata_root.join("corrupt-seg.json"), b"{not valid json").unwrap();

    // 3. Adopted record pointing to a missing link entry.
    let adopted_sri = crate::compute_sri_hash(b"adopted-missing-link");
    let adopted_dir = store.paths().object_dir(&adopted_sri).unwrap();
    let adopted_segment = adopted_dir
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let mut adopted_record = ObjectRecord::new(
        &adopted_sri,
        source_object_integrity(&adopted_sri),
        snapshot.clone(),
    );
    adopted_record.adopted_link_pkg_dir =
        Some("links/missing-key/node_modules/missing-pkg".to_string());
    write_object_record_before_publish(&adopted_dir, &adopted_record).unwrap();

    // 4. Non-adopted record whose source_sri does not match its filename segment.
    let mismatch_record =
        ObjectRecord::new(&orphan_sri, source_object_integrity(&orphan_sri), snapshot);
    let mismatch_dir = objects_root.join("wrong-segment-name");
    write_object_record_before_publish(&mismatch_dir, &mismatch_record).unwrap();

    let segments = store
        .all_adopted_object_record_segments_for_verify()
        .unwrap();
    assert!(
        !segments.contains(&orphan_segment),
        "unpublished non-adopted orphan record is GC garbage and must not be flagged: {segments:?}"
    );
    assert!(segments.contains(&"corrupt-seg".to_string()));
    assert!(segments.contains(&adopted_segment));
    assert!(segments.contains(&"wrong-segment-name".to_string()));

    assert!(
        store
            .verify_adopted_object_deep("corrupt-seg")
            .unwrap()
            .issue
            .is_some()
    );
    assert!(
        store
            .verify_adopted_object_deep(&adopted_segment)
            .unwrap()
            .issue
            .is_some()
    );
    assert!(
        store
            .verify_adopted_object_deep("wrong-segment-name")
            .unwrap()
            .issue
            .is_some()
    );
}

#[test]
fn force_reverify_atomically_replaces_tampered_object_and_rejects_corrupt_offline_restage() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let authentic = b"authentic-store-bytes-v1";
    let tampered = b"corrupted-store-bytes-v1";
    assert_eq!(authentic.len(), tampered.len());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"force-heal","version":"1.0.0"}"#,
        ),
        ("index.js", authentic),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (obj_path, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();
    let key = arc_key("force-heal", "1.0.0");
    let first = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: obj_path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    let pkg_dir = link_entry_package_dir(&first.link_dir, &key);
    assert_eq!(std::fs::read(pkg_dir.join("index.js")).unwrap(), authentic);

    // Same-length in-place tamper of the pristine store object (or adopted tree).
    if obj_path.join("index.js").is_file() {
        std::fs::write(obj_path.join("index.js"), tampered).unwrap();
    }
    std::fs::write(pkg_dir.join("index.js"), tampered).unwrap();

    // 1. Offline force_reverify without fresh extract must fail closed.
    let force_store = store
        .with_warm_link_index_bypassed(true)
        .with_force_reverify(true);
    let offline_err = force_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri.clone(),
            object_dir: obj_path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .expect_err("offline force_reverify must reject tampered store object");
    assert!(
        offline_err.to_string().contains("lpm install --force"),
        "expected remediation hint, got: {offline_err}"
    );

    // 2. Online force_reverify re-extracts and atomically replaces the tampered object,
    // then restages the link entry back to authentic bytes.
    let (healed_obj, _, _) = force_store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();
    assert_eq!(
        std::fs::read(healed_obj.join("index.js")).unwrap(),
        authentic,
        "force_reverify extract must atomically replace tampered object directory"
    );
    let healed_entry = force_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key),
            source_sri: sri,
            object_dir: healed_obj,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(healed_entry.freshly_populated);
    assert_eq!(
        std::fs::read(link_entry_package_dir(&healed_entry.link_dir, &key).join("index.js"))
            .unwrap(),
        authentic
    );
}

#[test]
fn with_force_reverify_preserves_verified_sris_across_true_clones_and_resets_on_false() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"force-set","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let force_store = store.with_force_reverify(true);
    force_store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();
    assert!(
        force_store.is_force_verified_sri(&sri),
        "extract under force_reverify must record verified SRI"
    );

    let cloned_force = force_store.clone().with_force_reverify(true);
    assert!(
        cloned_force.is_force_verified_sri(&sri),
        "re-applying with_force_reverify(true) must preserve verified_force_sris Arc"
    );
    cloned_force.note_force_verified_sri("sha512-shared-arc-check");
    assert!(
        force_store.is_force_verified_sri("sha512-shared-arc-check"),
        "cloned force store must share the same verified_force_sris Arc"
    );

    let cleared = cloned_force.with_force_reverify(false);
    assert!(
        !cleared.is_force_verified_sri(&sri),
        "disabling force_reverify must reset verified_force_sris"
    );
}

#[test]
fn force_reverify_publish_preserves_existing_record_when_swap_fails_and_replaces_without_deadlock()
{
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"force-swap","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'original';\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (obj_path, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();
    let record_path = object_record_path(&obj_path).unwrap();
    let original_record_bytes = std::fs::read(&record_path).unwrap();

    // Force-publish with a missing staged tmp_dir fails the rename swap; the
    // existing object directory and its `<sri>.json` record must remain intact.
    let force_store = store.with_force_reverify(true);
    let missing_tmp = dir.path().join("nonexistent-staged-tmp");
    let fake_staged = StagedTreeDigests {
        integrities: TreeIntegrities {
            content: "sha512-fake-failed-swap".to_string(),
            metadata: "sha512-fake-failed-meta".to_string(),
            metadata_no_ctime: "sha512-fake-failed-meta-no-ctime".to_string(),
            stats: ObjectTreeStats::default(),
            content_schema: TreeContentSchema::EntryDigestV2,
        },
        clone_preserved: None,
        structural_window: None,
        readonly_files: false,
        clean_package_root: false,
        root_package_json: None,
        has_root_binding_gyp: None,
        has_bundled_node_modules: None,
        tree_content_digest: None,
        expected_file_count: None,
        expected_total_bytes: None,
        package_json_ino: None,
        package_json_mtime_nanos: None,
    };
    let err = force_store
        .publish_staged_object(
            &missing_tmp,
            obj_path.clone(),
            &sri,
            ObjectIntegrityPolicy::Source,
            fake_staged,
            None,
            StageTimings::default(),
        )
        .expect_err("failed force swap must return an error");
    assert!(err.to_string().contains("--force"), "unexpected err: {err}");
    assert_eq!(
        std::fs::read(obj_path.join("index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
    assert_eq!(
        std::fs::read(&record_path).unwrap(),
        original_record_bytes,
        "failed force swap must not rewrite <sri>.json before rename succeeds"
    );

    // Removing the existing record before a real force re-extract must settle
    // atomically while holding the exclusive adopt lock without self-deadlock.
    std::fs::remove_file(&record_path).unwrap();
    let (replaced_path, _, _) = force_store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();
    assert_eq!(replaced_path, obj_path);
    assert!(record_path.is_file());
    assert_eq!(
        std::fs::read(replaced_path.join("index.js")).unwrap(),
        b"module.exports = 'original';\n"
    );
}

#[cfg(unix)]
#[test]
fn verify_project_link_tree_accepts_owner_writable_copy_and_rejects_other_mode_or_sidecar_changes()
{
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        temp.path().join("store"),
        ObjectIntegrityPolicy::Tree,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"demo","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 42;\n"),
        ("bin/cli.js", b"#!/usr/bin/env node\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (obj_dir, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();

    // Simulate a read-only global store object (`0o444` / `0o555`) with matching tree record.
    std::fs::set_permissions(
        obj_dir.join("package.json"),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    std::fs::set_permissions(
        obj_dir.join("index.js"),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    std::fs::set_permissions(
        obj_dir.join("bin/cli.js"),
        std::fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    let updated_tree = crate::v2::tree_hash::compute_object_tree_integrities(&obj_dir).unwrap();
    let mut record = read_object_record(&obj_dir).unwrap();
    record.object_integrity = updated_tree.content.clone();
    record.tree_snapshot = TreeSnapshot::of_object_tree(&updated_tree);
    replace_object_record(&obj_dir, &record).unwrap();

    let live_pkg = temp
        .path()
        .join("project/node_modules/.lpm/demo@1.0.0+0123456789abcdef/node_modules/demo");
    std::fs::create_dir_all(live_pkg.join("bin")).unwrap();
    std::fs::write(
        live_pkg.join("package.json"),
        br#"{"name":"demo","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(live_pkg.join("index.js"), b"module.exports = 42;\n").unwrap();
    std::fs::write(live_pkg.join("bin/cli.js"), b"#!/usr/bin/env node\n").unwrap();
    std::fs::set_permissions(
        live_pkg.join("package.json"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::set_permissions(
        live_pkg.join("index.js"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::set_permissions(
        live_pkg.join("bin/cli.js"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();

    assert!(
        store.verify_project_link_tree_matches_object(&live_pkg, &sri),
        "detached owner-writable copy (0o644/0o755) must match read-only store object (0o444/0o555)"
    );

    // Non-owner-write mode change (+x on a non-executable file) must fail verification.
    std::fs::set_permissions(
        live_pkg.join("index.js"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(
        !store.verify_project_link_tree_matches_object(&live_pkg, &sri),
        "unexpected execute bit on copied file must fail pristine verification"
    );
    std::fs::set_permissions(
        live_pkg.join("index.js"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    // Arbitrary `.lpm-*` root file must NOT be silently ignored.
    std::fs::write(live_pkg.join(".lpm-injected"), b"evil").unwrap();
    assert!(
        !store.verify_project_link_tree_matches_object(&live_pkg, &sri),
        "unknown .lpm-* root file must fail pristine verification"
    );
    std::fs::remove_file(live_pkg.join(".lpm-injected")).unwrap();

    // Content tamper must fail verification.
    std::fs::write(live_pkg.join("index.js"), b"module.exports = 99;\n").unwrap();
    assert!(!store.verify_project_link_tree_matches_object(&live_pkg, &sri));
}

#[cfg(unix)]
#[test]
fn offline_force_reverify_rejects_tampered_symlink_at_object_dir_without_record() {
    use std::os::unix::fs::symlink;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"force-symlink","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'real';\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (obj_path, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();

    // Replace the object directory with a symlink and remove its ObjectRecord.
    let decoy = dir.path().join("decoy");
    std::fs::create_dir_all(&decoy).unwrap();
    std::fs::write(
        decoy.join("package.json"),
        br#"{"name":"force-symlink","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::remove_dir_all(&obj_path).unwrap();
    let _ = std::fs::remove_file(object_record_path(&obj_path).unwrap());
    symlink(&decoy, &obj_path).unwrap();

    let force_store = store
        .with_warm_link_index_bypassed(true)
        .with_force_reverify(true);
    let key = arc_key("force-symlink", "1.0.0");
    let err = force_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: key,
            source_sri: sri.clone(),
            object_dir: obj_path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .expect_err("offline force_reverify must reject a symlink at object_dir");
    assert!(
        err.to_string().contains("expected a real directory"),
        "expected symlink rejection, got: {err}"
    );
    assert!(
        !force_store.is_force_verified_sri(&sri),
        "rejected symlink object_dir must not be marked force-verified"
    );
}

#[test]
fn offline_force_reverify_deep_verifies_v3_object_and_rejects_tampering() {
    let _trust = override_trust_restored_store_for_test(Some(false));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let authentic = b"v3-authentic-bytes-01";
    let tampered = b"v3-corrupted-bytes-01";
    assert_eq!(authentic.len(), tampered.len());
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"force-v3","version":"1.0.0"}"#),
        ("index.js", authentic),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (obj_path, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();

    std::fs::write(obj_path.join("index.js"), tampered).unwrap();

    let force_store = store
        .with_warm_link_index_bypassed(true)
        .with_force_reverify(true);
    let key = arc_key("force-v3", "1.0.0");
    let err = force_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: key,
            source_sri: sri.clone(),
            object_dir: obj_path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .expect_err("offline force_reverify must deep-verify and reject tampered v3 objects");
    assert!(
        err.to_string().contains("lpm install --force"),
        "expected remediation hint for tampered v3 object, got: {err}"
    );
    assert!(!force_store.is_force_verified_sri(&sri));
}

#[test]
fn offline_force_reverify_verifies_adopted_object_after_acquiring_source_read_lock() {
    let _trust = override_trust_restored_store_for_test(Some(false));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let authentic = b"adopted-authentic-01";
    let tampered = b"adopted-corrupted-01";
    assert_eq!(authentic.len(), tampered.len());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"force-adopted","version":"1.0.0"}"#,
        ),
        ("index.js", authentic),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (obj_path, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();
    let key1 = arc_key("force-adopted", "1.0.0");
    let entry1 = store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: obj_path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();

    // Synthesize an adopted object record even on reflink filesystems where
    // direct rename did not move `objects/<sri>` automatically.
    let adopted_pkg_dir = link_entry_package_dir(&entry1.link_dir, &key1);
    let mut record = read_object_record(&obj_path).unwrap();
    let adopted_tree = compute_object_tree_integrities(&adopted_pkg_dir).unwrap();
    record.tree_snapshot = TreeSnapshot::of_object_tree(&adopted_tree);
    if obj_path.exists() {
        let rel = adopted_pkg_dir
            .strip_prefix(store.paths().root())
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        record.adopted_link_pkg_dir = Some(rel);
        record.adopted_link_graph_key_digest = Some(key1.digest_hex());
        std::fs::remove_dir_all(&obj_path).unwrap();
    }
    replace_object_record(&obj_path, &record).unwrap();
    assert!(!obj_path.exists());

    // Untampered adopted object passes offline force_reverify under another key.
    let key2 = arc_key("force-adopted", "1.0.1");
    let force_ok = store
        .clone()
        .with_warm_link_index_bypassed(true)
        .with_force_reverify(true);
    let entry2 = force_ok
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key2),
            source_sri: sri.clone(),
            object_dir: obj_path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(force_ok.is_force_verified_sri(&sri));
    assert_eq!(
        std::fs::read(link_entry_package_dir(&entry2.link_dir, &key2).join("index.js")).unwrap(),
        authentic
    );

    // Tampered adopted object fails closed on a fresh force_reverify store.
    std::fs::write(adopted_pkg_dir.join("index.js"), tampered).unwrap();
    let force_bad = store
        .with_warm_link_index_bypassed(true)
        .with_force_reverify(true);
    let err = force_bad
        .populate_link_entry(LinkEntryRequest {
            graph_key: key2,
            source_sri: sri.clone(),
            object_dir: obj_path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .expect_err("tampered adopted object must fail closed under offline force_reverify");
    assert!(
        err.to_string().contains("lpm install --force"),
        "expected remediation hint, got: {err}"
    );
    assert!(!force_bad.is_force_verified_sri(&sri));
}

#[test]
fn offline_force_reverify_v3_materializes_from_verified_object_dir_ignoring_tampered_cas_materialized()
 {
    let _trust = override_trust_restored_store_for_test(Some(false));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_v3(dir.path());
    let authentic = b"v3-authentic-materialized-01";
    let tampered = b"v3-corrupted-materialized-01";
    assert_eq!(authentic.len(), tampered.len());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"force-v3-mat","version":"1.0.0"}"#,
        ),
        ("index.js", authentic),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (obj_path, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();

    // Populate the v3 CAS materialized hardlink farm, then unlink and replace
    // `index.js` inside `cas/materialized/<tree_digest>/package` while keeping
    // the deep-verifiable `object_dir` authentic.
    let materialized_pkg = store
        .file_cas
        .as_ref()
        .unwrap()
        .materialized_source(&obj_path, &sri)
        .unwrap();
    let materialized_index = materialized_pkg.join("index.js");
    std::fs::remove_file(&materialized_index).unwrap();
    std::fs::write(&materialized_index, tampered).unwrap();
    assert_eq!(std::fs::read(obj_path.join("index.js")).unwrap(), authentic);

    let force_store = store
        .with_warm_link_index_bypassed(true)
        .with_force_reverify(true);

    // First link entry deep-verifies `object_dir` and must materialize from it.
    let key1 = arc_key("force-v3-mat", "1.0.0");
    let entry1 = force_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key1),
            source_sri: sri.clone(),
            object_dir: obj_path.clone(),
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert!(force_store.is_force_verified_sri(&sri));
    assert_eq!(
        std::fs::read(link_entry_package_dir(&entry1.link_dir, &key1).join("index.js")).unwrap(),
        authentic,
        "offline --force must clone from deep-verified object_dir, not tampered cas/materialized"
    );

    // Second link entry for the same SRI already verified in this run must also
    // clone from the verified `object_dir` rather than `cas/materialized`.
    let key2 = arc_key("force-v3-mat", "1.0.1");
    let entry2 = force_store
        .populate_link_entry(LinkEntryRequest {
            graph_key: Arc::clone(&key2),
            source_sri: sri,
            object_dir: obj_path,
            deps: vec![],
            platform: Arc::new(sample_meta_platform()),
        })
        .unwrap();
    assert_eq!(
        std::fs::read(link_entry_package_dir(&entry2.link_dir, &key2).join("index.js")).unwrap(),
        authentic,
        "subsequent offline --force link entries must also bypass tampered cas/materialized"
    );
}

#[test]
fn force_reverify_publish_restores_backup_object_when_record_replacement_fails() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let original_bytes = b"module.exports = 'original';\n";
    let replacement_bytes = b"module.exports = 'replacement';\n";
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"force-rollback","version":"1.0.0"}"#,
        ),
        ("index.js", original_bytes),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (obj_path, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();

    // Stage a real replacement directory beside `obj_path` so the rename swap
    // succeeds, then replace `<sri>.json` with a non-empty directory so
    // `replace_object_record_with_identity` fails post-swap.
    let staged_tmp = obj_path.parent().unwrap().join(".staged-replacement-test");
    std::fs::create_dir_all(&staged_tmp).unwrap();
    std::fs::write(
        staged_tmp.join("package.json"),
        br#"{"name":"force-rollback","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(staged_tmp.join("index.js"), replacement_bytes).unwrap();
    let staged_integrities = compute_object_tree_integrities(&staged_tmp).unwrap();
    let staged = StagedTreeDigests {
        integrities: staged_integrities,
        clone_preserved: None,
        structural_window: None,
        readonly_files: false,
        clean_package_root: false,
        root_package_json: None,
        has_root_binding_gyp: None,
        has_bundled_node_modules: None,
        tree_content_digest: None,
        expected_file_count: None,
        expected_total_bytes: None,
        package_json_ino: None,
        package_json_mtime_nanos: None,
    };

    let record_path = object_record_path(&obj_path).unwrap();
    std::fs::remove_file(&record_path).unwrap();
    std::fs::create_dir(&record_path).unwrap();
    std::fs::write(record_path.join("blocker"), b"prevent-file-replace").unwrap();

    let force_store = store.with_force_reverify(true);
    let err = force_store
        .publish_staged_object(
            &staged_tmp,
            obj_path.clone(),
            &sri,
            ObjectIntegrityPolicy::Source,
            staged,
            None,
            StageTimings::default(),
        )
        .expect_err("record replacement failure after swap must return an error");
    assert!(
        err.to_string().contains("object record"),
        "expected object record replacement failure, got: {err}"
    );
    assert_eq!(
        std::fs::read(obj_path.join("index.js")).unwrap(),
        original_bytes,
        "failed post-swap record replacement must restore the original backup object directory"
    );
    assert!(
        !force_store.is_force_verified_sri(&sri),
        "failed force publish must not record the SRI as force-verified"
    );
    let leftover_tmps: Vec<_> = std::fs::read_dir(obj_path.parent().unwrap())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.contains(".tmp."))
        })
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "rollback must clean up temporary staging/backup directories, found: {leftover_tmps:?}"
    );
}

#[cfg(unix)]
#[test]
fn verify_project_link_tree_strictly_validates_nested_self_dep_node_modules() {
    let temp = tempfile::tempdir().unwrap();
    let store = Store::at(temp.path().join("store"));
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"selfpkg","version":"2.0.0"}"#),
        ("index.js", b"module.exports = 2;\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let (_obj_dir, _, _) = store
        .extract_object_from_bytes(&tarball, Some(&sri))
        .unwrap();

    let vstore = temp.path().join("project/node_modules/.lpm");
    let dep_key = GraphKey::linked("selfpkg", "1.0.0", &[0x11; 32], &[0x11; 32]);
    let self_key = GraphKey::linked("selfpkg", "2.0.0", &[0x22; 32], &[0x22; 32]);
    let other_key = GraphKey::linked("other", "1.0.0", &[0x33; 32], &[0x33; 32]);

    let dep_entry = vstore.join(dep_key.dir_name());
    let self_entry = vstore.join(self_key.dir_name());
    let other_entry = vstore.join(other_key.dir_name());
    std::fs::create_dir_all(dep_entry.join("node_modules/selfpkg")).unwrap();
    std::fs::create_dir_all(other_entry.join("node_modules/other")).unwrap();
    let live_pkg = self_entry.join("node_modules/selfpkg");
    std::fs::create_dir_all(&live_pkg).unwrap();
    std::fs::write(
        live_pkg.join("package.json"),
        br#"{"name":"selfpkg","version":"2.0.0"}"#,
    )
    .unwrap();
    std::fs::write(live_pkg.join("index.js"), b"module.exports = 2;\n").unwrap();

    let platform = Arc::new(sample_meta_platform());
    LinkMeta::new(
        &self_key,
        &sri,
        "objects/selfpkg".to_string(),
        vec![super::LinkMetaDep {
            local: "selfpkg".to_string(),
            target_graph_key: dep_key.digest_hex(),
            target_name: "selfpkg".to_string(),
            target_version: "1.0.0".to_string(),
        }],
        platform,
    )
    .write_to(&self_entry)
    .unwrap();

    let nested_nm = live_pkg.join("node_modules");
    std::fs::create_dir_all(&nested_nm).unwrap();
    let valid_target = format!("../../../../{}/node_modules/selfpkg", dep_key.dir_name());
    std::os::unix::fs::symlink(&valid_target, nested_nm.join("selfpkg")).unwrap();

    assert!(
        store.verify_project_link_tree_matches_object(&live_pkg, &sri),
        "single valid nested self-dep symlink must pass verification"
    );

    // Extra file inside nested node_modules must fail verification.
    std::fs::write(nested_nm.join("payload.js"), b"evil").unwrap();
    assert!(
        !store.verify_project_link_tree_matches_object(&live_pkg, &sri),
        "extra file inside nested node_modules must fail verification"
    );
    std::fs::remove_file(nested_nm.join("payload.js")).unwrap();

    // Extra arbitrary symlink inside nested node_modules must fail verification.
    std::os::unix::fs::symlink(
        format!("../../../../{}/node_modules/other", other_key.dir_name()),
        nested_nm.join("other"),
    )
    .unwrap();
    assert!(
        !store.verify_project_link_tree_matches_object(&live_pkg, &sri),
        "extra symlink inside nested node_modules must fail verification"
    );
    std::fs::remove_file(nested_nm.join("other")).unwrap();

    // Repointing self-named symlink outside the virtual store must fail verification.
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::remove_file(nested_nm.join("selfpkg")).unwrap();
    std::os::unix::fs::symlink(&outside, nested_nm.join("selfpkg")).unwrap();
    assert!(
        !store.verify_project_link_tree_matches_object(&live_pkg, &sri),
        "nested self-dep symlink escaping virtual store must fail verification"
    );

    // Restore the valid symlink, then remove `.lpm-link-meta.json`: verification must fail closed.
    std::fs::remove_file(nested_nm.join("selfpkg")).unwrap();
    std::os::unix::fs::symlink(&valid_target, nested_nm.join("selfpkg")).unwrap();
    assert!(store.verify_project_link_tree_matches_object(&live_pkg, &sri));
    std::fs::remove_file(self_entry.join(super::LINK_META_FILENAME)).unwrap();
    assert!(
        !store.verify_project_link_tree_matches_object(&live_pkg, &sri),
        "missing .lpm-link-meta.json must fail closed for nested self-dep symlinks"
    );
    assert!(super::valid_nested_self_dep_symlink(&live_pkg).is_none());
    assert!(super::declared_nested_self_dep_symlink(&live_pkg).is_none());
}

#[cfg(unix)]
#[test]
fn nested_self_dep_validation_rejects_corrupt_meta_fields_and_symlinked_ancestors() {
    let temp = tempfile::tempdir().unwrap();
    let vstore = temp.path().join("project/node_modules/.lpm");
    let dep_key = GraphKey::linked("selfpkg", "1.0.0", &[0x11; 32], &[0x11; 32]);
    let self_key = GraphKey::linked("selfpkg", "2.0.0", &[0x22; 32], &[0x22; 32]);

    let dep_entry = vstore.join(dep_key.dir_name());
    let self_entry = vstore.join(self_key.dir_name());
    std::fs::create_dir_all(dep_entry.join("node_modules/selfpkg")).unwrap();
    let live_pkg = self_entry.join("node_modules/selfpkg");
    std::fs::create_dir_all(live_pkg.join("node_modules")).unwrap();
    let valid_target = format!("../../../../{}/node_modules/selfpkg", dep_key.dir_name());
    std::os::unix::fs::symlink(&valid_target, live_pkg.join("node_modules/selfpkg")).unwrap();

    let platform = Arc::new(sample_meta_platform());
    let write_dep_meta = |target_name: &str, target_graph_key: &str| {
        LinkMeta::new(
            &self_key,
            "sha512-self",
            "objects/selfpkg".to_string(),
            vec![super::LinkMetaDep {
                local: "selfpkg".to_string(),
                target_graph_key: target_graph_key.to_string(),
                target_name: target_name.to_string(),
                target_version: "1.0.0".to_string(),
            }],
            Arc::clone(&platform),
        )
        .write_to(&self_entry)
        .unwrap();
    };

    // Multi-byte UTF-8 graph key must not panic and must be rejected.
    write_dep_meta("selfpkg", &"é".repeat(16));
    assert!(super::declared_nested_self_dep_symlink(&live_pkg).is_none());
    assert!(super::valid_nested_self_dep_symlink(&live_pkg).is_none());

    // Uppercase or non-hex graph keys must be rejected.
    write_dep_meta("selfpkg", &"A".repeat(64));
    assert!(super::declared_nested_self_dep_symlink(&live_pkg).is_none());
    write_dep_meta("selfpkg", &"z".repeat(64));
    assert!(super::declared_nested_self_dep_symlink(&live_pkg).is_none());

    // Multi-segment or malformed target package names must be rejected.
    for bad_name in ["a/b/c", "@scope/a/b", "a/b", "@/pkg", "@scope", ".hidden"] {
        write_dep_meta(bad_name, &dep_key.digest_hex());
        assert!(
            super::declared_nested_self_dep_symlink(&live_pkg).is_none(),
            "bad target_name {bad_name:?} must be rejected"
        );
    }

    // Symlinked intermediate `entry_dir/node_modules` must be rejected.
    let real_nm_target = temp.path().join("real-nm");
    std::fs::create_dir_all(real_nm_target.join("sympkg/node_modules")).unwrap();
    let sym_dep_key = GraphKey::linked("sympkg", "1.0.0", &[0x44; 32], &[0x44; 32]);
    let sym_self_key = GraphKey::linked("sympkg", "2.0.0", &[0x55; 32], &[0x55; 32]);
    let sym_self_entry = vstore.join(sym_self_key.dir_name());
    std::fs::create_dir_all(
        vstore
            .join(sym_dep_key.dir_name())
            .join("node_modules/sympkg"),
    )
    .unwrap();
    std::fs::create_dir_all(&sym_self_entry).unwrap();
    std::os::unix::fs::symlink(&real_nm_target, sym_self_entry.join("node_modules")).unwrap();
    LinkMeta::new(
        &sym_self_key,
        "sha512-sym",
        "objects/sym".to_string(),
        vec![super::LinkMetaDep {
            local: "sympkg".to_string(),
            target_graph_key: sym_dep_key.digest_hex(),
            target_name: "sympkg".to_string(),
            target_version: "1.0.0".to_string(),
        }],
        Arc::clone(&platform),
    )
    .write_to(&sym_self_entry)
    .unwrap();
    let sym_pkg_dir = sym_self_entry.join("node_modules/sympkg");
    std::os::unix::fs::symlink(
        format!("../../../../{}/node_modules/sympkg", sym_dep_key.dir_name()),
        sym_pkg_dir.join("node_modules/sympkg"),
    )
    .unwrap();
    assert!(
        super::declared_nested_self_dep_symlink(&sym_pkg_dir).is_none(),
        "symlinked entry_dir/node_modules must be rejected"
    );
    assert!(super::valid_nested_self_dep_symlink(&sym_pkg_dir).is_none());

    // Scoped package: real intermediate dirs succeed; symlinked `@scope` fails.
    let scoped_dep_key = GraphKey::linked("@scope/pkg", "1.0.0", &[0x66; 32], &[0x66; 32]);
    let scoped_self_key = GraphKey::linked("@scope/pkg", "2.0.0", &[0x77; 32], &[0x77; 32]);
    let scoped_dep_entry = vstore.join(scoped_dep_key.dir_name());
    let scoped_self_entry = vstore.join(scoped_self_key.dir_name());
    std::fs::create_dir_all(scoped_dep_entry.join("node_modules/@scope/pkg")).unwrap();
    let scoped_pkg = scoped_self_entry.join("node_modules/@scope/pkg");
    std::fs::create_dir_all(scoped_pkg.join("node_modules/@scope")).unwrap();
    let scoped_target = PathBuf::from(format!(
        "../../../../../../{}/node_modules/@scope/pkg",
        scoped_dep_key.dir_name()
    ));
    std::os::unix::fs::symlink(&scoped_target, scoped_pkg.join("node_modules/@scope/pkg")).unwrap();
    LinkMeta::new(
        &scoped_self_key,
        "sha512-scoped",
        "objects/scoped".to_string(),
        vec![super::LinkMetaDep {
            local: "@scope/pkg".to_string(),
            target_graph_key: scoped_dep_key.digest_hex(),
            target_name: "@scope/pkg".to_string(),
            target_version: "1.0.0".to_string(),
        }],
        Arc::clone(&platform),
    )
    .write_to(&scoped_self_entry)
    .unwrap();
    assert_eq!(
        super::valid_nested_self_dep_symlink(&scoped_pkg),
        Some((PathBuf::from("@scope/pkg"), scoped_target.clone()))
    );
    assert_eq!(
        super::declared_nested_self_dep_symlink(&scoped_pkg),
        Some((
            PathBuf::from("@scope/pkg"),
            scoped_target,
            scoped_dep_entry.join("node_modules/@scope/pkg"),
        ))
    );

    // Replace `entry_dir/node_modules/@scope` with a symlink to a real directory.
    let outside_scope = temp.path().join("outside-scope");
    std::fs::rename(
        scoped_self_entry.join("node_modules/@scope"),
        &outside_scope,
    )
    .unwrap();
    std::os::unix::fs::symlink(
        &outside_scope,
        scoped_self_entry.join("node_modules/@scope"),
    )
    .unwrap();
    assert!(
        super::declared_nested_self_dep_symlink(&scoped_pkg).is_none(),
        "symlinked entry_dir/node_modules/@scope must be rejected"
    );
    assert!(super::valid_nested_self_dep_symlink(&scoped_pkg).is_none());
}

#[test]
fn source_policy_readonly_hardlink_writes_structural_window_snapshot_and_verifies_deep() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path()).with_readonly_hardlink_objects(true);

    let tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"sw-pkg","version":"1.0.0"}"#),
        (
            "lib/index.js",
            b"module.exports = 'authentic-registry-payload';\n",
        ),
    ]);

    #[cfg_attr(not(unix), allow(unused_variables))]
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let record = read_object_record(&extracted.path).expect("object record must exist");
    assert_eq!(
        record.tree_snapshot.metadata_basis,
        MetadataBasis::StructuralWindow
    );
    assert!(record.tree_snapshot.metadata_integrity_no_ctime.is_none());
    assert!(record.tree_snapshot.clone_preserved.is_none());
    assert!(record.tree_snapshot.cloned_after_nanos.is_none());
    assert!(matches!(
        (
            record.tree_snapshot.extracted_after_nanos,
            record.tree_snapshot.snapshot_captured_at_nanos
        ),
        (Some(start), Some(end)) if start <= end
    ));
    assert!(record.tree_snapshot.is_valid());

    // Deep verification passes cleanly on an untouched StructuralWindow object
    // and re-hashes actual file contents via the recorded BLAKE3 tree digest.
    let seg = extracted.path.file_name().unwrap().to_str().unwrap();
    let deep = store.verify_object_dir_deep(&extracted.path, seg).unwrap();
    assert!(
        deep.issue.is_none(),
        "expected clean deep verify, got: {deep:?}"
    );
    assert!(deep.content_rehashed);
    assert!(!deep.metadata_compared);

    // Switching to ObjectIntegrityPolicy::Tree recognizes no Tree baseline and
    // cleanly upgrades to Strict + EntryDigestV2.
    assert!(
        crate::v2::integrity::source_object_lacks_tree_baseline(&extracted.path, &sri).unwrap()
    );
    let (upgraded, _, _) = store
        .extract_object_from_bytes_with_policy(&tgz, Some(&sri), ObjectIntegrityPolicy::Tree)
        .unwrap();
    let upgraded_record = read_object_record(&upgraded.path).unwrap();
    assert_eq!(
        upgraded_record.tree_snapshot.metadata_basis,
        MetadataBasis::Strict
    );
    assert_eq!(
        upgraded_record.tree_snapshot.content_schema(),
        TreeContentSchema::EntryDigestV2
    );
}

#[test]
fn structural_window_rejects_same_length_tamper_extra_removed_symlink_and_invalid_window() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path()).with_readonly_hardlink_objects(true);

    let orig = b"module.exports = 'authentic-registry-payload';\n";
    let tampered = b"module.exports = 'corrupted-registry-payload';\n";
    assert_eq!(orig.len(), tampered.len());

    let tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"sw-tamper","version":"1.0.0"}"#),
        ("lib/index.js", orig),
    ]);
    #[cfg_attr(not(unix), allow(unused_variables))]
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let index_path = extracted.path.join("lib/index.js");

    let seg = extracted.path.file_name().unwrap().to_str().unwrap();

    // 1. Extra file fails closed.
    let extra = extracted.path.join("lib/extra.js");
    std::fs::write(&extra, b"extra").unwrap();
    assert!(
        store
            .verify_object_dir_deep(&extracted.path, seg)
            .unwrap()
            .issue
            .is_some(),
        "extra file must fail StructuralWindow deep verify"
    );
    std::fs::remove_file(&extra).unwrap();

    // 2. Same-length in-place tamper fails closed (sleep past coarse tick).
    std::thread::sleep(std::time::Duration::from_millis(25));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&index_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

        // The object file's DACL withholds FILE_WRITE_DATA but leaves its owner
        // WRITE_DAC, so in-place writes need the full-access DACL back first.
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .open(&index_path)
            .unwrap();
        lpm_common::owner_only::protect_file(&file).unwrap();
    }
    std::fs::write(&index_path, tampered).unwrap();
    assert!(
        store
            .verify_object_dir_deep(&extracted.path, seg)
            .unwrap()
            .issue
            .is_some(),
        "same-length tamper must fail StructuralWindow deep verify"
    );

    // 3. Fresh store for symlink and missing-file checks.
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Store::at(dir2.path()).with_readonly_hardlink_objects(true);
    let (ex2, _, _) = store2
        .extract_object_from_bytes_with_policy(&tgz, Some(&sri), ObjectIntegrityPolicy::Source)
        .unwrap();
    let seg2 = ex2.path.file_name().unwrap().to_str().unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("package.json", ex2.path.join("evil-link")).unwrap();
        assert!(
            store2
                .verify_object_dir_deep(&ex2.path, seg2)
                .unwrap()
                .issue
                .is_some(),
            "injected symlink must fail StructuralWindow deep verify"
        );
        std::fs::remove_file(ex2.path.join("evil-link")).unwrap();

        // A symlink or directory masquerading as OS junk (.DS_Store) must ALSO fail closed.
        std::os::unix::fs::symlink("package.json", ex2.path.join(".DS_Store")).unwrap();
        assert!(
            store2
                .verify_object_dir_deep(&ex2.path, seg2)
                .unwrap()
                .issue
                .is_some(),
            "symlink named .DS_Store must fail StructuralWindow deep verify"
        );
        std::fs::remove_file(ex2.path.join(".DS_Store")).unwrap();

        std::fs::create_dir(ex2.path.join(".DS_Store")).unwrap();
        assert!(
            store2
                .verify_object_dir_deep(&ex2.path, seg2)
                .unwrap()
                .issue
                .is_some(),
            "directory named .DS_Store must fail StructuralWindow deep verify"
        );
        std::fs::remove_dir(ex2.path.join(".DS_Store")).unwrap();
    }
    // Immutable object files stay deletable on every platform.
    std::fs::remove_file(ex2.path.join("lib/index.js")).unwrap();
    assert!(
        store2
            .verify_object_dir_deep(&ex2.path, seg2)
            .unwrap()
            .issue
            .is_some(),
        "missing file must fail StructuralWindow deep verify"
    );

    // 4. Invalid window (start > end) is rejected by TreeSnapshot::is_valid().
    let bad = TreeSnapshot::for_structural_window(
        &source_object_integrity(&sri),
        "sha256-0000000000000000000000000000000000000000000000000000000000000000",
        200,
        100,
    );
    assert!(!bad.is_valid());
}

#[test]
fn structural_window_force_reverify_and_legacy_global_links_keep_strict_snapshot() {
    let tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"strict-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);

    let dir_force = tempfile::tempdir().unwrap();
    let store_force = Store::at(dir_force.path())
        .with_readonly_hardlink_objects(true)
        .with_force_reverify(true);
    let (ex_force, _, _) = store_force
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let rec_force = read_object_record(&ex_force.path).unwrap();
    assert_eq!(
        rec_force.tree_snapshot.metadata_basis,
        MetadataBasis::Strict
    );

    let dir_legacy = tempfile::tempdir().unwrap();
    let store_legacy = Store::at(dir_legacy.path()).with_readonly_hardlink_objects(false);
    let (ex_legacy, _, _) = store_legacy
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let rec_legacy = read_object_record(&ex_legacy.path).unwrap();
    assert_eq!(
        rec_legacy.tree_snapshot.metadata_basis,
        MetadataBasis::Strict
    );
}

#[cfg(target_os = "linux")]
#[test]
fn structural_window_linux_hardlink_ctime_bump_stays_healthy_while_writable_bump_fails() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path()).with_readonly_hardlink_objects(true);
    let tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"hl-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 42;\n"),
    ]);
    let (extracted, _, _) = store
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let record = read_object_record(&extracted.path).unwrap();
    if !record.readonly_files {
        // Btrfs/CoW filesystem where readonly hardlinks are disabled; skip Linux hardlink sub-check.
        return;
    }
    assert_eq!(
        record.tree_snapshot.metadata_basis,
        MetadataBasis::StructuralWindow
    );

    let seg = extracted.path.file_name().unwrap().to_str().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(25));
    let hardlink_dst = dir.path().join("linked-index.js");
    std::fs::hard_link(extracted.path.join("index.js"), &hardlink_dst).unwrap();
    let after_link = store.verify_object_dir_deep(&extracted.path, seg).unwrap();
    assert!(
        after_link.issue.is_none(),
        "read-only hardlink ctime bump must stay healthy, got: {after_link:?}"
    );

    // Making a readonly hardlink-shared object file writable must fail closed
    // immediately even when `tree_content_digest` matches its bytes.
    std::fs::set_permissions(
        extracted.path.join("index.js"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let after_chmod = store.verify_object_dir_deep(&extracted.path, seg).unwrap();
    assert!(
        after_chmod.issue.is_some(),
        "chmod +w on a readonly hardlink object must fail closed even with a tree content digest"
    );
}

#[test]
fn structural_window_disables_fused_cold_extract_and_validates_strict_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path()).with_readonly_hardlink_objects(true);
    assert!(
        !store.fused_cold_extract_supported(),
        "readonly_hardlink_objects stores must not use fused global-links extraction"
    );

    let tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"mode-pkg","version":"1.0.0"}"#),
        ("lib/index.js", b"module.exports = 1;\n"),
    ]);
    #[cfg_attr(not(unix), allow(unused_variables))]
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let seg = extracted.path.file_name().unwrap().to_str().unwrap();
        // World-writable directory fails closed.
        let lib_dir = extracted.path.join("lib");
        std::fs::set_permissions(&lib_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            store
                .verify_object_dir_deep(&extracted.path, seg)
                .unwrap()
                .issue
                .is_some(),
            "world-writable subdir must fail StructuralWindow deep verify"
        );
        std::fs::set_permissions(&lib_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        // For legacy StructuralWindow records without a tree content digest,
        // adding group/other exec bit on a non-executable file fails closed.
        let mut legacy_record = read_object_record(&extracted.path).unwrap();
        legacy_record.tree_content_digest = None;
        replace_object_record(&extracted.path, &legacy_record).unwrap();
        let index_js = lib_dir.join("index.js");
        let orig_mode = std::fs::symlink_metadata(&index_js)
            .unwrap()
            .permissions()
            .mode();
        std::fs::set_permissions(
            &index_js,
            std::fs::Permissions::from_mode(orig_mode | 0o001),
        )
        .unwrap();
        assert!(
            store
                .verify_object_dir_deep(&extracted.path, seg)
                .unwrap()
                .issue
                .is_some(),
            "mode-only exec bit tampering must fail legacy StructuralWindow deep verify"
        );
    }

    // Strict snapshot with stray `extracted_after_nanos` is invalid.
    let mut strict_bad = TreeSnapshot::for_object_tree(
        TreeContentSchema::SequentialV1,
        &source_object_integrity(&sri),
        "sha256-0000000000000000000000000000000000000000000000000000000000000000",
        "sha256-0000000000000000000000000000000000000000000000000000000000000000",
    );
    strict_bad.extracted_after_nanos = Some(100);
    assert!(!strict_bad.is_valid());

    // StructuralWindow snapshot with layout_content_integrity or shallow guard is invalid.
    let mut sw_bad = TreeSnapshot::for_structural_window(
        &source_object_integrity(&sri),
        "sha256-0000000000000000000000000000000000000000000000000000000000000000",
        100,
        200,
    );
    sw_bad.package_json_size = Some(42);
    assert!(!sw_bad.is_valid());
}

#[test]
fn extracted_and_reusable_objects_record_manifest_name_from_tarball_package_json() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"actual-pkg-name\",\"version\":\"1.0.0\"}" as &[u8],
        ),
        ("index.js", b"module.exports = 1;" as &[u8]),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();
    assert_eq!(extracted.manifest_name(), Some("actual-pkg-name"));

    let (_, reusable_from_fresh) = extracted.into_reusable();
    assert_eq!(
        reusable_from_fresh.manifest_name.as_deref(),
        Some("actual-pkg-name")
    );

    let reusable_from_disk = store.reusable_object(&sri).unwrap().expect("warm hit");
    assert_eq!(
        reusable_from_disk.manifest_name.as_deref(),
        Some("actual-pkg-name")
    );
}

#[test]
fn oversized_and_heavily_escaped_manifest_name_is_bounded_and_readable_on_warm_hit() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let oversized_escaped = "\\u0001".repeat(2000);
    let pkg_json = format!("{{\"name\":\"{oversized_escaped}\",\"version\":\"1.0.0\"}}");
    let tarball = build_test_tarball(&[
        ("package.json", pkg_json.as_bytes()),
        ("index.js", b"module.exports = 1;" as &[u8]),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();
    let recorded = extracted
        .manifest_name()
        .expect("oversized manifest name must still be recorded in bounded form");
    assert!(
        recorded.len() <= 256,
        "recorded manifest_name must be bounded to <= 256 bytes, got {}",
        recorded.len()
    );

    let reusable_from_disk = store
        .reusable_object(&sri)
        .unwrap()
        .expect("bounded ObjectRecord must remain readable under 8 KiB cap");
    assert_eq!(reusable_from_disk.manifest_name.as_deref(), Some(recorded));
}

#[test]
fn schema1_object_record_without_manifest_name_backfills_sidecar_once() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"legacy-backfilled-pkg\",\"version\":\"1.0.0\"}" as &[u8],
        ),
        ("index.js", b"module.exports = 1;" as &[u8]),
    ]);
    let (_, sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();

    let object_dir = store.paths.object_dir(&sri).unwrap();
    let record_path = super::super::object_record::object_record_path(&object_dir).unwrap();
    let mut record_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    record_json.as_object_mut().unwrap().remove("manifest_name");
    std::fs::write(&record_path, serde_json::to_vec(&record_json).unwrap()).unwrap();

    let empty_materialized = tempfile::tempdir().unwrap();
    let first_read = store.read_warm_manifest_name(&sri, empty_materialized.path(), true);
    assert_eq!(first_read.as_deref(), Some("legacy-backfilled-pkg"));

    let updated_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    assert_eq!(
        updated_json.get("manifest_name").and_then(|v| v.as_str()),
        Some("legacy-backfilled-pkg"),
        "warm read on schema-1 record without manifest_name must atomically backfill the sidecar"
    );

    // Subsequent warm read must succeed purely from the backfilled sidecar
    // without touching package.json (empty materialized dir + missing object package.json).
    let pkg_json = object_dir.join("package.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = std::fs::metadata(&object_dir).unwrap().permissions();
        perms.set_mode(0o755);
        let _ = std::fs::set_permissions(&object_dir, perms);
        let mut file_perms = std::fs::metadata(&pkg_json).unwrap().permissions();
        file_perms.set_mode(0o644);
        let _ = std::fs::set_permissions(&pkg_json, file_perms);
    }
    std::fs::remove_file(&pkg_json).unwrap();

    let second_read = store.read_warm_manifest_name(&sri, empty_materialized.path(), true);
    assert_eq!(
        second_read.as_deref(),
        Some("legacy-backfilled-pkg"),
        "subsequent warm read must use backfilled sidecar without reading package.json"
    );
}

#[test]
fn manifest_name_backfill_skips_when_record_changes_concurrently() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"concurrent-swap-pkg\",\"version\":\"1.0.0\"}" as &[u8],
        ),
        ("index.js", b"module.exports = 1;" as &[u8]),
    ]);
    let (_, sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();

    let object_dir = store.paths.object_dir(&sri).unwrap();
    let record_path = super::super::object_record::object_record_path(&object_dir).unwrap();
    let mut record_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    record_json.as_object_mut().unwrap().remove("manifest_name");
    std::fs::write(&record_path, serde_json::to_vec(&record_json).unwrap()).unwrap();

    let initial_record = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert!(initial_record.manifest_name.is_none());

    // Simulate concurrent adoption / clean_package_root mutation landing on disk
    // between the initial read and the opportunistic backfill.
    let mut newer_record = initial_record.clone();
    newer_record.adopted_link_pkg_dir =
        Some("links/adopted-key/node_modules/concurrent-swap-pkg".to_string());
    newer_record.clean_package_root = false;
    super::super::object_record::replace_object_record(&object_dir, &newer_record).unwrap();

    store.try_backfill_manifest_name_locked(
        &sri,
        &object_dir,
        &initial_record,
        "concurrent-swap-pkg",
    );

    let after_adoption_swap = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert_eq!(
        after_adoption_swap, newer_record,
        "backfill must never clobber a concurrently updated adopted record"
    );

    // Also verify a non-adoption field mutation (e.g. clean_package_root toggled)
    // prevents stale overwrite.
    let mut clean_flipped = initial_record.clone();
    clean_flipped.clean_package_root = !initial_record.clean_package_root;
    super::super::object_record::replace_object_record(&object_dir, &clean_flipped).unwrap();

    store.try_backfill_manifest_name_locked(
        &sri,
        &object_dir,
        &initial_record,
        "concurrent-swap-pkg",
    );

    let after_flag_swap = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert_eq!(
        after_flag_swap, clean_flipped,
        "backfill must skip when clean_package_root changed between read and write"
    );

    // Holding the in-process move read lock must also cause opportunistic backfill to skip.
    super::super::object_record::replace_object_record(&object_dir, &initial_record).unwrap();
    let _held_read = store.object_move_lock(&sri).read().unwrap();
    store.try_backfill_manifest_name_locked(
        &sri,
        &object_dir,
        &initial_record,
        "concurrent-swap-pkg",
    );
    drop(_held_read);
    let after_contended = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert_eq!(
        after_contended, initial_record,
        "backfill must skip immediately when object_move_lock is contended"
    );
}

#[test]
fn warm_manifest_name_materialized_fallback_does_not_mutate_global_object_record() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"canonical-pkg\",\"version\":\"1.0.0\"}" as &[u8],
        ),
        ("index.js", b"module.exports = 1;" as &[u8]),
    ]);
    let (_, sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();

    let object_dir = store.paths.object_dir(&sri).unwrap();
    let record_path = super::super::object_record::object_record_path(&object_dir).unwrap();
    let mut record_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record_path).unwrap()).unwrap();
    record_json.as_object_mut().unwrap().remove("manifest_name");
    std::fs::write(&record_path, serde_json::to_vec(&record_json).unwrap()).unwrap();

    // Remove canonical package.json so only the project-local materialized dir has a manifest.
    let pkg_json = object_dir.join("package.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut perms = std::fs::metadata(&object_dir).unwrap().permissions();
        perms.set_mode(0o755);
        let _ = std::fs::set_permissions(&object_dir, perms);
        let mut file_perms = std::fs::metadata(&pkg_json).unwrap().permissions();
        file_perms.set_mode(0o644);
        let _ = std::fs::set_permissions(&pkg_json, file_perms);
    }
    std::fs::remove_file(&pkg_json).unwrap();

    let materialized = tempfile::tempdir().unwrap();
    std::fs::write(
        materialized.path().join("package.json"),
        r#"{"name":"project-local-tampered-name","version":"1.0.0"}"#,
    )
    .unwrap();

    let observed = store.read_warm_manifest_name(&sri, materialized.path(), true);
    assert_eq!(
        observed.as_deref(),
        Some("project-local-tampered-name"),
        "caller should still receive the local materialized fallback name"
    );

    let record_after = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert_eq!(
        record_after.manifest_name, None,
        "materialized_dir fallback must never poison the shared global store ObjectRecord"
    );
}

#[test]
fn manifest_name_backfill_and_security_clean_package_root_update_do_not_clobber_each_other() {
    let tmp = tempfile::tempdir().unwrap();
    let store_disabled = Store::at(tmp.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"coordinated-pkg\",\"version\":\"1.0.0\"}" as &[u8],
        ),
        ("index.js", b"module.exports = 1;" as &[u8]),
    ]);
    let (_, sri, _) = store_disabled
        .extract_object_from_bytes_with_fresh_integrity(&tarball, None)
        .unwrap();

    let object_dir = store_disabled.paths.object_dir(&sri).unwrap();
    let record_path = super::super::object_record::object_record_path(&object_dir).unwrap();
    let mut record = super::super::object_record::read_object_record(&object_dir).unwrap();
    record.manifest_name = None;
    record.clean_package_root = true;
    super::super::object_record::replace_object_record(&object_dir, &record).unwrap();

    // Holding the cross-process adopt lock must block opportunistic manifest_name backfill
    // AND wait out security cache backfill until the lock is released.
    let adopt_lock = store_disabled
        .acquire_object_adopt_write_lock(&sri)
        .expect("acquire cross-process adopt lock");
    store_disabled.try_backfill_manifest_name_locked(&sri, &object_dir, &record, "coordinated-pkg");
    let while_locked = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert_eq!(
        while_locked.manifest_name, None,
        "opportunistic manifest_name backfill must skip when adopt lock is held"
    );

    let bg_store_root = tmp.path().to_path_buf();
    let bg_object_dir = object_dir.clone();
    let bg_sri = sri.clone();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let bg_handle = std::thread::spawn(move || {
        let store_enabled = Store::at_with_policies(
            &bg_store_root,
            ObjectIntegrityPolicy::Source,
            crate::SecurityAnalysisPolicy::Enabled,
        );
        started_tx.send(()).unwrap();
        store_enabled.backfill_security_cache_if_enabled(&bg_object_dir, &bg_sri);
    });
    started_rx.recv().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(60));
    let during_adopt_lock = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert!(
        during_adopt_lock.clean_package_root,
        "security backfill must wait on adopt lock instead of mutating ObjectRecord while lock is held"
    );
    drop(adopt_lock);
    bg_handle.join().unwrap();

    let after_bg_security = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert!(
        !after_bg_security.clean_package_root,
        "security backfill must clear clean_package_root once adopt lock is released"
    );

    // Re-seed clean_package_root = true and verify reusable_object with security analysis
    // enabled coordinates both manifest_name backfill and clean_package_root invalidation.
    let mut fresh_record = after_bg_security;
    fresh_record.manifest_name = None;
    fresh_record.clean_package_root = true;
    super::super::object_record::replace_object_record(&object_dir, &fresh_record).unwrap();

    let store_enabled = Store::at_with_policies(
        tmp.path(),
        ObjectIntegrityPolicy::Source,
        crate::SecurityAnalysisPolicy::Enabled,
    );
    let reused = store_enabled
        .reusable_object(&sri)
        .unwrap()
        .expect("object should be reusable");
    assert_eq!(reused.manifest_name.as_deref(), Some("coordinated-pkg"));

    let updated = super::super::object_record::read_object_record(&object_dir).unwrap();
    assert_eq!(
        updated.manifest_name.as_deref(),
        Some("coordinated-pkg"),
        "security clean_package_root update must preserve backfilled manifest_name"
    );
    assert!(
        !updated.clean_package_root,
        "manifest_name backfill must never revert clean_package_root back to true"
    );
    assert!(
        std::fs::read(&record_path).is_ok(),
        "object record must remain valid on disk"
    );
}

#[cfg(unix)]
#[test]
fn readonly_adopt_lock_does_not_delete_valid_object_during_identity_rewrite() {
    use std::os::unix::fs::PermissionsExt as _;

    let tmp = tempfile::tempdir().unwrap();
    let store = Store::at(tmp.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            b"{\"name\":\"readonly-lock-pkg\",\"version\":\"1.0.0\"}" as &[u8],
        ),
        ("index.js", b"module.exports = 42;" as &[u8]),
    ]);
    let (object, sri) = extract_source_object_with_tree_baseline(&store, &tarball);
    let object_dir = object.path;
    let lock_path = store.paths.object_adopt_lock_path(&sri).unwrap();
    std::fs::create_dir_all(lock_path.parent().unwrap()).unwrap();
    std::fs::write(&lock_path, b"").unwrap();
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o444)).unwrap();

    let reused = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Tree)
        .unwrap();

    let _ = std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644));

    assert!(
        object_dir.is_dir(),
        "readonly adopt lock failure must never delete a verified valid object"
    );
    assert!(
        reused.is_some(),
        "valid object must remain reusable when adopt lock is readonly"
    );
}

#[test]
fn deep_verify_passes_after_metadata_only_changes_and_catches_byte_tampering() {
    #[cfg(windows)]
    fn restore_writable_dacl(path: &Path) {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .open(path)
            .unwrap();
        lpm_common::owner_only::protect_file(&file).unwrap();
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path()).with_readonly_hardlink_objects(true);
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"meta-only","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 'untouched';\n"),
    ]);
    let (extracted, _, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let seg = extracted.path.file_name().unwrap().to_str().unwrap();
    let index_js = extracted.path.join("index.js");

    // Touch mtime/ctime without changing bytes or breaking read-only immutability.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let future_time = std::time::SystemTime::now() + std::time::Duration::from_secs(120);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&index_js, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&index_js)
            .unwrap()
            .set_modified(future_time)
            .unwrap();
        std::fs::set_permissions(&index_js, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
        std::fs::OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .open(&index_js)
            .unwrap()
            .set_modified(future_time)
            .unwrap();
    }

    let after_meta = store.verify_object_dir_deep(&extracted.path, seg).unwrap();
    assert!(
        after_meta.issue.is_none(),
        "metadata-only changes preserving read-only posture must not trigger false corruption: {after_meta:?}"
    );
    assert!(after_meta.content_rehashed);
    assert!(!after_meta.metadata_compared);

    // Making a read-only hardlink object file writable must fail closed even with unchanged bytes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mut ro_record = read_object_record(&extracted.path).unwrap();
        ro_record.readonly_files = true;
        replace_object_record(&extracted.path, &ro_record).unwrap();
        std::fs::set_permissions(
            extracted.path.join("package.json"),
            std::fs::Permissions::from_mode(0o444),
        )
        .unwrap();
        std::fs::set_permissions(&index_js, std::fs::Permissions::from_mode(0o444)).unwrap();
        assert!(
            store
                .verify_object_dir_deep(&extracted.path, seg)
                .unwrap()
                .issue
                .is_none(),
            "readonly hardlink object with intact 0444 files must pass deep verify"
        );

        std::fs::set_permissions(&index_js, std::fs::Permissions::from_mode(0o644)).unwrap();
        let after_writable = store.verify_object_dir_deep(&extracted.path, seg).unwrap();
        assert!(
            after_writable.issue.is_some(),
            "writable file in readonly hardlink object must fail deep verify: {after_writable:?}"
        );
        // Restore record flag & permissions for subsequent checks.
        ro_record.readonly_files = false;
        replace_object_record(&extracted.path, &ro_record).unwrap();
        std::fs::set_permissions(
            extracted.path.join("package.json"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        // World-writable and setuid regular files must fail closed even on writable objects.
        let dir_w = tempfile::tempdir().unwrap();
        let store_w = Store::at(dir_w.path()).with_readonly_hardlink_objects(false);
        let (ex_w, _, _) = store_w
            .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
            .unwrap();
        let seg_w = ex_w.path.file_name().unwrap().to_str().unwrap();
        let idx_w = ex_w.path.join("index.js");
        std::fs::set_permissions(&idx_w, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            store_w
                .verify_object_dir_deep(&ex_w.path, seg_w)
                .unwrap()
                .issue
                .is_some(),
            "world-writable file must fail deep verify"
        );
        std::fs::set_permissions(&idx_w, std::fs::Permissions::from_mode(0o4444)).unwrap();
        assert!(
            store_w
                .verify_object_dir_deep(&ex_w.path, seg_w)
                .unwrap()
                .issue
                .is_some(),
            "setuid file must fail deep verify"
        );
    }
    #[cfg(windows)]
    {
        restore_writable_dacl(&index_js);
        let after_writable = store.verify_object_dir_deep(&extracted.path, seg).unwrap();
        assert!(
            after_writable.issue.is_some(),
            "writable file in readonly hardlink object must fail deep verify: {after_writable:?}"
        );
    }

    // Same-length byte tampering must still fail closed.
    std::fs::write(&index_js, b"module.exports = 'TAMPERED!';\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&index_js, std::fs::Permissions::from_mode(0o444)).unwrap();
    }
    let after_tamper = store.verify_object_dir_deep(&extracted.path, seg).unwrap();
    assert!(after_tamper.content_rehashed);
    assert!(
        after_tamper.issue.is_some(),
        "byte tampering must be detected by deep content verification: {after_tamper:?}"
    );
}

#[test]
fn reusable_object_evicts_incomplete_and_truncated_restored_store_objects() {
    #[cfg(windows)]
    fn restore_writable_dacl(path: &Path) {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};
        let file = std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | WRITE_DAC)
            .open(path)
            .unwrap();
        lpm_common::owner_only::protect_file(&file).unwrap();
    }

    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"restore-pkg","version":"1.0.0"}"#,
        ),
        ("lib/main.js", b"module.exports = 'express-like';\n"),
    ]);

    for trust_restored in [false, true] {
        let _trust = override_trust_restored_store_for_test(Some(trust_restored));

        // Case 1: missing subdirectory/file after restore (directory mtime drifted).
        let dir = tempfile::tempdir().unwrap();
        let store = Store::at(dir.path()).with_readonly_hardlink_objects(true);
        let (extracted, sri, _) = store
            .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::remove_dir_all(extracted.path.join("lib")).unwrap();

        let reused = store
            .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
            .unwrap();
        assert!(
            reused.is_none(),
            "missing files must evict damaged object (trust_restored={trust_restored})"
        );
        assert!(
            !extracted.path.exists(),
            "damaged object directory must be evicted from store"
        );

        // Case 2: emptied/truncated nested file in a restored archive (object_dir mtime drifted
        // while package.json bytes remain completely untouched).
        let dir2 = tempfile::tempdir().unwrap();
        let store2 = Store::at(dir2.path()).with_readonly_hardlink_objects(true);
        let (extracted2, sri2, _) = store2
            .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(
                extracted2.path.join("lib/main.js"),
                std::fs::Permissions::from_mode(0o644),
            );
        }
        #[cfg(windows)]
        restore_writable_dacl(&extracted2.path.join("lib/main.js"));
        std::fs::write(extracted2.path.join("lib/main.js"), b"").unwrap();
        // Simulate archive restore producing a new object directory mtime without touching package.json.
        let restore_probe = extracted2.path.join(".restore-probe");
        std::fs::write(&restore_probe, b"").unwrap();
        std::fs::remove_file(&restore_probe).unwrap();

        let reused2 = store2
            .reusable_object_with_policy(&sri2, ObjectIntegrityPolicy::Source)
            .unwrap();
        assert!(
            reused2.is_none(),
            "truncated nested file with intact package.json in restored object must be evicted (trust_restored={trust_restored})"
        );
        assert!(!extracted2.path.exists());

        // Case 3: tarball legitimately shipping a root `.DS_Store` must remain reusable without
        // eviction even when another OS metadata file (`Thumbs.db`) is created post-extraction.
        let ds_tarball = build_test_tarball(&[
            ("package.json", br#"{"name":"ships-ds","version":"1.0.0"}"#),
            (".DS_Store", b"shipped-finder-metadata"),
            ("index.js", b"module.exports = 1;\n"),
        ]);
        let dir3 = tempfile::tempdir().unwrap();
        let store3 = Store::at(dir3.path()).with_readonly_hardlink_objects(true);
        let (extracted3, sri3, _) = store3
            .extract_object_from_bytes_with_policy(&ds_tarball, None, ObjectIntegrityPolicy::Source)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(extracted3.path.join("Thumbs.db"), b"os-added-junk").unwrap();
        let reused3 = store3
            .reusable_object_with_policy(&sri3, ObjectIntegrityPolicy::Source)
            .unwrap();
        assert!(
            reused3.is_some(),
            "tarball shipping root .DS_Store plus post-extract Thumbs.db must not be evicted (trust_restored={trust_restored})"
        );
        assert!(extracted3.path.exists());

        // Case 3b: unchanged object_dir mtime + drifted object_dir inode/ctime + missing
        // nested file (simulating a tar restore that preserved dir mtime while omitting
        // `lib/main.js`, keeping `lib/` so even `object_dir` nlink is unchanged) must evict
        // even when trust_restored=false.
        let dir3b = tempfile::tempdir().unwrap();
        let store3b = Store::at(dir3b.path()).with_readonly_hardlink_objects(true);
        let (extracted3b, sri3b, _) = store3b
            .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
            .unwrap();
        let orig_dir_mtime = std::fs::symlink_metadata(&extracted3b.path)
            .unwrap()
            .modified()
            .unwrap();
        let orig_pkg_mtime = std::fs::symlink_metadata(extracted3b.path.join("package.json"))
            .unwrap()
            .modified()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        #[cfg(unix)]
        {
            // Restore into a fresh directory (new object_dir inode + new ctime), keep
            // `lib/` present without `lib/main.js`, and restore original `object_dir`
            // and `package.json` mtimes.
            let restored = extracted3b.path.with_extension("restored-copy");
            std::fs::create_dir_all(restored.join("lib")).unwrap();
            std::fs::copy(
                extracted3b.path.join("package.json"),
                restored.join("package.json"),
            )
            .unwrap();
            let _ = std::fs::File::open(restored.join("package.json"))
                .and_then(|f| f.set_modified(orig_pkg_mtime));
            let _ = std::fs::File::open(&restored).and_then(|f| f.set_modified(orig_dir_mtime));
            std::fs::remove_dir_all(&extracted3b.path).unwrap();
            std::fs::rename(&restored, &extracted3b.path).unwrap();
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES,
            };
            let _ = orig_pkg_mtime;
            std::fs::remove_dir_all(extracted3b.path.join("lib")).unwrap();
            let future = std::time::SystemTime::now() + std::time::Duration::from_secs(30);
            std::fs::OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES)
                .open(extracted3b.path.join("package.json"))
                .unwrap()
                .set_modified(future)
                .unwrap();
            std::fs::OpenOptions::new()
                .access_mode(FILE_WRITE_ATTRIBUTES)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&extracted3b.path)
                .unwrap()
                .set_modified(orig_dir_mtime)
                .unwrap();
        }
        let reused3b = store3b
            .reusable_object_with_policy(&sri3b, ObjectIntegrityPolicy::Source)
            .unwrap();
        assert!(
            reused3b.is_none(),
            "restored object with unchanged dir mtime and missing nested file must evict (trust_restored={trust_restored})"
        );
        assert!(!extracted3b.path.exists());

        // Case 3c: in-place object_dir ctime drift (same dir inode & nlink & restored mtime,
        // anchored object_dir_ctime_nanos via force_reverify) with missing nested `lib/main.js`
        // must also evict cleanly even when trust_restored=false.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir3c = tempfile::tempdir().unwrap();
            let store3c = Store::at(dir3c.path())
                .with_readonly_hardlink_objects(true)
                .with_force_reverify(true);
            let (extracted3c, sri3c, _) = store3c
                .extract_object_from_bytes_with_policy(
                    &tarball,
                    None,
                    ObjectIntegrityPolicy::Source,
                )
                .unwrap();
            let rec3c = read_object_record(&extracted3c.path).unwrap();
            assert!(
                rec3c.object_dir_ctime_nanos.is_some(),
                "force_reverify post-rename publish must anchor object_dir_ctime_nanos"
            );
            let orig_dir_mtime = std::fs::symlink_metadata(&extracted3c.path)
                .unwrap()
                .modified()
                .unwrap();
            let orig_dir_mode = std::fs::symlink_metadata(&extracted3c.path)
                .unwrap()
                .permissions()
                .mode();
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::fs::remove_file(extracted3c.path.join("lib/main.js")).unwrap();
            // Bump object_dir ctime while keeping same inode, same nlink, and original mtime.
            std::fs::set_permissions(&extracted3c.path, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::set_permissions(
                &extracted3c.path,
                std::fs::Permissions::from_mode(orig_dir_mode),
            )
            .unwrap();
            let _ =
                std::fs::File::open(&extracted3c.path).and_then(|f| f.set_modified(orig_dir_mtime));

            let reuse_store3c = Store::at(dir3c.path()).with_readonly_hardlink_objects(true);
            let reused3c = reuse_store3c
                .reusable_object_with_policy(&sri3c, ObjectIntegrityPolicy::Source)
                .unwrap();
            assert!(
                reused3c.is_none(),
                "drifted object_dir ctime with unchanged mtime and missing nested file must evict (trust_restored={trust_restored})"
            );
            assert!(!extracted3c.path.exists());
        }
    }

    // Case 4: self-healing drift refresh updates recorded object_dir_mtime_nanos on writable store.
    let dir4 = tempfile::tempdir().unwrap();
    let store4 = Store::at(dir4.path()).with_readonly_hardlink_objects(false);
    let (extracted4, sri4, _) = store4
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let before_record = read_object_record(&extracted4.path).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let drift_probe = extracted4.path.join(".drift-probe");
    std::fs::write(&drift_probe, b"").unwrap();
    std::fs::remove_file(&drift_probe).unwrap();
    let drifted_mtime = std::fs::symlink_metadata(&extracted4.path)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as i128;
    assert_ne!(before_record.object_dir_mtime_nanos, Some(drifted_mtime));
    let reused4 = store4
        .reusable_object_with_policy(&sri4, ObjectIntegrityPolicy::Source)
        .unwrap();
    assert!(reused4.is_some());
    let healed_record = read_object_record(&extracted4.path).unwrap();
    assert_eq!(
        healed_record.object_dir_mtime_nanos,
        Some(drifted_mtime),
        "successful completeness walk must self-heal object_dir_mtime_nanos on a writable store"
    );
}

#[test]
fn hardlink_creation_and_removal_triggers_zero_record_rewrites_on_warm_reuse() {
    let _trust = override_trust_restored_store_for_test(Some(false));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path()).with_readonly_hardlink_objects(true);
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"hl-zero-churn","version":"1.0.0"}"#,
        ),
        ("lib/main.js", b"module.exports = 'zero-churn';\n"),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let record_path = object_record_path(&extracted.path).unwrap();
    let before_record = read_object_record(&extracted.path).unwrap();
    assert!(
        before_record.object_dir_ctime_nanos.is_none(),
        "initial pre-rename cold publish must leave object_dir_ctime_nanos unset"
    );

    #[cfg(unix)]
    let snapshot_record_identity = |p: &Path| {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::symlink_metadata(p).unwrap();
        (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec())
    };
    #[cfg(not(unix))]
    let snapshot_record_identity = |p: &Path| {
        let meta = std::fs::symlink_metadata(p).unwrap();
        (meta.len(), meta.modified().unwrap())
    };
    let initial_identity = snapshot_record_identity(&record_path);

    // Simulate hardlink materialization (`link`) + `rm -rf node_modules` (`unlink`),
    // both of which bump `objects/<sri>/package.json`'s `st_ctime` on Linux/Unix.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let hardlink_dst = dir.path().join("linked-package.json");
    std::fs::hard_link(extracted.path.join("package.json"), &hardlink_dst).unwrap();

    let reused_after_link = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap();
    assert!(reused_after_link.is_some());
    assert_eq!(
        snapshot_record_identity(&record_path),
        initial_identity,
        "creating a hardlink to package.json must trigger 0 object record rewrites on warm reuse"
    );
    assert!(
        read_object_record(&extracted.path)
            .unwrap()
            .object_dir_ctime_nanos
            .is_none(),
        "hardlink creation must trigger 0 completeness walks or drift refreshes"
    );

    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::remove_file(&hardlink_dst).unwrap();

    let reused_after_unlink = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .unwrap();
    assert!(reused_after_unlink.is_some());
    assert_eq!(
        snapshot_record_identity(&record_path),
        initial_identity,
        "removing a hardlink to package.json must trigger 0 object record rewrites on warm reuse"
    );
    assert!(
        read_object_record(&extracted.path)
            .unwrap()
            .object_dir_ctime_nanos
            .is_none(),
        "hardlink removal must trigger 0 completeness walks or drift refreshes"
    );
}

#[test]
fn patched_link_snapshot_and_baseline_resolve_adopted_object_without_in_tree_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"is-odd","version":"3.0.1"}"#),
        (
            "index.js",
            b"module.exports = function(n) { return n % 2 === 1; };\n",
        ),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let canonical_object_dir = store.paths.object_dir(&sri).unwrap();
    assert_eq!(extracted.path, canonical_object_dir);

    // Simulate a 0.91.0 Linux ext4 adopted object: move `objects/<sri>` into
    // `links/<key>/node_modules/is-odd` with no in-tree `.lpm-object-integrity`.
    let digest_hex = "c".repeat(64);
    let link_key = "is-odd@3.0.1+cccccccccccccccc";
    let adopted_link_dir = store.paths.links_root().join(link_key);
    let adopted_pkg_dir = adopted_link_dir.join("node_modules").join("is-odd");
    std::fs::create_dir_all(adopted_pkg_dir.parent().unwrap()).unwrap();
    std::fs::rename(&canonical_object_dir, &adopted_pkg_dir).unwrap();
    assert!(!canonical_object_dir.exists());
    assert!(!adopted_pkg_dir.join(".lpm-object-integrity").exists());

    let mut record = read_object_record(&canonical_object_dir).unwrap();
    record.adopted_link_pkg_dir = Some(format!("links/{link_key}/node_modules/is-odd"));
    record.adopted_link_graph_key_digest = Some(digest_hex.clone());
    replace_object_record(&canonical_object_dir, &record).unwrap();

    let object_path = store.paths.relative_object_path(&sri).unwrap();
    let now = lpm_common::Timestamp::now();
    let meta: crate::v2::link_meta::LinkMeta = serde_json::from_value(serde_json::json!({
        "schema": 1,
        "graph_key": link_key,
        "graph_key_digest_hex": digest_hex,
        "name": "is-odd",
        "version": "3.0.1",
        "source_sri": sri,
        "object_path": object_path,
        "deps": [],
        "platform": { "os": "linux", "cpu": "arm64", "libc": null },
        "created_at": now,
        "last_referenced_at": now,
    }))
    .unwrap();
    meta.write_to(&adopted_link_dir).unwrap();

    // Materialize a patched project-local link directory and verify all
    // snapshot/tree helpers resolve object integrity via the canonical ObjectRecord.
    let project_link_dir = dir.path().join("project-link");
    let patched_pkg_dir = project_link_dir.join("node_modules").join("is-odd");
    std::fs::create_dir_all(&patched_pkg_dir).unwrap();
    std::fs::copy(
        adopted_pkg_dir.join("package.json"),
        patched_pkg_dir.join("package.json"),
    )
    .unwrap();
    std::fs::write(
        patched_pkg_dir.join("index.js"),
        b"module.exports = function(n) { return n % 2 === 1; };\n// PATCHED\n",
    )
    .unwrap();

    store
        .record_patched_link_snapshot(&project_link_dir, &patched_pkg_dir, &sri)
        .expect("record_patched_link_snapshot must resolve adopted object record without in-tree sidecar");
    assert!(
        store.verify_patched_link_snapshot(&project_link_dir, &patched_pkg_dir, &sri),
        "verify_patched_link_snapshot must succeed for adopted object"
    );

    // An unpatched copy must match the adopted object tree cleanly.
    let unpatched_pkg_dir = dir.path().join("unpatched-copy");
    std::fs::create_dir_all(&unpatched_pkg_dir).unwrap();
    std::fs::copy(
        adopted_pkg_dir.join("package.json"),
        unpatched_pkg_dir.join("package.json"),
    )
    .unwrap();
    std::fs::copy(
        adopted_pkg_dir.join("index.js"),
        unpatched_pkg_dir.join("index.js"),
    )
    .unwrap();
    assert!(
        store.verify_project_link_tree_matches_object(&unpatched_pkg_dir, &sri),
        "verify_project_link_tree_matches_object must resolve adopted object"
    );
}

#[cfg(unix)]
#[test]
fn readonly_objects_tier_permits_warm_object_reuse_without_chmod() {
    use std::os::unix::fs::PermissionsExt as _;

    if lpm_common::current_uid() == 0 {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"ro-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let objects_root = store.paths.objects_root();
    crate::v2::fs_util::invalidate_hardened_store_tier(&objects_root);
    std::fs::set_permissions(&objects_root, std::fs::Permissions::from_mode(0o500)).unwrap();

    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _restore = Restore(objects_root.clone());

    let reused = store
        .reusable_object_with_policy(&sri, ObjectIntegrityPolicy::Source)
        .expect("read-only 0500 objects tier must allow warm reuse")
        .expect("cached object must still be reusable");
    assert_eq!(reused.path, extracted.path);
    assert_eq!(
        std::fs::symlink_metadata(&objects_root)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o500,
        "warm reuse must preserve read-only 0500 mode instead of chmodding back to 0700"
    );
}

#[test]
fn sweep_abandoned_object_staging_removes_only_aged_tmp_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let objects_root = store.paths.objects_root();
    std::fs::create_dir_all(&objects_root).unwrap();

    let aged = objects_root.join("sha512-aged.tmp.0123456789abcdef");
    let fresh = objects_root.join("sha512-fresh.tmp.fedcba9876543210");
    std::fs::create_dir_all(&aged).unwrap();
    std::fs::write(aged.join("partial.js"), b"partial payload").unwrap();
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::write(fresh.join("live.js"), b"live payload").unwrap();

    let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    std::fs::OpenOptions::new()
        .write(true)
        .open(aged.join("partial.js"))
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    #[cfg(unix)]
    {
        std::fs::File::open(&aged)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(0x02000000) // FILE_FLAG_BACKUP_SEMANTICS
            .open(&aged)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
    }

    let (removed, freed) = store.sweep_abandoned_object_staging().unwrap();
    assert_eq!(removed, 1);
    assert!(freed > 0);
    assert!(!aged.exists(), "aged staging dir must be swept");
    assert!(fresh.exists(), "fresh staging dir must be retained");
}

#[cfg(unix)]
#[test]
fn is_store_writable_for_sidecar_update_supports_user_symlinked_v2_root_and_rejects_readonly() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let real_v2 = dir.path().join("real-v2");
    let sym_v2 = dir.path().join("sym-v2");
    std::fs::create_dir_all(real_v2.join("objects/.lpm-object-meta")).unwrap();
    std::os::unix::fs::symlink(&real_v2, &sym_v2).unwrap();

    let store = Store::at(&sym_v2);
    let obj_dir = store.paths.objects_root().join("sha512-deadbeef");
    std::fs::create_dir_all(&obj_dir).unwrap();
    assert!(
        !store.paths.build_entry_locks_root().exists(),
        "precondition: build-entry-locks does not exist yet"
    );
    assert!(
        store.is_store_writable_for_sidecar_update(&obj_dir),
        "writable user-owned symlinked store/v2 must allow sidecar updates before build-entry-locks exists"
    );

    // Making the symlinked v2 target 0555 must block sidecar updates (even as root).
    std::fs::set_permissions(&real_v2, std::fs::Permissions::from_mode(0o555)).unwrap();
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _restore = Restore(real_v2);
    assert!(
        !store.is_store_writable_for_sidecar_update(&obj_dir),
        "0555 symlinked store/v2 target must block sidecar updates"
    );
}

#[test]
fn dir_owner_and_mode_writable_enforces_strict_owner_even_for_root() {
    assert!(!dir_owner_and_mode_writable(1000, 0o700, 0));
    assert!(dir_owner_and_mode_writable(0, 0o700, 0));
    assert!(!dir_owner_and_mode_writable(0, 0o555, 0));
    assert!(dir_owner_and_mode_writable(1000, 0o700, 1000));
    assert!(!dir_owner_and_mode_writable(1000, 0o555, 1000));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn evict_incomplete_object_preserves_replacement_object_and_skips_when_adopt_lock_held() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"evict-race","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'fresh';\n"),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    let obj_dir = extracted.path;
    let record_path = object_record_path(&obj_dir).unwrap();
    let old_meta = std::fs::symlink_metadata(&obj_dir).unwrap();
    let old_identity = (old_meta.dev(), old_meta.ino());

    // Simulate another process replacing `obj_dir` with a freshly published directory
    // before eviction runs: `evict_incomplete_object_if_identity_matches` must preserve
    // both the replacement directory and its `<sri>.json` record.
    let replacement = obj_dir.with_extension("replacement");
    std::fs::create_dir_all(&replacement).unwrap();
    std::fs::write(
        replacement.join("package.json"),
        br#"{"name":"evict-race","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(
        replacement.join("index.js"),
        b"module.exports = 'replacement';\n",
    )
    .unwrap();
    let aside = obj_dir.with_extension("aside");
    std::fs::rename(&obj_dir, &aside).unwrap();
    std::fs::rename(&replacement, &obj_dir).unwrap();
    std::fs::remove_dir_all(&aside).unwrap();

    let evicted = crate::v2::integrity::evict_incomplete_object_if_identity_matches(
        &obj_dir,
        old_identity,
        "after concurrent replacement",
    )
    .unwrap();
    assert!(
        !evicted,
        "eviction must not delete a concurrently replaced object directory"
    );
    assert!(
        obj_dir.is_dir() && record_path.is_file(),
        "replacement object directory and record must both remain intact"
    );
    assert_eq!(
        std::fs::read_to_string(obj_dir.join("index.js")).unwrap(),
        "module.exports = 'replacement';\n"
    );

    // Holding a shared lock on `adopt-<sri>.lock` must prevent non-blocking eviction
    // without deadlocking or removing the object.
    let current_meta = std::fs::symlink_metadata(&obj_dir).unwrap();
    let current_identity = (current_meta.dev(), current_meta.ino());
    let locks_root = store.paths.build_entry_locks_root();
    std::fs::create_dir_all(locks_root).unwrap();
    let adopt_lock_path = store.paths.object_adopt_lock_path(&sri).unwrap();
    let _shared_adopt_lock = lpm_common::acquire_single_file_shared_lock(adopt_lock_path).unwrap();
    let evicted_while_locked = crate::v2::integrity::evict_incomplete_object_if_identity_matches(
        &obj_dir,
        current_identity,
        "while adopt lock held",
    )
    .unwrap();
    assert!(
        !evicted_while_locked,
        "eviction must skip cleanly without deadlocking when adopt lock is held"
    );
    assert!(obj_dir.is_dir() && record_path.is_file());
}

#[test]
fn warm_reusable_object_propagates_bundled_node_modules_and_owner_writable_hints() {
    let dir = tempfile::tempdir().unwrap();
    let store =
        Store::at(dir.path()).with_package_import_method(lpm_common::PackageImportMethod::Auto);

    let plain_tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"plain-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (_, plain_sri, _) = store.extract_object_from_bytes(&plain_tgz, None).unwrap();

    let bundled_tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"bundled-pkg","version":"1.0.0"}"#,
        ),
        (
            "node_modules/inner/package.json",
            br#"{"name":"inner","version":"1.0.0"}"#,
        ),
    ]);
    let (_, bundled_sri, _) = store.extract_object_from_bytes(&bundled_tgz, None).unwrap();

    let batch = store.reusable_object_validation_batch();
    let (plain_reuse, _) = store
        .reusable_object_with_timings_in_batch(&plain_sri, &batch)
        .unwrap();
    let plain_reuse = plain_reuse.expect("plain object must be reusable");
    assert_eq!(
        plain_reuse.object_integrity.has_bundled_node_modules(),
        Some(false)
    );
    #[cfg(unix)]
    assert!(plain_reuse.object_integrity.object_dir_owner_writable());

    let (bundled_reuse, _) = store
        .reusable_object_with_timings_in_batch(&bundled_sri, &batch)
        .unwrap();
    let bundled_reuse = bundled_reuse.expect("bundled object must be reusable");
    assert_eq!(
        bundled_reuse.object_integrity.has_bundled_node_modules(),
        Some(true)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_lazy_conversion_fchmods_writable_object_preserving_anchors_and_refuses_tampered() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let dir = tempfile::tempdir().unwrap();
    let writable_store =
        Store::at(dir.path()).with_package_import_method(lpm_common::PackageImportMethod::Copy);
    let tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"lazy-conv","version":"1.0.0"}"#),
        ("lib/index.js", b"module.exports = 42;\n"),
    ]);
    let (obj_dir, sri, _) = writable_store
        .extract_object_from_bytes(&tgz, None)
        .unwrap();
    let record_before = crate::v2::object_record::read_object_record(&obj_dir).unwrap();
    assert!(
        !record_before.readonly_files,
        "Copy import method must extract writable store objects"
    );
    assert_ne!(
        std::fs::symlink_metadata(obj_dir.join("lib/index.js"))
            .unwrap()
            .permissions()
            .mode()
            & 0o222,
        0
    );

    let dir_meta_before = std::fs::symlink_metadata(&obj_dir).unwrap();
    let pkg_meta_before = std::fs::symlink_metadata(obj_dir.join("package.json")).unwrap();

    // Warm reuse under `Auto` lazily converts the verified writable object in place.
    let auto_store =
        Store::at(dir.path()).with_package_import_method(lpm_common::PackageImportMethod::Auto);
    let reused = auto_store
        .reusable_object(&sri)
        .unwrap()
        .expect("object must remain reusable after lazy conversion");
    assert!(reused.readonly_files);
    assert!(
        !reused.object_integrity.source_known_readonly(),
        "cross-process warm reuse must not skip per-file mode verification"
    );
    assert_eq!(
        std::fs::symlink_metadata(obj_dir.join("lib/index.js"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );
    assert_eq!(
        std::fs::symlink_metadata(obj_dir.join("lib"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755,
        "directories must remain 0755 during lazy conversion"
    );
    let dir_meta_after = std::fs::symlink_metadata(&obj_dir).unwrap();
    let pkg_meta_after = std::fs::symlink_metadata(obj_dir.join("package.json")).unwrap();
    assert_eq!(dir_meta_before.ino(), dir_meta_after.ino());
    assert_eq!(dir_meta_before.nlink(), dir_meta_after.nlink());
    assert_eq!(
        dir_meta_before.modified().unwrap(),
        dir_meta_after.modified().unwrap()
    );
    assert_eq!(pkg_meta_before.ino(), pkg_meta_after.ino());
    assert_eq!(
        pkg_meta_before.modified().unwrap(),
        pkg_meta_after.modified().unwrap()
    );
    let record_after = crate::v2::object_record::read_object_record(&obj_dir).unwrap();
    assert!(record_after.readonly_files);
    assert!(record_after.tree_content_digest.is_some());
    assert_eq!(record_after.expected_file_count, Some(2));

    // A tampered writable object must be evicted rather than blessed or reused.
    let dir2 = tempfile::tempdir().unwrap();
    let writable_store2 =
        Store::at(dir2.path()).with_package_import_method(lpm_common::PackageImportMethod::Copy);
    let (obj_dir2, sri2, _) = writable_store2
        .extract_object_from_bytes(&tgz, None)
        .unwrap();
    std::fs::write(obj_dir2.join("lib/index.js"), b"module.exports = 99;\n").unwrap();
    let auto_store2 =
        Store::at(dir2.path()).with_package_import_method(lpm_common::PackageImportMethod::Auto);
    assert!(
        auto_store2.reusable_object(&sri2).unwrap().is_none(),
        "tampered writable object must be evicted during lazy conversion"
    );
    assert!(
        !obj_dir2.exists(),
        "evicted tampered object directory must be removed"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn linux_lazy_conversion_skips_without_evicting_legacy_ctime_drift_and_strips_root_os_junk() {
    use std::os::unix::fs::PermissionsExt as _;

    let tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"legacy-drift","version":"1.0.0"}"#,
        ),
        ("lib/index.js", b"module.exports = 7;\n"),
    ]);

    // 1. Legacy record without `tree_content_digest` + drifted metadata/ctime
    // (as after CI cache tar/untar or `cp -a`) must skip conversion cleanly
    // without evicting the valid offline store object.
    let dir1 = tempfile::tempdir().unwrap();
    let writable_store1 =
        Store::at(dir1.path()).with_package_import_method(lpm_common::PackageImportMethod::Copy);
    let (obj_dir1, sri1, _) = writable_store1
        .extract_object_from_bytes(&tgz, None)
        .unwrap();
    let mut legacy_rec = crate::v2::object_record::read_object_record(&obj_dir1).unwrap();
    legacy_rec.tree_content_digest = None;
    let drifted_meta = format!("sha256-{}", "0".repeat(64));
    legacy_rec
        .tree_snapshot
        .reset_to_strict_metadata(drifted_meta.clone(), drifted_meta);
    crate::v2::object_record::replace_object_record(&obj_dir1, &legacy_rec).unwrap();
    assert!(
        crate::v2::object_record::read_object_record(&obj_dir1).is_some(),
        "test fixture must write a syntactically valid legacy ObjectRecord"
    );

    let auto_store1 =
        Store::at(dir1.path()).with_package_import_method(lpm_common::PackageImportMethod::Auto);
    let reused1 = auto_store1
        .reusable_object(&sri1)
        .unwrap()
        .expect("legacy record with drifted metadata must stay reusable without eviction");
    assert!(
        !reused1.readonly_files,
        "legacy drifted record must be skipped rather than blindly marked readonly"
    );
    assert!(
        obj_dir1.is_dir(),
        "legacy drifted object must not be evicted"
    );
    assert!(
        auto_store1
            .lazy_readonly_conversion_skipped
            .read()
            .unwrap()
            .contains(&sri1),
        "permanently skipped drifted legacy object must be memoized in-process"
    );
    let _adopt_lock_held = auto_store1.try_acquire_object_adopt_lock(&sri1).unwrap();
    let reused1_again = auto_store1
        .reusable_object(&sri1)
        .unwrap()
        .expect("memoized skipped legacy object remains reusable");
    assert!(!reused1_again.readonly_files);
    drop(_adopt_lock_held);

    // 2. Transient I/O error (e.g. a non-regular entry or unreadable subdir
    // during digest walk) must return Skipped without evicting the object.
    let dir2 = tempfile::tempdir().unwrap();
    let writable_store2 =
        Store::at(dir2.path()).with_package_import_method(lpm_common::PackageImportMethod::Copy);
    let (obj_dir2, sri2, _) = writable_store2
        .extract_object_from_bytes(&tgz, None)
        .unwrap();
    // Place a dangling symlink inside `lib/` so `compute_object_tree_blake3_content_digest`
    // returns an error (refusing symlinks) rather than a digest mismatch.
    std::os::unix::fs::symlink("/nonexistent-target", obj_dir2.join("lib/dangling")).unwrap();
    let auto_store2 =
        Store::at(dir2.path()).with_package_import_method(lpm_common::PackageImportMethod::Auto);
    let reused2 = auto_store2
        .reusable_object(&sri2)
        .unwrap()
        .expect("digest-walk I/O error during lazy conversion must not evict object");
    assert!(!reused2.readonly_files);
    assert!(obj_dir2.is_dir());

    // 3. Valid BLAKE3 object with a stray root `.DS_Store` must retry with root
    // OS junk excluded, strip `.DS_Store`, and convert cleanly instead of evicting.
    let dir3 = tempfile::tempdir().unwrap();
    let writable_store3 =
        Store::at(dir3.path()).with_package_import_method(lpm_common::PackageImportMethod::Copy);
    let (obj_dir3, sri3, _) = writable_store3
        .extract_object_from_bytes(&tgz, None)
        .unwrap();
    std::fs::write(obj_dir3.join(".DS_Store"), b"finder-junk").unwrap();
    let auto_store3 =
        Store::at(dir3.path()).with_package_import_method(lpm_common::PackageImportMethod::Auto);
    let reused3 = auto_store3
        .reusable_object(&sri3)
        .unwrap()
        .expect("valid object with stray root .DS_Store must convert, not evict");
    assert!(reused3.readonly_files);
    assert!(!obj_dir3.join(".DS_Store").exists());
    assert_eq!(
        std::fs::symlink_metadata(obj_dir3.join("lib/index.js"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o444
    );

    // 4. Legacy no-digest verified record with a root `.DS_Store` must strip
    // `.DS_Store` before computing `tree_content_digest` and setting `readonly_files = true`.
    let dir4 = tempfile::tempdir().unwrap();
    let writable_store4 =
        Store::at(dir4.path()).with_package_import_method(lpm_common::PackageImportMethod::Copy);
    let (obj_dir4, sri4, _) = writable_store4
        .extract_object_from_bytes(&tgz, None)
        .unwrap();
    std::fs::write(obj_dir4.join(".DS_Store"), b"legacy-junk").unwrap();
    let actual_meta4 = crate::v2::tree_hash::compute_tree_metadata_integrities(&obj_dir4).unwrap();
    let mut rec4 = crate::v2::object_record::read_object_record(&obj_dir4).unwrap();
    rec4.tree_content_digest = None;
    rec4.tree_snapshot
        .reset_to_strict_metadata(actual_meta4.metadata, actual_meta4.metadata_no_ctime);
    crate::v2::object_record::replace_object_record(&obj_dir4, &rec4).unwrap();
    let auto_store4 =
        Store::at(dir4.path()).with_package_import_method(lpm_common::PackageImportMethod::Auto);
    let reused4 = auto_store4
        .reusable_object(&sri4)
        .unwrap()
        .expect("verified legacy no-digest object with root .DS_Store must convert cleanly");
    assert!(reused4.readonly_files);
    assert!(
        !obj_dir4.join(".DS_Store").exists(),
        "root .DS_Store must be stripped before computing tree_content_digest in no-digest branch"
    );
    let rec4_after = crate::v2::object_record::read_object_record(&obj_dir4).unwrap();
    assert_eq!(rec4_after.expected_file_count, Some(2));
}

#[test]
fn extracted_and_reusable_objects_record_manifest_identity_and_verified_for() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"baz","version":"1.0.0"}"# as &[u8],
        ),
        ("index.js", b"module.exports = 'baz';" as &[u8]),
    ]);
    let (extracted, sri, _) = store
        .with_verified_coordinate("baz", "1.0.0")
        .extract_object_from_bytes_with_fresh_integrity(&tgz, None)
        .unwrap();
    assert_eq!(extracted.manifest_name(), Some("baz"));
    assert_eq!(extracted.manifest_version(), Some("1.0.0"));
    assert!(extracted.has_verified_for("baz", "1.0.0"));
    assert!(extracted.matches_requested_identity("baz", "1.0.0"));
    assert!(!extracted.matches_requested_identity("bar", "1.0.0"));
    assert!(!extracted.matches_requested_identity("baz", "2.0.0"));

    assert!(store.has_object_or_adopted_for_package(&sri, "baz", "1.0.0"));
    assert!(!store.has_object_or_adopted_for_package(&sri, "bar", "1.0.0"));
    assert!(!store.has_object_or_adopted_for_package(&sri, "baz", "2.0.0"));

    // Recording a second verified coordinate appends without dropping the first.
    assert!(store.record_verified_for(&sri, "alias-pkg", "1.0.0"));
    assert!(store.has_object_or_adopted_for_package(&sri, "alias-pkg", "1.0.0"));
    let reusable = store.reusable_object(&sri).unwrap().unwrap();
    assert!(reusable.matches_requested_identity("baz", "1.0.0"));
    assert!(reusable.matches_requested_identity("alias-pkg", "1.0.0"));
    assert!(!reusable.matches_requested_identity("other-pkg", "1.0.0"));

    // When `verified_for` is non-empty, self-declared tarball manifest fields
    // alone must never satisfy an unverified coordinate.
    let lying_tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"left","version":"1.0.0"}"# as &[u8],
        ),
        ("index.js", b"module.exports = 'other';" as &[u8]),
    ]);
    let (_lying_extracted, lying_sri, _) = store
        .with_verified_coordinate("other-pkg", "9.0.0")
        .extract_object_from_bytes_with_fresh_integrity(&lying_tgz, None)
        .unwrap();
    let lying_reusable = store.reusable_object(&lying_sri).unwrap().unwrap();
    assert!(lying_reusable.matches_requested_identity("other-pkg", "9.0.0"));
    assert!(!lying_reusable.matches_requested_identity("left", "1.0.0"));
    assert!(!store.has_object_or_adopted_for_package(&lying_sri, "left", "1.0.0"));

    // Stripping both manifest_name and manifest_version simulates an older record;
    // one warm lookup backfills both together.
    let mut legacy = read_object_record(&extracted.path).unwrap();
    legacy.manifest_name = None;
    legacy.manifest_version = None;
    legacy.verified_for.clear();
    replace_object_record(&extracted.path, &legacy).unwrap();

    let backfilled = store.reusable_object(&sri).unwrap().unwrap();
    assert_eq!(backfilled.manifest_name.as_deref(), Some("baz"));
    assert_eq!(backfilled.manifest_version.as_deref(), Some("1.0.0"));
    let on_disk = read_object_record(&extracted.path).unwrap();
    assert_eq!(on_disk.manifest_name.as_deref(), Some("baz"));
    assert_eq!(on_disk.manifest_version.as_deref(), Some("1.0.0"));
}

#[test]
fn serialized_object_record_is_compatible_with_091_reader_and_round_trips_both_ways() {
    #[derive(Default, serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Compat091MetadataBasis {
        #[default]
        Strict,
        ClonePreserved,
    }
    #[derive(serde::Deserialize)]
    struct Compat091TreeSnapshot {
        schema: u32,
        content_integrity: String,
        metadata_integrity: String,
        #[serde(default)]
        metadata_basis: Compat091MetadataBasis,
    }
    #[derive(serde::Deserialize)]
    struct Compat091ObjectRecord {
        schema: u32,
        source_sri: String,
        object_integrity: String,
        tree_snapshot: Compat091TreeSnapshot,
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"compat-pkg","version":"2.3.4"}"# as &[u8],
        ),
        ("index.js", b"module.exports = 42;" as &[u8]),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_fresh_integrity(&tgz, None)
        .unwrap();
    assert!(store.record_verified_for(&sri, "compat-alias", "2.3.4"));

    // Force StructuralWindow on the on-disk record so the wire encoding is
    // verified deterministically regardless of host filesystem capabilities.
    let mut sw_record = read_object_record(&extracted.path).unwrap();
    sw_record.tree_snapshot = TreeSnapshot::for_structural_window(
        &sw_record.tree_snapshot.content_integrity,
        &sw_record.tree_snapshot.metadata_integrity,
        1,
        2,
    );
    replace_object_record(&extracted.path, &sw_record).unwrap();

    // Read raw JSON written to disk.
    let record_path = object_record_path(&extracted.path).unwrap();
    let raw = std::fs::read_to_string(&record_path).unwrap();
    assert!(raw.len() <= 8 * 1024, "record must stay within 8 KiB cap");
    assert!(
        !raw.contains("\"metadata_basis\":\"structural_window\""),
        "wire format must not emit an unknown metadata_basis variant for 0.91 readers: {raw}"
    );

    // 1. New -> 0.91.0 direction: 0.91.0 deserializes cleanly and matches source integrity.
    let parsed_091: Compat091ObjectRecord =
        serde_json::from_str(&raw).expect("0.91 reader must deserialize current ObjectRecord");
    assert_eq!(parsed_091.schema, 1);
    assert_eq!(parsed_091.source_sri, sri);
    assert_eq!(parsed_091.object_integrity, source_object_integrity(&sri));
    assert_eq!(parsed_091.tree_snapshot.schema, 1);
    assert_eq!(
        parsed_091.tree_snapshot.content_integrity,
        source_object_integrity(&sri)
    );
    assert!(!parsed_091.tree_snapshot.metadata_integrity.is_empty());
    assert!(matches!(
        parsed_091.tree_snapshot.metadata_basis,
        Compat091MetadataBasis::Strict
    ));

    // Current reader still recovers MetadataBasis::StructuralWindow from the same file.
    let current = read_object_record(&extracted.path).unwrap();
    assert_eq!(
        current.tree_snapshot.metadata_basis,
        crate::v2::integrity::MetadataBasis::StructuralWindow
    );

    // 2. Legacy pre-fix nightly record with `"metadata_basis": "structural_window"` also loads.
    let mut legacy_nightly: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let snap_obj = legacy_nightly["tree_snapshot"].as_object_mut().unwrap();
    snap_obj.remove("structural_window");
    snap_obj.insert(
        "metadata_basis".to_string(),
        serde_json::Value::String("structural_window".to_string()),
    );
    std::fs::write(&record_path, serde_json::to_vec(&legacy_nightly).unwrap()).unwrap();
    let from_nightly = read_object_record(&extracted.path)
        .expect("legacy structural_window wire variant must still deserialize");
    assert_eq!(
        from_nightly.tree_snapshot.metadata_basis,
        crate::v2::integrity::MetadataBasis::StructuralWindow
    );

    // 3. 0.91.0 -> New direction: minimal 0.91.0 record loads offline and backfills identity.
    let minimal_091 = serde_json::json!({
        "schema": 1,
        "source_sri": sri,
        "object_integrity": source_object_integrity(&sri),
        "tree_snapshot": {
            "schema": 1,
            "content_integrity": source_object_integrity(&sri),
            "metadata_integrity": parsed_091.tree_snapshot.metadata_integrity,
        }
    });
    std::fs::write(&record_path, serde_json::to_vec(&minimal_091).unwrap()).unwrap();
    let reused = store
        .reusable_object(&sri)
        .unwrap()
        .expect("0.91.0 object must remain reusable offline by current store");
    assert!(reused.matches_requested_identity("compat-pkg", "2.3.4"));
    assert!(!reused.matches_requested_identity("other-pkg", "2.3.4"));
}

#[test]
fn fused_cold_extract_seeds_verified_for_in_adopted_record_and_extracted_object() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    if !store.uses_direct_link_rename() {
        return;
    }
    let key = arc_key("fused-verified-pkg", "1.0.0");
    let tarball = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"fused-verified-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 'fused';\n"),
    ]);
    let sri = crate::compute_sri_hash(&tarball);
    let spec = FusedLinkSpec {
        graph_key: Arc::clone(&key),
        deps: Vec::new(),
        platform: Arc::new(sample_meta_platform()),
    };

    let res = store
        .with_verified_coordinate("fused-verified-pkg", "1.0.0")
        .extract_and_populate_link_from_owned_bytes_timed(tarball, &sri, Some(&sri), &spec)
        .unwrap();
    assert!(
        res.link_entry.is_some(),
        "scriptless Source-policy package should use fused cold extract"
    );
    assert!(
        res.object.has_verified_for("fused-verified-pkg", "1.0.0"),
        "fused ExtractedObject must already carry seeded verified_for"
    );
    let record = read_object_record(&res.object.path).unwrap();
    assert!(
        record.matches_requested_identity("fused-verified-pkg", "1.0.0"),
        "published adopted ObjectRecord must persist seeded verified_for"
    );
    assert!(!record.matches_requested_identity("other-pkg", "1.0.0"));
}

#[test]
fn object_record_caches_no_in_tree_markers_optional_peers_and_has_bin_and_reads_via_meta_fd() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );

    let pkg_with_peers_no_bin = build_test_tarball(&[
        (
            "package.json",
            br#"{
                "name": "peer-holder",
                "version": "1.0.0",
                "dependencies": { "shadowed-peer": "^1.0.0" },
                "peerDependencies": {
                    "react": "^19.0.0",
                    "react-dom": "^19.0.0",
                    "shadowed-peer": "^1.0.0"
                },
                "peerDependenciesMeta": {
                    "react-dom": { "optional": true },
                    "shadowed-peer": { "optional": true }
                }
            }"#,
        ),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (obj_dir, sri, _) = store
        .extract_object_from_bytes(&pkg_with_peers_no_bin, None)
        .unwrap();
    let record = read_object_record(&obj_dir).unwrap();
    assert!(
        record.no_in_tree_markers,
        "registry tarball without security analysis must record no_in_tree_markers"
    );
    assert_eq!(
        record.optional_peer_names.as_deref(),
        Some(&["react-dom".to_string()][..]),
        "optional_peer_names must exclude dependencies-shadowed and required peers"
    );
    assert_eq!(
        record.has_bin,
        Some(false),
        "manifest without bin or directories.bin must record has_bin = Some(false)"
    );

    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd as _;
        let meta_fd = crate::v2::object_record::open_meta_dir_fd(&obj_dir)
            .expect("meta dir fd must open for extracted object");
        let via_fd = crate::v2::object_record::read_object_record_from_meta_dir_fd(
            meta_fd.as_raw_fd(),
            &obj_dir,
        )
        .expect("single-read object record via meta_dir_fd must parse cleanly");
        assert_eq!(via_fd, record);
    }

    let batch = store.reusable_object_validation_batch();
    let (reused, _) = store
        .reusable_object_with_timings_in_batch(&sri, &batch)
        .unwrap();
    let reused = reused.expect("extracted object must validate cleanly via batch");
    assert_eq!(
        reused.object_integrity.optional_peer_names(),
        Some(&["react-dom".to_string()][..])
    );
    assert_eq!(reused.object_integrity.has_bin(), Some(false));

    let pkg_with_bin = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"cli-tool","version":"1.0.0","bin":{"cli":"./bin.js"}}"#,
        ),
        ("bin.js", b"#!/usr/bin/env node\n"),
    ]);
    let (bin_dir, bin_sri, _) = store
        .extract_object_from_bytes(&pkg_with_bin, None)
        .unwrap();
    let bin_record = read_object_record(&bin_dir).unwrap();
    assert_eq!(bin_record.has_bin, Some(true));
    assert!(bin_record.no_optional_peers);
    assert_eq!(bin_record.optional_peer_names, None);
    let bin_reused = store.reusable_object(&bin_sri).unwrap().unwrap();
    assert_eq!(bin_reused.object_integrity.has_bin(), Some(true));

    let hints = store.object_link_hints(&bin_sri);
    assert!(hints.no_lifecycle_scripts);
    assert_eq!(
        hints.expected_completeness,
        Some((2, bin_record.expected_total_bytes.unwrap()))
    );
}

#[cfg(target_os = "linux")]
#[test]
fn warm_readonly_reuse_requires_structural_walk_for_source_known_readonly_and_clears_on_writable_file()
 {
    use std::os::unix::fs::PermissionsExt as _;

    let _trust_guard = crate::v2::override_trust_restored_store_for_test(Some(false));
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    )
    .with_readonly_hardlink_objects(true);
    let tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"ro-anchor","version":"1.0.0"}"#),
        ("lib/index.js", b"module.exports = 'readonly';\n"),
    ]);
    let (obj_dir, sri, _) = store.extract_object_from_bytes(&tgz, None).unwrap();

    // Clean warm reuse without a structural walk must NOT claim source_known_readonly,
    // because a nested file could have been chmod'd without tripping root/package.json anchors.
    let reused = store
        .reusable_object(&sri)
        .unwrap()
        .expect("clean readonly object must be reusable");
    assert!(reused.readonly_files);
    assert!(
        !reused.object_integrity.source_known_readonly(),
        "anchor-only warm reuse must not skip per-file mode checks"
    );
    assert_eq!(reused.object_integrity.package_json_readonly(), Some(true));

    // Tampering package.json permissions to writable must fail closed immediately.
    let pkg_json = obj_dir.join("package.json");
    std::fs::set_permissions(&pkg_json, std::fs::Permissions::from_mode(0o644)).unwrap();
    let tampered = store
        .reusable_object(&sri)
        .unwrap()
        .expect("object with writable package.json stays readable but not trusted readonly");
    assert!(
        !tampered.object_integrity.source_known_readonly(),
        "writable package.json must clear source_known_readonly"
    );
    assert_eq!(
        tampered.object_integrity.package_json_readonly(),
        Some(false)
    );

    // Restoring package.json readonly + drifting an anchor while every file is still 0444
    // runs the full structural walk, which MAY set source_known_readonly.
    std::fs::set_permissions(&pkg_json, std::fs::Permissions::from_mode(0o444)).unwrap();
    let mut record = read_object_record(&obj_dir).unwrap();
    record.object_dir_ino = record.object_dir_ino.map(|ino| ino.wrapping_add(1));
    crate::v2::object_record::replace_object_record(&obj_dir, &record).unwrap();
    let walk_verified = store
        .reusable_object(&sri)
        .unwrap()
        .expect("drifted all-readonly object must pass full structural walk");
    assert!(
        walk_verified.object_integrity.source_known_readonly(),
        "full structural walk confirming every file is readonly may set source_known_readonly"
    );

    // Making a child file writable + drifting an anchor must trigger the structural walk
    // and clear both readonly_files and source_known_readonly (tested with lazy readonly
    // re-conversion disabled so the cleared flag is observed directly).
    std::fs::set_permissions(
        obj_dir.join("lib/index.js"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let mut record = read_object_record(&obj_dir).unwrap();
    record.object_dir_ino = record.object_dir_ino.map(|ino| ino.wrapping_add(2));
    crate::v2::object_record::replace_object_record(&obj_dir, &record).unwrap();

    let non_converting_store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    )
    .with_readonly_hardlink_objects(false);
    let drifted = non_converting_store
        .reusable_object(&sri)
        .unwrap()
        .expect("structurally complete drifted object with writable child stays reusable via copy");
    assert!(
        !drifted.object_integrity.source_known_readonly(),
        "drifted object with writable child must never propagate source_known_readonly"
    );
    assert!(
        !drifted.readonly_files,
        "drifted object with writable child must clear readonly_files"
    );
}

#[test]
fn local_source_snapshot_is_never_promoted_to_source_integrity_in_validation_batch() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );
    let source = dir.path().join("local-pkg");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join("package.json"),
        br#"{"name":"local-snap","version":"1.0.0"}"#,
    )
    .unwrap();
    std::fs::write(source.join("index.js"), b"module.exports = 'local';\n").unwrap();

    let sri = synthetic_sri(b"local_source_snapshot_never_promoted_with_hint");
    let object_dir = store
        .populate_object_from_local_source(&source, &sri)
        .unwrap();
    assert!(has_local_source_sentinel(&object_dir));
    let original_tree_integrity = read_object_integrity(&object_dir).unwrap();
    assert_ne!(original_tree_integrity, source_object_integrity(&sri));

    let batch = store.reusable_object_validation_batch();
    let (reused, _) = store
        .reusable_object_with_timings_in_batch(&sri, &batch)
        .unwrap();
    let reused = reused.expect("local-source snapshot must remain reusable under tree integrity");
    assert_eq!(
        reused.object_integrity.as_str(),
        original_tree_integrity,
        "local-source snapshot must keep its tree integrity digest"
    );
    assert_ne!(
        reused.object_integrity.as_str(),
        source_object_integrity(&sri),
        "local-source snapshot must never be promoted to source integrity"
    );
    assert_eq!(
        read_object_integrity(&object_dir).unwrap(),
        original_tree_integrity,
        "on-disk object integrity sidecar must remain tree integrity"
    );
    assert!(
        read_object_record(&object_dir).is_none(),
        "local-source snapshot must not gain a promoted ObjectRecord"
    );
}

#[test]
fn object_record_with_many_long_optional_peer_names_stays_under_size_cap_and_reuses_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at_with_policies(
        dir.path(),
        ObjectIntegrityPolicy::Source,
        SecurityAnalysisPolicy::Disabled,
    );

    let mut peers = serde_json::Map::new();
    let mut peer_meta = serde_json::Map::new();
    for idx in 0..64 {
        let name = format!("@long-scope-{idx:02}/{}", "p".repeat(115));
        assert_eq!(name.len(), 130);
        peers.insert(name.clone(), serde_json::Value::String("^1.0.0".into()));
        peer_meta.insert(name, serde_json::json!({ "optional": true }));
    }
    let pkg_json = serde_json::json!({
        "name": "huge-opt-peers",
        "version": "1.0.0",
        "peerDependencies": peers,
        "peerDependenciesMeta": peer_meta,
    });
    let pkg_bytes = serde_json::to_vec(&pkg_json).unwrap();
    let tgz = build_test_tarball(&[("package.json", &pkg_bytes), ("index.js", b"export {};\n")]);

    let (obj_dir, sri, _) = store.extract_object_from_bytes(&tgz, None).unwrap();
    let record = read_object_record(&obj_dir)
        .expect("object with 64 x 130-byte optional peers must produce a readable ObjectRecord");
    assert!(
        record.optional_peer_names.is_none(),
        "optional_peer_names exceeding the byte budget must be omitted rather than overflowing the 8 KiB record cap"
    );
    let record_path = crate::v2::object_record::object_record_path(&obj_dir).unwrap();
    let on_disk_len = std::fs::metadata(&record_path).unwrap().len();
    assert!(
        on_disk_len <= 8 * 1024,
        "serialized ObjectRecord must stay within the 8 KiB cap (got {on_disk_len} bytes)"
    );

    let reused = store
        .reusable_object(&sri)
        .unwrap()
        .expect("extracted object with oversized optional_peer_names must reuse cleanly");
    assert_eq!(reused.object_integrity.optional_peer_names(), None);
}

#[cfg(target_os = "linux")]
#[test]
fn btrfs_hardlink_populate_permit_bypasses_writer_cap_while_copy_keeps_cap() {
    assert!(
        Store::acquire_project_populate_permit_for(true, true).is_none(),
        "hardlink materialization on Linux btrfs must bypass the 2-writer copy/reflink cap"
    );
    assert!(
        Store::acquire_project_populate_permit_for(true, false).is_some(),
        "copy/reflink materialization on Linux btrfs must retain the bounded writer permit"
    );
    assert!(
        Store::acquire_project_populate_permit_for(false, false).is_none(),
        "volumes without a populate cap must not acquire a permit"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn lazy_readonly_conversion_strips_only_unshipped_root_junk_and_evicts_tampered_mixed_junk() {
    use std::os::unix::fs::PermissionsExt as _;

    let ds_tarball = build_test_tarball(&[
        ("package.json", br#"{"name":"ships-ds","version":"1.0.0"}"#),
        (".DS_Store", b"shipped-finder-metadata"),
        ("index.js", b"module.exports = 1;\n"),
    ]);

    // Case A: shipped `.DS_Store` in a writable store plus post-extract OS-added `Thumbs.db`.
    // Lazy readonly conversion must strip only `Thumbs.db`, preserve `.DS_Store` read-only,
    // and succeed without evicting the valid object.
    let dir_valid = tempfile::tempdir().unwrap();
    let writable_store = Store::at(dir_valid.path()).with_readonly_hardlink_objects(false);
    let (extracted_valid, sri_valid, _) = writable_store
        .extract_object_from_bytes_with_policy(&ds_tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    std::fs::write(extracted_valid.path.join("Thumbs.db"), b"os-added-junk").unwrap();

    let ro_store = Store::at(dir_valid.path()).with_readonly_hardlink_objects(true);
    let reused = ro_store
        .reusable_object_with_policy(&sri_valid, ObjectIntegrityPolicy::Source)
        .unwrap()
        .expect("mixed shipped .DS_Store and OS-added Thumbs.db must convert cleanly");
    assert!(
        reused.readonly_files,
        "mixed root junk object must complete lazy readonly conversion"
    );
    assert!(
        extracted_valid.path.join(".DS_Store").is_file(),
        "shipped .DS_Store must be preserved"
    );
    assert_eq!(
        std::fs::symlink_metadata(extracted_valid.path.join(".DS_Store"))
            .unwrap()
            .permissions()
            .mode()
            & 0o222,
        0,
        "preserved shipped .DS_Store must be read-only after conversion"
    );
    assert!(
        !extracted_valid.path.join("Thumbs.db").exists(),
        "unshipped OS-added Thumbs.db must be stripped during conversion"
    );

    // Case B: tampered package file with both `.DS_Store` and `Thumbs.db` present must still
    // be detected and evicted as corrupt.
    let dir_tampered = tempfile::tempdir().unwrap();
    let writable_tampered = Store::at(dir_tampered.path()).with_readonly_hardlink_objects(false);
    let (extracted_tampered, sri_tampered, _) = writable_tampered
        .extract_object_from_bytes_with_policy(&ds_tarball, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    std::fs::write(extracted_tampered.path.join("Thumbs.db"), b"os-added-junk").unwrap();
    std::fs::write(
        extracted_tampered.path.join("index.js"),
        b"module.exports = 9;\n",
    )
    .unwrap();

    let ro_tampered = Store::at(dir_tampered.path()).with_readonly_hardlink_objects(true);
    let reused_tampered = ro_tampered
        .reusable_object_with_policy(&sri_tampered, ObjectIntegrityPolicy::Source)
        .unwrap();
    assert!(
        reused_tampered.is_none(),
        "tampered object with mixed root junk files must still be evicted"
    );
    assert!(
        !extracted_tampered.path.exists(),
        "evicted tampered object directory must be removed"
    );
}

#[test]
fn object_meta_index_serves_warm_reuse_and_detects_sidecar_updates_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"indexed-pkg","version":"1.2.3"}"#,
        ),
        ("index.js", b"module.exports = 42;\n"),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    store.flush_object_meta_index();

    let meta_dir = store.paths().objects_root().join(".lpm-object-meta");
    assert!(
        meta_dir.join(".index").is_file(),
        "flush_object_meta_index must write objects/.lpm-object-meta/.index"
    );

    // Fresh store instance with a new batch validates through `.index`.
    let reopened = Store::at(dir.path());
    let batch = reopened.reusable_object_validation_batch();
    let (reused, _) = reopened
        .reusable_object_with_timings_in_batch(&sri, &batch)
        .unwrap();
    let reused = reused.expect("object must be reusable via .index");
    assert_eq!(reused.path, extracted.path);
    assert_eq!(reused.manifest_name.as_deref(), Some("indexed-pkg"));
    assert_eq!(reused.manifest_version.as_deref(), Some("1.2.3"));
    assert!(reused.no_optional_peers);
    assert!(reused.no_lifecycle_scripts);

    // Appending `verified_for` to `<sri>.json` WITHOUT flushing `.index` must
    // still be visible immediately to batched validation (via live sidecar stamp check).
    assert!(store.record_verified_for(&sri, "alias-pkg", "1.2.3"));
    let batch_after_alias = reopened.reusable_object_validation_batch();
    let (reused_alias, _) = reopened
        .reusable_object_with_timings_in_batch(&sri, &batch_after_alias)
        .unwrap();
    let reused_alias = reused_alias.expect("object must remain reusable after verified_for update");
    assert!(
        reused_alias
            .warm_manifest_identity()
            .matches_requested_identity("alias-pkg", "1.2.3"),
        "batched validation must observe newly appended verified_for even when .index is unflushed"
    );

    // Removing the authoritative `<sri>.json` sidecar while `.index` still holds
    // the entry must fail closed and reject the object rather than vouching for it.
    let seg = sri_to_segment(&sri).unwrap();
    std::fs::remove_file(meta_dir.join(format!("{seg}.json"))).unwrap();
    let batch_after_revoke = reopened.reusable_object_validation_batch();
    let (reused_revoked, _) = reopened
        .reusable_object_with_timings_in_batch(&sri, &batch_after_revoke)
        .unwrap();
    assert!(
        reused_revoked.is_none(),
        "deleting authoritative <sri>.json must prevent reuse even while .index exists"
    );

    // Invalidate removes `.index` cleanly.
    reopened.invalidate_object_meta_index();
    assert!(!meta_dir.join(".index").exists());
}

#[test]
fn stale_indexed_anchor_retries_disk_sidecar_instead_of_evicting_valid_object() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tgz = build_test_tarball(&[
        (
            "package.json",
            br#"{"name":"restored-pkg","version":"1.0.0"}"#,
        ),
        ("index.js", b"module.exports = 7;\n"),
    ]);
    let (extracted, sri, _) = store
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();

    // Synthesize a stale indexed ObjectRecord whose mtime anchor drifted and
    // whose expected_file_count is stale (999 instead of 2): validation must
    // retry the authoritative disk sidecar instead of evicting the valid object.
    let mut stale_rec = super::super::object_record::read_object_record(&extracted.path).unwrap();
    stale_rec.expected_file_count = Some(999);
    stale_rec.object_dir_mtime_nanos = Some(1);

    let mut timings = ReusableObjectCheckTimings::default();
    let hints = super::super::integrity::ObjectValidationHints {
        indexed_record: Some(stale_rec),
        ..Default::default()
    };
    let details = super::super::integrity::object_integrity_with_flags_or_remove_with_timings(
        &extracted.path,
        "stale indexed anchor test",
        &sri,
        &mut timings,
        ObjectIntegrityPolicy::Source,
        hints,
    )
    .unwrap()
    .expect("stale indexed anchor must retry authoritative disk sidecar instead of evicting");
    assert_eq!(
        details.expected_file_count,
        Some(2),
        "retry must return the authoritative disk sidecar file count"
    );
    assert!(
        details.loaded_from_disk_sidecar,
        "retry must have loaded the authoritative disk sidecar"
    );
    assert_eq!(
        timings.object_sidecar_read_count, 1,
        "retry must not double-count object_sidecar_read_count"
    );
    assert!(
        extracted.path.is_dir(),
        "valid object directory must remain intact"
    );
}

#[test]
fn gated_object_meta_index_lookups_do_not_mark_pending_index_updates() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::at(dir.path());
    let tgz = build_test_tarball(&[
        ("package.json", br#"{"name":"gated-pkg","version":"1.0.0"}"#),
        ("index.js", b"module.exports = 1;\n"),
    ]);
    let (_, sri, _) = store
        .extract_object_from_bytes_with_policy(&tgz, None, ObjectIntegrityPolicy::Source)
        .unwrap();
    store.flush_object_meta_index();

    // A fresh store using a small batch (`expected_lookups = 4 < 32`) intentionally
    // bypasses `.index`, reads the disk sidecar directly, and must NOT enqueue
    // dirty index updates that would force a full-index flush later.
    let reopened = Store::at(dir.path());
    let small_batch = reopened.reusable_object_validation_batch_with_expected_lookups(4);
    let (reused, _) = reopened
        .reusable_object_with_timings_in_batch(&sri, &small_batch)
        .unwrap();
    assert!(reused.is_some());
    assert!(
        !reopened.has_pending_object_meta_index_updates(),
        "bypassed lookup batch must not enqueue no-op .index dirty updates"
    );

    // Unbatched `reusable_object` read (e.g. cached `lpm fetch`) also leaves
    // pending updates empty when no sidecar mutation occurred.
    let unbatched = Store::at(dir.path());
    assert!(unbatched.reusable_object(&sri).unwrap().is_some());
    assert!(
        !unbatched.has_pending_object_meta_index_updates(),
        "unbatched warm read must not enqueue no-op .index dirty updates"
    );
}
