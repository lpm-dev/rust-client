use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::model::{
    CatalogSnapshotEntry, CatalogSnapshots, ImporterSnapshot, LockedPackage, LockedProvenance,
    LockedRegistrySignature, LockedRootResolution, Lockfile, LockfileMetadata, LockfilePatch,
    LockfilePatches, LockfileRuntimes, RootResolutions,
};

#[inline]
fn is_bare_key(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[inline]
fn is_simple_basic_string(s: &str) -> bool {
    !s.bytes()
        .any(|b| b < 0x20 || b == b'"' || b == b'\\' || b == 0x7f)
}

#[inline]
fn write_key(out: &mut String, key: &str) {
    if is_bare_key(key) {
        out.push_str(key);
    } else if is_simple_basic_string(key) {
        out.push('"');
        out.push_str(key);
        out.push('"');
    } else {
        write_escaped_key_slow(out, key);
    }
}

#[cold]
fn write_escaped_key_slow(out: &mut String, key: &str) {
    let has_control = key.bytes().any(|b| b < 0x20 || b == 0x7f);
    let has_single_quote = key.bytes().any(|b| b == b'\'');
    if !has_control && !has_single_quote {
        out.push('\'');
        out.push_str(key);
        out.push('\'');
        return;
    }
    write_basic_escaped_utf8(out, key);
}

#[inline]
fn write_str_value(out: &mut String, value: &str) {
    if is_simple_basic_string(value) {
        out.push('"');
        out.push_str(value);
        out.push('"');
    } else {
        write_str_value_slow(out, value);
    }
}

#[cold]
fn write_str_value_slow(out: &mut String, value: &str) {
    let encoded = toml::Value::String(value.to_owned()).to_string();
    out.push_str(&encoded);
}

#[cold]
fn write_basic_escaped_utf8(out: &mut String, s: &str) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            0x08 => Some(r"\b"),
            0x09 => Some(r"\t"),
            0x0a => Some(r"\n"),
            0x0c => Some(r"\f"),
            0x0d => Some(r"\r"),
            b'"' => Some(r#"\""#),
            b'\\' => Some(r"\\"),
            c if c < 0x20 || c == 0x7f => {
                out.push_str(&s[start..i]);
                let _ = write!(out, "\\u{:04X}", c as u32);
                start = i + 1;
                continue;
            }
            _ => None,
        };
        if let Some(esc) = esc {
            out.push_str(&s[start..i]);
            out.push_str(esc);
            start = i + 1;
        }
    }
    out.push_str(&s[start..]);
    out.push('"');
}

#[inline]
fn write_table_header(out: &mut String, path: &str) {
    if !out.is_empty() {
        out.push('\n');
    }
    out.push('[');
    out.push_str(path);
    out.push_str("]\n");
}

#[inline]
fn write_array_table_header(out: &mut String, path: &str) {
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str("[[");
    out.push_str(path);
    out.push_str("]]\n");
}

#[inline]
fn write_kv_str(out: &mut String, key: &str, value: &str) {
    write_key(out, key);
    out.push_str(" = ");
    write_str_value(out, value);
    out.push('\n');
}

#[inline]
fn write_kv_bare_str(out: &mut String, bare_key: &str, value: &str) {
    out.push_str(bare_key);
    out.push_str(" = ");
    write_str_value(out, value);
    out.push('\n');
}

#[inline]
fn write_kv_bare_u64(out: &mut String, bare_key: &str, value: u64) {
    out.push_str(bare_key);
    out.push_str(" = ");
    let _ = write!(out, "{value}");
    out.push('\n');
}

#[inline]
fn write_kv_bare_i64(out: &mut String, bare_key: &str, value: i64) {
    out.push_str(bare_key);
    out.push_str(" = ");
    let _ = write!(out, "{value}");
    out.push('\n');
}

#[inline]
fn write_kv_bare_bool(out: &mut String, bare_key: &str, value: bool) {
    out.push_str(bare_key);
    out.push_str(if value { " = true\n" } else { " = false\n" });
}

fn write_kv_bare_str_array(out: &mut String, bare_key: &str, values: &[String]) {
    out.push_str(bare_key);
    out.push_str(" = [");
    if values.len() == 1 {
        write_str_value(out, &values[0]);
    } else if values.len() >= 2 {
        for value in values {
            out.push_str("\n    ");
            write_str_value(out, value);
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("]\n");
}

fn write_kv_bare_str_array_multiline(out: &mut String, bare_key: &str, values: &[String]) {
    out.push_str(bare_key);
    out.push_str(" = [");
    if !values.is_empty() {
        for value in values {
            out.push_str("\n    ");
            write_str_value(out, value);
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("]\n");
}

fn write_kv_bare_alias_dependencies(out: &mut String, pairs: &[[String; 2]]) {
    out.push_str("alias-dependencies = [");
    if pairs.len() == 1 {
        write_pair_array(out, &pairs[0]);
    } else if pairs.len() >= 2 {
        for pair in pairs {
            out.push_str("\n    ");
            write_pair_array(out, pair);
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("]\n");
}

fn write_pair_array(out: &mut String, pair: &[String; 2]) {
    out.push_str("[\n    ");
    write_str_value(out, &pair[0]);
    out.push_str(",\n    ");
    write_str_value(out, &pair[1]);
    out.push_str(",\n]");
}

fn write_string_map_table(out: &mut String, path: &str, map: &BTreeMap<String, String>) {
    write_table_header(out, path);
    for (k, v) in map {
        write_kv_str(out, k, v);
    }
}

fn write_instance_map_table(
    out: &mut String,
    path: &str,
    map: &BTreeMap<String, lpm_common::PackageInstanceId>,
) {
    write_table_header(out, path);
    let mut hex_buf = [0u8; 64];
    for (k, v) in map {
        write_key(out, k);
        out.push_str(" = \"");
        let hex_str = encode_instance_id_hex(v, &mut hex_buf);
        out.push_str(hex_str);
        out.push_str("\"\n");
    }
}

fn write_removed_peers_table(
    out: &mut String,
    path: &str,
    map: &BTreeMap<lpm_common::PackageInstanceId, Vec<String>>,
) {
    write_table_header(out, path);
    let mut hex_buf = [0u8; 64];
    for (id, peers) in map {
        let hex_str = encode_instance_id_hex(id, &mut hex_buf);
        write_kv_bare_str_array(out, hex_str, peers);
    }
}

#[inline]
fn encode_instance_id_hex<'a>(
    id: &lpm_common::PackageInstanceId,
    buf: &'a mut [u8; 64],
) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &byte) in id.as_bytes().iter().enumerate() {
        buf[i * 2] = HEX[(byte >> 4) as usize];
        buf[i * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    // SAFETY: HEX only contains ASCII bytes.
    unsafe { std::str::from_utf8_unchecked(buf) }
}

fn push_child_path(path: &mut String, segment: &str) -> usize {
    let saved = path.len();
    if !path.is_empty() {
        path.push('.');
    }
    write_key(path, segment);
    saved
}

fn write_metadata(out: &mut String, metadata: &LockfileMetadata) {
    write_table_header(out, "metadata");
    write_kv_bare_u64(
        out,
        "lockfile-version",
        u64::from(metadata.lockfile_version),
    );
    if let Some(resolved_with) = &metadata.resolved_with {
        write_kv_bare_str(out, "resolved-with", resolved_with);
    }
    if metadata.auto_isolated_peer_conflicts {
        write_kv_bare_bool(out, "auto-isolated-peer-conflicts", true);
    }
    if metadata.scoped_peers {
        write_kv_bare_bool(out, "scoped-peers", true);
    }
}

fn write_root_resolution(out: &mut String, path: &str, resolution: &LockedRootResolution) {
    write_table_header(out, path);
    if let Some(instance_id) = &resolution.instance_id {
        let mut hex_buf = [0u8; 64];
        out.push_str("instance-id = \"");
        out.push_str(encode_instance_id_hex(instance_id, &mut hex_buf));
        out.push_str("\"\n");
    }
    write_kv_bare_str(out, "package", &resolution.package);
    write_kv_bare_str(out, "version", &resolution.version);
    if let Some(source) = &resolution.source {
        write_kv_bare_str(out, "source", source);
    }
}

fn write_root_resolutions(out: &mut String, path: &mut String, resolutions: &RootResolutions) {
    for (key, resolution) in resolutions {
        let saved = push_child_path(path, key);
        write_root_resolution(out, path, resolution);
        path.truncate(saved);
    }
}

fn write_runtimes(out: &mut String, path: &mut String, runtimes: &LockfileRuntimes) {
    for (name, runtime) in runtimes {
        let saved = push_child_path(path, name);
        write_table_header(out, path);
        write_kv_bare_str(out, "version", &runtime.version);
        if !runtime.checksums.is_empty() {
            let saved_checksums = push_child_path(path, "checksums");
            write_string_map_table(out, path, &runtime.checksums);
            path.truncate(saved_checksums);
        }
        path.truncate(saved);
    }
}

fn write_patch(out: &mut String, path: &mut String, patch: &LockfilePatch) {
    write_table_header(out, path);
    write_kv_bare_str(out, "path", &patch.path);
    write_kv_bare_str(out, "sha256", &patch.sha256);
    if let Some(original_integrity) = &patch.original_integrity {
        write_kv_bare_str(out, "original-integrity", original_integrity);
    }
    if !patch.applied.is_empty() {
        let saved_applied = push_child_path(path, "applied");
        for (version, entry) in &patch.applied {
            let saved_ver = push_child_path(path, version);
            write_table_header(out, path);
            write_kv_bare_str(out, "original-integrity", &entry.original_integrity);
            path.truncate(saved_ver);
        }
        path.truncate(saved_applied);
    }
}

fn write_patches(out: &mut String, path: &mut String, patches: &LockfilePatches) {
    for (key, patch) in patches {
        let saved = push_child_path(path, key);
        write_patch(out, path, patch);
        path.truncate(saved);
    }
}

fn write_catalog_entry(out: &mut String, path: &str, entry: &CatalogSnapshotEntry) {
    write_table_header(out, path);
    write_kv_bare_str(out, "specifier", &entry.specifier);
    write_kv_bare_str(out, "version", &entry.version);
    write_kv_bare_str(out, "reference", &entry.reference);
}

fn write_catalogs(out: &mut String, path: &mut String, catalogs: &CatalogSnapshots) {
    for (catalog_name, entries) in catalogs {
        let saved_cat = push_child_path(path, catalog_name);
        if entries.is_empty() {
            write_table_header(out, path);
        } else {
            for (pkg_name, entry) in entries {
                let saved_pkg = push_child_path(path, pkg_name);
                write_catalog_entry(out, path, entry);
                path.truncate(saved_pkg);
            }
        }
        path.truncate(saved_cat);
    }
}

fn write_provenance_entry(out: &mut String, path: &mut String, entry: &LockedProvenance) {
    write_table_header(out, path);
    write_kv_bare_str(out, "subject-name", &entry.subject_name);
    write_kv_bare_str(out, "subject-sha512", &entry.subject_sha512);
    write_kv_bare_u64(out, "integrated-time-secs", entry.integrated_time_secs);
    write_kv_bare_str(out, "log-id", &entry.log_id);
    write_kv_bare_i64(out, "log-index", entry.log_index);
    write_kv_bare_str(out, "bundle-sha256", &entry.bundle_sha256);

    let saved = push_child_path(path, "snapshot");
    write_table_header(out, path);
    write_kv_bare_bool(out, "present", entry.snapshot.present);
    if let Some(publisher) = &entry.snapshot.publisher {
        write_kv_bare_str(out, "publisher", publisher);
    }
    if let Some(workflow_path) = &entry.snapshot.workflow_path {
        write_kv_bare_str(out, "workflowPath", workflow_path);
    }
    if let Some(workflow_ref) = &entry.snapshot.workflow_ref {
        write_kv_bare_str(out, "workflowRef", workflow_ref);
    }
    if let Some(cert_sha256) = &entry.snapshot.attestation_cert_sha256 {
        write_kv_bare_str(out, "attestation_cert_sha256", cert_sha256);
    }
    path.truncate(saved);
}

fn write_provenance_map(
    out: &mut String,
    path: &mut String,
    provenance: &BTreeMap<String, LockedProvenance>,
) {
    for (key, entry) in provenance {
        let saved = push_child_path(path, key);
        write_provenance_entry(out, path, entry);
        path.truncate(saved);
    }
}

fn write_importer_snapshot(
    out: &mut String,
    path: &mut String,
    snapshot: &ImporterSnapshot,
    include_projection: bool,
    lockfile_version: u32,
) {
    let has_scalars = snapshot.patches_fingerprint.is_some()
        || snapshot.allow_unused_patches.is_some()
        || snapshot.peer_dependency_rules_fingerprint.is_some()
        || snapshot.package_extensions_fingerprint.is_some()
        || snapshot.resolution_mode.is_some()
        || snapshot.auto_install_peers.is_some()
        || !snapshot.optional_peer_dependencies.is_empty()
        || snapshot.dedupe_peer_dependents.is_some()
        || snapshot.workspace_root_peer_providers_fingerprint.is_some()
        || (include_projection
            && (!snapshot.locked_packages.is_empty()
                || !snapshot.ambient_peer_installs.is_empty()
                || snapshot.auto_isolated_peer_conflicts
                || snapshot.scoped_peers));

    let has_children = !snapshot.dependencies.is_empty()
        || !snapshot.dev_dependencies.is_empty()
        || !snapshot.optional_dependencies.is_empty()
        || !snapshot.peer_dependencies.is_empty()
        || !snapshot.lpm_overrides.is_empty()
        || !snapshot.overrides.is_empty()
        || !snapshot.resolutions.is_empty()
        || !snapshot.pnpm_overrides.is_empty()
        || !snapshot.catalogs.is_empty()
        || (include_projection
            && (!snapshot.root_aliases.is_empty()
                || !snapshot.root_resolutions.is_empty()
                || !snapshot.patches.is_empty()
                || !snapshot.catalog_resolutions.is_empty()
                || !snapshot.provenance.is_empty()
                || !snapshot.removed_peers.is_empty()));

    if has_scalars || !has_children {
        write_table_header(out, path);
    }
    if let Some(fp) = &snapshot.patches_fingerprint {
        write_kv_bare_str(out, "patches-fingerprint", fp);
    }
    if let Some(allow_unused) = snapshot.allow_unused_patches {
        write_kv_bare_bool(out, "allow-unused-patches", allow_unused);
    }
    if let Some(fp) = &snapshot.peer_dependency_rules_fingerprint {
        write_kv_bare_str(out, "peer-dependency-rules-fingerprint", fp);
    }
    if let Some(fp) = &snapshot.package_extensions_fingerprint {
        write_kv_bare_str(out, "package-extensions-fingerprint", fp);
    }
    if let Some(mode) = &snapshot.resolution_mode {
        write_kv_bare_str(out, "resolution-mode", mode);
    }
    if let Some(auto_install) = snapshot.auto_install_peers {
        write_kv_bare_bool(out, "auto-install-peers", auto_install);
    }
    if !snapshot.optional_peer_dependencies.is_empty() {
        write_kv_bare_str_array(
            out,
            "optional-peer-dependencies",
            &snapshot.optional_peer_dependencies,
        );
    }
    if let Some(dedupe_peers) = snapshot.dedupe_peer_dependents {
        write_kv_bare_bool(out, "dedupe-peer-dependents", dedupe_peers);
    }
    if let Some(fp) = &snapshot.workspace_root_peer_providers_fingerprint {
        write_kv_bare_str(out, "workspace-root-peer-providers-fingerprint", fp);
    }
    if include_projection {
        if !snapshot.locked_packages.is_empty() {
            if lockfile_version >= crate::model::LOCKFILE_VERSION_WITH_READABLE_WORKSPACE_IDS {
                write_kv_bare_str_array_multiline(
                    out,
                    "locked-packages",
                    &snapshot.locked_packages,
                );
            } else {
                write_kv_bare_str_array(out, "locked-packages", &snapshot.locked_packages);
            }
        }
        if !snapshot.ambient_peer_installs.is_empty() {
            write_kv_bare_str_array(
                out,
                "ambient-peer-installs",
                &snapshot.ambient_peer_installs,
            );
        }
        if snapshot.auto_isolated_peer_conflicts {
            write_kv_bare_bool(out, "auto-isolated-peer-conflicts", true);
        }
        if snapshot.scoped_peers {
            write_kv_bare_bool(out, "scoped-peers", true);
        }
    }

    if !snapshot.dependencies.is_empty() {
        let saved = push_child_path(path, "dependencies");
        write_string_map_table(out, path, &snapshot.dependencies);
        path.truncate(saved);
    }
    if !snapshot.dev_dependencies.is_empty() {
        let saved = push_child_path(path, "dev-dependencies");
        write_string_map_table(out, path, &snapshot.dev_dependencies);
        path.truncate(saved);
    }
    if !snapshot.optional_dependencies.is_empty() {
        let saved = push_child_path(path, "optional-dependencies");
        write_string_map_table(out, path, &snapshot.optional_dependencies);
        path.truncate(saved);
    }
    if !snapshot.peer_dependencies.is_empty() {
        let saved = push_child_path(path, "peer-dependencies");
        write_string_map_table(out, path, &snapshot.peer_dependencies);
        path.truncate(saved);
    }
    if !snapshot.lpm_overrides.is_empty() {
        let saved = push_child_path(path, "lpm-overrides");
        write_string_map_table(out, path, &snapshot.lpm_overrides);
        path.truncate(saved);
    }
    if !snapshot.overrides.is_empty() {
        let saved = push_child_path(path, "overrides");
        write_string_map_table(out, path, &snapshot.overrides);
        path.truncate(saved);
    }
    if !snapshot.resolutions.is_empty() {
        let saved = push_child_path(path, "resolutions");
        write_string_map_table(out, path, &snapshot.resolutions);
        path.truncate(saved);
    }
    if !snapshot.pnpm_overrides.is_empty() {
        let saved = push_child_path(path, "pnpm-overrides");
        write_string_map_table(out, path, &snapshot.pnpm_overrides);
        path.truncate(saved);
    }
    if !snapshot.catalogs.is_empty() {
        let saved_catalogs = push_child_path(path, "catalogs");
        for (cat_name, entries) in &snapshot.catalogs {
            let saved_cat = push_child_path(path, cat_name);
            write_string_map_table(out, path, entries);
            path.truncate(saved_cat);
        }
        path.truncate(saved_catalogs);
    }
    if include_projection {
        if !snapshot.root_aliases.is_empty() {
            let saved = push_child_path(path, "root-aliases");
            write_string_map_table(out, path, &snapshot.root_aliases);
            path.truncate(saved);
        }
        if !snapshot.root_resolutions.is_empty() {
            let saved = push_child_path(path, "root-resolutions");
            write_root_resolutions(out, path, &snapshot.root_resolutions);
            path.truncate(saved);
        }
        if !snapshot.patches.is_empty() {
            let saved = push_child_path(path, "patches");
            write_patches(out, path, &snapshot.patches);
            path.truncate(saved);
        }
        if !snapshot.catalog_resolutions.is_empty() {
            let saved = push_child_path(path, "catalog_resolutions");
            write_catalogs(out, path, &snapshot.catalog_resolutions);
            path.truncate(saved);
        }
        if !snapshot.provenance.is_empty() {
            let saved = push_child_path(path, "provenance");
            write_provenance_map(out, path, &snapshot.provenance);
            path.truncate(saved);
        }
        if !snapshot.removed_peers.is_empty() {
            let saved = push_child_path(path, "removed-peers");
            write_removed_peers_table(out, path, &snapshot.removed_peers);
            path.truncate(saved);
        }
    }
}

fn write_registry_signature(out: &mut String, path: &str, sig: &LockedRegistrySignature) {
    write_array_table_header(out, path);
    if let Some(keyid) = &sig.keyid {
        write_kv_bare_str(out, "keyid", keyid);
    }
    if let Some(sig_val) = &sig.sig {
        write_kv_bare_str(out, "sig", sig_val);
    }
}

fn write_peer_edge(out: &mut String, path: &str, edge: &lpm_common::PeerEdge) {
    write_array_table_header(out, path);
    write_kv_bare_str(out, "local-name", &edge.local_name);
    write_kv_bare_str(out, "target-name", &edge.target_name);
    write_kv_bare_str(out, "target-version", &edge.target_version);
    if let Some(wrapper_id) = &edge.target_wrapper_id {
        write_kv_bare_str(out, "target-wrapper-id", wrapper_id);
    }
    if edge.optional {
        write_kv_bare_bool(out, "optional", true);
    }
}

fn write_locked_package(
    out: &mut String,
    path: &mut String,
    pkg: &LockedPackage,
    is_array_element: bool,
) {
    if is_array_element {
        write_array_table_header(out, path);
    } else {
        write_table_header(out, path);
    }

    if let Some(instance_id) = &pkg.instance_id {
        let mut hex_buf = [0u8; 64];
        out.push_str("instance-id = \"");
        out.push_str(encode_instance_id_hex(instance_id, &mut hex_buf));
        out.push_str("\"\n");
    }
    write_kv_bare_str(out, "name", &pkg.name);
    write_kv_bare_str(out, "version", &pkg.version);
    if let Some(source) = &pkg.source {
        write_kv_bare_str(out, "source", source);
    }
    if let Some(integrity) = &pkg.integrity {
        write_kv_bare_str(out, "integrity", integrity);
    }
    if let Some(unpacked_size) = pkg.unpacked_size {
        write_kv_bare_u64(out, "unpacked-size", unpacked_size.get());
    }
    if let Some(manifest_fingerprint) = &pkg.manifest_fingerprint {
        write_kv_bare_str(out, "manifest-fingerprint", manifest_fingerprint);
    }
    if let Some(published_at) = &pkg.registry_published_at {
        write_kv_bare_str(out, "registry-published-at", published_at);
    }
    if !pkg.os.is_empty() {
        write_kv_bare_str_array(out, "os", &pkg.os);
    }
    if !pkg.cpu.is_empty() {
        write_kv_bare_str_array(out, "cpu", &pkg.cpu);
    }
    if !pkg.libc.is_empty() {
        write_kv_bare_str_array(out, "libc", &pkg.libc);
    }
    if let Some(node_engine) = &pkg.node_engine {
        write_kv_bare_str(out, "node-engine", node_engine);
    }
    if pkg.optional {
        write_kv_bare_bool(out, "optional", true);
    }
    if !pkg.dependencies.is_empty() {
        write_kv_bare_str_array(out, "dependencies", &pkg.dependencies);
    }
    if !pkg.alias_dependencies.is_empty() {
        write_kv_bare_alias_dependencies(out, &pkg.alias_dependencies);
    }
    if !pkg.optional_dependencies.is_empty() {
        write_kv_bare_str_array(out, "optional-dependencies", &pkg.optional_dependencies);
    }
    if !pkg.peers.is_empty() {
        write_kv_bare_str_array(out, "peers", &pkg.peers);
    }
    if let Some(tarball) = &pkg.tarball {
        write_kv_bare_str(out, "tarball", tarball);
    }

    if !pkg.registry_signatures.is_empty() {
        let saved = push_child_path(path, "registry-signatures");
        for sig in &pkg.registry_signatures {
            write_registry_signature(out, path, sig);
        }
        path.truncate(saved);
    }
    if !pkg.dependency_targets.is_empty() {
        let saved = push_child_path(path, "dependency-targets");
        write_instance_map_table(out, path, &pkg.dependency_targets);
        path.truncate(saved);
    }
    if !pkg.peer_edges.is_empty() {
        let saved = push_child_path(path, "peer-edges");
        for edge in &pkg.peer_edges {
            write_peer_edge(out, path, edge);
        }
        path.truncate(saved);
    }
    if !pkg.peer_targets.is_empty() {
        let saved = push_child_path(path, "peer-targets");
        write_instance_map_table(out, path, &pkg.peer_targets);
        path.truncate(saved);
    }
}

fn estimate_importer_snapshot_capacity(
    snapshot: &ImporterSnapshot,
    include_projection: bool,
) -> usize {
    let dep_entries = snapshot
        .dependencies
        .len()
        .saturating_add(snapshot.dev_dependencies.len())
        .saturating_add(snapshot.optional_dependencies.len())
        .saturating_add(snapshot.peer_dependencies.len());
    let mut cap = 512usize.saturating_add(dep_entries.saturating_mul(32));
    if include_projection {
        cap = cap
            .saturating_add(snapshot.locked_packages.len().saturating_mul(80))
            .saturating_add(snapshot.root_resolutions.len().saturating_mul(224));
    }
    cap
}

fn estimate_runtimes_capacity(runtimes: &LockfileRuntimes) -> usize {
    runtimes
        .values()
        .map(|rt| 64 + rt.checksums.len().saturating_mul(128))
        .sum()
}

fn estimate_lockfile_capacity(lockfile: &Lockfile) -> usize {
    let package_count = lockfile.packages.len() + lockfile.workspace_packages.len();
    let mut cap = 512usize
        .saturating_add(package_count.saturating_mul(1152))
        .saturating_add(lockfile.root_resolutions.len().saturating_mul(160))
        .saturating_add(estimate_runtimes_capacity(&lockfile.runtimes));
    for snapshot in lockfile.importers.values() {
        cap = cap.saturating_add(estimate_importer_snapshot_capacity(snapshot, true));
    }
    cap
}

pub(crate) fn serialize_lockfile_to_toml(lockfile: &Lockfile) -> String {
    let cap = estimate_lockfile_capacity(lockfile);
    let mut out = String::with_capacity(cap);
    let mut path = String::with_capacity(128);

    // Root-level scalar/array fields always precede top-level tables.
    if lockfile.packages.is_empty() {
        out.push_str("packages = []\n");
    }
    if !lockfile.ambient_peer_installs.is_empty() {
        write_kv_bare_str_array(
            &mut out,
            "ambient-peer-installs",
            &lockfile.ambient_peer_installs,
        );
    }

    write_metadata(&mut out, &lockfile.metadata);

    if !lockfile.importers.is_empty() {
        path.push_str("importers");
        for (importer_key, snapshot) in &lockfile.importers {
            let saved = push_child_path(&mut path, importer_key);
            write_importer_snapshot(
                &mut out,
                &mut path,
                snapshot,
                true,
                lockfile.metadata.lockfile_version,
            );
            path.truncate(saved);
        }
        path.clear();
    }

    if !lockfile.patches.is_empty() {
        path.push_str("patches");
        write_patches(&mut out, &mut path, &lockfile.patches);
        path.clear();
    }

    if !lockfile.catalogs.is_empty() {
        path.push_str("catalogs");
        write_catalogs(&mut out, &mut path, &lockfile.catalogs);
        path.clear();
    }

    if !lockfile.provenance.is_empty() {
        path.push_str("provenance");
        write_provenance_map(&mut out, &mut path, &lockfile.provenance);
        path.clear();
    }

    if !lockfile.packages.is_empty() {
        path.push_str("packages");
        for pkg in &lockfile.packages {
            write_locked_package(&mut out, &mut path, pkg, true);
        }
        path.clear();
    }

    if !lockfile.workspace_packages.is_empty() {
        path.push_str("workspace-packages");
        for (pkg_id, pkg) in &lockfile.workspace_packages {
            let saved = push_child_path(&mut path, pkg_id);
            write_locked_package(&mut out, &mut path, pkg, false);
            path.truncate(saved);
        }
        path.clear();
    }

    if !lockfile.root_aliases.is_empty() {
        write_string_map_table(&mut out, "root-aliases", &lockfile.root_aliases);
    }

    if !lockfile.root_resolutions.is_empty() {
        path.push_str("root-resolutions");
        write_root_resolutions(&mut out, &mut path, &lockfile.root_resolutions);
        path.clear();
    }

    if !lockfile.removed_peers.is_empty() {
        write_removed_peers_table(&mut out, "removed-peers", &lockfile.removed_peers);
    }

    if !lockfile.runtimes.is_empty() {
        path.push_str("runtimes");
        write_runtimes(&mut out, &mut path, &lockfile.runtimes);
        path.clear();
    }

    out
}

/// Stream a validated lockfile's canonical TOML directly into `sink` using a
/// best-effort ~4 KiB flush threshold (flushed between top-level sections and
/// importer/package records; peak buffer size depends on the largest single
/// buffered section) without allocating a full multi-MiB TOML `String`.
/// Output is byte-for-byte identical to [`serialize_lockfile_to_toml`].
pub(crate) fn serialize_lockfile_to_sink<F: FnMut(&[u8])>(lockfile: &Lockfile, mut sink: F) {
    let mut out = String::with_capacity(4096);
    let mut path = String::with_capacity(128);
    // Every section emitted after `write_metadata` starts with a TOML table or
    // array-of-tables header, which in `serialize_lockfile_to_toml` emits a
    // leading `\n` whenever `out` is non-empty. After flushing `out`, `out` is
    // empty again, so `flush_buf` prepends that omitted `\n` whenever `wrote_any`
    // is already true and a non-empty chunk is being flushed.
    let mut wrote_any = false;
    fn flush_buf<F: FnMut(&[u8])>(buf: &mut String, wrote_any: &mut bool, sink: &mut F) {
        if !buf.is_empty() {
            if *wrote_any {
                sink(b"\n");
            }
            sink(buf.as_bytes());
            buf.clear();
            *wrote_any = true;
        }
    }

    if lockfile.packages.is_empty() {
        out.push_str("packages = []\n");
    }
    if !lockfile.ambient_peer_installs.is_empty() {
        write_kv_bare_str_array(
            &mut out,
            "ambient-peer-installs",
            &lockfile.ambient_peer_installs,
        );
    }

    write_metadata(&mut out, &lockfile.metadata);
    flush_buf(&mut out, &mut wrote_any, &mut sink);

    if !lockfile.importers.is_empty() {
        path.push_str("importers");
        for (importer_key, snapshot) in &lockfile.importers {
            let saved = push_child_path(&mut path, importer_key);
            write_importer_snapshot(
                &mut out,
                &mut path,
                snapshot,
                true,
                lockfile.metadata.lockfile_version,
            );
            path.truncate(saved);
            if out.len() >= 4096 {
                flush_buf(&mut out, &mut wrote_any, &mut sink);
            }
        }
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.patches.is_empty() {
        path.push_str("patches");
        write_patches(&mut out, &mut path, &lockfile.patches);
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.catalogs.is_empty() {
        path.push_str("catalogs");
        write_catalogs(&mut out, &mut path, &lockfile.catalogs);
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.provenance.is_empty() {
        path.push_str("provenance");
        write_provenance_map(&mut out, &mut path, &lockfile.provenance);
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.packages.is_empty() {
        path.push_str("packages");
        for pkg in &lockfile.packages {
            write_locked_package(&mut out, &mut path, pkg, true);
            if out.len() >= 4096 {
                flush_buf(&mut out, &mut wrote_any, &mut sink);
            }
        }
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.workspace_packages.is_empty() {
        path.push_str("workspace-packages");
        for (pkg_id, pkg) in &lockfile.workspace_packages {
            let saved = push_child_path(&mut path, pkg_id);
            write_locked_package(&mut out, &mut path, pkg, false);
            path.truncate(saved);
            if out.len() >= 4096 {
                flush_buf(&mut out, &mut wrote_any, &mut sink);
            }
        }
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.root_aliases.is_empty() {
        write_string_map_table(&mut out, "root-aliases", &lockfile.root_aliases);
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.root_resolutions.is_empty() {
        path.push_str("root-resolutions");
        write_root_resolutions(&mut out, &mut path, &lockfile.root_resolutions);
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.removed_peers.is_empty() {
        write_removed_peers_table(&mut out, "removed-peers", &lockfile.removed_peers);
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !lockfile.runtimes.is_empty() {
        path.push_str("runtimes");
        write_runtimes(&mut out, &mut path, &lockfile.runtimes);
        path.clear();
    }
    flush_buf(&mut out, &mut wrote_any, &mut sink);
}

pub(crate) fn serialize_projected_importer_to_sink<F: FnMut(&[u8])>(
    metadata: &LockfileMetadata,
    snapshot: &ImporterSnapshot,
    packages: &[&LockedPackage],
    runtimes: &LockfileRuntimes,
    mut sink: F,
) {
    let mut out = String::with_capacity(4096);
    let mut path = String::with_capacity(128);
    let mut wrote_any = false;
    fn flush_buf<F: FnMut(&[u8])>(buf: &mut String, wrote_any: &mut bool, sink: &mut F) {
        if !buf.is_empty() {
            sink(buf.as_bytes());
            buf.clear();
            *wrote_any = true;
        }
    }

    if packages.is_empty() {
        out.push_str("packages = []\n");
    }
    if !snapshot.ambient_peer_installs.is_empty() {
        write_kv_bare_str_array(
            &mut out,
            "ambient-peer-installs",
            &snapshot.ambient_peer_installs,
        );
    }

    write_metadata(&mut out, metadata);

    path.push_str("importers.\".\"");
    write_importer_snapshot(
        &mut out,
        &mut path,
        snapshot,
        false,
        metadata.lockfile_version,
    );
    path.clear();

    if !snapshot.patches.is_empty() {
        path.push_str("patches");
        write_patches(&mut out, &mut path, &snapshot.patches);
        path.clear();
    }

    if !snapshot.catalog_resolutions.is_empty() {
        path.push_str("catalogs");
        write_catalogs(&mut out, &mut path, &snapshot.catalog_resolutions);
        path.clear();
    }

    if !snapshot.provenance.is_empty() {
        path.push_str("provenance");
        write_provenance_map(&mut out, &mut path, &snapshot.provenance);
        path.clear();
    }
    flush_buf(&mut out, &mut wrote_any, &mut sink);

    if !packages.is_empty() {
        path.push_str("packages");
        for pkg in packages {
            if wrote_any {
                sink(b"\n");
            }
            write_locked_package(&mut out, &mut path, pkg, true);
            flush_buf(&mut out, &mut wrote_any, &mut sink);
        }
        path.clear();
    }

    if !snapshot.root_aliases.is_empty() {
        if wrote_any && out.is_empty() {
            sink(b"\n");
        }
        write_string_map_table(&mut out, "root-aliases", &snapshot.root_aliases);
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !snapshot.root_resolutions.is_empty() {
        if wrote_any && out.is_empty() {
            sink(b"\n");
        }
        path.push_str("root-resolutions");
        write_root_resolutions(&mut out, &mut path, &snapshot.root_resolutions);
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !snapshot.removed_peers.is_empty() {
        if wrote_any && out.is_empty() {
            sink(b"\n");
        }
        write_removed_peers_table(&mut out, "removed-peers", &snapshot.removed_peers);
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }

    if !runtimes.is_empty() {
        if wrote_any && out.is_empty() {
            sink(b"\n");
        }
        path.push_str("runtimes");
        write_runtimes(&mut out, &mut path, runtimes);
        path.clear();
        flush_buf(&mut out, &mut wrote_any, &mut sink);
    }
}

pub(crate) fn serialize_projected_importer_to_toml(
    metadata: &LockfileMetadata,
    snapshot: &ImporterSnapshot,
    packages: &[&LockedPackage],
    runtimes: &LockfileRuntimes,
) -> String {
    let cap = 512usize
        .saturating_add(packages.len().saturating_mul(1152))
        .saturating_add(estimate_importer_snapshot_capacity(snapshot, false))
        .saturating_add(snapshot.root_resolutions.len().saturating_mul(160))
        .saturating_add(estimate_runtimes_capacity(runtimes));
    let mut out = String::with_capacity(cap);
    let mut path = String::with_capacity(128);

    if packages.is_empty() {
        out.push_str("packages = []\n");
    }
    if !snapshot.ambient_peer_installs.is_empty() {
        write_kv_bare_str_array(
            &mut out,
            "ambient-peer-installs",
            &snapshot.ambient_peer_installs,
        );
    }

    write_metadata(&mut out, metadata);

    path.push_str("importers.\".\"");
    write_importer_snapshot(
        &mut out,
        &mut path,
        snapshot,
        false,
        metadata.lockfile_version,
    );
    path.clear();

    if !snapshot.patches.is_empty() {
        path.push_str("patches");
        write_patches(&mut out, &mut path, &snapshot.patches);
        path.clear();
    }

    if !snapshot.catalog_resolutions.is_empty() {
        path.push_str("catalogs");
        write_catalogs(&mut out, &mut path, &snapshot.catalog_resolutions);
        path.clear();
    }

    if !snapshot.provenance.is_empty() {
        path.push_str("provenance");
        write_provenance_map(&mut out, &mut path, &snapshot.provenance);
        path.clear();
    }

    if !packages.is_empty() {
        path.push_str("packages");
        for pkg in packages {
            write_locked_package(&mut out, &mut path, pkg, true);
        }
        path.clear();
    }

    if !snapshot.root_aliases.is_empty() {
        write_string_map_table(&mut out, "root-aliases", &snapshot.root_aliases);
    }

    if !snapshot.root_resolutions.is_empty() {
        path.push_str("root-resolutions");
        write_root_resolutions(&mut out, &mut path, &snapshot.root_resolutions);
        path.clear();
    }

    if !snapshot.removed_peers.is_empty() {
        write_removed_peers_table(&mut out, "removed-peers", &snapshot.removed_peers);
    }

    if !runtimes.is_empty() {
        path.push_str("runtimes");
        write_runtimes(&mut out, &mut path, runtimes);
        path.clear();
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    fn sample_instance_id(seed: &str) -> lpm_common::PackageInstanceId {
        lpm_common::PackageInstanceId::derive(
            seed,
            "1.0.0",
            "registry+https://registry.npmjs.org",
            seed,
        )
    }

    fn rich_package(name: &str, multi: bool) -> LockedPackage {
        let mut dependency_targets = BTreeMap::new();
        dependency_targets.insert("dep-a".into(), sample_instance_id("dep-a"));
        dependency_targets.insert("@scope/dep-b".into(), sample_instance_id("dep-b"));

        let mut peer_targets = BTreeMap::new();
        peer_targets.insert("react".into(), sample_instance_id("react"));

        LockedPackage {
            instance_id: Some(sample_instance_id(name)),
            name: name.into(),
            version: "1.2.3-beta.1".into(),
            source: Some("registry+https://registry.npmjs.org".into()),
            integrity: Some("sha512-abcDEF+/1234==".into()),
            unpacked_size: NonZeroU64::new(42_000),
            manifest_fingerprint: Some("sha256-0123456789abcdef".into()),
            registry_signatures: if multi {
                vec![
                    LockedRegistrySignature {
                        keyid: Some("SHA256:key1".into()),
                        sig: Some("sig1".into()),
                    },
                    LockedRegistrySignature {
                        keyid: None,
                        sig: None,
                    },
                ]
            } else {
                vec![LockedRegistrySignature {
                    keyid: Some("SHA256:key0".into()),
                    sig: Some("sig0".into()),
                }]
            },
            registry_published_at: Some("2026-01-15T12:00:00.000Z".into()),
            os: if multi {
                vec!["darwin".into(), "linux".into()]
            } else {
                vec!["linux".into()]
            },
            cpu: if multi {
                vec!["arm64".into(), "x64".into()]
            } else {
                vec![]
            },
            libc: vec!["glibc".into()],
            node_engine: Some(">=18.0.0 <25".into()),
            optional: multi,
            dependencies: if multi {
                vec!["dep-a@1.0.0".into(), "@scope/dep-b@2.0.0".into()]
            } else {
                vec!["dep-a@1.0.0".into()]
            },
            dependency_targets,
            alias_dependencies: if multi {
                vec![
                    ["alias-a".into(), "real-a".into()],
                    ["@s/alias-b".into(), "@s/real-b".into()],
                ]
            } else {
                vec![["alias-a".into(), "real-a".into()]]
            },
            optional_dependencies: if multi {
                vec!["@scope/dep-b".into(), "dep-a".into()]
            } else {
                vec!["dep-a".into()]
            },
            peers: if multi {
                vec!["react@19.0.0".into(), "react-dom@19.0.0".into()]
            } else {
                vec!["react@19.0.0".into()]
            },
            peer_edges: vec![
                lpm_common::PeerEdge {
                    local_name: "react".into(),
                    target_name: "react".into(),
                    target_version: "19.0.0".into(),
                    target_wrapper_id: None,
                    optional: false,
                },
                lpm_common::PeerEdge {
                    local_name: "@scope/ui".into(),
                    target_name: "@scope/ui".into(),
                    target_version: "3.1.0".into(),
                    target_wrapper_id: Some("directory+packages/ui".into()),
                    optional: false,
                },
            ],
            peer_targets,
            tarball: Some("https://registry.npmjs.org/pkg/-/pkg-1.2.3.tgz".into()),
        }
    }

    #[test]
    fn streaming_serializer_matches_toml_pretty_byte_for_byte_across_all_fields() {
        let mut lockfile = Lockfile::new();
        lockfile.metadata.auto_isolated_peer_conflicts = true;
        lockfile.ambient_peer_installs = vec!["react".into(), "react-dom".into()];
        lockfile.removed_peers.insert(
            sample_instance_id("plugin-host"),
            vec!["legacy-peer".into(), "old-peer".into()],
        );

        let mut empty_importer = ImporterSnapshot::default();
        empty_importer.dependencies.clear();
        lockfile
            .importers
            .insert("apps/empty".into(), empty_importer);

        let mut child_only_importer = ImporterSnapshot::default();
        child_only_importer
            .dependencies
            .insert("@scope/pkg".into(), "^1.0.0".into());
        child_only_importer
            .catalogs
            .insert("default".into(), BTreeMap::new());
        lockfile
            .importers
            .insert("apps/child-only".into(), child_only_importer);

        let mut full_importer = ImporterSnapshot {
            patches_fingerprint: Some("sha256-patch".into()),
            peer_dependency_rules_fingerprint: Some("sha256-rules".into()),
            package_extensions_fingerprint: Some("sha256-ext".into()),
            resolution_mode: Some("lowest-direct".into()),
            auto_install_peers: Some(false),
            workspace_root_peer_providers_fingerprint: Some("sha256-ws".into()),
            locked_packages: vec!["sha256:aaa".into(), "sha256:bbb".into()],
            ambient_peer_installs: vec!["react".into()],
            removed_peers: BTreeMap::from([(
                sample_instance_id("plugin-host"),
                vec!["legacy-peer".into()],
            )]),
            auto_isolated_peer_conflicts: true,
            ..ImporterSnapshot::default()
        };
        full_importer
            .dependencies
            .insert("react".into(), "^19.0.0".into());
        full_importer
            .dev_dependencies
            .insert("vitest".into(), "^3.0.0".into());
        full_importer
            .optional_dependencies
            .insert("fsevents".into(), "^2.3.0".into());
        full_importer
            .peer_dependencies
            .insert("typescript".into(), ">=5".into());
        full_importer
            .lpm_overrides
            .insert("foo>bar".into(), "1.0.0".into());
        full_importer.overrides.insert("baz".into(), "2.0.0".into());
        full_importer
            .resolutions
            .insert("qux".into(), "3.0.0".into());
        let mut cat_entries = BTreeMap::new();
        cat_entries.insert("zod".into(), "^4.0.0".into());
        full_importer.catalogs.insert("default".into(), cat_entries);
        full_importer
            .root_aliases
            .insert("my-react".into(), "react".into());
        full_importer.root_resolutions.insert(
            "@scope/app".into(),
            LockedRootResolution {
                instance_id: Some(sample_instance_id("@scope/app")),
                package: "@scope/app".into(),
                version: "1.0.0".into(),
                source: Some("registry+https://registry.npmjs.org".into()),
            },
        );
        full_importer.allow_unused_patches = Some(true);
        full_importer.patches.insert(
            "react@19.0.0".into(),
            LockfilePatch {
                path: "patches/react@19.0.0.patch".into(),
                sha256: "sha256-abcd".into(),
                original_integrity: Some("sha512-orig".into()),
                applied: BTreeMap::new(),
            },
        );
        full_importer.patches.insert(
            "zod@^4.0.0".into(),
            LockfilePatch {
                path: "patches/zod-range.patch".into(),
                sha256: "sha256-ef01".into(),
                original_integrity: None,
                applied: BTreeMap::from([(
                    "4.1.0".into(),
                    crate::model::LockfilePatchApplied {
                        original_integrity: "sha512-zod410".into(),
                    },
                )]),
            },
        );
        let mut cat_res = BTreeMap::new();
        cat_res.insert(
            "zod".into(),
            CatalogSnapshotEntry {
                specifier: "^4.0.0".into(),
                version: "4.1.0".into(),
                reference: "catalog:".into(),
            },
        );
        full_importer
            .catalog_resolutions
            .insert("default".into(), cat_res);
        full_importer.provenance.insert(
            "react@19.0.0#npm".into(),
            LockedProvenance {
                snapshot: lpm_common::ProvenanceSnapshot {
                    present: true,
                    publisher: Some("github:facebook/react".into()),
                    workflow_path: Some(".github/workflows/release.yml".into()),
                    workflow_ref: Some("refs/tags/v19.0.0".into()),
                    attestation_cert_sha256: Some("deadbeef".into()),
                },
                subject_name: "react".into(),
                subject_sha512: "sha512-subj".into(),
                integrated_time_secs: 1_700_000_000,
                log_id: "log-1".into(),
                log_index: -42,
                bundle_sha256: "sha256-bundle".into(),
            },
        );
        lockfile.importers.insert(".".into(), full_importer);

        lockfile.patches.insert(
            "foo@1.0.0".into(),
            LockfilePatch {
                path: "patches/foo.patch".into(),
                sha256: "sha256-1234".into(),
                original_integrity: Some("sha512-5678".into()),
                applied: BTreeMap::new(),
            },
        );
        let mut top_cat = BTreeMap::new();
        top_cat.insert(
            "lodash".into(),
            CatalogSnapshotEntry {
                specifier: "^4.17.21".into(),
                version: "4.17.21".into(),
                reference: "catalog:shared".into(),
            },
        );
        lockfile.catalogs.insert("shared".into(), top_cat);
        lockfile
            .catalogs
            .insert("empty-cat".into(), BTreeMap::new());
        lockfile.provenance.insert(
            "lodash@4.17.21#npm".into(),
            LockedProvenance {
                snapshot: lpm_common::ProvenanceSnapshot {
                    present: false,
                    publisher: None,
                    workflow_path: None,
                    workflow_ref: None,
                    attestation_cert_sha256: None,
                },
                subject_name: "lodash".into(),
                subject_sha512: "sha512-lod".into(),
                integrated_time_secs: 0,
                log_id: "id".into(),
                log_index: 99,
                bundle_sha256: "sha256-b".into(),
            },
        );

        lockfile.packages = vec![
            rich_package("alpha", false),
            rich_package("@scope/beta", true),
        ];
        lockfile
            .workspace_packages
            .insert("sha256:0001".into(), rich_package("ws-pkg", true));
        lockfile
            .root_aliases
            .insert("my-alias".into(), "@scope/beta".into());
        lockfile.root_resolutions.insert(
            "alpha".into(),
            LockedRootResolution {
                instance_id: None,
                package: "alpha".into(),
                version: "1.2.3-beta.1".into(),
                source: None,
            },
        );

        let fast = serialize_lockfile_to_toml(&lockfile);
        let reference = toml::to_string_pretty(&lockfile).expect("reference toml");
        assert_eq!(fast, reference);
    }

    #[test]
    fn streaming_serializer_matches_toml_pretty_for_empty_packages_and_special_chars() {
        let mut lockfile = Lockfile::new();
        lockfile.metadata.resolved_with = None;
        lockfile.ambient_peer_installs = vec!["only-one".into()];
        lockfile
            .root_aliases
            .insert("quote\"key".into(), "has \"quotes\" and \\backslash".into());
        lockfile
            .root_aliases
            .insert("both\"'key\nctrl\x07".into(), "line1\nline2\t\x01".into());
        lockfile
            .root_aliases
            .insert("single'key".into(), "plain'value".into());

        let fast = serialize_lockfile_to_toml(&lockfile);
        let reference = toml::to_string_pretty(&lockfile).expect("reference toml");
        assert_eq!(fast, reference);
    }

    #[test]
    fn projected_importer_streaming_serializer_matches_materialized_toml_pretty_byte_for_byte() {
        let mut pkg = rich_package("alpha", true);
        pkg.integrity = Some(
            lpm_common::integrity::Integrity::from_bytes(
                lpm_common::integrity::HashAlgorithm::Sha512,
                b"alpha",
            )
            .to_string(),
        );
        pkg.manifest_fingerprint = None;
        pkg.registry_signatures.clear();
        pkg.registry_published_at = None;
        pkg.dependencies.clear();
        pkg.dependency_targets.clear();
        pkg.alias_dependencies.clear();
        pkg.optional_dependencies.clear();
        pkg.peers.clear();
        pkg.peer_edges.clear();
        pkg.peer_targets.clear();

        let mut peer_pkg = pkg.clone();
        peer_pkg.name = "peer-only".into();
        peer_pkg.instance_id = Some(sample_instance_id("peer-only"));

        pkg.peer_edges.push(lpm_common::PeerEdge::registry(
            "peer-only",
            "peer-only",
            &peer_pkg.version,
        ));
        pkg.peer_targets
            .insert("peer-only".into(), peer_pkg.instance_id.unwrap());

        let mut member = Lockfile::new();
        member.metadata.auto_isolated_peer_conflicts = true;
        member.ambient_peer_installs = vec!["peer-only".into()];
        member.removed_peers.insert(
            pkg.instance_id.unwrap(),
            vec!["removed-peer-a".into(), "removed-peer-b".into()],
        );
        member.packages = vec![pkg.clone(), peer_pkg.clone()];
        member.root_aliases.insert("a".into(), "alpha".into());
        member.root_resolutions.insert(
            "a".into(),
            LockedRootResolution {
                instance_id: pkg.instance_id,
                package: pkg.name.clone(),
                version: pkg.version.clone(),
                source: pkg.source.clone(),
            },
        );
        member.root_resolutions.insert(
            "peer-only".into(),
            LockedRootResolution {
                instance_id: peer_pkg.instance_id,
                package: peer_pkg.name.clone(),
                version: peer_pkg.version.clone(),
                source: peer_pkg.source,
            },
        );
        member.importers.insert(
            ".".into(),
            ImporterSnapshot {
                dependencies: BTreeMap::from([("a".into(), "npm:alpha@^1.2.3-beta.1".into())]),
                auto_install_peers: Some(true),
                ..ImporterSnapshot::default()
            },
        );

        let mut union = Lockfile::new();
        union.absorb_importer("apps/web", member).unwrap();
        let encoded = union.to_toml().unwrap();
        let validated = crate::ValidatedLockfile::from_toml(&encoded).unwrap();

        let projected_fast = validated.project_importer_to_toml("apps/web").unwrap();
        let projected_struct = validated.project_importer("apps/web").unwrap();
        let projected_reference = toml::to_string_pretty(&projected_struct).unwrap();
        assert_eq!(projected_fast, projected_reference);

        let mut streamed = Vec::new();
        validated
            .stream_projected_importer_toml("apps/web", |chunk| streamed.extend_from_slice(chunk))
            .unwrap();
        assert_eq!(String::from_utf8(streamed).unwrap(), projected_fast);
    }

    #[test]
    fn stream_to_toml_matches_to_toml_byte_for_byte() {
        let valid_pkg = |name: &str, with_peer: bool| {
            let mut pkg = rich_package(name, with_peer);
            pkg.integrity = Some(
                lpm_common::integrity::Integrity::from_bytes(
                    lpm_common::integrity::HashAlgorithm::Sha512,
                    name.as_bytes(),
                )
                .to_string(),
            );
            pkg.manifest_fingerprint = None;
            pkg.registry_signatures.clear();
            pkg.registry_published_at = None;
            pkg.dependencies.clear();
            pkg.dependency_targets.clear();
            pkg.alias_dependencies.clear();
            pkg.optional_dependencies.clear();
            pkg.peers.clear();
            pkg.peer_edges.clear();
            pkg.peer_targets.clear();
            pkg
        };
        let alpha = valid_pkg("alpha", true);
        let mut beta = valid_pkg("@scope/beta", false);
        beta.peer_edges.push(lpm_common::PeerEdge::registry(
            "alpha",
            "alpha",
            &alpha.version,
        ));
        beta.peer_targets
            .insert("alpha".into(), alpha.instance_id.unwrap());

        // Standalone lockfile with root aliases, root resolutions, removed_peers, and metadata.
        let mut standalone = Lockfile::new();
        standalone.metadata.auto_isolated_peer_conflicts = true;
        standalone.metadata.resolved_with = Some("0.91.0".into());
        standalone.ambient_peer_installs = vec!["alpha".into()];
        standalone
            .root_aliases
            .insert("alias\"key".into(), "alpha".into());
        standalone.root_resolutions.insert(
            "alias\"key".into(),
            LockedRootResolution {
                instance_id: alpha.instance_id,
                package: alpha.name.clone(),
                version: alpha.version.clone(),
                source: alpha.source.clone(),
            },
        );
        standalone.root_resolutions.insert(
            "alpha".into(),
            LockedRootResolution {
                instance_id: alpha.instance_id,
                package: alpha.name.clone(),
                version: alpha.version.clone(),
                source: alpha.source.clone(),
            },
        );
        standalone.root_resolutions.insert(
            "@scope/beta".into(),
            LockedRootResolution {
                instance_id: beta.instance_id,
                package: beta.name.clone(),
                version: beta.version.clone(),
                source: beta.source.clone(),
            },
        );
        standalone.removed_peers.insert(
            alpha.instance_id.unwrap(),
            vec!["old-peer".into(), "other-peer".into()],
        );
        standalone.packages = vec![beta, alpha];
        standalone.importers.insert(
            ".".into(),
            ImporterSnapshot {
                dependencies: BTreeMap::from([
                    ("alias\"key".into(), "npm:alpha@^1.0.0".into()),
                    ("@scope/beta".into(), "^2.0.0".into()),
                ]),
                auto_install_peers: Some(true),
                ..ImporterSnapshot::default()
            },
        );

        let expected = standalone.to_toml().expect("standalone to_toml");
        let mut streamed = Vec::new();
        standalone
            .stream_to_toml(|chunk| streamed.extend_from_slice(chunk))
            .expect("standalone stream_to_toml");
        assert_eq!(String::from_utf8(streamed).unwrap(), expected);

        // Workspace union lockfile with >4 KiB of packages (exercises mid-loop
        // chunk flushes across both `importers` and `workspace_packages`).
        let mut union = Lockfile::new();
        union.absorb_importer("apps/web", standalone).unwrap();
        let mut bulk = Lockfile::new();
        let mut bulk_deps = BTreeMap::new();
        for idx in 0..20 {
            let name = format!("pkg-{idx:02}");
            let p = valid_pkg(&name, false);
            bulk_deps.insert(name.clone(), "^1.0.0".into());
            bulk.root_resolutions.insert(
                name.clone(),
                LockedRootResolution {
                    instance_id: p.instance_id,
                    package: p.name.clone(),
                    version: p.version.clone(),
                    source: p.source.clone(),
                },
            );
            bulk.packages.push(p);
        }
        bulk.importers.insert(
            ".".into(),
            ImporterSnapshot {
                dependencies: bulk_deps,
                ..ImporterSnapshot::default()
            },
        );
        union.absorb_importer("apps/bulk", bulk).unwrap();
        let union_expected = union.to_toml().expect("union to_toml");
        assert!(
            union_expected.len() > 8192,
            "union lockfile fixture must exceed 4 KiB chunk boundary"
        );
        let mut union_streamed = Vec::new();
        union
            .stream_to_toml(|chunk| union_streamed.extend_from_slice(chunk))
            .expect("union stream_to_toml");
        assert_eq!(String::from_utf8(union_streamed).unwrap(), union_expected);
    }
}
