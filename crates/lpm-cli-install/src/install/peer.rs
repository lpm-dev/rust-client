use super::*;
use std::io::Read;

mod replay;
pub(super) use replay::{PeerReplayContext, enforce_replayed_peer_dependencies};

const AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE: &[u8] = b"auto-isolated-peer-conflicts = true";
const AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN: usize = AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE.len();
const LOCKFILE_PEER_CONFLICT_SCAN_CHUNK_SIZE: usize = 64 * 1024;

pub(super) fn resolve_strict_peer_dependencies(
    cli_override: Option<bool>,
    pkg: &lpm_workspace::PackageJson,
    global_config: &lpm_cli_config::GlobalConfig,
) -> bool {
    cli_override
        .or_else(|| {
            pkg.lpm
                .as_ref()
                .and_then(|lpm| lpm.strict_peer_dependencies)
        })
        .or_else(|| global_config.get_bool("strict-peer-dependencies"))
        .unwrap_or(false)
}

pub(super) fn v2_linking_can_prepare_before_fetch(
    v2_mode: bool,
    serial_link: bool,
    has_targets_with_sri: bool,
    used_lockfile: bool,
    lockfile_peer_context_authoritative: bool,
) -> bool {
    v2_mode
        && !serial_link
        && has_targets_with_sri
        && (!used_lockfile || lockfile_peer_context_authoritative)
}

pub(super) fn strict_peer_dependency_error(
    peer_warnings: &[PeerWarning],
    peer_conflicts: &[PeerConflictReport],
) -> Option<LpmError> {
    if peer_warnings.is_empty() && peer_conflicts.is_empty() {
        return None;
    }

    let issue_count = peer_warnings.len() + peer_conflicts.len();
    let mut details = Vec::with_capacity(issue_count + 1);
    details.push(format!(
        "strict-peer-dependencies failed with {issue_count} issue(s)"
    ));
    details.extend(peer_warnings.iter().map(|warning| format!("- {warning}")));
    details.extend(peer_conflicts.iter().map(|conflict| {
        let unsatisfied = conflict
            .unsatisfied_consumers
            .iter()
            .map(|(consumer, range)| format!("{consumer} wants {range}"))
            .collect::<Vec<_>>()
            .join("; ");
        format!(
            "- peer conflict: {} pinned to {} but {} unsatisfied consumer(s): {}",
            conflict.canonical,
            conflict.chosen_version,
            conflict.unsatisfied_consumers.len(),
            unsatisfied
        )
    }));

    Some(LpmError::PeerDependency(details.join("\n")))
}

/// Keep the peer issues of packages this install keeps. `resolver_providers`
/// holds the `install_pkg_key` of every package the resolver produced, the
/// only providers a warning can name.
pub(super) fn retain_peer_issues_for_packages_with_root(
    peer_warnings: &mut Vec<PeerWarning>,
    peer_conflicts: &mut Vec<PeerConflictReport>,
    packages: &[InstallPackage],
    resolver_providers: &HashSet<String>,
    root_identity: Option<(&str, &str)>,
) {
    if peer_warnings.is_empty() && peer_conflicts.is_empty() {
        return;
    }
    if !peer_warnings.is_empty() {
        let mut identities = HashSet::with_capacity(packages.len() + 1);
        identities.extend(
            packages
                .iter()
                .map(|package| (package.name.as_str(), package.version.as_str())),
        );
        if let Some(root) = root_identity {
            identities.insert(root);
        }
        // An optional peer whose provider was left out is just missing, which
        // an optional peer may be. A package of the same name and version from
        // another source isn't that provider.
        let mut kept_providers = HashSet::new();
        if peer_warnings.iter().any(|warning| warning.optional) {
            kept_providers.extend(
                packages
                    .iter()
                    .filter(|package| resolver_providers.contains(&install_pkg_key(package)))
                    .map(|package| (package.name.as_str(), package.version.as_str())),
            );
        }
        peer_warnings.retain(|warning| {
            identities.contains(&(warning.package.as_str(), warning.version.as_str()))
                && (!warning.optional
                    || warning.resolved_version.as_deref().is_none_or(|version| {
                        kept_providers.contains(&(warning.target.as_str(), version))
                    }))
        });
    }
    if !peer_conflicts.is_empty() {
        let mut consumer_names = HashSet::with_capacity(packages.len() + 1);
        consumer_names.extend(packages.iter().map(|package| package.name.as_str()));
        if let Some((root_name, _)) = root_identity {
            consumer_names.insert(root_name);
        }
        for conflict in peer_conflicts.iter_mut() {
            if conflict.canonical == "<peer-context-clone-cap>" {
                continue;
            }
            conflict
                .unsatisfied_consumers
                .retain(|(consumer, _)| consumer_names.contains(consumer.as_str()));
        }
        peer_conflicts.retain(|conflict| !conflict.unsatisfied_consumers.is_empty());
    }
}

/// Check the project's own required `peerDependencies` against the resolved
/// install packages, emitting `PeerWarning`s when a required own peer is
/// missing (e.g. under `autoInstallPeers = false`) or resolved out of range.
pub(super) fn check_own_required_peers_for_install(
    pkg: &lpm_workspace::PackageJson,
    own_required_peers: &HashMap<String, String>,
    packages: &[InstallPackage],
    peer_rules: &CompiledPeerRules,
) -> Vec<PeerWarning> {
    if own_required_peers.is_empty() {
        return Vec::new();
    }
    let root_name = pkg.name.as_deref().unwrap_or("<root>");
    let root_version = pkg.version.as_deref().unwrap_or("0.0.0");
    let root_parsed_ver = lpm_resolver::NpmVersion::parse(root_version).ok();
    let mut warnings = Vec::new();
    let mut entries: Vec<(&String, &String)> = own_required_peers.iter().collect();
    entries.sort_by_key(|(name, _)| *name);

    for (peer_name, raw_spec) in entries {
        let (target_name, range_str) = match lpm_resolver::ranges::parse_npm_alias(raw_spec) {
            Some(alias) => (alias.target, alias.range),
            None => (peer_name.clone(), raw_spec.clone()),
        };
        let parsed_range = lpm_resolver::NpmRange::parse_registry_spec(&range_str).ok();
        // Check only packages linked at the project root under the requested
        // peer name so an unlinked private transitive copy never silences a
        // missing or mismatched own required peer warning.
        let root_match = packages.iter().find(|p| {
            p.name == target_name
                && p.root_link_names
                    .as_ref()
                    .is_some_and(|names| names.iter().any(|n| n == peer_name))
        });

        match root_match {
            None => {
                if peer_rules.ignore_missing_matches(peer_name) {
                    continue;
                }
                warnings.push(PeerWarning {
                    package: root_name.to_string(),
                    version: root_version.to_string(),
                    peer: peer_name.clone(),
                    target: target_name,
                    required_range: range_str,
                    resolved_version: None,
                    optional: false,
                });
            }
            Some(provider) => {
                let satisfies = match (
                    &parsed_range,
                    lpm_resolver::NpmVersion::parse(&provider.version),
                ) {
                    (Some(range), Ok(ver)) => range.satisfies(&ver),
                    _ => true,
                };
                if satisfies || peer_rules.allow_any_matches(peer_name) {
                    continue;
                }
                if let (Some(rv), Ok(pv)) = (
                    root_parsed_ver.as_ref(),
                    lpm_resolver::NpmVersion::parse(&provider.version),
                ) && peer_rules.allowed_versions_satisfies(root_name, rv, peer_name, &pv)
                {
                    continue;
                }
                warnings.push(PeerWarning {
                    package: root_name.to_string(),
                    version: root_version.to_string(),
                    peer: peer_name.clone(),
                    target: target_name,
                    required_range: range_str,
                    resolved_version: Some(provider.version.clone()),
                    optional: false,
                });
            }
        }
    }
    warnings
}

pub(super) fn peer_warning_json_value(warning: &PeerWarning) -> serde_json::Value {
    let issue_type = if warning.resolved_version.is_some() {
        "bad"
    } else {
        "missing"
    };
    let mut value = serde_json::json!({
        "type": issue_type,
        "package": warning.package.as_str(),
        "version": warning.version.as_str(),
        "peer": warning.peer.as_str(),
        "required_range": warning.required_range.as_str(),
        "resolved_version": warning.resolved_version.as_deref(),
    });
    if warning.peer != warning.target {
        value["target"] = serde_json::Value::String(warning.target.clone());
    }
    value
}

pub(super) fn peer_conflict_json_value(report: &PeerConflictReport) -> serde_json::Value {
    serde_json::json!({
        "canonical": report.canonical.as_str(),
        "chosen_version": report.chosen_version.as_str(),
        "unsatisfied_consumers": report
            .unsatisfied_consumers
            .iter()
            .map(|(consumer, range)| serde_json::json!({
                "consumer": consumer.as_str(),
                "range": range.as_str(),
            }))
            .collect::<Vec<_>>(),
    })
}

pub fn peer_issues_json_value(
    peer_warnings: &[PeerWarning],
    peer_conflicts: &[PeerConflictReport],
) -> serde_json::Value {
    let mut missing = Vec::new();
    let mut bad = Vec::new();
    for warning in peer_warnings {
        let entry = peer_warning_json_value(warning);
        if warning.resolved_version.is_some() {
            bad.push(entry);
        } else {
            missing.push(entry);
        }
    }
    let conflicts: Vec<serde_json::Value> = peer_conflicts
        .iter()
        .map(peer_conflict_json_value)
        .collect();
    let missing_count = missing.len();
    let bad_count = bad.len();
    let conflicts_count = conflicts.len();
    let total_count = missing_count + bad_count + conflicts_count;

    serde_json::json!({
        "missing": missing,
        "bad": bad,
        "conflicts": conflicts,
        "intersections": [],
        "missing_count": missing_count,
        "bad_count": bad_count,
        "conflicts_count": conflicts_count,
        "intersections_count": 0,
        "total_count": total_count,
    })
}

pub(super) fn lockfile_has_auto_isolated_peer_conflicts(lockfile_path: &Path) -> bool {
    if workspace_lockfile::active() {
        return workspace_lockfile::read_metadata_shared(lockfile_path)
            .is_ok_and(|lockfile| lockfile.metadata.auto_isolated_peer_conflicts);
    }
    let Ok((file, _)) = lpm_common::open_regular_file_nonblocking(lockfile_path) else {
        return false;
    };
    reader_has_auto_isolated_peer_conflicts(file)
}

fn metadata_section_end_offset(bytes: &[u8]) -> Option<usize> {
    const POST_METADATA_SECTIONS: &[&[u8]] = &[
        b"\n[[packages]]",
        b"\n[workspace-packages",
        b"\n[root-resolutions",
        b"\n[importers",
        b"\n[catalogs",
        b"\n[patches",
        b"\n[provenance",
    ];
    let mut earliest: Option<usize> = None;
    for marker in POST_METADATA_SECTIONS {
        if let Some(pos) = bytes
            .windows(marker.len())
            .position(|window| window == *marker)
        {
            earliest = Some(match earliest {
                Some(current) => current.min(pos),
                None => pos,
            });
        }
    }
    earliest
}

fn reader_has_auto_isolated_peer_conflicts(mut reader: impl Read) -> bool {
    let mut buffer = [0u8; LOCKFILE_PEER_CONFLICT_SCAN_CHUNK_SIZE];
    let mut carry = [0u8; AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN - 1];
    let mut carry_len = 0usize;

    loop {
        let bytes_read = match reader.read(&mut buffer) {
            Ok(0) => return false,
            Ok(bytes_read) => bytes_read,
            Err(_) => return false,
        };
        let chunk = &buffer[..bytes_read];
        if let Some(end_offset) = metadata_section_end_offset(chunk) {
            return chunk_has_auto_isolated_peer_conflicts(
                &carry[..carry_len],
                &chunk[..end_offset],
            );
        }
        if chunk_has_auto_isolated_peer_conflicts(&carry[..carry_len], chunk) {
            return true;
        }
        update_auto_isolated_peer_conflicts_scan_carry(&mut carry, &mut carry_len, chunk);
    }
}

fn chunk_has_auto_isolated_peer_conflicts(carry: &[u8], chunk: &[u8]) -> bool {
    if bytes_have_auto_isolated_peer_conflicts(chunk) {
        return true;
    }

    let max_tail = carry.len().min(AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN - 1);
    for tail_len in 1..=max_tail {
        let head_len = AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN - tail_len;
        if head_len <= chunk.len()
            && carry[carry.len() - tail_len..] == AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE[..tail_len]
            && chunk[..head_len] == AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE[tail_len..]
        {
            return true;
        }
    }

    false
}

fn bytes_have_auto_isolated_peer_conflicts(bytes: &[u8]) -> bool {
    if bytes.len() < AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN {
        return false;
    }

    let search_end = bytes.len() - AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN + 1;
    let mut offset = 0usize;
    while offset < search_end {
        let Some(pos) = bytes[offset..search_end]
            .iter()
            .position(|&byte| byte == AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE[0])
        else {
            return false;
        };
        let start = offset + pos;
        if bytes[start..start + AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN]
            == *AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE
        {
            return true;
        }
        offset = start + 1;
    }

    false
}

fn update_auto_isolated_peer_conflicts_scan_carry(
    carry: &mut [u8; AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN - 1],
    carry_len: &mut usize,
    chunk: &[u8],
) {
    let max = AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN - 1;
    if chunk.len() >= max {
        carry.copy_from_slice(&chunk[chunk.len() - max..]);
        *carry_len = max;
        return;
    }

    let old_keep = (*carry_len).min(max - chunk.len());
    if old_keep > 0 {
        carry.copy_within(*carry_len - old_keep..*carry_len, 0);
    }
    carry[old_keep..old_keep + chunk.len()].copy_from_slice(chunk);
    *carry_len = old_keep + chunk.len();
}

/// Whether an `lpm.lockb` from an earlier LPM CLI sits beside the lockfile.
/// Anything other than a confirmed absence counts, so install removes it or
/// reports why it can't.
pub(super) fn obsolete_binary_lockfile_exists(lockfile_path: &Path) -> bool {
    let binary_path = lockfile_path.with_file_name(lpm_lockfile::OBSOLETE_BINARY_LOCKFILE_NAME);
    match std::fs::symlink_metadata(&binary_path) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lockfile_has_auto_isolated_peer_conflicts_returns_false_when_file_is_missing() {
        let dir = tempfile::tempdir().unwrap();

        let found = lockfile_has_auto_isolated_peer_conflicts(&dir.path().join("missing.lock"));

        assert!(!found);
    }

    #[test]
    fn lockfile_has_auto_isolated_peer_conflicts_returns_false_when_flag_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile_path = dir.path().join("lpm.lock");
        std::fs::write(
            &lockfile_path,
            b"[metadata]\nlockfile-version = 1\nauto-isolated-peer-conflicts = false\n",
        )
        .unwrap();

        let found = lockfile_has_auto_isolated_peer_conflicts(&lockfile_path);

        assert!(!found);
    }

    #[test]
    fn lockfile_has_auto_isolated_peer_conflicts_finds_flag_spanning_read_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let lockfile_path = dir.path().join("lpm.lock");
        let split = AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN / 2;
        let mut content = vec![b'x'; LOCKFILE_PEER_CONFLICT_SCAN_CHUNK_SIZE - split];
        content.extend_from_slice(&AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE[..split]);
        content.extend_from_slice(&AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE[split..]);
        std::fs::write(&lockfile_path, content).unwrap();

        let found = lockfile_has_auto_isolated_peer_conflicts(&lockfile_path);

        assert!(found);
    }

    #[test]
    fn reader_has_auto_isolated_peer_conflicts_stops_after_first_matching_chunk() {
        struct FailsAfterFirstRead {
            reads: usize,
        }

        impl std::io::Read for FailsAfterFirstRead {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.reads > 1 {
                    return Err(std::io::Error::other(
                        "reader should not be polled after a match",
                    ));
                }

                let prefix = b"[metadata]\n";
                let bytes_read = prefix.len() + AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE_LEN;
                buf[..prefix.len()].copy_from_slice(prefix);
                buf[prefix.len()..bytes_read].copy_from_slice(AUTO_ISOLATED_PEER_CONFLICTS_NEEDLE);
                Ok(bytes_read)
            }
        }

        let mut reader = FailsAfterFirstRead { reads: 0 };

        let found = reader_has_auto_isolated_peer_conflicts(&mut reader);

        assert!(found);
        assert_eq!(reader.reads, 1);
    }

    #[test]
    fn reader_has_auto_isolated_peer_conflicts_stops_at_first_post_metadata_section() {
        struct FailsAfterHeader {
            reads: usize,
        }

        impl std::io::Read for FailsAfterHeader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.reads += 1;
                if self.reads > 1 {
                    return Err(std::io::Error::other(
                        "reader should stop once [[packages]] starts",
                    ));
                }
                let header =
                    b"[metadata]\nlockfile-version = 10\n\n[[packages]]\nname = \"react\"\n";
                buf[..header.len()].copy_from_slice(header);
                Ok(header.len())
            }
        }

        let mut reader = FailsAfterHeader { reads: 0 };
        let found = reader_has_auto_isolated_peer_conflicts(&mut reader);
        assert!(!found);
        assert_eq!(reader.reads, 1);
    }

    #[test]
    fn retain_peer_issues_preserves_peer_context_clone_cap_conflict() {
        let mut warnings = Vec::new();
        let mut conflicts = vec![lpm_resolver::PeerConflictReport {
            canonical: "<peer-context-clone-cap>".to_string(),
            chosen_version: "4096".to_string(),
            unsatisfied_consumers: vec![(
                "<graph>".to_string(),
                "peer context splitting exceeded 4096 clones".to_string(),
            )],
        }];
        retain_peer_issues_for_packages_with_root(
            &mut warnings,
            &mut conflicts,
            &[],
            &HashSet::new(),
            Some(("my-app", "1.0.0")),
        );
        assert_eq!(
            conflicts.len(),
            1,
            "synthetic <peer-context-clone-cap> conflict must not be stripped"
        );
        assert_eq!(conflicts[0].canonical, "<peer-context-clone-cap>");
        assert_eq!(conflicts[0].unsatisfied_consumers.len(), 1);
    }
}
