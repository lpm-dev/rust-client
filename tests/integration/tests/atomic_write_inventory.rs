use std::fs;
use std::path::{Path, PathBuf};

use syn::visit::Visit;

#[derive(Default)]
struct RawAtomicOperations {
    writes: Vec<&'static str>,
    replacements: Vec<&'static str>,
}

impl<'ast> Visit<'ast> for RawAtomicOperations {
    fn visit_expr_call(&mut self, expression: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = expression.func.as_ref() {
            let segments: Vec<_> = path
                .path
                .segments
                .iter()
                .map(|part| part.ident.to_string())
                .collect();
            match segments.last().map(String::as_str) {
                Some("write") if segments.iter().any(|part| part == "fs") => {
                    self.writes.push("fs::write");
                }
                Some("create") if segments.iter().any(|part| part == "File") => {
                    self.writes.push("File::create");
                }
                Some("to_writer") => self.writes.push("serde to_writer"),
                Some("rename") if segments.iter().any(|part| part == "fs") => {
                    self.replacements.push("fs::rename");
                }
                Some("MoveFileExW") => self.replacements.push("MoveFileExW"),
                _ => {}
            }
        }
        syn::visit::visit_expr_call(self, expression);
    }

    fn visit_expr_method_call(&mut self, expression: &'ast syn::ExprMethodCall) {
        match expression.method.to_string().as_str() {
            "write_all" | "write_fmt" => self.writes.push("Write method"),
            "create" | "truncate" if boolean_argument(expression, true) => {
                self.writes.push("OpenOptions write configuration");
            }
            "persist" | "persist_noclobber" => self.replacements.push("tempfile persist"),
            _ => {}
        }
        syn::visit::visit_expr_method_call(self, expression);
    }

    fn visit_item_fn(&mut self, _function: &'ast syn::ItemFn) {}

    fn visit_impl_item_fn(&mut self, _function: &'ast syn::ImplItemFn) {}
}

fn boolean_argument(expression: &syn::ExprMethodCall, expected: bool) -> bool {
    matches!(
        expression.args.first(),
        Some(syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Bool(value),
            ..
        })) if value.value == expected
    )
}

struct ProductionFunctionVisitor<'a> {
    relative_path: &'a Path,
    findings: Vec<String>,
    reviewed: Vec<String>,
    in_test_module: bool,
}

impl<'a> ProductionFunctionVisitor<'a> {
    fn inspect(&mut self, name: &syn::Ident, block: &syn::Block, attributes: &[syn::Attribute]) {
        if self.in_test_module || attributes_are_test_only(attributes) {
            return;
        }

        let mut operations = RawAtomicOperations::default();
        operations.visit_block(block);
        if operations.replacements.is_empty() {
            return;
        }

        let key = format!("{}::{name}", self.relative_path.display());
        if reviewed_raw_atomic_writer(&key) {
            self.reviewed.push(key);
            return;
        }
        operations.writes.sort_unstable();
        operations.writes.dedup();
        operations.replacements.sort_unstable();
        operations.replacements.dedup();
        self.findings.push(format!(
            "{key}: writes [{}], replacements [{}]",
            operations.writes.join(", "),
            operations.replacements.join(", ")
        ));
    }
}

impl<'ast> Visit<'ast> for ProductionFunctionVisitor<'_> {
    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        let was_in_test_module = self.in_test_module;
        self.in_test_module |= attributes_are_test_only(&module.attrs);
        if let Some((_, items)) = &module.content {
            for item in items {
                self.visit_item(item);
            }
        }
        self.in_test_module = was_in_test_module;
    }

    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        self.inspect(&function.sig.ident, &function.block, &function.attrs);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        self.inspect(&function.sig.ident, &function.block, &function.attrs);
    }
}

fn attributes_are_test_only(attributes: &[syn::Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        attribute.path().is_ident("test")
            || (attribute.path().is_ident("cfg")
                && match &attribute.meta {
                    syn::Meta::List(list) => syn::parse2::<syn::Meta>(list.tokens.clone())
                        .is_ok_and(|predicate| cfg_predicate_requires_test(&predicate)),
                    _ => false,
                })
    })
}

fn cfg_predicate_requires_test(predicate: &syn::Meta) -> bool {
    match predicate {
        syn::Meta::Path(path) => path.is_ident("test"),
        syn::Meta::List(list) if list.path.is_ident("all") => list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .is_ok_and(|predicates| predicates.iter().any(cfg_predicate_requires_test)),
        syn::Meta::List(list) if list.path.is_ident("any") => list
            .parse_args_with(
                syn::punctuated::Punctuated::<syn::Meta, syn::Token![,]>::parse_terminated,
            )
            .is_ok_and(|predicates| {
                !predicates.is_empty() && predicates.iter().all(cfg_predicate_requires_test)
            }),
        syn::Meta::List(_) | syn::Meta::NameValue(_) => false,
    }
}

fn reviewed_raw_atomic_writer(key: &str) -> bool {
    REVIEWED_RAW_ATOMIC_WRITERS
        .iter()
        .any(|(reviewed, _reason)| *reviewed == key)
}

const REVIEWED_RAW_ATOMIC_WRITERS: &[(&str, &str)] = &[
    (
        "crates/lpm-cli-core/src/commands/swift_registry/signing.rs::write_root",
        "writes a pinned Swift signing root to an exclusively created NamedTempFile in the roots directory's parent and persists it into the roots directory under the roots lock; SwiftPM reads every file in that directory as a trusted root, so a temporary file there, partial or left by a crash, would fail its signature checks",
    ),
    (
        "crates/lpm-cli-approval/src/security_approval/managed_policy.rs::set_aside_windows_policy_entry",
        "renames a Windows managed policy, or its directory, that fails the policy's own checks to a fresh `.untrusted-<time>` name beside it, keeping it for the administrator, before LPM makes or writes its own; the name's nanosecond time is one nobody can have taken beforehand",
    ),
    (
        "crates/lpm-common/src/owner_only.rs::create_directory_in_place",
        "renames a directory it just created under a fresh name, with its final security, into place with MoveFileExW without MOVEFILE_REPLACE_EXISTING, so nothing already there is replaced or taken over",
    ),
    (
        "crates/lpm-inspect/src/db.rs::replace_with_owner_only_copy",
        "renames SQLite's finished backup, written into an exclusively created owner-only file beside the capture database, over a database others could open, under the capture files' lock",
    ),
    (
        "crates/lpm-cli-core/src/cli/install_timeline.rs::export_with",
        "serializes and flushes an exclusively created same-directory NamedTempFile, then publishes with persist_noclobber without replacing an existing destination",
    ),
    (
        "crates/lpm-runner/src/local_domains.rs::backup_hosts_file_once_with",
        "streams and syncs an exclusive NamedTempFile, then publishes with persist_noclobber to preserve the first backup and avoid following destination links",
    ),
    (
        "crates/lpm-audit-corpus/src/layers/l4.rs::enrich_advisor_in_place",
        "the persist method belongs to L4Cache and delegates to the shared secure writer",
    ),
    (
        "crates/lpm-cli-core/src/added_sources_state.rs::settle_existing_copy",
        "renames a source backup whose digest matches the record over the partial copy an interrupted move left at the record's new name, in the source-backup directory, and syncs the directory before the record names it",
    ),
    (
        "crates/lpm-cli-core/src/commands/remove.rs::move_path",
        "moves preflight-validated project-owned entries into an exclusively created quarantine and records each move for rollback",
    ),
    (
        "crates/lpm-cli-core/src/commands/remove.rs::restore_file",
        "moves an integrity-verified managed backup into its validated destination while retaining the open file and rollback entry",
    ),
    (
        "crates/lpm-cli-core/src/commands/remove.rs::drop",
        "restores paths recorded by the source-removal transaction after an incomplete mutation",
    ),
    (
        "crates/lpm-cli-install/src/install/workspace_project_state.rs::move_to_backup",
        "moves project-owned install state into an exclusively created rollback directory before replacement",
    ),
    (
        "crates/lpm-cli-install/src/install/workspace_project_state.rs::rollback_inner",
        "restores complete project-owned paths from the transaction's exclusively created rollback directory",
    ),
    (
        "crates/lpm-cli-core/src/commands/npm_stage.rs::download_staged_package",
        "streams into an exclusively created same-directory NamedTempFile, syncs and validates it, then publishes with persist_noclobber",
    ),
    (
        "crates/lpm-cli-core/src/commands/init.rs::create_manifest",
        "syncs an exclusively created sibling NamedTempFile, publishes with persist_noclobber, and guards rollback so existing or concurrent manifests are preserved",
    ),
    (
        "crates/lpm-cli-install/src/rebuild/build_cache/toolchain_snapshot.rs::write_snapshot",
        "NamedTempFile exclusively creates a randomized sibling before persist",
    ),
    (
        "crates/lpm-common/src/atomic_write.rs::rename_without_replacing",
        "renames an entry to a name only when nothing is there, with renameat2 RENAME_NOREPLACE, renamex_np RENAME_EXCL or MoveFileExW without MOVEFILE_REPLACE_EXISTING, so it can never replace a newer file",
    ),
    (
        "crates/lpm-runner/src/dev_session.rs::remove_record_if_unchanged_with",
        "moves a session record aside to a fresh random hidden name in the same directory before comparing it, so a record published meanwhile is never deleted; nothing is written",
    ),
    (
        "crates/lpm-sessions/src/cache_check.rs::scope_key",
        "renames a key the shared secure writer just created under a random hidden name over a key file of the wrong length; a missing key is put in place without replacing, so concurrent first uses agree",
    ),
    (
        "crates/lpm-runner/src/dev_session.rs::commit_reversible_with_directory_sync",
        "publishes a randomized same-directory staging file installed by the shared secure writer and retains the prior record for rollback",
    ),
    (
        "crates/lpm-cli-core/src/commands/run/dlx.rs::replace_runtime_entry",
        "swaps complete staged dlx entry directories with rollback while holding the dlx entry lock",
    ),
    (
        "crates/lpm-cli-self-update/src/self_update.rs::install_staged_binary_noting",
        "receives an exclusively created same-directory NamedTempFile; Windows needs a custom running-binary swap",
    ),
    (
        "crates/lpm-cli-self-update/src/self_update/sandbox_helper.rs::install_staged_helper",
        "renames an exclusively created same-directory NamedTempFile over the sandbox helper after moving a possibly running predecessor aside, with rollback",
    ),
    (
        "crates/lpm-cli-self-update/src/self_update/sandbox_helper.rs::put_back",
        "renames a possibly running helper aside and its predecessor back, as a running executable can't be replaced, restoring the swap on failure",
    ),
    (
        "crates/lpm-cli-self-update/src/self_update.rs::install_staged_macos_bundle",
        "swaps a validated app bundle and launchers from an exclusively created same-directory TempDir with rollback",
    ),
    (
        "crates/lpm-cli-self-update/src/self_update.rs::stage_verified_version_into",
        "moves a verified staged binary or macOS app bundle into an exclusively created private staging directory before publication",
    ),
    (
        "crates/lpm-cli-self-update/src/self_update/sandbox_helper.rs::persist_into_staged_dir",
        "persists a verified sandbox helper NamedTempFile into an exclusively created private version staging directory",
    ),
    (
        "crates/lpm-cli-core/src/package_manager_switch.rs::publish_staged_version_dir",
        "publishes a verified version directory from an exclusively created same-parent TempDir with rollback",
    ),
    (
        "crates/lpm-cli-core/src/commands/skills/managed.rs::commit_staged_install",
        "publishes an exclusively created skill directory transaction",
    ),
    (
        "crates/lpm-cli-core/src/commands/skills/managed.rs::rollback_staged_install",
        "restores directories owned by the skill transaction",
    ),
    (
        "crates/lpm-cli-core/src/commands/skills/managed.rs::stage_owned_removal",
        "moves an owned skill directory into the transaction for rollback",
    ),
    (
        "crates/lpm-cli-core/src/commands/skills/managed.rs::commit_target_stages",
        "publishes exclusively created skill target directories",
    ),
    (
        "crates/lpm-cli-core/src/commands/skills/managed.rs::restore_previous",
        "keeps an entry the skill target transaction moved aside beside its target when its name was taken",
    ),
    (
        "crates/lpm-cli-core/src/commands/skills/managed.rs::rollback_removed_targets",
        "restores directories owned by the skill removal transaction",
    ),
    (
        "crates/lpm-cli-core/src/commands/skills/package.rs::materialize",
        "writes are inside an exclusively created temporary directory that is published as a directory transaction",
    ),
    (
        "crates/lpm-cli-approval/src/security_approval/signed_store.rs::quarantine_security_state_file",
        "moves an existing unverified state file to a fresh quarantine name without writing a temporary leaf",
    ),
    (
        "crates/lpm-cli-install/src/triage_advisor_session.rs::classify_candidates_inner",
        "the persist method belongs to L4Cache and delegates to the shared secure writer",
    ),
    (
        "crates/lpm-common/src/atomic_write.rs::replace_file",
        "this is the platform replacement boundary of the shared secure writer",
    ),
    (
        "crates/lpm-linker/src/v2/compat_island.rs::ensure_store_compat_island",
        "writes are inside a newly created staging directory that is published as a directory transaction",
    ),
    (
        "crates/lpm-linker/src/v2/compat_island.rs::ensure_compatibility_package_copy",
        "publishes a package directory staged by the compatibility-island transaction",
    ),
    (
        "crates/lpm-plugin/src/storage.rs::publish",
        "publishes a complete managed tool directory with rollback under a stable tool lock",
    ),
    (
        "crates/lpm-registry/src/client/cache.rs::write_metadata_cache_file",
        "exclusively creates new entries and replaces existing entries from a randomized same-directory NamedTempFile while holding the per-path operation lock",
    ),
    (
        "crates/lpm-runner/src/dlx.rs::migrate_legacy_dlx_cache",
        "moves existing package directories during a cache-layout migration",
    ),
    (
        "crates/lpm-runtime/src/download.rs::install_bun_with_expected_sha256",
        "moves the extracted Bun executable within a private staging directory",
    ),
    (
        "crates/lpm-runtime/src/download.rs::rename_with_fallback",
        "performs a cross-filesystem move with copy fallback rather than an atomic file rewrite",
    ),
    (
        "crates/lpm-store/src/extraction.rs::publish_staged",
        "publishes a complete extraction directory as a directory transaction",
    ),
    (
        "crates/lpm-store/src/v2/build_cache.rs::publish_build_artifact",
        "writes are inside a build-artifact directory that is published as a directory transaction",
    ),
    (
        "crates/lpm-store/src/v2/build_cache.rs::replace_with_staged_tree",
        "swaps complete package directory trees with rollback",
    ),
    (
        "crates/lpm-store/src/v2/integrity.rs::claim_unusable_object_dir",
        "moves an object directory to a random removal claim before deletion",
    ),
    (
        "crates/lpm-store/src/v2/integrity.rs::finish_object_rename_after_collision",
        "publishes or discards a complete object directory after a concurrent directory transaction",
    ),
    (
        "crates/lpm-store/src/v2/link_preclone.rs::place",
        "moves a complete copy out of the install's private staging directory into an unpublished link-entry staging directory, after checking it is still the copy that was made; the destination never exists beforehand",
    ),
    (
        "crates/lpm-store/src/v2/link_preclone.rs::set_aside",
        "renames a whole abandoned or finished link staging directory to a fresh randomized trash name for removal; it never rewrites file contents",
    ),
    (
        "crates/lpm-store/src/v2/local_source.rs::replace_local_source_object",
        "swaps complete local-source object directories with rollback",
    ),
    (
        "crates/lpm-store/src/v2/local_source.rs::finish_local_source_object_rename",
        "publishes or discards a complete local-source object directory after a concurrent transaction",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::publish_staged_object",
        "writes are inside an object staging directory that is published as a directory transaction",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::populate_object_from_existing_tree",
        "writes are inside an object staging directory that is published as a directory transaction",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::populate_link_entry_with_stage_hook",
        "publishes a complete link-entry directory after staging",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::populate_into",
        "moves a verified scriptless object directory directly into an unpublished link-entry staging directory on non-reflink Linux volumes under the object move write lock and build-entry lock, with rollback on failure",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::promote_adopted_object_segment_for_prune",
        "moves a verified adopted link package directory back into its canonical objects/<sri> directory under the store's exclusive prune lock before deleting an orphaned link entry",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::promote_adopted_object_for_security_backfill",
        "publishes a freshly materialized copy of a verified adopted link package directory from a private staging directory back to objects/<sri> under the object move write lock so opt-in security caches are never written inside links/",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::populate_linked_directory_entry",
        "publishes a complete link-entry directory, whose package directory links a local folder, after staging it under the entry's build lock",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::set_aside_abandoned_stream_staging",
        "renames a whole abandoned streamed-object staging directory, whose lock the sweep holds, to a fresh randomized trash name for removal; it never rewrites file contents",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::finish_entry_swap",
        "publishes a staged link entry and attempts to restore the previous entry on failure",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::move_entry_aside",
        "moves a complete link-entry directory to a sibling before replacing it",
    ),
    (
        "crates/lpm-store/src/v2/store.rs::swap_into_place_by_renames",
        "swaps a complete staged link-entry directory for the published one, which it moves to a randomized sibling first and puts back if the swap fails; it never rewrites file contents",
    ),
    (
        "crates/lpm-store/src/v3/cas.rs::quarantine_entry",
        "moves a corrupt CAS entry to a randomized quarantine path without rewriting its contents",
    ),
    (
        "crates/lpm-store/src/gc.rs::retire_store_entry",
        "moves an unreferenced or expired store directory to a fresh randomized `.gc-retiring.` sibling under the publication lock so subtree removal can run outside the lock without clobbering live entries",
    ),
    (
        "crates/lpm-store/src/v3/cas.rs::ensure_materialized_entry",
        "publishes a complete materialized tree from a randomized private staging directory",
    ),
    (
        "crates/lpm-store/src/v3/cas.rs::stage",
        "moves a duplicate object file aside to a randomized rollback backup before hardlinking the CAS blob into its path",
    ),
    (
        "crates/lpm-store/src/v3/cas.rs::rollback",
        "restores a duplicate object file from its randomized rollback backup when CAS blob validation fails",
    ),
    (
        "crates/lpm-store/src/v3/cas.rs::drop",
        "restores a duplicate object file from its randomized rollback backup if validation exits early without committing",
    ),
    (
        "crates/lpm-cli-infra/src/cron/ops.rs::migrate_job_history_and_logs",
        "moves existing cron run-history and per-job log directory to the new derived job ID when --cwd changes a job's scope under the cron ops lock without rewriting file contents",
    ),
];

fn rust_sources(root: &Path, sources: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.is_dir() {
            rust_sources(&path, sources)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            sources.push(path);
        }
    }
    Ok(())
}

#[test]
fn production_atomic_rewrites_use_exclusive_temporary_files() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("integration crate must live under tests/integration");
    let crates = repository.join("crates");
    let mut sources = Vec::new();
    rust_sources(&crates, &mut sources).expect("enumerate Rust sources");
    sources.sort_unstable();

    let mut findings = Vec::new();
    let mut reviewed = std::collections::BTreeSet::new();
    for source in sources {
        let relative_path = source
            .strip_prefix(repository)
            .expect("source must be below repository root");
        let contents = fs::read_to_string(&source)
            .unwrap_or_else(|error| panic!("read {}: {error}", relative_path.display()));
        let syntax = syn::parse_file(&contents)
            .unwrap_or_else(|error| panic!("parse {}: {error}", relative_path.display()));
        let mut visitor = ProductionFunctionVisitor {
            relative_path,
            findings: Vec::new(),
            reviewed: Vec::new(),
            in_test_module: false,
        };
        visitor.visit_file(&syntax);
        findings.extend(visitor.findings);
        reviewed.extend(visitor.reviewed);
    }

    let stale_allowlist: Vec<_> = REVIEWED_RAW_ATOMIC_WRITERS
        .iter()
        .filter(|(key, reason)| reason.is_empty() || !reviewed.contains(*key))
        .map(|(key, _)| *key)
        .collect();
    assert!(
        stale_allowlist.is_empty(),
        "reviewed raw-replacement inventory contains stale or unexplained entries:\n{}",
        stale_allowlist.join("\n")
    );
    assert!(
        findings.is_empty(),
        "production code contains raw replacements outside the reviewed inventory:\n{}",
        findings.join("\n")
    );
}

#[test]
fn cfg_with_a_production_branch_is_not_test_only() {
    let attribute: syn::Attribute = syn::parse_quote!(#[cfg(any(not(target_os = "macos"), test))]);

    assert!(!attributes_are_test_only(&[attribute]));
}

#[test]
fn cfg_all_branch_that_requires_test_is_test_only() {
    let attribute: syn::Attribute = syn::parse_quote!(#[cfg(all(unix, test))]);

    assert!(attributes_are_test_only(&[attribute]));
}
