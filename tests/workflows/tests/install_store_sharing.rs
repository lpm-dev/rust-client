//! Workflow coverage for what two projects share in one package store.

#[allow(unused_imports)]
use crate::support;

use std::path::{Path, PathBuf};

use lpm_common::integrity::{HashAlgorithm, Integrity};
use support::mock_registry::{MockRegistry, make_tarball_from_pkg_json};
use support::{TempProject, lpm_with_registry, write_signed_unlock_for};
use wiremock::matchers::{method, path};
use wiremock::{Mock, ResponseTemplate};

/// Project folders under one home, so they install into one package store.
struct Neighbours {
    holder: TempProject,
}

impl Neighbours {
    fn new() -> Self {
        let holder = TempProject::empty("{}");
        std::fs::remove_file(holder.path().join("package.json")).unwrap();
        Self { holder }
    }

    fn dir(&self, project: &str) -> PathBuf {
        self.holder.path().join(project)
    }

    fn write(&self, project: &str, rel_path: &str, content: &str) {
        self.holder
            .write_file(&format!("{project}/{rel_path}"), content);
    }

    fn install(&self, project: &str, registry: &MockRegistry) {
        self.install_with(project, registry, &[]);
    }

    fn install_with(&self, project: &str, registry: &MockRegistry, options: &[&str]) {
        lpm_with_registry(&self.holder, &registry.url())
            .current_dir(self.dir(project))
            .args(["install", "--no-skills", "--no-security-summary"])
            .args(options)
            .assert()
            .success();
    }

    fn forget_registry_answers(&self) {
        match std::fs::remove_dir_all(self.holder.cache_dir()) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => panic!("{error}"),
            _ => {}
        }
    }

    /// The file a project's own code would load from one of its packages.
    fn installed(&self, project: &str, rel_path: &str) -> String {
        let path = self.dir(project).join("node_modules").join(rel_path);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }

    /// Where a project's `node_modules/<package>` leads once links are followed.
    fn store_entry(&self, project: &str, package: &str) -> PathBuf {
        let path = self.dir(project).join("node_modules").join(package);
        path.canonicalize().unwrap_or_else(|err| {
            panic!(
                "canonicalize {} (read_link={:?}): {err}",
                path.display(),
                std::fs::read_link(&path)
            )
        })
    }

    /// The `<name>@<version>+<digest>` directory name inside `node_modules/.lpm/`.
    fn link_key_name(&self, project: &str, package: &str) -> String {
        let entry = self.store_entry(project, package);
        let up = if package.contains('/') { 3 } else { 2 };
        entry
            .ancestors()
            .nth(up)
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    /// Copy a project-local link entry into `~/.lpm/store/v2/links/<key>` so
    /// `lpm store verify --deep` legacy global-link checks stay under test.
    fn mirror_link_into_global_v2_links(&self, project_link_dir: &Path) -> PathBuf {
        let links_root = self.holder.home().join(".lpm/store/v2/links");
        std::fs::create_dir_all(&links_root).unwrap();
        let dest = links_root.join(project_link_dir.file_name().unwrap());
        if dest.exists() {
            std::fs::remove_dir_all(&dest).unwrap();
        }
        copy_tree_for_test(project_link_dir, &dest);
        // Project-local stores consolidate link metadata in `<store>/.store-index`
        // rather than writing per-entry `.lpm-link-meta.json` sidecars; global
        // `v2/links/<key>` entries require the per-entry sidecar for `--deep`.
        if !dest.join(lpm_store::v2::LINK_META_FILENAME).is_file()
            && let Ok(meta) = lpm_store::v2::LinkMeta::read_from(project_link_dir)
        {
            meta.write_to(&dest).unwrap();
        }
        dest
    }

    /// Where a package's own code would find `dependency`.
    fn dependency_of(&self, project: &str, package: &str, dependency: &str) -> PathBuf {
        self.store_entry(project, package)
            .parent()
            .map(Path::to_path_buf)
            .unwrap()
            .join(dependency)
    }

    /// The file a package's own code would load from its dependency.
    fn seen_by(&self, project: &str, package: &str, dependency_file: &str) -> String {
        let path = self.dependency_of(project, package, dependency_file);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
    }
}

async fn serve_family(registry: &MockRegistry, parent: &[u8], child_owner: &str) {
    registry
        .with_package_and_deps(
            "parent",
            "1.0.0",
            parent,
            serde_json::json!({ "child": "1.0.0" }),
        )
        .await;
    registry
        .with_package("child", "1.0.0", &owned_package("child", child_owner))
        .await;
}

/// Serves a version as registries did before `dist.integrity`: with a SHA-1
/// `shasum` only.
async fn serve_by_shasum(registry: &MockRegistry, name: &str, tarball: &[u8]) {
    let metadata = serde_json::json!({
        "name": name,
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": name,
                "version": "1.0.0",
                "dist": {
                    "tarball": registry.tarball_url(name, "1.0.0"),
                    "shasum": hex::encode(Integrity::from_bytes(HashAlgorithm::Sha1, tarball).hash),
                },
            }
        },
        "time": { "1.0.0": "2025-01-01T00:00:00.000Z" },
    });
    for metadata_path in [format!("/api/registry/{name}"), format!("/{name}")] {
        Mock::given(method("GET"))
            .and(path(metadata_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(metadata.clone()))
            .mount(registry.server())
            .await;
    }
    Mock::given(method("GET"))
        .and(path(MockRegistry::tarball_path(name, "1.0.0")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(tarball.to_vec())
                .insert_header("content-type", "application/octet-stream"),
        )
        .mount(registry.server())
        .await;
}

fn owned_package(name: &str, owner: &str) -> Vec<u8> {
    make_tarball_from_pkg_json(
        serde_json::json!({ "name": name, "version": "1.0.0" }),
        &[("owner.txt", owner.as_bytes())],
    )
}

#[tokio::test]
async fn projects_with_a_local_package_at_the_same_relative_path_keep_their_own_files() {
    let registry = MockRegistry::start().await;
    let neighbours = Neighbours::new();
    for project in ["first", "second"] {
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"local-lib":"file:./local-lib"}}"#,
        );
        neighbours.write(
            project,
            "local-lib/package.json",
            r#"{"name":"local-lib","version":"1.0.0"}"#,
        );
        neighbours.write(project, "local-lib/owner.txt", project);
    }

    neighbours.install("first", &registry);
    neighbours.install("second", &registry);

    assert_eq!(
        neighbours.installed("first", "local-lib/owner.txt"),
        "first"
    );
    assert_eq!(
        neighbours.installed("second", "local-lib/owner.txt"),
        "second"
    );

    std::fs::remove_dir_all(neighbours.dir("first").join("node_modules")).unwrap();
    neighbours.install("first", &registry);

    assert_eq!(
        neighbours.installed("first", "local-lib/owner.txt"),
        "first"
    );
    assert_eq!(
        neighbours.installed("second", "local-lib/owner.txt"),
        "second"
    );
}

#[tokio::test]
async fn projects_installing_one_version_from_two_registries_keep_their_own_bytes() {
    let neighbours = Neighbours::new();
    let mut registries = Vec::new();
    for project in ["first", "second"] {
        let registry = MockRegistry::start().await;
        registry
            .with_package("same-name", "1.0.0", &owned_package("same-name", project))
            .await;
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"same-name":"1.0.0"}}"#,
        );
        registries.push(registry);
    }

    neighbours.install("first", &registries[0]);
    neighbours.forget_registry_answers();
    neighbours.install("second", &registries[1]);

    assert_eq!(
        neighbours.installed("first", "same-name/owner.txt"),
        "first"
    );
    assert_eq!(
        neighbours.installed("second", "same-name/owner.txt"),
        "second"
    );
}

#[tokio::test]
async fn a_package_keeps_the_dependency_bytes_its_project_installed() {
    let registry = MockRegistry::start().await;
    let neighbours = Neighbours::new();
    let parent = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "parent",
            "version": "1.0.0",
            "dependencies": { "child": "1.0.0" },
        }),
        &[],
    );
    for project in ["first", "second"] {
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"parent":"1.0.0"}}"#,
        );
    }

    serve_family(&registry, &parent, "first").await;
    neighbours.install("first", &registry);

    // The registry now serves other bytes for the dependency's version, as a
    // lockfile written elsewhere can name them too.
    registry.server().reset().await;
    serve_family(&registry, &parent, "second").await;
    neighbours.forget_registry_answers();
    neighbours.install("second", &registry);

    assert_eq!(
        neighbours.seen_by("first", "parent", "child/owner.txt"),
        "first"
    );
    assert_eq!(
        neighbours.seen_by("second", "parent", "child/owner.txt"),
        "second"
    );
}

#[tokio::test]
async fn projects_installing_the_same_bytes_share_one_store_entry() {
    let registry = MockRegistry::start().await;
    registry
        .with_package("same-bytes", "1.0.0", &owned_package("same-bytes", "both"))
        .await;
    let neighbours = Neighbours::new();
    for project in ["first", "second"] {
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"same-bytes":"1.0.0"}}"#,
        );
        neighbours.install(project, &registry);
    }

    assert_ne!(
        neighbours.store_entry("first", "same-bytes"),
        neighbours.store_entry("second", "same-bytes"),
        "each project owns its own project-local virtual store entry"
    );
    assert_eq!(
        neighbours.link_key_name("first", "same-bytes"),
        neighbours.link_key_name("second", "same-bytes"),
        "projects installing identical bytes derive the same graph key"
    );
    let objects_dir = neighbours.holder.home().join(".lpm/store/v2/objects");
    let object_count = std::fs::read_dir(&objects_dir)
        .unwrap()
        .flatten()
        .filter(|entry| {
            entry.path().is_dir() && entry.file_name().to_string_lossy().starts_with("sha")
        })
        .count();
    assert_eq!(
        object_count, 1,
        "global store should retain one shared immutable object for identical bytes"
    );
}

#[tokio::test]
async fn a_package_declared_by_shasum_keeps_its_entry_through_a_build_and_the_next_install() {
    let registry = MockRegistry::start().await;
    serve_by_shasum(&registry, "legacy", &owned_package("legacy", "legacy")).await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "built",
                "version": "1.0.0",
                "dependencies": { "legacy": "1.0.0" },
                "scripts": { "postinstall": "node build.js" },
            }),
            &[(
                "build.js",
                b"require('fs').writeFileSync('built.txt', 'ok');\n",
            )],
        )
        .await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "first",
        "package.json",
        r#"{"name":"consumer","version":"1.0.0","dependencies":{"built":"1.0.0"},"lpm":{"trustedDependencies":["built"]}}"#,
    );
    let install_and_build = || {
        write_signed_unlock_for(
            &neighbours.holder,
            &neighbours.dir("first"),
            &["sandbox-none", "trust-bulk-approve"],
        );
        neighbours.install_with("first", &registry, &["--no-sandbox", "--auto-build"]);
        assert_eq!(neighbours.installed("first", "built/built.txt"), "ok");
        [
            neighbours.store_entry("first", "built"),
            neighbours
                .dependency_of("first", "built", "legacy")
                .canonicalize()
                .unwrap(),
        ]
    };

    let entries = install_and_build();
    assert_eq!(
        neighbours.seen_by("first", "built", "legacy/owner.txt"),
        "legacy"
    );

    std::fs::remove_dir_all(neighbours.dir("first").join("node_modules")).unwrap();
    assert_eq!(install_and_build(), entries);
}

#[tokio::test]
async fn isolated_and_linked_installs_share_the_same_store_link_entry() {
    let registry = MockRegistry::start().await;
    registry
        .with_package("shared-mod", "1.0.0", &owned_package("shared-mod", "both"))
        .await;
    let neighbours = Neighbours::new();
    for project in ["isolated-proj", "linked-proj"] {
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"shared-mod":"1.0.0"}}"#,
        );
    }

    neighbours.install_with("isolated-proj", &registry, &["--linker=isolated"]);
    neighbours.install_with("linked-proj", &registry, &["--linker=linked"]);

    assert_eq!(
        neighbours.link_key_name("isolated-proj", "shared-mod"),
        neighbours.link_key_name("linked-proj", "shared-mod"),
        "isolated and linked virtual-store linkers should derive the same v2 graph key"
    );
}

/// Where a generator such as `prisma generate` writes: a folder beside the
/// package's scope, which the package's own code loads by name.
fn write_beside_scope(neighbours: &Neighbours, project: &str, package: &str, content: &str) {
    let scope = neighbours.store_entry(project, package);
    let modules = scope.parent().unwrap().parent().unwrap();
    std::fs::create_dir_all(modules.join(".prisma/client")).unwrap();
    std::fs::write(modules.join(".prisma/client/index.js"), content).unwrap();
}

fn read_beside_scope(neighbours: &Neighbours, project: &str, package: &str) -> Option<String> {
    let scope = neighbours.store_entry(project, package);
    let modules = scope.parent().unwrap().parent().unwrap();
    std::fs::read_to_string(modules.join(".prisma/client/index.js")).ok()
}

async fn serve_prisma_client(registry: &MockRegistry) {
    registry
        .with_package(
            "@prisma/client",
            "6.0.0",
            &make_tarball_from_pkg_json(
                serde_json::json!({ "name": "@prisma/client", "version": "6.0.0" }),
                &[(
                    "default.js",
                    b"module.exports = require('.prisma/client/index.js');\n",
                )],
            ),
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "auth-adapter",
                "version": "1.0.0",
                "peerDependencies": { "@prisma/client": ">=6" },
            }),
            &[],
        )
        .await;
}

const PRISMA_APP: &str = r#"{"name":"app","version":"1.0.0","dependencies":{"@prisma/client":"6.0.0","auth-adapter":"1.0.0"}}"#;

#[tokio::test]
async fn code_generated_beside_prisma_client_stays_in_the_project_that_generated_it() {
    let registry = MockRegistry::start().await;
    serve_prisma_client(&registry).await;
    let neighbours = Neighbours::new();
    for project in ["first", "second"] {
        neighbours.write(project, "package.json", PRISMA_APP);
        neighbours.install(project, &registry);
        write_beside_scope(&neighbours, project, "@prisma/client", project);
    }

    for project in ["first", "second"] {
        assert_eq!(
            read_beside_scope(&neighbours, project, "@prisma/client").as_deref(),
            Some(project)
        );
        assert_eq!(
            neighbours
                .dependency_of(project, "auth-adapter", "@prisma/client")
                .canonicalize()
                .unwrap(),
            neighbours.store_entry(project, "@prisma/client"),
            "a package that loads Prisma Client loads {project}'s copy"
        );
    }
}

#[tokio::test]
async fn generated_code_stays_in_unshared_packages_until_a_forced_install() {
    let registry = MockRegistry::start().await;
    serve_prisma_client(&registry).await;
    registry
        .with_package(
            "kysely-codegen",
            "1.0.0",
            &make_tarball_from_pkg_json(
                serde_json::json!({ "name": "kysely-codegen", "version": "1.0.0" }),
                &[("dist/index.js", b"module.exports = {};\n")],
            ),
        )
        .await;
    registry
        .with_package("added", "1.0.0", &owned_package("added", "added"))
        .await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "first",
        "package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"@prisma/client":"6.0.0","kysely-codegen":"1.0.0"}}"#,
    );
    neighbours.install("first", &registry);
    write_beside_scope(&neighbours, "first", "@prisma/client", "generated");
    let types = neighbours
        .store_entry("first", "kysely-codegen")
        .join("db.d.ts");
    std::fs::write(&types, "export interface DB {}\n").unwrap();

    neighbours.install_with("first", &registry, &["added"]);

    assert_eq!(neighbours.installed("first", "added/owner.txt"), "added");
    assert_eq!(
        read_beside_scope(&neighbours, "first", "@prisma/client").as_deref(),
        Some("generated")
    );
    assert_eq!(
        neighbours.installed("first", "kysely-codegen/db.d.ts"),
        "export interface DB {}\n"
    );

    neighbours.install_with("first", &registry, &["--force"]);

    assert_eq!(
        read_beside_scope(&neighbours, "first", "@prisma/client"),
        None,
        "a forced install starts from the registry's files"
    );
    assert!(!types.exists());
}

#[tokio::test]
async fn workspace_members_load_one_copy_of_prisma_client() {
    let registry = MockRegistry::start().await;
    serve_prisma_client(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "monorepo",
        "package.json",
        r#"{"name":"monorepo","private":true,"workspaces":["packages/*"]}"#,
    );
    for member in ["db", "web"] {
        neighbours.write(
            "monorepo",
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{"name":"{member}","version":"1.0.0","dependencies":{{"@prisma/client":"6.0.0"}}}}"#
            ),
        );
    }
    neighbours.write("other", "package.json", PRISMA_APP);
    neighbours.install_with("monorepo", &registry, &["--recursive"]);
    neighbours.install("other", &registry);

    let copy = neighbours.store_entry("monorepo/packages/db", "@prisma/client");
    assert_eq!(
        neighbours.store_entry("monorepo/packages/web", "@prisma/client"),
        copy
    );
    assert_ne!(neighbours.store_entry("other", "@prisma/client"), copy);

    write_beside_scope(
        &neighbours,
        "monorepo/packages/db",
        "@prisma/client",
        "generated",
    );
    neighbours.write(
        "monorepo",
        "packages/web/package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"@prisma/client":"6.0.0","auth-adapter":"1.0.0"}}"#,
    );
    neighbours.install_with("monorepo", &registry, &["--recursive"]);
    for member in ["db", "web"] {
        assert_eq!(
            read_beside_scope(
                &neighbours,
                &format!("monorepo/packages/{member}"),
                "@prisma/client"
            )
            .as_deref(),
            Some("generated"),
            "{member}, after another member got a dependency"
        );
    }
}

#[tokio::test]
async fn a_member_that_gets_a_tool_that_rewrites_a_package_gets_its_own_copy_in_that_install() {
    let registry = MockRegistry::start().await;
    for name in ["typescript", "ts-patch"] {
        registry
            .with_package(name, "1.0.0", &owned_package(name, "registry"))
            .await;
    }
    let neighbours = Neighbours::new();
    neighbours.write(
        "monorepo",
        "package.json",
        r#"{"name":"monorepo","private":true,"workspaces":["packages/*"]}"#,
    );
    for manifest in ["monorepo/packages/web", "plain"] {
        neighbours.write(
            manifest,
            "package.json",
            r#"{"name":"web","version":"1.0.0","dependencies":{"typescript":"1.0.0"}}"#,
        );
    }
    neighbours.install("plain", &registry);
    neighbours.install_with("monorepo", &registry, &["--recursive"]);
    let shared_key = neighbours.link_key_name("plain", "typescript");
    let member = "monorepo/packages/web";
    assert_eq!(neighbours.link_key_name(member, "typescript"), shared_key);

    neighbours.install_with(member, &registry, &["-D", "ts-patch@1.0.0"]);

    assert_ne!(neighbours.link_key_name(member, "typescript"), shared_key);
}

#[tokio::test]
async fn a_manifest_may_spell_the_names_that_unshare_a_package_with_json_escapes() {
    let registry = MockRegistry::start().await;
    for name in ["typescript", "@effect/language-service"] {
        registry
            .with_package(name, "1.0.0", &owned_package(name, "registry"))
            .await;
    }
    let neighbours = Neighbours::new();
    for (project, extra) in [
        ("plain", ""),
        (
            "tool",
            r#","devDependencies":{"@effect\/language-service":"1.0.0"}"#,
        ),
        (
            "listed",
            r#","lpm":{"unshared\u0050ackages":["typescript"]}"#,
        ),
    ] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"app","version":"1.0.0","dependencies":{{"typescript":"1.0.0"}}{extra}}}"#
            ),
        );
        neighbours.install(project, &registry);
    }

    let shared = neighbours.store_entry("plain", "typescript");
    for project in ["tool", "listed"] {
        assert_ne!(
            neighbours.store_entry(project, "typescript"),
            shared,
            "{project}"
        );
    }
}

#[tokio::test]
async fn a_package_listed_in_unshared_packages_is_the_projects_own() {
    let registry = MockRegistry::start().await;
    for name in ["edited", "@acme/edited", "untouched"] {
        registry
            .with_package(name, "1.0.0", &owned_package(name, "registry"))
            .await;
    }
    let neighbours = Neighbours::new();
    for project in ["first", "second"] {
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"edited":"1.0.0","@acme/edited":"1.0.0","untouched":"1.0.0"},"lpm":{"unsharedPackages":["edited","@acme/*"]}}"#,
        );
        neighbours.install(project, &registry);
    }

    for package in ["edited", "@acme/edited"] {
        assert_ne!(
            neighbours.link_key_name("first", package),
            neighbours.link_key_name("second", package),
            "{package}"
        );
    }
    assert_eq!(
        neighbours.link_key_name("first", "untouched"),
        neighbours.link_key_name("second", "untouched")
    );
}

#[tokio::test]
async fn listing_an_installed_package_in_unshared_packages_links_the_projects_own_copy() {
    let registry = MockRegistry::start().await;
    registry
        .with_package("edited", "1.0.0", &owned_package("edited", "registry"))
        .await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "first",
        "package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"edited":"1.0.0"}}"#,
    );
    neighbours.install("first", &registry);
    let shared = neighbours.store_entry("first", "edited");

    neighbours.write(
        "first",
        "package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"edited":"1.0.0"},"lpm":{"unsharedPackages":["edited"]}}"#,
    );
    neighbours.install("first", &registry);

    assert_ne!(neighbours.store_entry("first", "edited"), shared);
}

/// Serves `kysely-codegen`, and `wrapper`, which depends on it.
async fn serve_generator_behind_a_wrapper(registry: &MockRegistry) {
    registry
        .with_package(
            "kysely-codegen",
            "1.0.0",
            &owned_package("kysely-codegen", "registry"),
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "wrapper",
                "version": "1.0.0",
                "dependencies": { "kysely-codegen": "1.0.0" },
            }),
            &[],
        )
        .await;
}

const GENERATOR_APP: &str =
    r#"{"name":"app","version":"1.0.0","dependencies":{"kysely-codegen":"1.0.0"}}"#;

fn generate(neighbours: &Neighbours, project: &str) {
    let types = neighbours
        .store_entry(project, "kysely-codegen")
        .join("db.d.ts");
    std::fs::write(types, project).unwrap();
}

fn generated(neighbours: &Neighbours, project: &str) -> Option<String> {
    let types = neighbours
        .store_entry(project, "kysely-codegen")
        .join("db.d.ts");
    std::fs::read_to_string(types).ok()
}

#[cfg(unix)]
#[tokio::test]
async fn a_copied_project_gets_its_own_copy_of_a_generated_package_deep_in_its_tree() {
    let registry = MockRegistry::start().await;
    serve_generator_behind_a_wrapper(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "first",
        "package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"wrapper":"1.0.0"}}"#,
    );
    neighbours.install("first", &registry);
    let copied = std::process::Command::new("cp")
        .arg("-Rp")
        .args([neighbours.dir("first"), neighbours.dir("copy")])
        .status()
        .unwrap();
    assert!(copied.success());

    for _ in 0..2 {
        for project in ["copy", "first"] {
            neighbours.install(project, &registry);
        }
    }

    let entry = |project| {
        neighbours
            .dependency_of(project, "wrapper", "kysely-codegen")
            .canonicalize()
            .unwrap()
    };
    assert_ne!(entry("copy"), entry("first"));
}

#[tokio::test]
async fn a_moved_project_keeps_what_its_tools_generated_and_a_new_one_in_its_place_starts_fresh() {
    let registry = MockRegistry::start().await;
    serve_generator_behind_a_wrapper(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write("first", "package.json", GENERATOR_APP);
    neighbours.install("first", &registry);
    generate(&neighbours, "first");

    std::fs::rename(neighbours.dir("first"), neighbours.dir("moved")).unwrap();
    neighbours.write("first", "package.json", GENERATOR_APP);
    neighbours.install("first", &registry);
    neighbours.install("moved", &registry);

    assert_eq!(generated(&neighbours, "first"), None);
    assert_eq!(generated(&neighbours, "moved").as_deref(), Some("first"));
}

#[cfg(unix)]
#[tokio::test]
async fn a_backup_put_back_where_a_moved_project_was_gets_its_own_copy() {
    let registry = MockRegistry::start().await;
    serve_generator_behind_a_wrapper(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write("first", "package.json", GENERATOR_APP);
    neighbours.install("first", &registry);
    generate(&neighbours, "first");
    let copied = std::process::Command::new("cp")
        .arg("-Rp")
        .args([neighbours.dir("first"), neighbours.dir("backup")])
        .status()
        .unwrap();
    assert!(copied.success());

    std::fs::rename(neighbours.dir("first"), neighbours.dir("moved")).unwrap();
    neighbours.install("moved", &registry);
    std::fs::rename(neighbours.dir("backup"), neighbours.dir("first")).unwrap();
    for _ in 0..2 {
        neighbours.install("first", &registry);
        neighbours.install("moved", &registry);
    }

    assert_eq!(generated(&neighbours, "moved").as_deref(), Some("first"));
    assert_ne!(
        neighbours.store_entry("first", "kysely-codegen"),
        neighbours.store_entry("moved", "kysely-codegen")
    );
}

#[tokio::test]
async fn an_install_after_node_modules_was_deleted_starts_from_the_registrys_files() {
    let registry = MockRegistry::start().await;
    serve_generator_behind_a_wrapper(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write("first", "package.json", GENERATOR_APP);
    neighbours.install("first", &registry);
    generate(&neighbours, "first");

    std::fs::remove_dir_all(neighbours.dir("first").join("node_modules")).unwrap();
    neighbours.install("first", &registry);

    assert_eq!(generated(&neighbours, "first"), None);
}

#[tokio::test]
async fn a_command_that_only_writes_the_lockfile_creates_no_node_modules() {
    let registry = MockRegistry::start().await;
    serve_generator_behind_a_wrapper(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write("first", "package.json", GENERATOR_APP);
    neighbours.install("first", &registry);
    let modules = neighbours.dir("first").join("node_modules");
    std::fs::remove_dir_all(&modules).unwrap();

    lpm_with_registry(&neighbours.holder, &registry.url())
        .current_dir(neighbours.dir("first"))
        .args(["dedupe", "--lockfile-only"])
        .assert()
        .success();

    assert!(!modules.exists());
}

#[tokio::test]
async fn a_project_nested_in_a_workspace_member_has_its_own_copies() {
    let registry = MockRegistry::start().await;
    serve_generator_behind_a_wrapper(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "monorepo",
        "package.json",
        r#"{"name":"monorepo","private":true,"workspaces":["packages/*"]}"#,
    );
    let projects = [
        "monorepo/packages/web",
        "monorepo/packages/web/fixture",
        "monorepo/packages/web/other",
    ];
    for project in projects {
        neighbours.write(project, "package.json", GENERATOR_APP);
        neighbours.install_with(project, &registry, &["--no-recursive"]);
    }

    let entries = projects.map(|project| neighbours.store_entry(project, "kysely-codegen"));
    assert_ne!(entries[0], entries[1]);
    assert_ne!(entries[0], entries[2]);
    assert_ne!(entries[1], entries[2]);
}

#[tokio::test]
async fn a_package_installed_under_another_name_is_unshared_by_that_name() {
    let registry = MockRegistry::start().await;
    serve_patched_packages(&registry).await;
    let neighbours = Neighbours::new();
    let manifest = |extra: serde_json::Value| {
        let mut manifest = serde_json::json!({
            "name": "app",
            "version": "1.0.0",
            "dependencies": { "custom": "npm:lib@1.0.0" },
        });
        manifest
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        manifest.to_string()
    };
    neighbours.write("plain", "package.json", &manifest(serde_json::json!({})));
    neighbours.write(
        "listed",
        "package.json",
        &manifest(serde_json::json!({ "lpm": { "unsharedPackages": ["custom"] } })),
    );
    neighbours.write(
        "patched",
        "package.json",
        &manifest(serde_json::json!({ "scripts": { "patch": "patch-package" } })),
    );
    neighbours.write("patched", "patches/custom+1.0.0.patch", "// patched\n");
    for project in ["plain", "listed", "patched"] {
        neighbours.install(project, &registry);
    }

    let shared = neighbours.store_entry("plain", "custom");
    for project in ["listed", "patched"] {
        assert_ne!(
            neighbours.store_entry(project, "custom"),
            shared,
            "{project}"
        );
    }
}

#[tokio::test]
async fn a_package_that_another_one_installs_under_a_name_is_unshared_by_that_name() {
    let registry = MockRegistry::start().await;
    serve_patched_packages(&registry).await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "wrapper",
                "version": "1.0.0",
                "dependencies": { "custom": "npm:lib@1.0.0" },
            }),
            &[],
        )
        .await;
    let neighbours = Neighbours::new();
    for project in ["first", "second"] {
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"app","version":"1.0.0","dependencies":{"wrapper":"1.0.0"},"lpm":{"unsharedPackages":["custom"]}}"#,
        );
    }
    let entry = |project| {
        neighbours
            .dependency_of(project, "wrapper", "custom")
            .canonicalize()
            .unwrap()
    };
    for from_lockfile in [false, true] {
        for project in ["first", "second"] {
            if from_lockfile {
                std::fs::remove_dir_all(neighbours.dir(project).join("node_modules")).unwrap();
            }
            neighbours.install(project, &registry);
        }

        assert_ne!(
            entry("first"),
            entry("second"),
            "from the lockfile: {from_lockfile}"
        );
    }
}

/// Stands in for patch-package: appends each patch's text to `index.js` of
/// the package its file name gives, once.
const PATCH_PACKAGE_BIN: &[u8] = br#"#!/usr/bin/env node
const fs = require('fs');
for (const file of fs.readdirSync('patches')) {
  const name = file.replace(/\+\d+\.\d+\.\d+(\.dev)?\.patch$/, '').replace('+', '/');
  const target = `node_modules/${name}/index.js`;
  const patch = fs.readFileSync(`patches/${file}`, 'utf8');
  const source = fs.readFileSync(target, 'utf8');
  if (source.includes('patched') && !source.includes(patch)) {
    console.error(`Failed to apply patch for package ${name}`);
    process.exit(1);
  }
  if (!source.includes(patch)) fs.writeFileSync(target, source + patch);
  fs.writeFileSync(`node_modules/${name}/.patch-package.json`, '{}');
}
"#;

async fn serve_patched_packages(registry: &MockRegistry) {
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "patch-package",
                "version": "8.0.1",
                "bin": { "patch-package": "patch.js" },
            }),
            &[("patch.js", PATCH_PACKAGE_BIN)],
        )
        .await;
    for name in ["lib", "@acme/lib", "added"] {
        registry
            .with_package(name, "1.0.0", &owned_package(name, "registry"))
            .await;
    }
}

const PATCHED_APP: &str = r#"{"name":"patched","version":"1.0.0","scripts":{"postinstall":"patch-package"},"dependencies":{"lib":"1.0.0","@acme/lib":"1.0.0"},"devDependencies":{"patch-package":"8.0.1"}}"#;
const PLAIN_APP: &str =
    r#"{"name":"plain","version":"1.0.0","dependencies":{"lib":"1.0.0","@acme/lib":"1.0.0"}}"#;

fn write_patched_app(neighbours: &Neighbours) {
    neighbours.write("patched", "package.json", PATCHED_APP);
    neighbours.write("patched", "patches/lib+1.0.0.patch", "// patched lib\n");
    neighbours.write(
        "patched",
        "patches/@acme+lib+1.0.0.dev.patch",
        "// patched scoped lib\n",
    );
}

fn assert_only_the_patched_app_is_patched(neighbours: &Neighbours) {
    for package in ["lib", "@acme/lib"] {
        let file = format!("{package}/index.js");
        assert!(
            neighbours
                .installed("patched", &file)
                .contains("// patched"),
            "{package} lost its patch"
        );
        assert!(
            !neighbours.installed("plain", &file).contains("// patched"),
            "{package} carries another project's patch"
        );
    }
}

#[tokio::test]
async fn a_patch_package_patch_survives_another_projects_install() {
    let registry = MockRegistry::start().await;
    serve_patched_packages(&registry).await;
    let neighbours = Neighbours::new();
    write_patched_app(&neighbours);
    neighbours.write("plain", "package.json", PLAIN_APP);

    neighbours.install("patched", &registry);
    neighbours.install("plain", &registry);

    assert_only_the_patched_app_is_patched(&neighbours);
}

#[tokio::test]
async fn a_patch_package_patch_stays_out_of_projects_installed_earlier() {
    let registry = MockRegistry::start().await;
    serve_patched_packages(&registry).await;
    let neighbours = Neighbours::new();
    write_patched_app(&neighbours);
    neighbours.write("plain", "package.json", PLAIN_APP);

    neighbours.install("plain", &registry);
    neighbours.install("patched", &registry);

    assert_only_the_patched_app_is_patched(&neighbours);
}

#[tokio::test]
async fn an_edited_patch_package_patch_applies_to_a_fresh_copy() {
    let registry = MockRegistry::start().await;
    serve_patched_packages(&registry).await;
    let neighbours = Neighbours::new();
    write_patched_app(&neighbours);
    neighbours.install("patched", &registry);

    neighbours.write("patched", "patches/lib+1.0.0.patch", "// patched again\n");
    neighbours.install("patched", &registry);

    let source = neighbours.installed("patched", "lib/index.js");
    assert!(source.contains("// patched again"), "{source}");
    assert!(!source.contains("// patched lib"), "{source}");
}

#[tokio::test]
async fn a_workspace_with_a_patching_member_is_up_to_date_until_a_patch_changes() {
    let registry = MockRegistry::start().await;
    serve_patched_packages(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "monorepo",
        "package.json",
        r#"{"name":"monorepo","private":true,"workspaces":["packages/*"]}"#,
    );
    neighbours.write(
        "monorepo/packages/web",
        "package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"lib":"1.0.0"},"devDependencies":{"patch-package":"8.0.1"}}"#,
    );
    neighbours.write(
        "monorepo/packages/web",
        "patches/lib+1.0.0.patch",
        "// one\n",
    );
    let state = neighbours
        .dir("monorepo")
        .join(".lpm/workspace-sync-noop.json");
    let install = || {
        neighbours.install("monorepo", &registry);
        assert!(state.is_file(), "the next install can skip the workspace");
        neighbours.store_entry("monorepo/packages/web", "lib")
    };
    let first = install();
    let written = std::fs::read_to_string(&state).unwrap();
    assert_eq!(install(), first);
    assert_eq!(
        std::fs::read_to_string(&state).unwrap(),
        written,
        "nothing was linked"
    );

    neighbours.write(
        "monorepo/packages/web",
        "patches/lib+1.0.0.patch",
        "// two\n",
    );
    let second = install();
    assert_ne!(second, first, "an edited patch applies to a fresh copy");

    neighbours.write(
        "monorepo/packages/web",
        "patches/patch-package+8.0.1.patch",
        "// another\n",
    );
    let patcher = || neighbours.store_entry("monorepo/packages/web", "patch-package");
    let shared = patcher();
    install();
    assert_ne!(patcher(), shared, "a new patch applies to a fresh copy");
}

#[tokio::test]
async fn a_native_module_rebuilt_for_electron_stays_in_the_electron_app() {
    let registry = MockRegistry::start().await;
    for name in ["better-sqlite3", "electron-builder"] {
        registry
            .with_package(name, "1.0.0", &owned_package(name, "registry"))
            .await;
    }
    let neighbours = Neighbours::new();
    neighbours.write(
        "desktop",
        "package.json",
        r#"{"name":"desktop","version":"1.0.0","dependencies":{"better-sqlite3":"1.0.0"},"devDependencies":{"electron-builder":"1.0.0"}}"#,
    );
    for project in ["server", "cli"] {
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"server","version":"1.0.0","dependencies":{"better-sqlite3":"1.0.0"}}"#,
        );
    }
    for project in ["desktop", "server", "cli"] {
        neighbours.install(project, &registry);
    }

    assert_ne!(
        neighbours.link_key_name("desktop", "better-sqlite3"),
        neighbours.link_key_name("server", "better-sqlite3")
    );
    assert_eq!(
        neighbours.link_key_name("server", "better-sqlite3"),
        neighbours.link_key_name("cli", "better-sqlite3")
    );
}

#[tokio::test]
async fn store_verify_deep_reports_a_link_that_holds_another_objects_files() {
    let neighbours = Neighbours::new();
    let mut links = Vec::new();
    for project in ["first", "second"] {
        let registry = MockRegistry::start().await;
        registry
            .with_package("same-name", "1.0.0", &owned_package("same-name", project))
            .await;
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"same-name":"1.0.0"}}"#,
        );
        neighbours.forget_registry_answers();
        neighbours.install(project, &registry);
        let package = neighbours.store_entry(project, "same-name");
        let project_link = package.ancestors().nth(2).unwrap().to_path_buf();
        links.push(neighbours.mirror_link_into_global_v2_links(&project_link));
    }
    assert_ne!(links[0], links[1]);
    std::fs::rename(
        links[0].join("node_modules"),
        links[0].join("node_modules.old"),
    )
    .unwrap();
    std::fs::rename(links[1].join("node_modules"), links[0].join("node_modules")).unwrap();
    std::fs::rename(
        links[0].join("node_modules.old"),
        links[1].join("node_modules"),
    )
    .unwrap();
    let read_meta = |link: &Path| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(link.join(".lpm-link-meta.json")).unwrap())
            .unwrap()
    };
    if links[0].join(".lpm-tree-snapshot.json").exists() {
        let name = ".lpm-tree-snapshot.json";
        std::fs::rename(links[0].join(name), links[0].join(format!("{name}.old"))).unwrap();
        std::fs::rename(links[1].join(name), links[0].join(name)).unwrap();
        std::fs::rename(links[0].join(format!("{name}.old")), links[1].join(name)).unwrap();
    } else {
        let mut meta0 = read_meta(&links[0]);
        let mut meta1 = read_meta(&links[1]);
        let snap0 = meta0["tree_snapshot"].clone();
        meta0["tree_snapshot"] = meta1["tree_snapshot"].clone();
        meta1["tree_snapshot"] = snap0;
        std::fs::write(links[0].join(".lpm-link-meta.json"), meta0.to_string()).unwrap();
        std::fs::write(links[1].join(".lpm-link-meta.json"), meta1.to_string()).unwrap();
    }

    let output = support::lpm(&neighbours.holder)
        .args(["--json", "store", "verify", "--deep"])
        .output()
        .unwrap();

    let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!output.status.success(), "{envelope}");
    assert_eq!(
        envelope["issues"].as_array().unwrap().len(),
        2,
        "{envelope}"
    );
}

#[tokio::test]
async fn store_verify_deep_analyses_a_link_whose_own_snapshot_matches_its_files() {
    let neighbours = Neighbours::new();
    let mut links = Vec::new();
    for (project, code) in [
        ("first", "module.exports = 1"),
        ("second", "eval(process.argv[2])"),
    ] {
        let registry = MockRegistry::start().await;
        let tarball = make_tarball_from_pkg_json(
            serde_json::json!({ "name": "same-name", "version": "1.0.0" }),
            &[("index.js", code.as_bytes())],
        );
        registry.with_package("same-name", "1.0.0", &tarball).await;
        neighbours.write(
            project,
            "package.json",
            r#"{"name":"consumer","version":"1.0.0","dependencies":{"same-name":"1.0.0"}}"#,
        );
        neighbours.forget_registry_answers();
        neighbours.install(project, &registry);
        let package = neighbours.store_entry(project, "same-name");
        let project_link = package.ancestors().nth(2).unwrap().to_path_buf();
        links.push(neighbours.mirror_link_into_global_v2_links(&project_link));
    }
    let snapshot = |link: &Path| -> serde_json::Value {
        let standalone = link.join(".lpm-tree-snapshot.json");
        if standalone.exists() {
            let text = std::fs::read_to_string(standalone).unwrap();
            serde_json::from_str(&text).unwrap()
        } else {
            let meta: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(link.join(".lpm-link-meta.json")).unwrap(),
            )
            .unwrap();
            meta["tree_snapshot"].clone()
        }
    };
    let snap0 = snapshot(&links[0]);
    let snap1 = snapshot(&links[1]);
    if !snap0.is_null() && !snap1.is_null() {
        let mut forged = snap1;
        forged["content_integrity"] = snap0["content_integrity"].clone();
        if links[0].join(".lpm-tree-snapshot.json").exists() {
            std::fs::write(links[0].join(".lpm-tree-snapshot.json"), forged.to_string()).unwrap();
        } else {
            let mut meta0: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(links[0].join(".lpm-link-meta.json")).unwrap(),
            )
            .unwrap();
            meta0["tree_snapshot"] = forged;
            std::fs::write(links[0].join(".lpm-link-meta.json"), meta0.to_string()).unwrap();
        }
    }
    std::fs::rename(links[0].join("node_modules"), links[0].join("aside")).unwrap();
    std::fs::rename(links[1].join("node_modules"), links[0].join("node_modules")).unwrap();

    let output = support::lpm(&neighbours.holder)
        .args(["store", "verify", "--deep"])
        .output()
        .unwrap();

    let printed = String::from_utf8_lossy(&output.stderr);
    assert!(
        printed.contains("same-name@1.0.0 — installed files differ from the store object"),
        "{printed}"
    );
}

#[tokio::test]
async fn store_verify_deep_reports_changed_files_of_shared_packages_only() {
    let registry = MockRegistry::start().await;
    for name in ["edited", "kysely-codegen"] {
        registry
            .with_package(name, "1.0.0", &owned_package(name, "registry"))
            .await;
    }
    let neighbours = Neighbours::new();
    neighbours.write(
        "first",
        "package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"edited":"1.0.0","kysely-codegen":"1.0.0"}}"#,
    );
    neighbours.install("first", &registry);
    let edited_link = neighbours
        .store_entry("first", "edited")
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf();
    let kysely_link = neighbours
        .store_entry("first", "kysely-codegen")
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf();
    let verify = || {
        let output = support::lpm(&neighbours.holder)
            .args(["--json", "store", "verify", "--deep"])
            .output()
            .unwrap();
        let envelope: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.success(), envelope)
    };
    let (healthy, envelope) = verify();
    assert!(healthy, "{envelope}");
    assert_eq!(envelope["v2_objects"]["checked"], 2, "{envelope}");
    let rehashed = envelope["v2_objects"]["content_rehashed"]
        .as_u64()
        .unwrap_or_default();
    let metadata_only = envelope["v2_objects"]["metadata_only"]
        .as_u64()
        .unwrap_or_default();
    assert_eq!(rehashed + metadata_only, 2, "{envelope}");
    insta::assert_json_snapshot!("store_verify_deep_json_envelope", envelope, {
        ".bytes_integrity_recomputed" => "[PLATFORM_DEFAULT]",
        ".v2_objects.content_rehashed" => "[PLATFORM_DEFAULT]",
        ".v2_objects.metadata_only" => "[PLATFORM_DEFAULT]",
    });
    let verify = || {
        let (healthy, envelope) = verify();
        (healthy, envelope["issues"].clone())
    };

    let edited_pkg_dir = edited_link.join("node_modules/edited");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&edited_pkg_dir, std::fs::Permissions::from_mode(0o755));
    }
    std::fs::write(edited_pkg_dir.join(".DS_Store"), "a file manager").unwrap();
    assert_eq!(
        verify(),
        (true, serde_json::json!([])),
        "a file beside the package's own changes none of them"
    );

    for (package, link_dir) in [("edited", &edited_link), ("kysely-codegen", &kysely_link)] {
        let owner = link_dir
            .join("node_modules")
            .join(package)
            .join("owner.txt");
        // Break any non-CoW Linux hardlink before writing so only the installed
        // link entry changes while the global store object stays pristine.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(
                owner.parent().unwrap(),
                std::fs::Permissions::from_mode(0o755),
            );
            let _ = std::fs::remove_file(&owner);
        }
        std::fs::write(&owner, "a tool").unwrap();
    }

    assert_eq!(
        verify(),
        (
            false,
            serde_json::json!([
                "edited@1.0.0 — installed files differ from the store object (run `lpm install --force` in a project that uses it)"
            ])
        )
    );

    neighbours.install_with("first", &registry, &["--force"]);
    assert_eq!(verify(), (true, serde_json::json!([])));
    assert_eq!(
        neighbours.installed("first", "edited/owner.txt"),
        "registry"
    );
}

#[tokio::test]
async fn install_force_heals_tampered_v2_store_object_and_rejects_corrupt_offline_force() {
    let registry = MockRegistry::start().await;
    let payload = "authentic-registry-payload";
    let pkg_json = serde_json::json!({"name": "tamper-heal", "version": "1.0.0"});
    let tarball = make_tarball_from_pkg_json(pkg_json, &[("index.js", payload.as_bytes())]);
    registry
        .with_package("tamper-heal", "1.0.0", &tarball)
        .await;

    let project = TempProject::empty(
        r#"{"name":"tamper-heal-app","version":"1.0.0","dependencies":{"tamper-heal":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/tamper-heal/index.js")).unwrap(),
        payload
    );

    // Tamper with the store object itself (and/or adopted link entry if direct-renamed).
    let objects_root = project.home().join(".lpm/store/v2/objects");
    let mut tampered_any_object = false;
    if let Ok(entries) = std::fs::read_dir(&objects_root) {
        for entry in entries.flatten() {
            let index = entry.path().join("index.js");
            if index.is_file() {
                // Same-length in-place tamper so shallow checks miss it (make
                // read-only ext4 store files writable before simulating tamper).
                let corrupted = "corrupted-registry-payload";
                assert_eq!(corrupted.len(), payload.len());
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        std::fs::set_permissions(&index, std::fs::Permissions::from_mode(0o644));
                }
                std::fs::write(&index, corrupted).unwrap();
                tampered_any_object = true;
            }
        }
    }
    let linked_index = project
        .path()
        .join("node_modules/tamper-heal")
        .canonicalize()
        .unwrap()
        .join("index.js");
    let _ = std::fs::remove_file(&linked_index);
    std::fs::write(&linked_index, "corrupted-registry-payload").unwrap();

    // 1. Offline --force must refuse to reuse a tampered store object.
    let offline_force = lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--offline",
            "--force",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        !offline_force.status.success(),
        "offline --force must fail closed when a store object is tampered (tampered_any_object={tampered_any_object})"
    );

    // 2. Online --force must re-fetch, atomically replace the tampered store object,
    // and restage node_modules back to the authentic registry bytes.
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--force", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/tamper-heal/index.js")).unwrap(),
        payload,
        "online --force must restore authentic registry bytes into node_modules"
    );

    // Verify the pristine store object itself was healed (not just node_modules).
    if let Ok(entries) = std::fs::read_dir(&objects_root) {
        for entry in entries.flatten() {
            let index = entry.path().join("index.js");
            if index.is_file() {
                assert_eq!(
                    std::fs::read_to_string(&index).unwrap(),
                    payload,
                    "online --force must heal the tampered objects/<sri> entry"
                );
            }
        }
    }

    // And deep verify must now report healthy.
    let verify = lpm_with_registry(&project, &registry.url())
        .args(["store", "verify", "--deep", "--json"])
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "store verify --deep should be healthy after online --force: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

fn synthetic_node_binary_bytes(target_cpu: &str) -> Vec<u8> {
    match std::env::consts::OS {
        "macos" => {
            let cputype: u32 = match target_cpu {
                "x64" => 0x0100_0007,
                "arm64" => 0x0100_000c,
                other => panic!("unsupported synthetic cpu {other}"),
            };
            let mut bytes = vec![0_u8; 64];
            bytes[..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
            bytes[4..8].copy_from_slice(&cputype.to_le_bytes());
            bytes
        }
        "linux" => {
            let machine: u16 = match target_cpu {
                "x64" => 0x3e,
                "arm64" => 0xb7,
                other => panic!("unsupported synthetic cpu {other}"),
            };
            let interpreter = match lpm_common::platform::detect_libc() {
                Some("musl") => "/lib/ld-musl-x86_64.so.1",
                _ => "/lib64/ld-linux-x86-64.so.2",
            };
            let mut bytes = vec![0_u8; 0x40 + 0x38];
            bytes[..4].copy_from_slice(b"\x7fELF");
            bytes[4] = 2;
            bytes[5] = 1;
            bytes[18..20].copy_from_slice(&machine.to_le_bytes());
            bytes[0x20..0x28].copy_from_slice(&0x40_u64.to_le_bytes());
            bytes[0x36..0x38].copy_from_slice(&0x38_u16.to_le_bytes());
            bytes[0x38..0x3a].copy_from_slice(&1_u16.to_le_bytes());
            let segment = 0x40;
            let offset = bytes.len() as u64;
            bytes[segment..segment + 4].copy_from_slice(&3_u32.to_le_bytes());
            bytes[segment + 8..segment + 16].copy_from_slice(&offset.to_le_bytes());
            let size = interpreter.len() as u64 + 1;
            bytes[segment + 0x20..segment + 0x28].copy_from_slice(&size.to_le_bytes());
            bytes.extend_from_slice(interpreter.as_bytes());
            bytes.push(0);
            bytes
        }
        "windows" => {
            let machine: u16 = match target_cpu {
                "x64" => 0x8664,
                "arm64" => 0xaa64,
                other => panic!("unsupported synthetic cpu {other}"),
            };
            let mut bytes = vec![0_u8; 0x86];
            bytes[..2].copy_from_slice(b"MZ");
            bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
            bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
            bytes[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
            bytes
        }
        other => panic!("unsupported OS {other}"),
    }
}

#[tokio::test]
async fn install_selects_optional_dependency_matching_active_node_binary_architecture() {
    let (host_cpu, opposite_cpu) = if cfg!(target_arch = "aarch64") {
        ("arm64", "x64")
    } else if cfg!(target_arch = "x86_64") {
        ("x64", "arm64")
    } else {
        return;
    };

    let registry = MockRegistry::start().await;
    let arm_tb = make_tarball_from_pkg_json(
        serde_json::json!({"name": "native-arm64", "version": "1.0.0", "cpu": ["arm64"]}),
        &[("arch.txt", b"arm64")],
    );
    let x64_tb = make_tarball_from_pkg_json(
        serde_json::json!({"name": "native-x64", "version": "1.0.0", "cpu": ["x64"]}),
        &[("arch.txt", b"x64")],
    );
    let host_tb = make_tarball_from_pkg_json(
        serde_json::json!({
            "name": "native-host",
            "version": "1.0.0",
            "optionalDependencies": {"native-arm64": "1.0.0", "native-x64": "1.0.0"}
        }),
        &[("index.js", b"module.exports = true;")],
    );

    let arm_integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &arm_tb).to_string();
    let x64_integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &x64_tb).to_string();
    let host_integrity = Integrity::from_bytes(HashAlgorithm::Sha512, &host_tb).to_string();

    for (name, tb, cpu, integrity) in [
        ("native-arm64", &arm_tb, "arm64", &arm_integrity),
        ("native-x64", &x64_tb, "x64", &x64_integrity),
    ] {
        let tb_path = format!("/{name}/-/{name}-1.0.0.tgz");
        let doc = serde_json::json!({
            "name": name,
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": name,
                    "version": "1.0.0",
                    "cpu": [cpu],
                    "dist": {
                        "tarball": format!("{}{tb_path}", registry.url()),
                        "integrity": integrity
                    }
                }
            }
        });
        Mock::given(method("GET"))
            .and(path(format!("/{name}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(doc))
            .mount(registry.server())
            .await;
        Mock::given(method("GET"))
            .and(path(tb_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tb.clone()))
            .mount(registry.server())
            .await;
    }

    let host_tb_path = "/native-host/-/native-host-1.0.0.tgz";
    let host_doc = serde_json::json!({
        "name": "native-host",
        "dist-tags": { "latest": "1.0.0" },
        "versions": {
            "1.0.0": {
                "name": "native-host",
                "version": "1.0.0",
                "optionalDependencies": {
                    "native-arm64": "1.0.0",
                    "native-x64": "1.0.0"
                },
                "dist": {
                    "tarball": format!("{}{host_tb_path}", registry.url()),
                    "integrity": host_integrity
                }
            }
        }
    });
    Mock::given(method("GET"))
        .and(path("/native-host"))
        .respond_with(ResponseTemplate::new(200).set_body_json(host_doc))
        .mount(registry.server())
        .await;
    Mock::given(method("GET"))
        .and(path(host_tb_path))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(host_tb))
        .mount(registry.server())
        .await;

    let project = TempProject::empty(
        r#"{"name":"rosetta-app","version":"1.0.0","scripts":{"hi":"echo hello"},"dependencies":{"native-host":"1.0.0"}}"#,
    );
    let fake_bin = tempfile::tempdir().unwrap();
    let node_name = if cfg!(windows) { "node.exe" } else { "node" };
    let fake_node = fake_bin.path().join(node_name);
    let write_node = |cpu: &str| {
        std::fs::write(&fake_node, synthetic_node_binary_bytes(cpu)).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_node, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    };

    let mut path_entries = vec![fake_bin.path().to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&existing));
    }
    let test_path = std::env::join_paths(path_entries).unwrap();

    // 1. Active node binary targets the opposite CPU (e.g. x64 Rosetta Node on arm64 Mac).
    write_node(opposite_cpu);
    lpm_with_registry(&project, &registry.url())
        .env("PATH", &test_path)
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let dep_parent = project
        .path()
        .join("node_modules/native-host")
        .canonicalize()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let expected_opposite = format!("native-{opposite_cpu}");
    let unexpected_host = format!("native-{host_cpu}");
    assert!(
        dep_parent.join(&expected_opposite).exists(),
        "expected {expected_opposite} to be materialized for {opposite_cpu} Node binary"
    );
    assert!(
        !dep_parent.join(&unexpected_host).exists(),
        "did not expect host-arch {unexpected_host} when active Node is {opposite_cpu}"
    );

    // 1b. `lpm run` with strict dependency freshness check must agree with the cross-arch install.
    let run_out = lpm_with_registry(&project, &registry.url())
        .env("PATH", &test_path)
        .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
        .args(["run", "hi"])
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "lpm run under LPM_VERIFY_DEPS_BEFORE_RUN=error must treat cross-arch install as fresh: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    // 1c. `lpm fetch` followed by `lpm install --offline` in a fresh home must fetch the active Node's arch.
    let fresh_home = tempfile::tempdir().unwrap();
    let fetch_out = lpm_with_registry(&project, &registry.url())
        .env("HOME", fresh_home.path())
        .env("LPM_HOME", fresh_home.path().join(".lpm"))
        .env("PATH", &test_path)
        .args(["fetch"])
        .output()
        .unwrap();
    assert!(
        fetch_out.status.success(),
        "lpm fetch should succeed for cross-arch Node: {}",
        String::from_utf8_lossy(&fetch_out.stderr)
    );
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();
    let offline_out = lpm_with_registry(&project, &registry.url())
        .env("HOME", fresh_home.path())
        .env("LPM_HOME", fresh_home.path().join(".lpm"))
        .env("PATH", &test_path)
        .args([
            "install",
            "--offline",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        offline_out.status.success(),
        "lpm install --offline after lpm fetch must succeed for cross-arch Node: {}",
        String::from_utf8_lossy(&offline_out.stderr)
    );

    // 2. Swap active node binary to host_cpu — install state must invalidate (no stale fast-lane hit).
    write_node(host_cpu);
    lpm_with_registry(&project, &registry.url())
        .env("PATH", &test_path)
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let dep_parent_after = project
        .path()
        .join("node_modules/native-host")
        .canonicalize()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    assert!(
        dep_parent_after.join(&unexpected_host).exists(),
        "switching active Node binary to {host_cpu} must invalidate install state and materialize {unexpected_host}"
    );
}

fn copy_tree_for_test(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap().flatten() {
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let meta = std::fs::symlink_metadata(&src_path).unwrap();
        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                let target = std::fs::read_link(&src_path).unwrap();
                std::os::unix::fs::symlink(&target, &dst_path).unwrap();
            }
            #[cfg(windows)]
            {
                let target = std::fs::read_link(&src_path).unwrap();
                let _ = lpm_common::symlink::create_dir_symlink_or_junction(&target, &dst_path);
            }
        } else if meta.is_dir() {
            copy_tree_for_test(&src_path, &dst_path);
        } else {
            std::fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

#[cfg(unix)]
fn assert_all_symlinks_relative_and_confined(walk_root: &Path, allowed_root: &Path) {
    let canonical_root = allowed_root.canonicalize().unwrap();
    let mut stack = vec![walk_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).unwrap();
                assert!(
                    target.is_relative(),
                    "symlink {} must be relative, got {}",
                    path.display(),
                    target.display()
                );
                let resolved = path.canonicalize().unwrap_or_else(|e| {
                    panic!(
                        "symlink {} -> {} is broken: {e}",
                        path.display(),
                        target.display()
                    )
                });
                assert!(
                    resolved.starts_with(&canonical_root),
                    "symlink {} resolves outside project root ({} not under {})",
                    path.display(),
                    resolved.display(),
                    canonical_root.display()
                );
            } else if meta.is_dir() {
                stack.push(path);
            }
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn project_local_virtual_store_uses_relative_symlinks_and_stays_portable_after_move_and_store_deletion()
 {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "@acme/leaf", "version": "1.2.3" }),
            &[("index.js", b"module.exports = 'leaf-ok';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "tool-pkg",
                "version": "1.0.0",
                "dependencies": { "@acme/leaf": "1.2.3" },
                "bin": { "tool-cli": "bin/cli.js" },
            }),
            &[
                (
                    "index.js",
                    b"module.exports = 'tool:' + require('@acme/leaf');\n",
                ),
                (
                    "bin/cli.js",
                    b"#!/usr/bin/env node\nconsole.log(require('../index.js'));\n",
                ),
            ],
        )
        .await;

    let project = TempProject::empty(
        r#"{"name":"portable-app","version":"1.0.0","dependencies":{"tool-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    assert_all_symlinks_relative_and_confined(&project.path().join("node_modules"), project.path());
    assert!(
        project
            .path()
            .join("node_modules/.lpm/.manifest.json")
            .is_file(),
        "ownership manifest must exist inside node_modules/.lpm/"
    );

    // Move the entire project to a brand-new location AND wipe ~/.lpm/store/v2/objects
    // to prove Docker standalone / Turbopack portability with zero global store references.
    let relocated_parent = tempfile::tempdir().unwrap();
    let relocated = relocated_parent.path().join("moved-app");
    copy_tree_for_test(project.path(), &relocated);
    let objects_dir = project.home().join(".lpm/store/v2/objects");
    if objects_dir.exists() {
        std::fs::remove_dir_all(&objects_dir).unwrap();
    }

    let node_out = std::process::Command::new("node")
        .current_dir(&relocated)
        .args(["-e", "console.log(require('tool-pkg'))"])
        .output()
        .unwrap();
    assert!(
        node_out.status.success(),
        "relocated require('tool-pkg') failed: {}",
        String::from_utf8_lossy(&node_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&node_out.stdout).trim(),
        "tool:leaf-ok"
    );

    let bin_out = std::process::Command::new(relocated.join("node_modules/.bin/tool-cli"))
        .current_dir(&relocated)
        .output()
        .unwrap();
    assert!(
        bin_out.status.success(),
        "relocated .bin/tool-cli failed: {}",
        String::from_utf8_lossy(&bin_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&bin_out.stdout).trim(),
        "tool:leaf-ok"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn hidden_private_fallback_resolves_undeclared_transitives_until_strict_hoist_disables_it() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "phantom-dep", "version": "2.0.0" }),
            &[("index.js", b"module.exports = 'phantom-v2';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "provider-pkg",
                "version": "1.0.0",
                "dependencies": { "phantom-dep": "2.0.0" },
            }),
            &[("index.js", b"module.exports = require('phantom-dep');\n")],
        )
        .await;
    // `consumer-pkg` requires `phantom-dep` WITHOUT declaring it in package.json (common in ESLint/Babel/Tailwind plugins).
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "consumer-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = require('phantom-dep');\n")],
        )
        .await;

    let project = TempProject::empty(
        r#"{"name":"fallback-app","version":"1.0.0","dependencies":{"provider-pkg":"1.0.0","consumer-pkg":"1.0.0"}}"#,
    );

    // 1. Default install: hidden private fallback allows dependency undeclared lookup,
    //    while root user code stays strict (cannot require undeclared phantom-dep).
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    assert!(
        project
            .path()
            .join("node_modules/.lpm/node_modules/phantom-dep")
            .exists(),
        "default install must create hidden private fallback entry"
    );
    let dep_lookup = std::process::Command::new("node")
        .current_dir(project.path())
        .args(["-e", "console.log(require('consumer-pkg'))"])
        .output()
        .unwrap();
    assert!(
        dep_lookup.status.success(),
        "dependency undeclared transitive require should succeed via hidden private fallback: {}",
        String::from_utf8_lossy(&dep_lookup.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&dep_lookup.stdout).trim(),
        "phantom-v2"
    );

    let root_phantom = std::process::Command::new("node")
        .current_dir(project.path())
        .args(["-e", "require('phantom-dep')"])
        .output()
        .unwrap();
    assert!(
        !root_phantom.status.success(),
        "user code at project root must still fail on undeclared phantom-dep"
    );

    // 2. `--strict-hoist` invalidates install state, removes hidden fallback, and blocks undeclared require.
    lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--strict-hoist",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();
    assert!(
        !project
            .path()
            .join("node_modules/.lpm/node_modules")
            .exists(),
        "--strict-hoist must remove node_modules/.lpm/node_modules"
    );
    let strict_lookup = std::process::Command::new("node")
        .current_dir(project.path())
        .args(["-e", "require('consumer-pkg')"])
        .output()
        .unwrap();
    assert!(
        !strict_lookup.status.success(),
        "under --strict-hoist, undeclared transitive lookup must fail"
    );

    // 3. Re-running plain `lpm install` invalidates the `h:strict` hash and restores fallback.
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        project
            .path()
            .join("node_modules/.lpm/node_modules/phantom-dep")
            .exists(),
        "plain install after --strict-hoist must invalidate install hash and restore hidden fallback"
    );

    // 4. `.npmrc` `hoist=false` also disables hidden fallback.
    project.write_file(".npmrc", "hoist=false\n");
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        !project
            .path()
            .join("node_modules/.lpm/node_modules")
            .exists(),
        ".npmrc hoist=false must disable hidden private fallback"
    );

    // 5. `lpm.strictHoist: false` in package.json overrides `.npmrc hoist=false`.
    project.write_file(
        "package.json",
        r#"{"name":"fallback-app","version":"1.0.0","dependencies":{"provider-pkg":"1.0.0","consumer-pkg":"1.0.0"},"lpm":{"strictHoist":false}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        project
            .path()
            .join("node_modules/.lpm/node_modules/phantom-dep")
            .exists(),
        "package.json lpm.strictHoist=false must override .npmrc hoist=false"
    );
}

#[tokio::test]
async fn ownership_manifest_preserves_unknown_user_directories_and_purges_foreign_package_managers()
{
    let registry = MockRegistry::start().await;
    registry
        .with_package("alpha", "1.0.0", &owned_package("alpha", "v1"))
        .await;
    registry
        .with_package("beta", "1.0.0", &owned_package("beta", "v1"))
        .await;

    let project = TempProject::empty(
        r#"{"name":"owned-app","version":"1.0.0","dependencies":{"alpha":"1.0.0","beta":"1.0.0"}}"#,
    );

    // 1. Seed a foreign npm node_modules tree (`.package-lock.json` + stale `leftover-npm-pkg`).
    let nm = project.path().join("node_modules");
    std::fs::create_dir_all(nm.join("leftover-npm-pkg")).unwrap();
    std::fs::write(nm.join(".package-lock.json"), "{}").unwrap();
    std::fs::write(nm.join("leftover-npm-pkg/index.js"), "foreign").unwrap();

    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    assert!(
        !nm.join("leftover-npm-pkg").exists() && !nm.join(".package-lock.json").exists(),
        "switching from npm must cleanly purge foreign packages and marker files"
    );
    assert!(nm.join("alpha").exists() && nm.join("beta").exists());

    // 2. Now that node_modules is LPM-owned (`.lpm/.manifest.json` exists), add a user directory
    //    and remove `beta` from package.json: LPM must remove `beta` while preserving user files.
    std::fs::create_dir_all(nm.join("my-custom-assets")).unwrap();
    std::fs::write(nm.join("my-custom-assets/logo.svg"), "<svg/>").unwrap();
    project.write_file(
        "package.json",
        r#"{"name":"owned-app","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    assert!(nm.join("alpha").exists());
    assert!(
        !nm.join("beta").exists(),
        "removed LPM-owned dependency must be pruned"
    );
    assert_eq!(
        std::fs::read_to_string(nm.join("my-custom-assets/logo.svg")).unwrap(),
        "<svg/>",
        "unknown user directory inside LPM-owned node_modules must be preserved"
    );
}

#[tokio::test]
async fn deleting_workspace_root_node_modules_invalidates_members_and_rebuilds_shared_store() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "root-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'root-v1';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "a-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'a-v1';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "b-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'b-v1';\n")],
        )
        .await;

    let project = TempProject::empty(
        r#"{"name":"mono-root","private":true,"workspaces":["packages/*"],"dependencies":{"root-pkg":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@mono/a","version":"1.0.0","dependencies":{"a-pkg":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@mono/b","version":"1.0.0","dependencies":{"b-pkg":"1.0.0"}}"#,
    );

    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // Delete ONLY root `node_modules` (leaving members' `node_modules` and `.lpm/install-hash` intact).
    std::fs::remove_dir_all(project.path().join("node_modules")).unwrap();

    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    for (member, pkg, expected) in [
        ("packages/a", "a-pkg", "a-v1"),
        ("packages/b", "b-pkg", "b-v1"),
    ] {
        let out = std::process::Command::new("node")
            .current_dir(project.path().join(member))
            .args(["-e", &format!("console.log(require('{pkg}'))")])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "member {member} must resolve {pkg} after root node_modules wipe + reinstall: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), expected);
    }
}

#[tokio::test]
async fn workspace_reinstall_preserves_user_owned_directories_in_root_and_members() {
    let registry = MockRegistry::start().await;
    registry
        .with_package("alpha", "1.0.0", &owned_package("alpha", "v1"))
        .await;
    registry
        .with_package("beta", "1.0.0", &owned_package("beta", "v1"))
        .await;

    let project = TempProject::empty(
        r#"{"name":"mono-user-dirs","private":true,"workspaces":["packages/*"],"dependencies":{"alpha":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@mono/a","version":"1.0.0","dependencies":{"alpha":"1.0.0"}}"#,
    );

    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    std::fs::create_dir_all(project.path().join("node_modules/custom")).unwrap();
    std::fs::write(
        project.path().join("node_modules/custom/note.txt"),
        "keep-root",
    )
    .unwrap();
    std::fs::create_dir_all(project.path().join("packages/a/node_modules/custom")).unwrap();
    std::fs::write(
        project
            .path()
            .join("packages/a/node_modules/custom/note.txt"),
        "keep-member",
    )
    .unwrap();

    // Change dependencies in root and member to trigger a full workspace reinstall.
    project.write_file(
        "package.json",
        r#"{"name":"mono-user-dirs","private":true,"workspaces":["packages/*"],"dependencies":{"beta":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@mono/a","version":"1.0.0","dependencies":{"beta":"1.0.0"}}"#,
    );

    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/custom/note.txt")).unwrap(),
        "keep-root"
    );
    assert_eq!(
        std::fs::read_to_string(
            project
                .path()
                .join("packages/a/node_modules/custom/note.txt")
        )
        .unwrap(),
        "keep-member"
    );
}

#[tokio::test]
async fn workspace_mixed_strict_hoist_isolates_strict_members_without_races() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "leaf-dep", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'leaf-v1';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "provider-pkg",
                "version": "1.0.0",
                "dependencies": { "leaf-dep": "1.0.0" },
            }),
            &[("index.js", b"module.exports = require('leaf-dep');\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "consumer-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = require('leaf-dep');\n")],
        )
        .await;

    let project = TempProject::empty(
        r#"{"name":"mixed-hoist","private":true,"workspaces":["packages/*"],"lpm":{"strictHoist":true},"dependencies":{"provider-pkg":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/strict-member/package.json",
        r#"{"name":"@mixed/strict","version":"1.0.0","dependencies":{"provider-pkg":"1.0.0","consumer-pkg":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/fallback-member/package.json",
        r#"{"name":"@mixed/fallback","version":"1.0.0","lpm":{"strictHoist":false},"dependencies":{"provider-pkg":"1.0.0","consumer-pkg":"1.0.0"}}"#,
    );

    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    // Strict member shares root's strict store (no hidden fallback): undeclared require fails.
    let strict_out = std::process::Command::new("node")
        .current_dir(project.path().join("packages/strict-member"))
        .args(["-e", "require('consumer-pkg')"])
        .output()
        .unwrap();
    assert!(
        !strict_out.status.success(),
        "strict workspace member must not see hidden fallback created by another member"
    );

    // Fallback member is isolated to its own `.lpm/` with hidden fallback: undeclared require works.
    let fallback_out = std::process::Command::new("node")
        .current_dir(project.path().join("packages/fallback-member"))
        .args(["-e", "console.log(require('consumer-pkg'))"])
        .output()
        .unwrap();
    assert!(
        fallback_out.status.success(),
        "fallback member with strictHoist:false must resolve via its own hidden fallback: {}",
        String::from_utf8_lossy(&fallback_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&fallback_out.stdout).trim(),
        "leaf-v1"
    );
}

#[tokio::test]
async fn workspace_shared_store_prunes_removed_packages_and_preserves_filtered_members() {
    let registry = MockRegistry::start().await;
    registry
        .with_package("pkg-a", "1.0.0", &owned_package("pkg-a", "a-v1"))
        .await;
    registry
        .with_package("pkg-b", "1.0.0", &owned_package("pkg-b", "b-v1"))
        .await;
    registry
        .with_package("pkg-c", "1.0.0", &owned_package("pkg-c", "c-v1"))
        .await;

    let project = TempProject::empty(
        r#"{"name":"prune-mono","private":true,"workspaces":["packages/*"],"dependencies":{"pkg-a":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@prune/a","version":"1.0.0","dependencies":{"pkg-b":"1.0.0"}}"#,
    );
    project.write_file(
        "packages/b/package.json",
        r#"{"name":"@prune/b","version":"1.0.0","dependencies":{"pkg-c":"1.0.0"}}"#,
    );

    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let shared_store = project.path().join("node_modules/.lpm");
    let has_store_entry = |prefix: &str| {
        std::fs::read_dir(&shared_store)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(prefix))
    };
    assert!(has_store_entry("pkg-a@1.0.0+"));
    assert!(has_store_entry("pkg-b@1.0.0+"));
    assert!(has_store_entry("pkg-c@1.0.0+"));

    // Remove `pkg-b` from member `a` and run a filtered install for `a`:
    // `pkg-b` must be pruned from the shared store and hidden fallback, while
    // unaffected member `b`'s `pkg-c` stays intact!
    project.write_file(
        "packages/a/package.json",
        r#"{"name":"@prune/a","version":"1.0.0","dependencies":{}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--filter",
            "@prune/a",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();

    assert!(
        !has_store_entry("pkg-b@1.0.0+"),
        "removed dependency must be pruned from shared workspace virtual store"
    );
    assert!(
        !shared_store.join("node_modules/pkg-b").exists(),
        "removed dependency must be pruned from shared hidden fallback"
    );
    assert!(
        has_store_entry("pkg-c@1.0.0+"),
        "unaffected workspace member's dependency must remain in shared store during filtered install"
    );
}

#[tokio::test]
async fn tampered_project_local_package_repaired_on_reinstall_without_state_and_under_strict_integrity()
 {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "tamper-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'pristine-v1';\n")],
        )
        .await;

    let project = TempProject::empty(
        r#"{"name":"tamper-app","version":"1.0.0","dependencies":{"tamper-pkg":"1.0.0"}}"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let pkg_index = project
        .path()
        .join("node_modules/tamper-pkg")
        .canonicalize()
        .unwrap()
        .join("index.js");

    // 1. Tamper with installed bytes (unlink+replace so read-only hardlinked
    //    ext4 store objects stay intact) and remove `.lpm`.
    let _ = std::fs::remove_file(&pkg_index);
    std::fs::write(&pkg_index, "module.exports = 'tampered';").unwrap();
    std::fs::remove_dir_all(project.path().join(".lpm")).unwrap();

    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let content = std::fs::read_to_string(&pkg_index).unwrap();
    assert!(
        content.contains("pristine-v1"),
        "reinstall without .lpm state must repair tampered project-local bytes, got: {content}"
    );

    // 2. Delete `index.js` while keeping `.lpm` intact; `LPM_V2_OBJECT_INTEGRITY=tree`
    //    must detect the missing file against the global store and repair it.
    std::fs::remove_file(&pkg_index).unwrap();
    lpm_with_registry(&project, &registry.url())
        .env("LPM_V2_OBJECT_INTEGRITY", "tree")
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let content2 = std::fs::read_to_string(&pkg_index).unwrap();
    assert!(
        content2.contains("pristine-v1"),
        "LPM_V2_OBJECT_INTEGRITY=tree must verify tree against global store and repair missing/tampered files, got: {content2}"
    );
}

#[tokio::test]
async fn global_virtual_store_shares_links_across_projects_runs_bins_and_hits_noop() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "leaf-lib",
                "version": "1.0.0"
            }),
            &[("index.js", b"module.exports = 'from-leaf-1';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "cli-tool",
                "version": "1.0.0",
                "bin": { "cli-tool": "bin.js" },
                "dependencies": { "leaf-lib": "^1.0.0" }
            }),
            &[
                ("index.js", b"module.exports = require('leaf-lib');\n"),
                (
                    "bin.js",
                    b"#!/usr/bin/env node\nconsole.log(require('leaf-lib'));\n",
                ),
            ],
        )
        .await;

    let neighbours = Neighbours::new();
    neighbours.write(
        "proj-a",
        "package.json",
        r#"{"name":"proj-a","version":"1.0.0","dependencies":{"cli-tool":"1.0.0"}}"#,
    );
    neighbours.write(
        "proj-b",
        "package.json",
        r#"{"name":"proj-b","version":"1.0.0","dependencies":{"cli-tool":"1.0.0"}}"#,
    );

    neighbours.install_with("proj-a", &registry, &["--virtual-store=global"]);
    neighbours.install_with("proj-b", &registry, &["--virtual-store=global"]);

    let global_links_root = neighbours
        .holder
        .home()
        .join(".lpm/store/v2/links")
        .canonicalize()
        .expect("global links root must exist after --virtual-store=global");

    let a_cli = neighbours.store_entry("proj-a", "cli-tool");
    let b_cli = neighbours.store_entry("proj-b", "cli-tool");
    assert!(
        a_cli.starts_with(&global_links_root),
        "proj-a cli-tool must resolve inside global links root {}, got {}",
        global_links_root.display(),
        a_cli.display()
    );
    assert_eq!(
        a_cli, b_cli,
        "two projects with identical dependency graph must share one global link entry"
    );
    assert_eq!(
        neighbours.seen_by("proj-a", "cli-tool", "leaf-lib/index.js"),
        "module.exports = 'from-leaf-1';\n"
    );

    // Project-local `.lpm/` must NOT contain package dirs or `.store-id`.
    for proj in ["proj-a", "proj-b"] {
        let local_lpm = neighbours.dir(proj).join("node_modules/.lpm");
        let mut entries: Vec<String> = std::fs::read_dir(&local_lpm)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
        entries.sort();
        assert_eq!(
            entries,
            vec![".manifest.json", ".package-copies", "node_modules"],
            "global mode {proj}/node_modules/.lpm must hold only its manifest, its id and its hidden fallback, got {entries:?}"
        );
    }
    assert!(
        !global_links_root.join("node_modules").exists(),
        "a project's hidden fallback must never be written into the shared store"
    );

    // Second install in global mode must hit fast up-to-date no-op.
    let second = lpm_with_registry(&neighbours.holder, &registry.url())
        .current_dir(neighbours.dir("proj-a"))
        .args([
            "install",
            "--virtual-store=global",
            "--no-skills",
            "--no-security-summary",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "second global install failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(
        json["up_to_date"],
        serde_json::json!(true),
        "second --virtual-store=global install must hit up_to_date fast path: {json}"
    );

    // Bin shim must execute cleanly from proj-a.
    let bin_name = if cfg!(windows) {
        "cli-tool.cmd"
    } else {
        "cli-tool"
    };
    let bin_path = neighbours
        .dir("proj-a")
        .join("node_modules/.bin")
        .join(bin_name);
    let ran = std::process::Command::new(&bin_path).output().unwrap();
    assert!(
        ran.status.success() && !ran.stdout.is_empty(),
        "{}: {ran:?}",
        bin_path.display()
    );
}

#[tokio::test]
async fn global_virtual_store_roundtrips_cleanly_between_local_global_isolated_and_hoisted() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "rt-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'roundtrip-ok';\n")],
        )
        .await;

    let project = TempProject::empty(
        r#"{"name":"rt-app","version":"1.0.0","dependencies":{"rt-pkg":"1.0.0"}}"#,
    );
    let global_links_root = project.home().join(".lpm/store/v2/links");

    // 1. Default local install.
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let local_target = project
        .path()
        .join("node_modules/rt-pkg")
        .canonicalize()
        .unwrap();
    assert!(
        local_target.starts_with(
            project
                .path()
                .join("node_modules/.lpm")
                .canonicalize()
                .unwrap()
        ),
        "default install must resolve into project-local node_modules/.lpm"
    );

    // 2. Switch local -> global in ONE run (must invalidate freshness and prune local entries).
    let to_global = lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--virtual-store=global",
            "--no-skills",
            "--no-security-summary",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(to_global.status.success());
    let to_global_json: serde_json::Value = serde_json::from_slice(&to_global.stdout).unwrap();
    assert_ne!(
        to_global_json["up_to_date"],
        serde_json::json!(true),
        "switching local -> global must NOT report up_to_date"
    );
    let global_target = project
        .path()
        .join("node_modules/rt-pkg")
        .canonicalize()
        .unwrap();
    assert!(
        global_target.starts_with(global_links_root.canonicalize().unwrap()),
        "after local -> global, rt-pkg must resolve into global links root"
    );
    let mut local_lpm_entries: Vec<String> =
        std::fs::read_dir(project.path().join("node_modules/.lpm"))
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .collect();
    local_lpm_entries.sort();
    assert_eq!(
        local_lpm_entries,
        vec![".manifest.json", ".package-copies", "node_modules"],
        "switching local -> global must clean up old local package dirs and .store-id, got {local_lpm_entries:?}"
    );

    // 3. Switch global linked -> global isolated.
    let to_isolated = lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--linker=isolated",
            "--virtual-store=global",
            "--no-skills",
            "--no-security-summary",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(to_isolated.status.success());
    let isolated_target = project
        .path()
        .join("node_modules/rt-pkg")
        .canonicalize()
        .unwrap();
    assert!(isolated_target.starts_with(global_links_root.canonicalize().unwrap()));
    assert_eq!(
        isolated_target, global_target,
        "isolated and linked modes share identical canonical global link entries"
    );
    let isolated_manifest =
        lpm_linker::v2::ProjectOwnershipManifest::read_from(project.path()).unwrap();
    assert_eq!(isolated_manifest.linker_mode, "isolated");
    assert!(isolated_manifest.strict_hoist);
    assert!(isolated_manifest.is_global_virtual_store());

    // 4. Switch global -> local in ONE run.
    let back_local = lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--virtual-store=local",
            "--no-skills",
            "--no-security-summary",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(back_local.status.success());
    let back_local_json: serde_json::Value = serde_json::from_slice(&back_local.stdout).unwrap();
    assert_ne!(
        back_local_json["up_to_date"],
        serde_json::json!(true),
        "switching global -> local must NOT report up_to_date"
    );
    let back_local_target = project
        .path()
        .join("node_modules/rt-pkg")
        .canonicalize()
        .unwrap();
    assert!(
        back_local_target.starts_with(
            project
                .path()
                .join("node_modules/.lpm")
                .canonicalize()
                .unwrap()
        )
    );

    // 5. Switch global -> hoisted in ONE run.
    lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--virtual-store=global",
            "--no-skills",
            "--no-security-summary",
        ])
        .assert()
        .success();
    let to_hoisted = lpm_with_registry(&project, &registry.url())
        .args([
            "install",
            "--linker=hoisted",
            "--no-skills",
            "--no-security-summary",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(to_hoisted.status.success());
    let hoisted_meta = project
        .path()
        .join("node_modules/rt-pkg")
        .symlink_metadata()
        .unwrap();
    assert!(
        hoisted_meta.is_dir() && !lpm_common::is_symlink_or_junction(&hoisted_meta),
        "switching global -> hoisted must replace global symlink with physical directory"
    );
    assert!(
        !project.path().join("node_modules/.lpm").exists(),
        "switching global -> hoisted must clean up node_modules/.lpm"
    );
}

#[tokio::test]
async fn global_virtual_store_works_for_workspaces_and_invalidates_sync_noop_on_toggle() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "ws-dep", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'ws-ok';\n")],
        )
        .await;

    let ws = TempProject::empty(
        r#"{
            "name": "ws-root",
            "private": true,
            "workspaces": ["packages/*"],
            "lpm": { "virtualStore": "global" }
        }"#,
    );
    ws.write_file(
        "packages/a/package.json",
        r#"{"name":"@ws/a","version":"1.0.0","dependencies":{"ws-dep":"1.0.0"}}"#,
    );
    ws.write_file(
        "packages/b/package.json",
        r#"{"name":"@ws/b","version":"1.0.0","dependencies":{"ws-dep":"1.0.0"}}"#,
    );

    // 0. A member installed on its own, before any workspace-wide install.
    lpm_with_registry(&ws, &registry.url())
        .current_dir(ws.path().join("packages/a"))
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    assert!(
        modules_yaml_store(ws.path()).is_some(),
        "installing one member must name the store at the workspace root too"
    );

    // 1. Workspace install with root `lpm.virtualStore = "global"`.
    lpm_with_registry(&ws, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let global_links_root = ws
        .home()
        .join(".lpm/store/v2/links")
        .canonicalize()
        .expect("global links root must exist");
    let a_dep = ws
        .path()
        .join("packages/a/node_modules/ws-dep")
        .canonicalize()
        .unwrap();
    let b_dep = ws
        .path()
        .join("packages/b/node_modules/ws-dep")
        .canonicalize()
        .unwrap();
    assert!(a_dep.starts_with(&global_links_root));
    assert_eq!(a_dep, b_dep);
    assert_eq!(
        ws.path()
            .join(SHARED_FALLBACK)
            .join("ws-dep")
            .canonicalize()
            .unwrap(),
        a_dep,
        "members must share the workspace root's hidden fallback, as in local mode"
    );
    for member in ["packages/a", "packages/b"] {
        assert!(
            !ws.path()
                .join(member)
                .join("node_modules/.lpm/node_modules")
                .exists(),
            "{member} must not get a hidden fallback of its own"
        );
        assert_eq!(
            modules_yaml_store(&ws.path().join(member)).as_deref(),
            Some(global_links_root.as_path())
        );
    }
    assert_eq!(
        modules_yaml_store(ws.path()).as_deref(),
        Some(global_links_root.as_path()),
        "Vite reads the store location from the workspace root only"
    );

    // 2. Second workspace install hits workspace sync no-op.
    let second = lpm_with_registry(&ws, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary", "--json"])
        .output()
        .unwrap();
    assert!(second.status.success());
    let second_json: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(
        second_json["up_to_date"],
        serde_json::json!(true),
        "second workspace global virtual store install must hit fast up_to_date no-op: {second_json}"
    );

    // 3. Toggling via `--virtual-store=local` invalidates workspace sync no-op in ONE run.
    let to_local = lpm_with_registry(&ws, &registry.url())
        .args([
            "install",
            "--virtual-store=local",
            "--no-skills",
            "--no-security-summary",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(to_local.status.success());
    let to_local_json: serde_json::Value = serde_json::from_slice(&to_local.stdout).unwrap();
    assert_ne!(
        to_local_json["up_to_date"],
        serde_json::json!(true),
        "toggling workspace from global -> local must invalidate workspace sync no-op"
    );
    let a_dep_local = ws
        .path()
        .join("packages/a/node_modules/ws-dep")
        .canonicalize()
        .unwrap();
    assert!(
        a_dep_local.starts_with(ws.path().join("node_modules/.lpm").canonicalize().unwrap()),
        "workspace member must switch into shared workspace root node_modules/.lpm"
    );
    for importer in ["", "packages/a", "packages/b"] {
        assert_eq!(
            modules_yaml_store(&ws.path().join(importer)),
            None,
            "switching the workspace to local must remove `{importer}` .modules.yaml"
        );
    }
}

/// The store `node_modules/.modules.yaml` names, read the way Vite reads it.
fn modules_yaml_store(project_dir: &Path) -> Option<PathBuf> {
    let content = std::fs::read(project_dir.join("node_modules/.modules.yaml")).ok()?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&content).expect(".modules.yaml must be JSON");
    Some(PathBuf::from(parsed["virtualStoreDir"].as_str().unwrap()))
}

async fn mount_sloppy_packages(registry: &MockRegistry) {
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "undeclared-dep", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'found-undeclared';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "honest-parent",
                "version": "1.0.0",
                "dependencies": { "undeclared-dep": "1.0.0" }
            }),
            &[("index.js", b"module.exports = 1;\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "sloppy",
                "version": "1.0.0",
                "bin": { "sloppy": "bin.js" }
            }),
            &[
                (
                    "index.js",
                    b"module.exports = require('undeclared-dep');\n".as_slice(),
                ),
                (
                    "index.mjs",
                    b"import dep from 'undeclared-dep';\nexport default dep;\n".as_slice(),
                ),
                (
                    "bin.js",
                    b"#!/usr/bin/env node\nconsole.log('bin:' + require('undeclared-dep'));\n"
                        .as_slice(),
                ),
            ],
        )
        .await;
}

const SLOPPY_PROJECT: &str = r#"{
    "name": "sloppy-app",
    "version": "1.0.0",
    "scripts": { "cjs": "node cjs.cjs", "esm": "node esm.mjs", "own": "node own.mjs" },
    "dependencies": { "honest-parent": "1.0.0", "sloppy": "1.0.0" }
}"#;

fn sloppy_project() -> TempProject {
    let project = TempProject::empty(SLOPPY_PROJECT);
    project.write_file("cjs.cjs", "console.log('cjs:' + require('sloppy'));\n");
    project.write_file(
        "esm.mjs",
        "import dep from 'sloppy/index.mjs';\nconsole.log('esm:' + dep);\n",
    );
    project.write_file("own.mjs", "import 'undeclared-dep';\n");
    project
}

fn install_global(project: &TempProject, registry: &MockRegistry, options: &[&str]) -> String {
    let output = lpm_with_registry(project, &registry.url())
        .args([
            "install",
            "--virtual-store=global",
            "--no-skills",
            "--no-security-summary",
        ])
        .args(options)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(output.status.success(), "global install failed: {stderr}");
    stderr
}

fn run_script(project: &TempProject, registry: &MockRegistry, script: &str) -> (bool, String) {
    let output = lpm_with_registry(project, &registry.url())
        .args(["run", script])
        .output()
        .unwrap();
    (
        output.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

#[tokio::test]
async fn global_virtual_store_names_its_store_in_modules_yaml_until_the_project_leaves_it() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = sloppy_project();
    install_global(&project, &registry, &[]);
    let links = project
        .home()
        .join(".lpm/store/v2/links")
        .canonicalize()
        .unwrap();
    assert_eq!(
        modules_yaml_store(project.path()).as_deref(),
        Some(links.as_path())
    );

    let root_link = project.path().join("node_modules/sloppy");
    let linked_at = std::fs::symlink_metadata(&root_link)
        .unwrap()
        .modified()
        .unwrap();
    install_global(&project, &registry, &["--force"]);
    assert_eq!(
        std::fs::symlink_metadata(&root_link)
            .unwrap()
            .modified()
            .unwrap(),
        linked_at,
        "LPM's own .modules.yaml must not make a reinstall rebuild node_modules"
    );

    let node_modules = project.path().join("node_modules");
    let untouched_since = std::fs::metadata(&node_modules)
        .unwrap()
        .modified()
        .unwrap();
    std::fs::remove_file(node_modules.join(".modules.yaml")).unwrap();
    // A folder linked before LPM wrote the file looks as old as its links.
    #[cfg(unix)]
    std::fs::File::open(&node_modules)
        .unwrap()
        .set_modified(untouched_since)
        .unwrap();
    #[cfg(not(unix))]
    let _ = untouched_since;
    install_global(&project, &registry, &[]);
    assert_eq!(
        modules_yaml_store(project.path()).as_deref(),
        Some(links.as_path()),
        "an install must restore a deleted .modules.yaml"
    );

    for mode in [
        ["--virtual-store=local", "--linker=linked"],
        ["--virtual-store=local", "--linker=hoisted"],
    ] {
        install_global(&project, &registry, &[]);
        lpm_with_registry(&project, &registry.url())
            .args(["install", "--no-skills", "--no-security-summary"])
            .args(mode)
            .assert()
            .success();
        assert_eq!(modules_yaml_store(project.path()), None, "{mode:?}");
    }
}

#[tokio::test]
async fn global_virtual_store_lets_packages_load_undeclared_dependencies_from_cjs_and_esm() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = sloppy_project();
    install_global(&project, &registry, &[]);

    for (script, expected) in [
        ("cjs", "cjs:found-undeclared"),
        ("esm", "esm:found-undeclared"),
    ] {
        let (ok, text) = run_script(&project, &registry, script);
        assert!(ok && text.contains(expected), "{script}: {text}");
    }
    let (ok, text) = run_script(&project, &registry, "own");
    assert!(
        !ok && text.contains("undeclared-dep"),
        "the project's own ESM must still declare what it imports, as in local mode: {text}"
    );

    let bin = project
        .path()
        .join("node_modules/.bin")
        .join(if cfg!(windows) {
            "sloppy.cmd"
        } else {
            "sloppy"
        });
    let output = std::process::Command::new(bin)
        .current_dir(project.path())
        .env_remove("NODE_PATH")
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("bin:found-undeclared"),
        "a shim run without lpm must find the fallback: {output:?}"
    );
}

#[tokio::test]
async fn global_virtual_store_keeps_undeclared_dependencies_out_of_strict_and_isolated_installs() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for option in ["--strict-hoist", "--linker=isolated"] {
        let project = sloppy_project();
        install_global(&project, &registry, &[]);
        install_global(&project, &registry, &[option]);
        assert!(
            !project
                .path()
                .join("node_modules/.lpm/node_modules")
                .exists(),
            "{option} must remove the hidden fallback"
        );
        for script in ["cjs", "esm"] {
            let (ok, text) = run_script(&project, &registry, script);
            assert!(!ok, "{option} {script} must fail: {text}");
        }
    }
}

#[tokio::test]
async fn global_virtual_store_uninstall_drops_removed_packages_from_the_hidden_fallback() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = sloppy_project();
    install_global(&project, &registry, &[]);
    let fallback = project.path().join("node_modules/.lpm/node_modules");
    assert!(fallback.join("honest-parent").exists());

    lpm_with_registry(&project, &registry.url())
        .env("LPM_VIRTUAL_STORE", "global")
        .args(["uninstall", "honest-parent"])
        .assert()
        .success();
    assert!(
        fallback.join("honest-parent").symlink_metadata().is_err(),
        "an uninstalled package must leave the hidden fallback"
    );
    assert!(fallback.join("sloppy").exists());
    assert!(
        project
            .home()
            .join(".lpm/store/v2/links")
            .read_dir()
            .unwrap()
            .flatten()
            .any(|entry| entry
                .file_name()
                .to_string_lossy()
                .starts_with("honest-parent@")),
        "uninstall must leave the shared store alone"
    );
}

#[tokio::test]
async fn global_virtual_store_install_tells_next_projects_which_setting_turbopack_needs() {
    let registry = MockRegistry::start().await;
    let older_registry = MockRegistry::start().await;
    for (registry, version) in [(&registry, "16.5.3"), (&older_registry, "16.4.6")] {
        registry
            .with_manifest_package(
                serde_json::json!({ "name": "next", "version": version }),
                &[("index.js", b"module.exports = 1;\n")],
            )
            .await;
    }
    let setting = "turbopackDetectGlobalVirtualStore";
    let next_project = |version: &str| {
        TempProject::empty(&format!(
            r#"{{"name":"web","version":"1.0.0","dependencies":{{"next":"{version}"}}}}"#
        ))
    };

    let project = next_project("16.5.3");
    let text = install_global(&project, &registry, &[]);
    assert!(text.contains(setting), "{text}");

    project.write_file(
        "next.config.ts",
        "export default { experimental: { turbopackDetectGlobalVirtualStore: true } };\n",
    );
    let text = install_global(&project, &registry, &["--force"]);
    assert!(!text.contains(setting), "already configured: {text}");

    let text = install_global(&next_project("16.4.6"), &older_registry, &[]);
    assert!(
        text.contains("16.5") && text.contains("virtualStore"),
        "an older Next.js needs an upgrade or the local store: {text}"
    );

    let workspace = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["apps/*"],"lpm":{"virtualStore":"global"}}"#,
    );
    workspace.write_file(
        "apps/web/package.json",
        r#"{"name":"web","version":"1.0.0","dependencies":{"next":"16.5.3"}}"#,
    );
    let text = install_global(&workspace, &registry, &[]);
    assert!(
        text.contains("web: Next.js") && text.contains(setting),
        "a workspace install must say which member needs the setting: {text}"
    );

    let project = next_project("16.5.3");
    let output = lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains(setting),
        "the local virtual store needs no Next.js setting"
    );
}

#[tokio::test]
async fn global_virtual_store_rejects_explicit_hoisted_combo_and_ignores_global_config_for_hoisted()
{
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "combo-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 1;\n")],
        )
        .await;

    // 1. Explicit CLI `--linker=hoisted --virtual-store=global` fails closed.
    let cli_conflict = TempProject::empty(
        r#"{"name":"cli-conflict","version":"1.0.0","dependencies":{"combo-pkg":"1.0.0"}}"#,
    );
    let cli_out = lpm_with_registry(&cli_conflict, &registry.url())
        .args([
            "install",
            "--linker=hoisted",
            "--virtual-store=global",
            "--no-skills",
            "--no-security-summary",
        ])
        .output()
        .unwrap();
    assert!(
        !cli_out.status.success(),
        "explicit --linker=hoisted --virtual-store=global must fail closed"
    );
    let cli_err = format!(
        "{}{}",
        String::from_utf8_lossy(&cli_out.stdout),
        String::from_utf8_lossy(&cli_out.stderr)
    );
    assert!(
        cli_err.contains("--virtual-store=global"),
        "expected clear conflict error, got:\n{cli_err}"
    );

    // 2. Same `package.json > lpm` setting both hoisted and global fails closed.
    let manifest_conflict = TempProject::empty(
        r#"{
            "name":"manifest-conflict",
            "version":"1.0.0",
            "dependencies":{"combo-pkg":"1.0.0"},
            "lpm":{"linker":"hoisted","virtualStore":"global"}
        }"#,
    );
    let manifest_out = lpm_with_registry(&manifest_conflict, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .output()
        .unwrap();
    assert!(
        !manifest_out.status.success(),
        "same-manifest hoisted + virtualStore=global must fail closed"
    );

    // 3. Global `~/.lpm/config.toml > virtual-store = "global"` is gracefully ignored for a hoisted project.
    let hoisted_proj = TempProject::empty(
        r#"{
            "name":"hoisted-proj",
            "version":"1.0.0",
            "dependencies":{"combo-pkg":"1.0.0"},
            "lpm":{"linker":"hoisted"}
        }"#,
    );
    lpm_with_registry(&hoisted_proj, &registry.url())
        .args(["config", "set", "virtual-store", "global"])
        .assert()
        .success();
    lpm_with_registry(&hoisted_proj, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();
    let meta = hoisted_proj
        .path()
        .join("node_modules/combo-pkg")
        .symlink_metadata()
        .unwrap();
    assert!(
        meta.is_dir() && !lpm_common::is_symlink_or_junction(&meta),
        "hoisted project must still install flat physical directories when global config sets virtual-store=global"
    );
}

#[tokio::test]
async fn global_virtual_store_detects_missing_global_link_entry_and_relinks() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "gc-pkg", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'restored';\n")],
        )
        .await;

    let project = TempProject::empty(
        r#"{
            "name":"gc-app",
            "version":"1.0.0",
            "dependencies":{"gc-pkg":"1.0.0"},
            "lpm":{"virtualStore":"global"}
        }"#,
    );
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary"])
        .assert()
        .success();

    let pkg_dir = project
        .path()
        .join("node_modules/gc-pkg")
        .canonicalize()
        .unwrap();
    // Delete `<home>/.lpm/store/v2/links/<key>` as a cleanup of the store would.
    let link_entry_dir = pkg_dir.parent().unwrap().parent().unwrap().to_path_buf();
    std::fs::remove_dir_all(&link_entry_dir).unwrap();

    // Next install MUST detect the broken global link entry and re-materialize it.
    let relink = lpm_with_registry(&project, &registry.url())
        .args(["install", "--no-skills", "--no-security-summary", "--json"])
        .output()
        .unwrap();
    assert!(relink.status.success());
    let json: serde_json::Value = serde_json::from_slice(&relink.stdout).unwrap();
    assert_ne!(
        json["up_to_date"],
        serde_json::json!(true),
        "deleted global link entry must invalidate freshness and trigger relink"
    );
    assert_eq!(
        std::fs::read_to_string(project.path().join("node_modules/gc-pkg/index.js")).unwrap(),
        "module.exports = 'restored';\n"
    );
}

/// `top` -> `mid` -> (optional) `bad-opt`, whose postinstall damages its own
/// files and then fails. Each `index.js` reports what it was built and linked
/// with.
async fn mount_failing_optional_chain(registry: &MockRegistry) {
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "bad-opt",
                "version": "1.0.0",
                "scripts": {
                    "postinstall": "node -e \"require('fs').writeFileSync('index.js', 'module.exports = 1 / 0;'); process.exit(7)\""
                }
            }),
            &[("index.js", b"module.exports = 'opt-ok';\n")],
        )
        .await;
    for (name, dependency_field, dependency) in [
        ("mid", "optionalDependencies", "bad-opt"),
        ("top", "dependencies", "mid"),
    ] {
        let index = format!(
            "const built = (() => {{ try {{ return require('fs').readFileSync(__dirname + '/built.txt', 'utf8') }} catch {{ return 'unbuilt' }} }})();\n\
             const dep = (() => {{ try {{ return require('{dependency}') }} catch {{ return 'missing' }} }})();\n\
             module.exports = '{name}=' + built + ' ' + dep;\n"
        );
        registry
            .with_manifest_package(
                serde_json::json!({
                    "name": name,
                    "version": "1.0.0",
                    dependency_field: { dependency: "1.0.0" },
                    "scripts": {
                        "postinstall": "node -e \"require('fs').writeFileSync('built.txt', 'built')\""
                    }
                }),
                &[("index.js", index.as_bytes())],
            )
            .await;
    }
}

fn loads(project_dir: &Path, package: &str) -> String {
    let output = std::process::Command::new("node")
        .current_dir(project_dir)
        .args(["-p", &format!("require('{package}')")])
        .output()
        .unwrap();
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn run_lpm(
    neighbours: &Neighbours,
    project: &str,
    registry: &MockRegistry,
    args: &[&str],
) -> String {
    let output = lpm_with_registry(&neighbours.holder, &registry.url())
        .current_dir(neighbours.dir(project))
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{project}$ lpm {args:?}: {text}");
    text
}

#[tokio::test]
async fn global_virtual_store_optional_build_failure_leaves_other_projects_dependency_working() {
    let registry = MockRegistry::start().await;
    mount_failing_optional_chain(&registry).await;
    let neighbours = Neighbours::new();
    for project in ["bystander", "builder"] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"top":"1.0.0"}},"optionalDependencies":{{"bad-opt":"1.0.0"}}}}"#
            ),
        );
        run_lpm(
            &neighbours,
            project,
            &registry,
            &["install", "--policy=deny"],
        );
    }
    let bystander = neighbours.dir("bystander");
    let builder = neighbours.dir("builder");
    assert_eq!(loads(&bystander, "top"), "top=unbuilt mid=unbuilt opt-ok");

    write_signed_unlock_for(&neighbours.holder, &builder, &["scripts-allow"]);
    run_lpm(&neighbours, "builder", &registry, &["ci", "--policy=allow"]);

    assert_eq!(
        loads(&builder, "top"),
        "top=built mid=built missing",
        "the project whose build failed keeps its built packages and drops the optional one"
    );
    for gone in [
        "node_modules/bad-opt",
        "node_modules/.lpm/node_modules/bad-opt",
    ] {
        assert!(
            builder.join(gone).symlink_metadata().is_err(),
            "{gone} must not offer the failed package"
        );
    }
    assert_eq!(loads(&bystander, "bad-opt"), "opt-ok");
    assert!(
        loads(&bystander, "top").ends_with("opt-ok"),
        "another project's failed build must not remove or damage this project's packages: {}",
        loads(&bystander, "top")
    );

    let again = run_lpm(
        &neighbours,
        "builder",
        &registry,
        &["install", "--policy=deny"],
    );
    assert!(again.contains("Up to date"), "{again}");
    neighbours.write(
        "newcomer",
        "package.json",
        r#"{"name":"newcomer","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"top":"1.0.0"}}"#,
    );
    run_lpm(
        &neighbours,
        "newcomer",
        &registry,
        &["install", "--policy=deny"],
    );
    assert!(loads(&neighbours.dir("newcomer"), "top").ends_with("opt-ok"));
    assert_eq!(loads(&builder, "top"), "top=built mid=built missing");
}

#[tokio::test]
async fn global_virtual_store_workspace_members_each_drop_a_shared_optional_build_failure() {
    let registry = MockRegistry::start().await;
    mount_failing_optional_chain(&registry).await;
    let ws = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"virtualStore":"global"}}"#,
    );
    for member in ["a", "b"] {
        ws.write_file(
            &format!("packages/{member}/package.json"),
            &format!(r#"{{"name":"{member}","version":"1.0.0","dependencies":{{"top":"1.0.0"}}}}"#),
        );
    }
    for importer in ["", "packages/a", "packages/b"] {
        write_signed_unlock_for(&ws, &ws.path().join(importer), &["scripts-allow"]);
    }
    for _ in 0..2 {
        lpm_with_registry(&ws, &registry.url())
            .args(["install", "--policy=allow"])
            .assert()
            .success();
        for member in ["a", "b"] {
            assert_eq!(
                loads(&ws.path().join("packages").join(member), "top"),
                "top=built mid=built missing",
                "{member}"
            );
        }
    }
}

#[tokio::test]
async fn global_virtual_store_required_build_failure_leaves_the_shared_files_as_published() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "damages-itself",
                "version": "1.0.0",
                "scripts": {
                    "postinstall": "node -e \"require('fs').writeFileSync('index.js', 'module.exports = 1 / 0;'); process.exit(7)\""
                }
            }),
            &[("index.js", b"module.exports = 'as-published';\n")],
        )
        .await;
    let neighbours = Neighbours::new();
    for project in ["bystander", "builder"] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"damages-itself":"1.0.0"}}}}"#
            ),
        );
        run_lpm(
            &neighbours,
            project,
            &registry,
            &["install", "--policy=deny"],
        );
    }
    let builder = neighbours.dir("builder");
    write_signed_unlock_for(&neighbours.holder, &builder, &["scripts-allow"]);
    lpm_with_registry(&neighbours.holder, &registry.url())
        .current_dir(&builder)
        .args(["ci", "--policy=allow"])
        .assert()
        .failure();
    assert_eq!(
        loads(&neighbours.dir("bystander"), "damages-itself"),
        "as-published"
    );
}

#[tokio::test]
async fn global_virtual_store_optional_build_failure_keeps_the_patch_on_the_consumer() {
    let registry = MockRegistry::start().await;
    mount_failing_optional_chain(&registry).await;
    let parent = serde_json::json!({
        "name": "patched-parent",
        "version": "1.0.0",
        "optionalDependencies": { "bad-opt": "1.0.0" }
    });
    let parent_files: &[(&str, &[u8])] = &[("index.js", b"module.exports = 'orig';\n")];
    registry
        .with_manifest_package(parent.clone(), parent_files)
        .await;
    let integrity = support::mock_registry::compute_integrity(&make_tarball_from_pkg_json(
        parent,
        parent_files,
    ));
    let manifest = |patched: serde_json::Value| {
        serde_json::json!({
            "name": "patched-app",
            "version": "1.0.0",
            "lpm": { "virtualStore": "global", "patchedDependencies": patched },
            "dependencies": { "patched-parent": "1.0.0" }
        })
        .to_string()
    };
    let project = TempProject::empty(&manifest(serde_json::json!({
        "patched-parent@1.0.0": {
            "path": "patches/patched-parent@1.0.0.patch",
            "originalIntegrity": integrity
        }
    })));
    project.write_file(
        "patches/patched-parent@1.0.0.patch",
        "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 'orig';\n+module.exports = 'patched';\n",
    );
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    lpm_with_registry(&project, &registry.url())
        .args(["install", "--policy=allow"])
        .assert()
        .success();
    assert_eq!(loads(project.path(), "patched-parent"), "patched");
    let consumer = project
        .path()
        .join("node_modules/patched-parent")
        .canonicalize()
        .unwrap();
    assert!(
        consumer
            .parent()
            .unwrap()
            .join("bad-opt")
            .symlink_metadata()
            .is_err()
    );
}

#[tokio::test]
async fn cache_prune_keeps_what_global_projects_use_and_removes_what_none_do() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "only-in-deleted", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 1;\n")],
        )
        .await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "kept",
        "package.json",
        r#"{"name":"kept","private":true,"workspaces":["packages/*"],"lpm":{"virtualStore":"global"}}"#,
    );
    neighbours.write(
        "kept",
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"honest-parent":"1.0.0","sloppy":"1.0.0"}}"#,
    );
    neighbours.write(
        "deleted",
        "package.json",
        r#"{"name":"deleted","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"only-in-deleted":"1.0.0"}}"#,
    );
    for project in ["kept", "deleted"] {
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    std::fs::remove_dir_all(neighbours.dir("deleted")).unwrap();

    run_lpm(
        &neighbours,
        "kept",
        &registry,
        &["cache", "prune", "--apply", "--max-age", "0d"],
    );

    let entries: Vec<String> =
        std::fs::read_dir(neighbours.holder.home().join(".lpm/store/v2/links"))
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
    let holds = |name: &str| entries.iter().any(|entry| entry.starts_with(name));
    assert!(
        holds("honest-parent@") && holds("sloppy@") && holds("undeclared-dep@"),
        "{entries:?}"
    );
    assert!(!holds("only-in-deleted@"), "{entries:?}");
    let app = neighbours.dir("kept").join("packages/app");
    assert!(
        neighbours
            .dir("kept")
            .join(SHARED_FALLBACK)
            .join("undeclared-dep/index.js")
            .is_file()
    );
    assert_eq!(loads(&app, "honest-parent"), "1");
}

#[tokio::test]
async fn global_virtual_store_build_output_survives_another_projects_install() {
    let registry = MockRegistry::start().await;
    mount_failing_optional_chain(&registry).await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "native",
                "version": "1.0.0",
                "scripts": {
                    "postinstall": "node -e \"require('fs').writeFileSync('built.txt', 'built')\""
                }
            }),
            &[(
                "index.js",
                b"module.exports = require('fs').readFileSync(__dirname + '/built.txt', 'utf8');\n",
            )],
        )
        .await;
    let neighbours = Neighbours::new();
    for project in ["builder", "newcomer"] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"native":"1.0.0"}}}}"#
            ),
        );
    }
    let builder = neighbours.dir("builder");
    write_signed_unlock_for(&neighbours.holder, &builder, &["scripts-allow"]);
    run_lpm(
        &neighbours,
        "builder",
        &registry,
        &["install", "--policy=allow"],
    );
    assert_eq!(loads(&builder, "native"), "built");
    for args in [["install", "--policy=deny"], ["install", "--force"]] {
        run_lpm(&neighbours, "newcomer", &registry, &args);
        assert_eq!(loads(&builder, "native"), "built", "after {args:?}");
    }
}

#[tokio::test]
async fn global_virtual_store_members_find_a_plugin_another_member_declares_as_in_local_mode() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "css-plugin", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'plugin-loaded';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "bundler",
                "version": "1.0.0",
                "bin": { "bundler": "bin.js" }
            }),
            &[(
                "bin.js",
                b"#!/usr/bin/env node\nconsole.log(require(require('module').createRequire(process.cwd() + '/x.js').resolve('css-plugin')));\n",
            )],
        )
        .await;
    for mode in ["local", "global"] {
        let ws = TempProject::empty(&format!(
            r#"{{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{{"virtualStore":"{mode}"}}}}"#
        ));
        ws.write_file(
            "packages/app/package.json",
            r#"{"name":"app","version":"1.0.0","scripts":{"build":"bundler"},"dependencies":{"bundler":"1.0.0"}}"#,
        );
        ws.write_file(
            "packages/tooling/package.json",
            r#"{"name":"tooling","version":"1.0.0","dependencies":{"css-plugin":"1.0.0"}}"#,
        );
        lpm_with_registry(&ws, &registry.url())
            .args(["install"])
            .assert()
            .success();
        let app = ws.path().join("packages/app");
        let by_lpm = lpm_with_registry(&ws, &registry.url())
            .current_dir(&app)
            .args(["run", "build"])
            .output()
            .unwrap();
        let shim = if cfg!(windows) {
            "bundler.cmd"
        } else {
            "bundler"
        };
        let direct = std::process::Command::new(app.join("node_modules/.bin").join(shim))
            .current_dir(&app)
            .env_remove("NODE_PATH")
            .output()
            .unwrap();
        for (how, output) in [("lpm run", by_lpm), ("shim", direct)] {
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("plugin-loaded"),
                "{mode} {how}: {output:?}"
            );
        }
    }
}

/// A workspace without dependencies at its root, and one member per entry of
/// `members` with the dependencies given for it. `lpm` is the root's setting.
fn workspace(lpm: &str, members: &[(&str, &str)]) -> TempProject {
    let ws = TempProject::empty(&format!(
        r#"{{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{lpm}}}"#
    ));
    for (name, dependencies) in members {
        ws.write_file(
            &format!("packages/{name}/package.json"),
            &format!(
                r#"{{"name":"{name}","version":"1.0.0","scripts":{{"esm":"node esm.mjs","ok":"node -e 1"}},"dependencies":{dependencies}}}"#
            ),
        );
    }
    ws
}

const SLOPPY_DEPENDENCIES: &str = r#"{"honest-parent":"1.0.0","sloppy":"1.0.0"}"#;

fn lpm_in(project: &TempProject, folder: &str, registry: &MockRegistry, args: &[&str]) -> String {
    let output = lpm_with_registry(project, &registry.url())
        .current_dir(project.path().join(folder))
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{folder}$ lpm {args:?}: {text}");
    text
}

fn links_into_global_store(project: &TempProject, package: &str) -> bool {
    let links = project.home().join(".lpm/store/v2/links");
    links.canonicalize().is_ok_and(|links| {
        project
            .path()
            .join(package)
            .canonicalize()
            .unwrap()
            .starts_with(links)
    })
}

fn global_entries(project: &TempProject) -> Vec<String> {
    std::fs::read_dir(project.home().join(".lpm/store/v2/links"))
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

fn remove_global_entry(project: &TempProject, package: &str) {
    let links = project.home().join(".lpm/store/v2/links");
    let entry = global_entries(project)
        .into_iter()
        .find(|entry| entry.starts_with(&format!("{package}@")))
        .unwrap();
    std::fs::remove_dir_all(links.join(entry)).unwrap();
}

#[tokio::test]
async fn a_workspace_install_follows_the_virtual_store_flag_every_time_it_changes() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let linked = "packages/app/node_modules/sloppy";

    let unset = workspace("{}", &[("app", SLOPPY_DEPENDENCIES)]);
    lpm_in(
        &unset,
        ".",
        &registry,
        &["install", "--virtual-store=global"],
    );
    assert!(links_into_global_store(&unset, linked), "a first install");

    let declared = workspace(
        r#"{"virtualStore":"global"}"#,
        &[("app", SLOPPY_DEPENDENCIES)],
    );
    for (args, global) in [
        (&["install"][..], true),
        (&["install", "--virtual-store=local"], false),
        (&["install"], true),
        (&["install", "--virtual-store=local", "--force"], false),
        (&["install", "--virtual-store=global"], true),
    ] {
        lpm_in(&declared, ".", &registry, args);
        assert_eq!(
            links_into_global_store(&declared, linked),
            global,
            "after {args:?}"
        );
        assert_eq!(
            loads(&declared.path().join("packages/app"), "honest-parent"),
            "1",
            "after {args:?}"
        );
    }
}

#[tokio::test]
async fn moving_only_a_workspace_root_to_the_global_store_keeps_its_members_packages() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for args in [
        &["install", "--no-recursive", "--virtual-store=global"][..],
        &[
            "install",
            "-w",
            "honest-parent@1.0.0",
            "--virtual-store=global",
        ],
    ] {
        let ws = workspace("{}", &[("app", SLOPPY_DEPENDENCIES)]);
        let app = ws.path().join("packages/app");
        lpm_in(&ws, ".", &registry, &["install"]);
        assert_eq!(loads(&app, "sloppy"), "found-undeclared");

        lpm_in(&ws, ".", &registry, args);
        assert_eq!(loads(&app, "sloppy"), "found-undeclared", "after {args:?}");
    }
}

#[tokio::test]
async fn an_install_restores_a_transitive_package_missing_from_the_global_store() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "leaf", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'leaf';\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "top", "version": "1.0.0", "dependencies": { "leaf": "1.0.0" } }),
            &[("index.js", b"module.exports = require('leaf');\n")],
        )
        .await;
    let single = TempProject::empty(
        r#"{"name":"single","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"top":"1.0.0"}}"#,
    );
    let ws = workspace(
        r#"{"virtualStore":"global"}"#,
        &[("app", r#"{"top":"1.0.0"}"#)],
    );
    for (project, folder) in [(&single, "."), (&ws, "packages/app")] {
        lpm_in(project, ".", &registry, &["install"]);
        let again = lpm_in(project, ".", &registry, &["install", "--json"]);
        assert!(again.contains(r#""up_to_date": true"#), "{again}");

        remove_global_entry(project, "leaf");
        lpm_in(project, ".", &registry, &["install"]);
        assert_eq!(
            loads(&project.path().join(folder), "top"),
            "leaf",
            "{folder}"
        );
        let again = lpm_in(project, ".", &registry, &["install", "--json"]);
        assert!(again.contains(r#""up_to_date": true"#), "{again}");
    }
}

#[tokio::test]
async fn cache_prune_for_one_workspace_keeps_what_its_members_link_to() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = workspace(
        r#"{"virtualStore":"global"}"#,
        &[("app", SLOPPY_DEPENDENCIES)],
    );
    let app = ws.path().join("packages/app");
    lpm_in(&ws, ".", &registry, &["install"]);
    for named in [ws.path(), app.as_path()] {
        let named = named.to_str().unwrap();
        lpm_in(
            &ws,
            ".",
            &registry,
            &[
                "cache",
                "prune",
                "--project",
                named,
                "--apply",
                "--max-age",
                "0d",
            ],
        );
        assert_eq!(loads(&app, "honest-parent"), "1", "--project {named}");
    }
}

#[tokio::test]
async fn cache_prune_for_one_project_names_the_other_projects_that_lose_packages() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    for (project, settings) in [
        ("named", r#""lpm":{"virtualStore":"global"}"#),
        ("other", r#""lpm":{"virtualStore":"global"}"#),
        ("tool", r#""lpm":{"virtualStore":"global"}"#),
        ("own-store", r#""lpm":{"virtualStore":"local"}"#),
    ] {
        let dependencies = if project == "named" {
            r#"{"sloppy":"1.0.0"}"#
        } else {
            SLOPPY_DEPENDENCIES
        };
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0",{settings},"dependencies":{dependencies}}}"#
            ),
        );
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    // Stands for a global tool, which LPM installs as a project in this folder.
    let tool = neighbours.holder.home().join(".lpm/global/installs/tool");
    std::fs::create_dir_all(tool.parent().unwrap()).unwrap();
    std::fs::rename(neighbours.dir("tool"), &tool).unwrap();
    lpm_common::known_projects::register(
        &neighbours.holder.home().join(".lpm/known-projects.json"),
        &tool,
    )
    .unwrap();
    let named = neighbours.dir("named");
    let named = named.to_str().unwrap();
    let other = neighbours.dir("other").canonicalize().unwrap();
    let tool = tool.canonicalize().unwrap();
    let affected = |extra: &[&str]| {
        let mut arguments = vec![
            "cache",
            "prune",
            "--project",
            named,
            "--json",
            "--max-age",
            "0d",
        ];
        arguments.extend(extra);
        let output = run_lpm(&neighbours, "named", &registry, &arguments);
        let report: serde_json::Value = serde_json::from_str(&output).unwrap();
        serde_json::json!([
            report["other_projects_affected"],
            report["global_tools_affected"],
        ])
    };

    let expected = serde_json::json!([[other.to_str().unwrap()], [tool.to_str().unwrap()]]);
    assert_eq!(affected(&[]), expected, "preview");
    assert_eq!(affected(&["--apply"]), expected, "apply");
    assert_eq!(
        affected(&[]),
        serde_json::json!([[], []]),
        "nothing left to lose"
    );

    run_lpm(&neighbours, "other", &registry, &["install"]);
    assert_eq!(loads(&other, "honest-parent"), "1");
}

#[tokio::test]
async fn cache_prune_removes_an_entry_an_interrupted_install_left_without_its_dependency() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    for (project, dependency) in [("abandoned", "honest-parent"), ("kept", "sloppy")] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"{dependency}":"1.0.0"}}}}"#
            ),
        );
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    remove_global_entry(&neighbours.holder, "undeclared-dep");
    std::fs::remove_dir_all(neighbours.dir("abandoned")).unwrap();

    run_lpm(
        &neighbours,
        "kept",
        &registry,
        &["cache", "prune", "--apply"],
    );
    let entries = global_entries(&neighbours.holder);
    assert!(
        entries.iter().any(|entry| entry.starts_with("sloppy@")),
        "{entries:?}"
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.starts_with("honest-parent@")),
        "{entries:?}"
    );
}

#[tokio::test]
async fn deployed_commands_run_after_the_output_moves_whatever_the_configured_store() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "tool", "version": "1.0.0", "bin": { "tool": "bin.js" } }),
            &[("bin.js", b"#!/usr/bin/env node\nconsole.log('tool-ran');\n")],
        )
        .await;
    let ws = workspace("{}", &[("app", r#"{"tool":"1.0.0"}"#)]);
    let out = tempfile::tempdir().unwrap();
    let built = out.path().join("built");
    let output = lpm_with_registry(&ws, &registry.url())
        .env("LPM_VIRTUAL_STORE", "global")
        .args(["deploy", built.to_str().unwrap(), "--filter", "app"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let moved = out.path().join("moved");
    std::fs::rename(&built, &moved).unwrap();

    let shim = if cfg!(windows) { "tool.cmd" } else { "tool" };
    let ran = std::process::Command::new(moved.join("node_modules/.bin").join(shim))
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&ran.stdout).contains("tool-ran"),
        "{ran:?}"
    );
}

#[tokio::test]
async fn a_member_install_leaves_a_pnpm_workspace_root_as_it_was() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = workspace(
        r#"{"virtualStore":"global"}"#,
        &[("app", SLOPPY_DEPENDENCIES)],
    );
    let pnpm_state = "layoutVersion: 5\nvirtualStoreDir: .pnpm\n";
    ws.write_file("node_modules/.pnpm/lock.yaml", "");
    ws.write_file("node_modules/.modules.yaml", pnpm_state);
    lpm_in(&ws, "packages/app", &registry, &["install"]);
    assert_eq!(ws.read_file("node_modules/.modules.yaml"), pnpm_state);
    assert!(!ws.file_exists("node_modules/.lpm/node_modules"));
    assert!(!ws.file_exists(SHARED_FALLBACK));
    assert_eq!(loads(&ws.path().join("packages/app"), "honest-parent"), "1");
}

#[tokio::test]
async fn a_removed_dependency_leaves_the_fallback_of_a_root_that_was_never_installed() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for step in ["uninstall", "reinstall", "filtered"] {
        let ws = workspace(
            r#"{"virtualStore":"global"}"#,
            &[("app", SLOPPY_DEPENDENCIES)],
        );
        lpm_in(&ws, "packages/app", &registry, &["install"]);
        let fallback = ws.path().join(SHARED_FALLBACK);
        assert!(fallback.join("honest-parent").exists(), "{step}");

        if step == "uninstall" {
            lpm_in(
                &ws,
                "packages/app",
                &registry,
                &["uninstall", "honest-parent"],
            );
        } else {
            let manifest = ws.read_file("packages/app/package.json");
            ws.write_file(
                "packages/app/package.json",
                &manifest.replace(r#""honest-parent":"1.0.0","#, ""),
            );
            if step == "reinstall" {
                lpm_in(&ws, "packages/app", &registry, &["install"]);
            } else {
                lpm_in(&ws, ".", &registry, &["install", "--filter", "app"]);
            }
        }
        assert!(
            fallback.join("honest-parent").symlink_metadata().is_err(),
            "{step}"
        );
        assert!(fallback.join("sloppy").exists(), "{step}");
        assert!(
            !ws.file_exists("packages/app/node_modules/.lpm/node_modules"),
            "{step}: members share the fallback at the root"
        );
    }
}

#[tokio::test]
async fn packages_import_undeclared_dependencies_when_node_path_already_names_the_fallback() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = sloppy_project();
    install_global(&project, &registry, &[]);
    let fallback = project
        .path()
        .canonicalize()
        .unwrap()
        .join("node_modules/.lpm/node_modules");
    for spelling in [fallback.clone(), fallback.join("")] {
        let output = lpm_with_registry(&project, &registry.url())
            .env("NODE_PATH", &spelling)
            .args(["run", "esm"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("esm:found-undeclared"),
            "{}: {output:?}",
            spelling.display()
        );
    }
}

/// `native` loads what its install script wrote, and `uses-native` loads that.
async fn mount_native_package(registry: &MockRegistry) {
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "native",
                "version": "1.0.0",
                "scripts": {
                    "postinstall": "node -e \"const fs = require('fs'); if (fs.existsSync(process.env.INIT_CWD + '/fail-build')) process.exit(7); fs.writeFileSync('built.txt', 'built')\""
                }
            }),
            &[(
                "index.js",
                b"const fs = require('fs');\nconst file = __dirname + '/built.txt';\nmodule.exports = fs.existsSync(file) ? 'built' : 'unbuilt';\n",
            )],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "uses-native", "version": "1.0.0", "dependencies": { "native": "1.0.0" } }),
            &[("index.js", b"module.exports = 'uses ' + require('native');\n")],
        )
        .await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "plain", "version": "1.0.0" }),
            &[("index.js", b"module.exports = 'plain';\n")],
        )
        .await;
}

#[tokio::test]
async fn what_an_install_script_builds_stays_in_the_project_that_ran_it() {
    let registry = MockRegistry::start().await;
    mount_native_package(&registry).await;
    let neighbours = Neighbours::new();
    for project in ["builder", "refuser"] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"plain":"1.0.0","uses-native":"1.0.0"}}}}"#
            ),
        );
    }
    let (builder, refuser) = (neighbours.dir("builder"), neighbours.dir("refuser"));
    write_signed_unlock_for(&neighbours.holder, &builder, &["scripts-allow"]);
    let refuse = &["install", "--policy=deny"][..];
    let build = &["install", "--policy=allow"][..];
    for (project, args) in [
        ("refuser", refuse),
        ("builder", build),
        ("refuser", refuse),
        ("refuser", &["install", "--policy=deny", "--force"]),
    ] {
        run_lpm(&neighbours, project, &registry, args);
    }
    assert_eq!(loads(&builder, "uses-native"), "uses built");
    assert_eq!(
        loads(&refuser, "uses-native"),
        "uses unbuilt",
        "a project that denies scripts must not load what one built elsewhere"
    );
    let shared = |project: &Path| project.join("node_modules/plain").canonicalize().unwrap();
    assert_eq!(
        shared(&builder),
        shared(&refuser),
        "packages without scripts are still shared"
    );
}

#[tokio::test]
async fn a_build_survives_a_reinstall_that_checks_whole_package_trees() {
    let registry = MockRegistry::start().await;
    mount_native_package(&registry).await;
    let project = TempProject::empty(
        r#"{"name":"app","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"native":"1.0.0"}}"#,
    );
    write_signed_unlock_for(&project, project.path(), &["scripts-allow"]);
    std::fs::create_dir_all(project.home().join(".lpm")).unwrap();
    let config = project.home().join(".lpm/config.toml");
    let existing = std::fs::read_to_string(&config).unwrap_or_default();
    std::fs::write(&config, format!("integrity = \"tree\"\n{existing}")).unwrap();
    lpm_in(&project, ".", &registry, &["install", "--policy=allow"]);
    assert_eq!(loads(project.path(), "native"), "built");

    // Nothing of the record an install answers "Up to date" from.
    std::fs::remove_dir_all(project.path().join(".lpm")).unwrap();
    lpm_in(&project, ".", &registry, &["install", "--policy=deny"]);
    assert_eq!(loads(project.path(), "native"), "built");
}

/// Where a workspace's global-store importers share their hidden fallback.
const SHARED_FALLBACK: &str = "node_modules/.lpm/.global-fallback/node_modules";

const RUNS_SLOPPY: &str = "console.log('cjs:' + require('sloppy'));\n";

/// [`workspace`] whose `app` loads `sloppy`, which loads a package it doesn't
/// declare.
fn sloppy_workspace(lpm: &str, others: &[(&str, &str)]) -> TempProject {
    let mut members = vec![("app", SLOPPY_DEPENDENCIES)];
    members.extend_from_slice(others);
    let ws = workspace(lpm, &members);
    let manifest = ws.read_file("packages/app/package.json");
    ws.write_file(
        "packages/app/package.json",
        &manifest.replace(r#""scripts":{"#, r#""scripts":{"cjs":"node cjs.cjs","#),
    );
    ws.write_file("packages/app/cjs.cjs", RUNS_SLOPPY);
    ws
}

fn app_finds_undeclared(ws: &TempProject, registry: &MockRegistry) -> bool {
    let output = lpm_with_registry(ws, &registry.url())
        .current_dir(ws.path().join("packages/app"))
        .args(["run", "cjs"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&output.stdout).contains("found-undeclared")
}

const GLOBAL: &str = r#"{"virtualStore":"global"}"#;

#[tokio::test]
async fn a_member_keeps_its_fallback_and_store_name_when_only_the_root_goes_local() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = sloppy_workspace(GLOBAL, &[]);
    lpm_in(&ws, ".", &registry, &["install"]);
    lpm_in(
        &ws,
        ".",
        &registry,
        &[
            "install",
            "-w",
            "honest-parent@1.0.0",
            "--virtual-store=local",
        ],
    );
    lpm_in(&ws, "packages/app", &registry, &["install"]);
    assert!(app_finds_undeclared(&ws, &registry));
    assert!(modules_yaml_store(ws.path()).is_some());
}

#[tokio::test]
async fn the_last_global_member_to_leave_takes_the_shared_fallback_with_it() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for (args, names_store) in [
        (&["install", "--virtual-store=local"][..], false),
        (&["install", "--strict-hoist"], true),
        (&["install", "--linker=isolated"], true),
        (
            &["install", "--linker=hoisted", "--virtual-store=local"],
            false,
        ),
    ] {
        let ws = sloppy_workspace(GLOBAL, &[]);
        lpm_in(&ws, "packages/app", &registry, &["install"]);
        assert!(ws.file_exists(SHARED_FALLBACK), "{args:?}");

        lpm_in(&ws, "packages/app", &registry, args);
        assert!(!ws.file_exists(SHARED_FALLBACK), "{args:?}");
        assert_eq!(
            modules_yaml_store(ws.path()).is_some(),
            names_store,
            "{args:?}"
        );
    }
}

#[tokio::test]
async fn a_root_only_install_brings_the_shared_fallback_up_to_date() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"virtualStore":"global"},"dependencies":{"honest-parent":"1.0.0","sloppy":"1.0.0"}}"#,
    );
    ws.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0"}"#,
    );
    lpm_in(&ws, ".", &registry, &["install", "--no-recursive"]);
    assert!(
        ws.path()
            .join(SHARED_FALLBACK)
            .join("honest-parent")
            .exists()
    );

    let manifest = ws.read_file("package.json");
    ws.write_file(
        "package.json",
        &manifest.replace(r#""honest-parent":"1.0.0","#, ""),
    );
    lpm_in(&ws, ".", &registry, &["install", "--no-recursive"]);
    let fallback = ws.path().join(SHARED_FALLBACK);
    assert!(fallback.join("honest-parent").symlink_metadata().is_err());
    assert!(fallback.join("sloppy").exists());
}

#[tokio::test]
async fn a_hoisted_member_does_not_keep_removed_packages_in_the_shared_fallback() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = sloppy_workspace(GLOBAL, &[]);
    ws.write_file(
        "packages/flat/package.json",
        r#"{"name":"flat","version":"1.0.0","lpm":{"linker":"hoisted"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    assert!(app_finds_undeclared(&ws, &registry));
    let manifest = ws.read_file("packages/app/package.json");
    ws.write_file(
        "packages/app/package.json",
        &manifest.replace(r#""honest-parent":"1.0.0","#, ""),
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    let fallback = ws.path().join(SHARED_FALLBACK);
    assert!(fallback.join("honest-parent").symlink_metadata().is_err());
    assert!(fallback.join("sloppy").exists());
}

#[tokio::test]
async fn a_hoisted_root_keeps_what_its_global_members_own() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = sloppy_workspace(
        r#"{"linker":"hoisted","unsharedPackages":["honest-parent"]}"#,
        &[],
    );
    let manifest = ws.read_file("packages/app/package.json");
    ws.write_file(
        "packages/app/package.json",
        &manifest.replace(
            r#""version":"1.0.0","#,
            r#""version":"1.0.0","lpm":{"linker":"linked","virtualStore":"global"},"#,
        ),
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    assert!(app_finds_undeclared(&ws, &registry));
    ws.write_file(
        "packages/app/node_modules/honest-parent/generated.txt",
        "generated",
    );

    let manifest = ws.read_file("packages/app/package.json");
    ws.write_file(
        "packages/app/package.json",
        &manifest.replace(
            r#""dependencies":{"#,
            r#""dependencies":{"undeclared-dep":"1.0.0","#,
        ),
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    assert!(ws.file_exists("packages/app/node_modules/honest-parent/generated.txt"));
    assert!(app_finds_undeclared(&ws, &registry));
}

#[tokio::test]
async fn a_root_that_went_global_drops_its_local_store_beside_a_member_never_installed() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = sloppy_workspace("{}", &[("idle", r#"{"undeclared-dep":"1.0.0"}"#)]);
    lpm_in(
        &ws,
        ".",
        &registry,
        &["install", "-w", "honest-parent@1.0.0"],
    );
    lpm_in(&ws, "packages/app", &registry, &["install"]);
    let holds_packages = |ws: &TempProject| {
        std::fs::read_dir(ws.path().join("node_modules/.lpm"))
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().contains("@1.0.0"))
    };
    assert!(holds_packages(&ws));

    let app = &["install", "--virtual-store=global"];
    lpm_in(&ws, "packages/app", &registry, app);
    lpm_in(
        &ws,
        ".",
        &registry,
        &[
            "install",
            "-w",
            "honest-parent@1.0.0",
            "--virtual-store=global",
        ],
    );
    assert!(!holds_packages(&ws));
}

#[tokio::test]
async fn a_workspace_is_known_to_cache_prune_before_its_own_scripts_run() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = sloppy_workspace(GLOBAL, &[]);
    let known = ws.home().join(".lpm/known-projects.json");
    ws.write_file(
        "record.cjs",
        &format!(
            "const fs = require('fs');\nfs.writeFileSync('known.txt', fs.existsSync({0:?}) ? fs.readFileSync({0:?}, 'utf8') : 'none');\n",
            known.to_str().unwrap()
        ),
    );
    let manifest = ws.read_file("package.json");
    ws.write_file(
        "package.json",
        &manifest.replace(
            r#""private":true,"#,
            r#""private":true,"scripts":{"postinstall":"node record.cjs"},"#,
        ),
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    let known = ws.read_file("known.txt");
    assert!(
        known.contains("packages/app") || known.contains(r"packages\\app"),
        "{known}"
    );
}

#[tokio::test]
async fn a_folder_dependency_is_copied_for_each_project_that_installs_it() {
    let registry = MockRegistry::start().await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "lib",
        "package.json",
        r#"{"name":"lib","version":"1.0.0","scripts":{"postinstall":"node -e \"require('fs').writeFileSync('built.txt','built')\""}}"#,
    );
    let index = |value: &str| {
        format!(
            "module.exports = '{value} ' + (require('fs').existsSync(__dirname + '/built.txt') ? 'built' : 'unbuilt');\n"
        )
    };
    neighbours.write("lib", "index.js", &index("one"));
    for project in ["builder", "refuser"] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"lib":"file:../lib"}}}}"#
            ),
        );
    }
    let (builder, refuser) = (neighbours.dir("builder"), neighbours.dir("refuser"));
    write_signed_unlock_for(&neighbours.holder, &builder, &["scripts-allow"]);
    run_lpm(
        &neighbours,
        "builder",
        &registry,
        &["install", "--policy=allow"],
    );
    run_lpm(
        &neighbours,
        "refuser",
        &registry,
        &["install", "--policy=deny"],
    );
    assert_eq!(loads(&builder, "lib"), "one built");
    assert_eq!(loads(&refuser, "lib"), "one unbuilt");
    // Nothing of the record an install answers "Up to date" from.
    std::fs::remove_dir_all(builder.join(".lpm")).unwrap();
    run_lpm(
        &neighbours,
        "builder",
        &registry,
        &["install", "--policy=deny"],
    );
    assert_eq!(loads(&builder, "lib"), "one built");

    neighbours.write("lib", "index.js", &index("two"));
    run_lpm(
        &neighbours,
        "refuser",
        &registry,
        &["install", "--policy=deny", "--force"],
    );
    assert_eq!(loads(&refuser, "lib"), "two unbuilt");
    assert_eq!(loads(&builder, "lib"), "one built");

    neighbours.write("lib", "index.js", &index("three"));
    run_lpm(
        &neighbours,
        "refuser",
        &registry,
        &["install", "--policy=deny"],
    );
    assert_eq!(loads(&refuser, "lib"), "three unbuilt");
    assert_eq!(loads(&builder, "lib"), "one built");
}

#[tokio::test]
async fn a_patched_package_is_the_projects_own_because_a_patch_can_add_a_script() {
    let registry = MockRegistry::start().await;
    let package = serde_json::json!({ "name": "quiet", "version": "1.0.0" });
    let files: &[(&str, &[u8])] = &[("index.js", b"module.exports = 1;\n")];
    registry.with_manifest_package(package.clone(), files).await;
    let integrity =
        support::mock_registry::compute_integrity(&make_tarball_from_pkg_json(package, files));
    let neighbours = Neighbours::new();
    for project in ["first", "second"] {
        neighbours.write(
            project,
            "package.json",
            &serde_json::json!({
                "name": project,
                "version": "1.0.0",
                "lpm": { "virtualStore": "global", "patchedDependencies": {
                    "quiet@1.0.0": { "path": "quiet.patch", "originalIntegrity": integrity }
                } },
                "dependencies": { "quiet": "1.0.0" }
            })
            .to_string(),
        );
        neighbours.write(
            project,
            "quiet.patch",
            "--- a/index.js\n+++ b/index.js\n@@ -1 +1 @@\n-module.exports = 1;\n+module.exports = 2;\n",
        );
        run_lpm(
            &neighbours,
            project,
            &registry,
            &["install", "--policy=deny"],
        );
        assert_eq!(loads(&neighbours.dir(project), "quiet"), "2");
    }
    let entry = |project: &str| {
        neighbours
            .dir(project)
            .join("node_modules/quiet")
            .canonicalize()
            .unwrap()
    };
    assert_ne!(entry("first"), entry("second"));
}

#[cfg(unix)]
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        let kind = entry.file_type().unwrap();
        if kind.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&source).unwrap(), &target).unwrap();
        } else if kind.is_dir() {
            copy_tree(&source, &target);
        } else {
            std::fs::copy(&source, &target).unwrap();
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_copied_project_does_not_build_or_run_on_the_packages_of_the_original() {
    let registry = MockRegistry::start().await;
    mount_native_package(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "original",
        "package.json",
        r#"{"name":"app","version":"1.0.0","scripts":{"start":"node -e 1"},"lpm":{"virtualStore":"global"},"dependencies":{"native":"1.0.0"}}"#,
    );
    let (original, copy) = (neighbours.dir("original"), neighbours.dir("copy"));
    run_lpm(
        &neighbours,
        "original",
        &registry,
        &["install", "--prod", "--policy=deny"],
    );
    copy_tree(&original, &copy);
    write_signed_unlock_for(&neighbours.holder, &copy, &["scripts-allow"]);

    let rebuild = lpm_with_registry(&neighbours.holder, &registry.url())
        .current_dir(&copy)
        .args(["rebuild", "--policy=allow"])
        .output()
        .unwrap();
    assert_eq!(loads(&original, "native"), "unbuilt", "{rebuild:?}");
    assert!(!rebuild.status.success(), "{rebuild:?}");
    assert!(
        String::from_utf8_lossy(&rebuild.stderr).contains("lpm install"),
        "{rebuild:?}"
    );

    let start = |project: &Path| {
        lpm_with_registry(&neighbours.holder, &registry.url())
            .current_dir(project)
            .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
            .args(["run", "start"])
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(start(&original));
    assert!(!start(&copy), "the copy links to the original's packages");

    run_lpm(
        &neighbours,
        "copy",
        &registry,
        &["install", "--policy=allow"],
    );
    assert_eq!(loads(&copy, "native"), "built");
    assert_eq!(loads(&original, "native"), "unbuilt");
}

#[tokio::test]
async fn a_package_that_declares_no_build_is_shared_although_it_ships_a_gyp_file() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "prebuilt", "version": "1.0.0", "gypfile": false }),
            &[
                ("index.js", b"module.exports = 1;\n".as_slice()),
                ("binding.gyp", b"{}\n".as_slice()),
            ],
        )
        .await;
    let neighbours = Neighbours::new();
    let entry = |project: &str| {
        neighbours
            .dir(project)
            .join("node_modules/prebuilt")
            .canonicalize()
            .unwrap()
    };
    for project in ["first", "second"] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"prebuilt":"1.0.0"}}}}"#
            ),
        );
        run_lpm(
            &neighbours,
            project,
            &registry,
            &["install", "--policy=deny"],
        );
    }
    assert_eq!(entry("first"), entry("second"));
}

#[tokio::test]
async fn an_interrupted_restore_of_a_package_is_repaired_and_cleaned_up() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = TempProject::empty(
        r#"{"name":"app","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    lpm_in(&project, ".", &registry, &["install"]);
    let links = project.home().join(".lpm/store/v2/links");
    let entry = global_entries(&project)
        .into_iter()
        .find(|entry| entry.starts_with("undeclared-dep@"))
        .unwrap();
    let package = links.join(&entry).join("node_modules/undeclared-dep");
    std::fs::rename(&package, links.join("package.tmp.00000fa100000003")).unwrap();

    lpm_in(&project, ".", &registry, &["install"]);
    assert!(package.join("index.js").is_file());
    let leftover = links.join("package.tmp.00000fa100000003");
    #[cfg(unix)]
    {
        // Young staging folders may belong to an install that is running.
        let an_hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        for path in std::fs::read_dir(&leftover)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .chain([leftover.clone()])
        {
            std::fs::File::open(&path)
                .unwrap()
                .set_modified(an_hour_ago)
                .unwrap();
        }
    }
    lpm_in(
        &project,
        ".",
        &registry,
        &["cache", "prune", "--apply", "--max-age", "0d"],
    );
    assert!(package.join("index.js").is_file());
    assert_eq!(leftover.exists(), !cfg!(unix));
}

#[tokio::test]
async fn running_a_tool_once_leaves_nothing_in_the_global_store_links() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "once", "version": "1.0.0", "bin": { "once": "bin.js" }, "scripts": { "postinstall": "node -e 1" } }),
            &[("bin.js", b"#!/usr/bin/env node\nconsole.log('once-ran');\n")],
        )
        .await;
    let project = TempProject::empty(r#"{"name":"app","version":"1.0.0"}"#);
    let output = lpm_with_registry(&project, &registry.url())
        .env("LPM_VIRTUAL_STORE", "global")
        .args(["dlx", "once@1.0.0"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("once-ran"),
        "{output:?}"
    );
    let links = project.home().join(".lpm/store/v2/links");
    assert!(!links.exists() || global_entries(&project).is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn a_hoisted_install_never_empties_a_folder_its_virtual_store_path_links_to() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(elsewhere.path().join("keep.txt"), "mine").unwrap();
    std::fs::create_dir(elsewhere.path().join(".global-fallback")).unwrap();
    let ws = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"linker":"hoisted"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    ws.write_file(
        "packages/strict/package.json",
        r#"{"name":"strict","version":"1.0.0","lpm":{"linker":"linked","virtualStore":"global","strictHoist":true}}"#,
    );
    std::fs::create_dir(ws.path().join("node_modules")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), ws.path().join("node_modules/.lpm")).unwrap();
    for args in [&["install"][..], &["install", "--no-recursive", "--force"]] {
        let _ = lpm_with_registry(&ws, &registry.url())
            .args(args)
            .output()
            .unwrap();
        assert!(elsewhere.path().join("keep.txt").is_file(), "{args:?}");
        assert!(
            elsewhere.path().join(".global-fallback").is_dir(),
            "{args:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn cache_prune_waits_for_a_workspace_install_that_may_still_be_undone() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = workspace(
        GLOBAL,
        &[("a", r#"{"honest-parent":"1.0.0"}"#), ("b", "{}")],
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    assert_eq!(loads(&ws.path().join("packages/a"), "honest-parent"), "1");

    ws.write_file(
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0","dependencies":{"sloppy":"1.0.0"}}"#,
    );
    ws.write_file(
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0","scripts":{"preinstall":"node prune-then-fail.cjs"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    let done = ws.path().join("prune-done");
    ws.write_file(
        "packages/b/prune-then-fail.cjs",
        &format!(
            "const {{ spawn }} = require('child_process');\n\
             spawn('sh', ['-c', '\"$0\" cache prune --apply --max-age 0d; touch \"$1\"', process.env.PRUNING_LPM, {:?}], {{ detached: true, stdio: 'ignore' }}).unref();\n\
             setTimeout(() => process.exit(1), 1500);\n",
            done.to_str().unwrap()
        ),
    );
    let output = lpm_with_registry(&ws, &registry.url())
        .env("PRUNING_LPM", support::lpm_binary())
        .args(["install", "--workspace-concurrency=1"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !done.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the prune never finished"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(
        loads(&ws.path().join("packages/a"), "honest-parent"),
        "1",
        "the undone install goes back to packages that are still there"
    );
}

#[tokio::test]
async fn cache_prune_keeps_the_packages_of_a_moved_project_that_only_ran_uninstall() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "before",
        "package.json",
        r#"{"name":"app","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"honest-parent":"1.0.0","sloppy":"1.0.0"}}"#,
    );
    run_lpm(&neighbours, "before", &registry, &["install"]);
    std::fs::rename(neighbours.dir("before"), neighbours.dir("after")).unwrap();
    run_lpm(&neighbours, "after", &registry, &["uninstall", "sloppy"]);
    run_lpm(
        &neighbours,
        "after",
        &registry,
        &["cache", "prune", "--apply", "--max-age", "0d"],
    );
    assert_eq!(loads(&neighbours.dir("after"), "honest-parent"), "1");
}

#[tokio::test]
async fn an_up_to_date_answer_fails_when_cache_prune_cannot_learn_of_the_project() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let single = sloppy_project();
    let manifest = single.read_file("package.json");
    single.write_file(
        "package.json",
        &manifest.replace(
            r#""scripts""#,
            r#""lpm": { "virtualStore": "global" }, "scripts""#,
        ),
    );
    let ws = sloppy_workspace(GLOBAL, &[]);
    for project in [&single, &ws] {
        lpm_in(project, ".", &registry, &["install"]);
        let again = lpm_in(project, ".", &registry, &["install", "--json"]);
        assert!(again.contains(r#""up_to_date": true"#), "{again}");

        let home = project.home().join(".lpm");
        std::fs::remove_file(home.join("known-projects.json")).unwrap();
        let _ = std::fs::remove_file(home.join("known-projects.lock"));
        std::fs::create_dir(home.join("known-projects.lock")).unwrap();
        for command in ["install", "ci"] {
            let output = lpm_with_registry(project, &registry.url())
                .arg(command)
                .output()
                .unwrap();
            assert!(!output.status.success(), "{command}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("cache prune"),
                "{command}: {output:?}"
            );
        }
        std::fs::remove_dir(home.join("known-projects.lock")).unwrap();
        lpm_in(project, ".", &registry, &["install"]);
        assert!(home.join("known-projects.json").is_file());
    }
}

const PRINTS_LOOKUP: &str = "console.log('NP=' + (process.env.NODE_PATH || '') + ' NO=' + (process.env.NODE_OPTIONS || ''));\n";

/// What `lpm run` adds to the module lookup of a script in `folder`.
fn lookup_in(ws: &TempProject, folder: &str, registry: &MockRegistry) -> String {
    ws.write_file(&format!("{folder}/lookup.cjs"), PRINTS_LOOKUP);
    let manifest = format!("{folder}/package.json");
    let mut package: serde_json::Value = serde_json::from_str(&ws.read_file(&manifest)).unwrap();
    package["scripts"]["lookup"] = serde_json::json!("node lookup.cjs");
    ws.write_file(&manifest, &package.to_string());
    lpm_in(ws, folder, registry, &["run", "--no-verify-deps", "lookup"])
}

#[tokio::test]
async fn only_importers_that_share_the_global_fallback_look_in_it() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    for (name, lpm) in [
        ("shares", r#"{"virtualStore":"global"}"#),
        ("strict", r#"{"virtualStore":"global","strictHoist":true}"#),
        (
            "isolated",
            r#"{"virtualStore":"global","linker":"isolated"}"#,
        ),
        ("local", "{}"),
    ] {
        ws.write_file(
            &format!("packages/{name}/package.json"),
            &format!(
                r#"{{"name":"{name}","version":"1.0.0","lpm":{lpm},"dependencies":{{"sloppy":"1.0.0"}}}}"#
            ),
        );
    }
    ws.write_file(
        "packages/empty/package.json",
        r#"{"name":"empty","version":"1.0.0"}"#,
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    for (folder, shares) in [
        (".", false),
        ("packages/shares", true),
        ("packages/strict", false),
        ("packages/isolated", false),
        ("packages/local", false),
        ("packages/empty", false),
    ] {
        let lookup = lookup_in(&ws, folder, &registry);
        assert_eq!(
            lookup.contains(".global-fallback"),
            shares,
            "{folder}: {lookup}"
        );
        assert_eq!(
            lookup.contains("lpm-esm-fallback"),
            shares,
            "{folder}: {lookup}"
        );
    }

    let member = workspace(
        GLOBAL,
        &[("a", SLOPPY_DEPENDENCIES), ("b", SLOPPY_DEPENDENCIES)],
    );
    lpm_in(&member, ".", &registry, &["install"]);
    lpm_in(
        &member,
        ".",
        &registry,
        &["install", "--filter", "a", "--prod", "--linker=isolated"],
    );
    let lookup = lookup_in(&member, "packages/a", &registry);
    assert!(!lookup.contains(".global-fallback"), "{lookup}");
    let lookup = lookup_in(&member, "packages/b", &registry);
    assert!(lookup.contains(".global-fallback"), "{lookup}");
}

#[tokio::test]
async fn a_global_workspace_is_up_to_date_exactly_when_its_shared_fallback_is_there() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let verifies = |ws: &TempProject| {
        lpm_with_registry(ws, &registry.url())
            .current_dir(ws.path().join("packages/app"))
            .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
            .args(["run", "ok"])
            .output()
            .unwrap()
            .status
            .success()
    };
    let without_packages = workspace(
        GLOBAL,
        &[("app", r#"{"lib":"workspace:*"}"#), ("lib", "{}")],
    );
    lpm_in(&without_packages, ".", &registry, &["install"]);
    assert!(verifies(&without_packages));

    let ws = sloppy_workspace(GLOBAL, &[]);
    lpm_in(&ws, ".", &registry, &["install"]);
    assert!(verifies(&ws));
    std::fs::remove_dir_all(ws.path().join(SHARED_FALLBACK)).unwrap();
    assert!(!verifies(&ws));
    lpm_in(&ws, ".", &registry, &["install"]);
    assert!(app_finds_undeclared(&ws, &registry));
}

#[cfg(unix)]
#[tokio::test]
async fn a_copied_workspace_does_not_build_in_a_member_that_was_not_installed_again() {
    let registry = MockRegistry::start().await;
    mount_native_package(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "original",
        "package.json",
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"virtualStore":"global"}}"#,
    );
    for (member, dependency) in [("app", "native"), ("other", "plain")] {
        neighbours.write(
            "original",
            &format!("packages/{member}/package.json"),
            &format!(
                r#"{{"name":"{member}","version":"1.0.0","dependencies":{{"{dependency}":"1.0.0"}}}}"#
            ),
        );
    }
    run_lpm(
        &neighbours,
        "original",
        &registry,
        &["install", "--policy=deny"],
    );
    copy_tree(&neighbours.dir("original"), &neighbours.dir("copy"));
    run_lpm(
        &neighbours,
        "copy/packages/other",
        &registry,
        &["install", "--policy=deny"],
    );
    let app = neighbours.dir("copy/packages/app");
    write_signed_unlock_for(&neighbours.holder, &app, &["scripts-allow"]);
    let rebuild = lpm_with_registry(&neighbours.holder, &registry.url())
        .current_dir(&app)
        .args(["rebuild", "--policy=allow"])
        .output()
        .unwrap();
    assert!(!rebuild.status.success(), "{rebuild:?}");
    assert_eq!(
        loads(&neighbours.dir("original/packages/app"), "native"),
        "unbuilt"
    );
}

#[tokio::test]
async fn a_root_install_keeps_naming_the_store_for_members_that_share_no_fallback() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for lpm in [
        r#"{"virtualStore":"global","strictHoist":true}"#,
        r#"{"virtualStore":"global","linker":"isolated"}"#,
    ] {
        for root_linker in ["--linker=linked", "--linker=hoisted"] {
            let ws = workspace("{}", &[]);
            ws.write_file(
                "packages/app/package.json",
                &format!(
                    r#"{{"name":"app","version":"1.0.0","lpm":{lpm},"dependencies":{{"sloppy":"1.0.0"}}}}"#
                ),
            );
            lpm_in(&ws, ".", &registry, &["install"]);
            assert!(modules_yaml_store(ws.path()).is_some(), "{lpm}");
            lpm_in(
                &ws,
                ".",
                &registry,
                &["install", "-w", "undeclared-dep@1.0.0", root_linker],
            );
            assert!(
                modules_yaml_store(ws.path()).is_some(),
                "{lpm} {root_linker}"
            );
        }
    }
}

#[tokio::test]
async fn a_rebuild_does_not_make_an_old_copy_of_a_folder_pass_for_the_new_one() {
    let registry = MockRegistry::start().await;
    let neighbours = Neighbours::new();
    let write_lib = |value: &str| {
        neighbours.write(
            "lib",
            "index.js",
            &format!("module.exports = '{value} ' + (require('fs').existsSync(__dirname + '/built.txt') ? 'built' : 'unbuilt');\n"),
        );
    };
    neighbours.write(
        "lib",
        "package.json",
        r#"{"name":"lib","version":"1.0.0","scripts":{"postinstall":"node -e \"require('fs').writeFileSync('built.txt','built')\""}}"#,
    );
    write_lib("one");
    for project in ["builder", "neighbour"] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"{project}","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"lib":"file:../lib"}}}}"#
            ),
        );
    }
    let builder = neighbours.dir("builder");
    write_signed_unlock_for(&neighbours.holder, &builder, &["scripts-allow"]);
    let deny = &["install", "--policy=deny"];
    run_lpm(&neighbours, "builder", &registry, deny);
    write_lib("two");
    run_lpm(&neighbours, "neighbour", &registry, deny);
    run_lpm(
        &neighbours,
        "builder",
        &registry,
        &["rebuild", "--policy=allow"],
    );
    run_lpm(&neighbours, "builder", &registry, deny);
    assert!(
        loads(&builder, "lib").starts_with("two"),
        "{}",
        loads(&builder, "lib")
    );
}

#[tokio::test]
async fn a_local_production_install_verifies_without_the_home_it_was_made_with() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = TempProject::empty(
        r#"{"name":"app","version":"1.0.0","scripts":{"start":"node -e 1"},"lpm":{"unsharedPackages":["honest-parent"]},"dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    lpm_in(&project, ".", &registry, &["install", "--prod"]);
    std::fs::remove_dir_all(project.home().join(".lpm/store")).unwrap();
    let output = lpm_with_registry(&project, &registry.url())
        .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
        .args(["run", "start"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[tokio::test]
async fn importers_on_two_store_versions_both_find_their_packages_in_the_shared_fallback() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = sloppy_workspace(GLOBAL, &[("other", r#"{"honest-parent":"1.0.0"}"#)]);
    lpm_in(&ws, ".", &registry, &["install"]);
    let output = lpm_with_registry(&ws, &registry.url())
        .env("LPM_STORE_VERSION", "v3")
        .args(["install", "--filter", "app"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let fallback = ws.path().join(SHARED_FALLBACK);
    for package in ["sloppy", "honest-parent", "undeclared-dep"] {
        assert!(fallback.join(package).exists(), "{package}");
    }
}

#[tokio::test]
async fn a_hoisted_project_does_not_need_the_registry_of_global_projects() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = TempProject::empty(
        r#"{"name":"app","version":"1.0.0","lpm":{"linker":"hoisted"},"dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    let home = project.home().join(".lpm");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(home.join("known-projects.json"), "not json").unwrap();
    let output = lpm_with_registry(&project, &registry.url())
        .env("LPM_VIRTUAL_STORE", "global")
        .args(["install"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[tokio::test]
async fn a_root_that_turns_strict_and_global_leaves_no_dangling_fallback() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = workspace("{}", &[("app", SLOPPY_DEPENDENCIES)]);
    lpm_in(&ws, ".", &registry, &["install"]);
    let own = ws.path().join("node_modules/.lpm/node_modules");
    assert!(own.join("sloppy").exists());
    let manifest = ws.read_file("package.json");
    ws.write_file(
        "package.json",
        &manifest.replace(
            r#""lpm":{}"#,
            r#""lpm":{"virtualStore":"global","strictHoist":true}"#,
        ),
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    assert!(own.symlink_metadata().is_err());
}

const PRUNE_THEN_FAIL: &str = "const { spawn } = require('child_process');\n\
    const prune = spawn(process.env.PRUNING_LPM, ['cache', 'prune', '--apply', '--max-age', '0d'], { stdio: 'ignore' });\n\
    prune.on('exit', () => process.exit(1));\n\
    setTimeout(() => { prune.kill(); process.exit(1); }, 2000);\n";

const PRUNE_ONCE: &str = "const fs = require('fs');\n\
    if (fs.existsSync('go')) require('child_process').execFileSync(process.env.PRUNING_LPM, ['cache', 'prune', '--apply', '--max-age', '0d']);\n";

#[tokio::test]
async fn an_up_to_date_workspace_is_known_to_cache_prune_before_its_scripts_run() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "ws",
        "package.json",
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"scripts":{"postinstall":"node prune.cjs"},"lpm":{"virtualStore":"global"}}"#,
    );
    neighbours.write("ws", "prune.cjs", PRUNE_ONCE);
    neighbours.write(
        "ws",
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0","dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    neighbours.write(
        "other",
        "package.json",
        r#"{"name":"other","version":"1.0.0","dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    run_lpm(&neighbours, "ws", &registry, &["install"]);
    std::fs::remove_file(neighbours.holder.home().join(".lpm/known-projects.json")).unwrap();
    run_lpm(&neighbours, "other", &registry, &["install"]);
    neighbours.write("ws", "go", "");

    // `--registry` would keep the quick check of an installed workspace out.
    let output = support::lpm(&neighbours.holder)
        .current_dir(neighbours.dir("ws"))
        .env("PRUNING_LPM", support::lpm_binary())
        .arg("install")
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        loads(&neighbours.dir("ws").join("packages/a"), "honest-parent"),
        "1"
    );
}

#[tokio::test]
async fn cache_prune_waits_for_an_undoable_install_of_a_root_without_modules_yaml() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for lost in ["node_modules/.modules.yaml", "node_modules"] {
        let ws = workspace(
            GLOBAL,
            &[("a", r#"{"honest-parent":"1.0.0"}"#), ("b", "{}")],
        );
        lpm_in(&ws, ".", &registry, &["install"]);
        let lost_path = ws.path().join(lost);
        if lost_path.is_dir() {
            std::fs::remove_dir_all(&lost_path).unwrap();
        } else {
            std::fs::remove_file(&lost_path).unwrap();
        }
        ws.write_file(
            "packages/a/package.json",
            r#"{"name":"a","version":"1.0.0","dependencies":{"sloppy":"1.0.0"}}"#,
        );
        ws.write_file(
            "packages/b/package.json",
            r#"{"name":"b","version":"1.0.0","scripts":{"preinstall":"node prune-then-fail.cjs"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
        );
        // The prune can only finish after this install gives up, so it isn't
        // waited for.
        ws.write_file("packages/b/prune-then-fail.cjs", PRUNE_THEN_FAIL);
        let output = lpm_with_registry(&ws, &registry.url())
            .env("PRUNING_LPM", support::lpm_binary())
            .args(["install", "--workspace-concurrency=1"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{lost}: {output:?}");
        assert_eq!(
            loads(&ws.path().join("packages/a"), "honest-parent"),
            "1",
            "{lost}"
        );
    }
}

#[tokio::test]
async fn cache_prune_keeps_the_packages_of_a_moved_project_without_modules_yaml() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "before",
        "package.json",
        r#"{"name":"app","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"honest-parent":"1.0.0","sloppy":"1.0.0"}}"#,
    );
    run_lpm(&neighbours, "before", &registry, &["install"]);
    std::fs::rename(neighbours.dir("before"), neighbours.dir("after")).unwrap();
    std::fs::remove_file(neighbours.dir("after").join("node_modules/.modules.yaml")).unwrap();
    run_lpm(&neighbours, "after", &registry, &["uninstall", "sloppy"]);
    run_lpm(
        &neighbours,
        "after",
        &registry,
        &["cache", "prune", "--apply", "--max-age", "0d"],
    );
    assert_eq!(loads(&neighbours.dir("after"), "honest-parent"), "1");
}

#[tokio::test]
async fn cache_prune_keeps_global_members_of_a_moved_workspace_whose_root_alone_was_used() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for command in [
        &["install", "--no-recursive"][..],
        &["uninstall", "-w", "undeclared-dep"],
    ] {
        let neighbours = Neighbours::new();
        neighbours.write(
            "before",
            "package.json",
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"linker":"hoisted"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
        );
        neighbours.write(
            "before",
            "packages/a/package.json",
            r#"{"name":"a","version":"1.0.0","lpm":{"linker":"linked","virtualStore":"global"},"dependencies":{"honest-parent":"1.0.0"}}"#,
        );
        run_lpm(&neighbours, "before", &registry, &["install"]);
        std::fs::rename(neighbours.dir("before"), neighbours.dir("after")).unwrap();
        run_lpm(&neighbours, "after", &registry, command);
        run_lpm(
            &neighbours,
            "after",
            &registry,
            &["cache", "prune", "--apply", "--max-age", "0d"],
        );
        assert_eq!(
            loads(&neighbours.dir("after").join("packages/a"), "honest-parent"),
            "1",
            "{command:?}"
        );
    }
}

#[tokio::test]
async fn cache_prune_keeps_global_tools_the_registry_does_not_know() {
    let registry = MockRegistry::start().await;
    registry
        .with_manifest_package(
            serde_json::json!({ "name": "tool", "version": "1.0.0", "bin": { "tool": "cli.js" } }),
            &[("cli.js", b"#!/usr/bin/env node\nconsole.log('works');\n")],
        )
        .await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "named",
        "package.json",
        r#"{"name":"named","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    let installed = lpm_with_registry(&neighbours.holder, &registry.url())
        .env("LPM_VIRTUAL_STORE", "global")
        .args(["install", "-g", "tool@1.0.0"])
        .output()
        .unwrap();
    assert!(installed.status.success(), "{installed:?}");
    let home = neighbours.holder.home().join(".lpm");
    std::fs::remove_file(home.join("known-projects.json")).unwrap();
    run_lpm(&neighbours, "named", &registry, &["install"]);

    let report = run_lpm(
        &neighbours,
        "named",
        &registry,
        &[
            "cache",
            "prune",
            "--project",
            ".",
            "--json",
            "--max-age",
            "0d",
        ],
    );
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert_eq!(
        report["global_tools_affected"].as_array().unwrap().len(),
        1,
        "{report}"
    );
    run_lpm(
        &neighbours,
        "named",
        &registry,
        &["cache", "prune", "--apply", "--max-age", "0d"],
    );
    assert!(
        home.join("global/installs/tool@1.0.0/node_modules/tool/cli.js")
            .is_file()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cache_prune_for_one_project_says_when_it_cannot_check_another() {
    use std::os::unix::fs::PermissionsExt as _;
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    for (project, dependency) in [("named", "undeclared-dep"), ("closed/other", "sloppy")] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"app","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"{dependency}":"1.0.0"}}}}"#
            ),
        );
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    let closed = neighbours.dir("closed");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&closed).is_ok();
    let report = run_lpm(
        &neighbours,
        "named",
        &registry,
        &[
            "cache",
            "prune",
            "--project",
            ".",
            "--json",
            "--max-age",
            "0d",
        ],
    );
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert!(
        readable || report["other_projects_unknown"].is_string(),
        "{report}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_root_cleanup_leaves_what_a_link_put_in_place_of_node_modules_leads_to() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(elsewhere.path().join(".lpm/.global-fallback")).unwrap();
    std::fs::write(elsewhere.path().join(".lpm/keep.txt"), "keep").unwrap();
    let ws = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"linker":"hoisted"}}"#,
    );
    let member = |scripts: &str| {
        format!(
            r#"{{"name":"a","version":"1.0.0",{scripts}"lpm":{{"linker":"linked","virtualStore":"global","strictHoist":true}},"dependencies":{{"honest-parent":"1.0.0"}}}}"#
        )
    };
    ws.write_file("packages/a/package.json", &member(""));
    lpm_in(&ws, ".", &registry, &["install"]);
    ws.write_file(
        "packages/a/package.json",
        &member(r#""scripts":{"postinstall":"node swap.cjs"},"#),
    );
    ws.write_file(
        "packages/a/swap.cjs",
        &format!(
            "const fs = require('fs');\nfs.renameSync('../../node_modules', '../../saved');\nfs.symlinkSync({:?}, '../../node_modules');\n",
            elsewhere.path().to_str().unwrap()
        ),
    );
    let _ = lpm_with_registry(&ws, &registry.url())
        .args(["install", "--filter", "a", "--force"])
        .output()
        .unwrap();
    assert!(ws.path().join("saved").is_dir());
    assert!(elsewhere.path().join(".lpm/keep.txt").is_file());
}

#[tokio::test]
async fn a_root_that_loses_its_members_leaves_no_dangling_fallback() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = workspace(GLOBAL, &[("app", SLOPPY_DEPENDENCIES)]);
    lpm_in(&ws, ".", &registry, &["install"]);
    assert!(ws.path().join(SHARED_FALLBACK).join("sloppy").exists());
    std::fs::remove_dir_all(ws.path().join("packages")).unwrap();
    ws.write_file(
        "package.json",
        r#"{"name":"alone","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    run_lpm_prune(&ws, &registry);
    for fallback in [SHARED_FALLBACK, "node_modules/.lpm/node_modules"] {
        let Ok(entries) = std::fs::read_dir(ws.path().join(fallback)) else {
            continue;
        };
        for entry in entries.flatten() {
            assert!(entry.path().exists(), "{}", entry.path().display());
        }
    }
    assert_eq!(loads(ws.path(), "undeclared-dep"), "found-undeclared");
}

fn run_lpm_prune(project: &TempProject, registry: &MockRegistry) {
    lpm_in(
        project,
        ".",
        registry,
        &["cache", "prune", "--apply", "--max-age", "0d"],
    );
}

/// Settings that contradict each other are fine while the command line settles
/// them, and what is installed then stays current without it.
#[tokio::test]
async fn an_install_that_the_command_line_made_valid_stays_current() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for (lpm, options) in [
        (
            r#"{"linker":"isolated","strictHoist":false}"#,
            &["install", "--strict-hoist"][..],
        ),
        (
            r#"{"linker":"hoisted","strictHoist":true}"#,
            &["install", "--no-strict-hoist", "--prod"],
        ),
        (
            r#"{"linker":"hoisted","virtualStore":"global"}"#,
            &["install", "--virtual-store=local", "--prod"],
        ),
    ] {
        let project = TempProject::empty(&format!(
            r#"{{"name":"app","version":"1.0.0","scripts":{{"hi":"node -e 0"}},"lpm":{lpm},"dependencies":{{"undeclared-dep":"1.0.0"}}}}"#
        ));
        lpm_in(&project, ".", &registry, options);
        let output = lpm_with_registry(&project, &registry.url())
            .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
            .args(["run", "hi"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{lpm}: {output:?}");

        let refused = lpm_with_registry(&project, &registry.url())
            .args(["install", "--force"])
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("contradictory"),
            "{lpm}: {refused:?}"
        );
    }
}

#[tokio::test]
async fn a_member_shares_the_store_of_a_root_whose_settings_need_the_command_line() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for (root, member, root_options) in [
        (
            r#"{"linker":"isolated","strictHoist":false}"#,
            "{}",
            &["install", "--strict-hoist"][..],
        ),
        (
            r#"{"virtualStore":"globl"}"#,
            r#"{"virtualStore":"local"}"#,
            &["install", "--virtual-store=local"],
        ),
    ] {
        let ws = TempProject::empty(&format!(
            r#"{{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{root},"dependencies":{{"sloppy":"1.0.0"}}}}"#
        ));
        ws.write_file(
            "packages/app/package.json",
            &format!(
                r#"{{"name":"app","version":"1.0.0","lpm":{member},"dependencies":{{"undeclared-dep":"1.0.0"}}}}"#
            ),
        );
        lpm_in(&ws, ".", &registry, root_options);
        std::fs::remove_dir_all(ws.path().join("packages/app/node_modules")).unwrap();
        lpm_in(
            &ws,
            "packages/app",
            &registry,
            &["install", "--no-recursive"],
        );
        let installed = ws
            .path()
            .join("packages/app/node_modules/undeclared-dep")
            .canonicalize()
            .unwrap();
        let shared = ws.path().canonicalize().unwrap().join("node_modules/.lpm");
        assert!(
            installed.starts_with(&shared),
            "{root}: {}",
            installed.display()
        );
    }
}

#[tokio::test]
async fn a_hoisted_member_reports_a_store_its_root_names_wrong() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"virtualStore":"globl"}}"#,
    );
    ws.write_file(
        "packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","lpm":{"linker":"hoisted"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    let output = lpm_with_registry(&ws, &registry.url())
        .current_dir(ws.path().join("packages/app"))
        .args(["install", "--no-recursive"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("virtualStore") && stderr.contains("--virtual-store"),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_member_of_two_workspaces_keeps_the_strictness_the_inner_one_sets() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let outer =
        TempProject::empty(r#"{"name":"outer","private":true,"workspaces":["inner/packages/*"]}"#);
    outer.write_file(
        "inner/package.json",
        r#"{"name":"inner","private":true,"workspaces":["packages/*"],"lpm":{"strictHoist":true}}"#,
    );
    outer.write_file(
        "inner/packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    lpm_in(&outer, ".", &registry, &["install"]);
    let record = outer.read_file("inner/packages/app/.lpm/install-hash");
    assert!(record.lines().any(|line| line == "h:strict"), "{record}");
}

#[tokio::test]
async fn cache_prune_for_one_project_warns_in_words_and_when_the_registry_is_unusable() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    for (project, dependency) in [("named", "undeclared-dep"), ("other", "sloppy")] {
        neighbours.write(
            project,
            "package.json",
            &format!(
                r#"{{"name":"app","version":"1.0.0","lpm":{{"virtualStore":"global"}},"dependencies":{{"{dependency}":"1.0.0"}}}}"#
            ),
        );
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    let prune = |extra: &[&str]| {
        let output = lpm_with_registry(&neighbours.holder, &registry.url())
            .current_dir(neighbours.dir("named"))
            .args(["cache", "prune", "--project", ".", "--max-age", "0d"])
            .args(extra)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr)
    };
    let known = neighbours.holder.home().join(".lpm/known-projects.json");
    let registered = std::fs::read(&known).unwrap();
    std::fs::write(&known, "{").unwrap();
    let unusable = prune(&[]);
    assert!(
        unusable.contains("Could not check every other project"),
        "{unusable}"
    );
    std::fs::write(&known, registered).unwrap();

    let preview = prune(&[]);
    assert!(
        preview.contains("--apply would remove packages that 1 other project uses")
            && preview.contains("other"),
        "{preview}"
    );
    let applied = prune(&["--apply"]);
    assert!(
        applied.contains("Removed packages that 1 other project uses"),
        "{applied}"
    );
}

fn standalone(neighbours: &Neighbours, project: &str, dependencies: &str) {
    neighbours.write(
        project,
        "package.json",
        &format!(
            r#"{{"name":"app","version":"1.0.0","scripts":{{"hi":"node -e 0"}},"lpm":{{"virtualStore":"global"}},"dependencies":{dependencies}}}"#
        ),
    );
}

const PRUNE_ALL: &[&str] = &["cache", "prune", "--apply", "--max-age", "0d"];

#[tokio::test]
async fn cache_prune_keeps_what_was_linked_lately_unless_told_otherwise() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    standalone(&neighbours, "gone", r#"{"honest-parent":"1.0.0"}"#);
    standalone(&neighbours, "here", r#"{"sloppy":"1.0.0"}"#);
    for project in ["gone", "here"] {
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    // As if it had moved to a place LPM doesn't know.
    let moved = neighbours.holder.path().join("moved");
    std::fs::rename(neighbours.dir("gone"), &moved).unwrap();

    let report = run_lpm(
        &neighbours,
        "here",
        &registry,
        &["cache", "prune", "--apply", "--json"],
    );
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    assert!(
        report["link_entries_kept_recent"].as_u64().unwrap() >= 1,
        "{report}"
    );
    assert_eq!(report["link_entries_orphaned"], serde_json::json!([]));
    assert_eq!(loads(&moved, "honest-parent"), "1");

    run_lpm(&neighbours, "here", &registry, PRUNE_ALL);
    assert_ne!(loads(&moved, "honest-parent"), "1");
    assert_ne!(loads(&neighbours.dir("here"), "sloppy"), "");
}

#[tokio::test]
async fn cache_prune_keeps_the_packages_of_a_moved_project_that_only_ran_scripts() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    standalone(&neighbours, "before", r#"{"honest-parent":"1.0.0"}"#);
    run_lpm(&neighbours, "before", &registry, &["install"]);
    std::fs::rename(neighbours.dir("before"), neighbours.dir("after")).unwrap();
    run_lpm(&neighbours, "after", &registry, &["run", "hi"]);
    run_lpm(&neighbours, "after", &registry, PRUNE_ALL);
    assert_eq!(loads(&neighbours.dir("after"), "honest-parent"), "1");
}

#[tokio::test]
async fn cache_prune_keeps_the_packages_of_a_moved_project_that_lost_its_record() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    standalone(
        &neighbours,
        "before",
        r#"{"honest-parent":"1.0.0","sloppy":"1.0.0"}"#,
    );
    run_lpm(&neighbours, "before", &registry, &["install"]);
    std::fs::rename(neighbours.dir("before"), neighbours.dir("after")).unwrap();
    std::fs::remove_file(
        neighbours
            .dir("after")
            .join("node_modules/.lpm/.manifest.json"),
    )
    .unwrap();
    run_lpm(&neighbours, "after", &registry, &["uninstall", "sloppy"]);
    run_lpm(&neighbours, "after", &registry, PRUNE_ALL);
    assert_eq!(loads(&neighbours.dir("after"), "honest-parent"), "1");
}

#[tokio::test]
async fn cache_prune_keeps_projects_the_registry_lost() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    standalone(&neighbours, "one", r#"{"sloppy":"1.0.0"}"#);
    standalone(&neighbours, "two", r#"{"honest-parent":"1.0.0"}"#);
    for project in ["one", "two"] {
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    std::fs::remove_file(neighbours.holder.home().join(".lpm/known-projects.json")).unwrap();
    run_lpm(&neighbours, "one", &registry, &["install"]);
    run_lpm(&neighbours, "one", &registry, PRUNE_ALL);
    assert_eq!(loads(&neighbours.dir("two"), "honest-parent"), "1");
}

#[tokio::test]
async fn cache_prune_keeps_a_renamed_global_member_after_a_command_at_the_root() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for command in [
        &["install", "--no-recursive"][..],
        &["uninstall", "-w", "undeclared-dep"],
    ] {
        let ws = TempProject::empty(
            r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"linker":"hoisted"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
        );
        ws.write_file(
            "packages/a/package.json",
            r#"{"name":"a","version":"1.0.0","lpm":{"linker":"linked","virtualStore":"global"},"dependencies":{"honest-parent":"1.0.0"}}"#,
        );
        lpm_in(&ws, ".", &registry, &["install"]);
        let renamed = ws.path().join("packages/z");
        std::fs::rename(ws.path().join("packages/a"), &renamed).unwrap();
        lpm_in(&ws, ".", &registry, command);
        lpm_in(&ws, ".", &registry, PRUNE_ALL);
        assert_eq!(loads(&renamed, "honest-parent"), "1", "{command:?}");
    }
}

#[tokio::test]
async fn cache_prune_waits_for_an_undoable_install_of_a_member_that_lost_its_record() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"linker":"hoisted"}}"#,
    );
    let global = r#""lpm":{"linker":"linked","virtualStore":"global"}"#;
    ws.write_file(
        "packages/a/package.json",
        &format!(
            r#"{{"name":"a","version":"1.0.0",{global},"dependencies":{{"honest-parent":"1.0.0"}}}}"#
        ),
    );
    ws.write_file(
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0"}"#,
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    std::fs::remove_file(
        ws.path()
            .join("packages/a/node_modules/.lpm/.manifest.json"),
    )
    .unwrap();
    ws.write_file(
        "packages/a/package.json",
        &format!(
            r#"{{"name":"a","version":"1.0.0",{global},"dependencies":{{"sloppy":"1.0.0"}}}}"#
        ),
    );
    ws.write_file(
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0","scripts":{"preinstall":"node prune-then-fail.cjs"},"dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    ws.write_file("packages/b/prune-then-fail.cjs", PRUNE_THEN_FAIL);
    let output = lpm_with_registry(&ws, &registry.url())
        .env("PRUNING_LPM", support::lpm_binary())
        .args(["install", "--workspace-concurrency=1"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(loads(&ws.path().join("packages/a"), "honest-parent"), "1");
}

#[tokio::test]
async fn cache_prune_keeps_the_packages_of_a_linked_global_command() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "before",
        "package.json",
        r#"{"name":"tool","version":"1.0.0","bin":{"tool":"cli.js"},"lpm":{"virtualStore":"global"},"dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    neighbours.write(
        "before",
        "cli.js",
        "#!/usr/bin/env node\nrequire('honest-parent');\n",
    );
    standalone(&neighbours, "other", r#"{"sloppy":"1.0.0"}"#);
    for project in ["before", "other"] {
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let command = neighbours.dir("before").join("cli.js");
        std::fs::set_permissions(command, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::rename(neighbours.dir("before"), neighbours.dir("after")).unwrap();
    run_lpm(&neighbours, "after", &registry, &["global", "link"]);
    // The link alone must keep the checkout's packages.
    std::fs::remove_dir_all(neighbours.holder.home().join(".lpm/store/owners")).unwrap();
    run_lpm(&neighbours, "other", &registry, PRUNE_ALL);
    assert_eq!(loads(&neighbours.dir("after"), "honest-parent"), "1");
}

#[tokio::test]
async fn a_warm_install_links_a_member_of_two_workspaces_as_a_cold_one_does() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    for (outer_lpm, inner_lpm) in [
        ("{}", r#"{"strictHoist":true}"#),
        (r#"{"virtualStore":"global"}"#, r#"{"strictHoist":true}"#),
        (r#"{"virtualStore":"global"}"#, "{}"),
        ("{}", r#"{"virtualStore":"global"}"#),
    ] {
        let outer = TempProject::empty(&format!(
            r#"{{"name":"outer","private":true,"workspaces":["a","inner/packages/*"],"lpm":{outer_lpm}}}"#
        ));
        outer.write_file(
            "a/package.json",
            r#"{"name":"a","version":"1.0.0","scripts":{"hi":"node -e 0"},"dependencies":{"sloppy":"1.0.0"}}"#,
        );
        outer.write_file(
            "inner/package.json",
            &format!(
                r#"{{"name":"inner","private":true,"workspaces":["packages/*"],"lpm":{inner_lpm}}}"#
            ),
        );
        outer.write_file(
            "inner/packages/app/package.json",
            r#"{"name":"app","version":"1.0.0","scripts":{"hi":"node -e 0"},"dependencies":{"honest-parent":"1.0.0"}}"#,
        );
        let linked_as = || {
            let manifest = outer.read_file("inner/packages/app/node_modules/.lpm/.manifest.json");
            let manifest: serde_json::Value = serde_json::from_str(&manifest).unwrap();
            (
                manifest["strict_hoist"].clone(),
                manifest["virtual_store_rel"].clone(),
                outer.path().join(SHARED_FALLBACK).is_dir(),
                outer.file_exists("inner/node_modules"),
            )
        };
        lpm_in(&outer, ".", &registry, &["install"]);
        let cold = linked_as();
        for dir in [".", "a", "inner", "inner/packages/app"] {
            for state in ["node_modules", ".lpm"] {
                let _ = std::fs::remove_dir_all(outer.path().join(dir).join(state));
            }
        }
        lpm_in(&outer, ".", &registry, &["install"]);
        assert_eq!(linked_as(), cold, "{outer_lpm} {inner_lpm}");
    }
}

#[tokio::test]
async fn store_commands_know_projects_that_link_into_the_global_store() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = sloppy_project();
    let manifest = project.read_file("package.json");
    project.write_file(
        "package.json",
        &manifest.replace(
            r#""scripts""#,
            r#""lpm": { "virtualStore": "global" }, "scripts""#,
        ),
    );
    lpm_in(&project, ".", &registry, &["install"]);
    remove_global_entry(&project, "undeclared-dep");
    let verify = lpm_with_registry(&project, &registry.url())
        .args(["store", "verify"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&verify.stdout).into_owned()
        + &String::from_utf8_lossy(&verify.stderr);
    assert!(
        !verify.status.success() && text.contains("undeclared-dep"),
        "{text}"
    );
}

#[tokio::test]
async fn a_script_runs_while_another_process_holds_the_registry_or_the_store() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    standalone(&neighbours, "before", r#"{"honest-parent":"1.0.0"}"#);
    run_lpm(&neighbours, "before", &registry, &["install"]);
    std::fs::rename(neighbours.dir("before"), neighbours.dir("after")).unwrap();
    let home = neighbours.holder.home().join(".lpm");
    for lock in ["known-projects.lock", "store/.gc.lock"] {
        let held = lpm_common::try_acquire_exclusive_lock(home.join(lock))
            .unwrap()
            .expect("the lock is free");
        let started = std::time::Instant::now();
        let output = support::lpm(&neighbours.holder)
            .current_dir(neighbours.dir("after"))
            .timeout(std::time::Duration::from_secs(20))
            .args(["run", "hi"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{lock}, after {:?}: {output:?}",
            started.elapsed()
        );
        drop(held);
    }
}

#[tokio::test]
async fn cache_prune_keeps_what_a_linked_member_reaches_through_another_member() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    neighbours.write(
        "before",
        "package.json",
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"lpm":{"virtualStore":"global"}}"#,
    );
    neighbours.write(
        "before",
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0","bin":{"tool":"cli.js"},"dependencies":{"b":"workspace:*"}}"#,
    );
    neighbours.write("before", "packages/a/cli.js", "#!/usr/bin/env node\n");
    neighbours.write(
        "before",
        "packages/b/package.json",
        r#"{"name":"b","version":"1.0.0","dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let command = neighbours.dir("before").join("packages/a/cli.js");
        std::fs::set_permissions(command, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    standalone(&neighbours, "other", r#"{"sloppy":"1.0.0"}"#);
    for project in ["before", "other"] {
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    std::fs::rename(neighbours.dir("before"), neighbours.dir("after")).unwrap();
    run_lpm(
        &neighbours,
        "after/packages/a",
        &registry,
        &["global", "link"],
    );
    std::fs::remove_dir_all(neighbours.holder.home().join(".lpm/store/owners")).unwrap();
    run_lpm(&neighbours, "other", &registry, PRUNE_ALL);
    let b = neighbours.dir("after").join("packages/b");
    assert_eq!(loads(&b, "honest-parent"), "1");

    // A file in place of a checkout that is gone stops no other cleanup.
    std::fs::remove_dir_all(neighbours.dir("after")).unwrap();
    std::fs::create_dir_all(neighbours.dir("after/packages")).unwrap();
    std::fs::write(neighbours.dir("after/packages/a"), "").unwrap();
    run_lpm(&neighbours, "other", &registry, PRUNE_ALL);
}

#[tokio::test]
async fn cache_prune_of_any_age_removes_what_a_wrong_clock_dated_ahead() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let neighbours = Neighbours::new();
    standalone(&neighbours, "gone", r#"{"honest-parent":"1.0.0"}"#);
    standalone(&neighbours, "here", r#"{"sloppy":"1.0.0"}"#);
    for project in ["gone", "here"] {
        run_lpm(&neighbours, project, &registry, &["install"]);
    }
    std::fs::remove_dir_all(neighbours.dir("gone")).unwrap();
    let links = neighbours.holder.home().join(".lpm/store/v2/links");
    let entries = || -> Vec<PathBuf> {
        std::fs::read_dir(&links)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("honest-parent@"))
            })
            .collect()
    };
    let ahead = std::time::SystemTime::now() + std::time::Duration::from_secs(7 * 86_400);
    for entry in entries() {
        std::fs::File::options()
            .write(true)
            .open(entry.join(lpm_store::v2::LINK_META_FILENAME))
            .and_then(|record| record.set_modified(ahead))
            .unwrap();
    }
    assert_eq!(entries().len(), 1);
    run_lpm(&neighbours, "here", &registry, PRUNE_ALL);
    assert_eq!(entries(), Vec::<PathBuf>::new());
}

#[tokio::test]
async fn an_up_to_date_answer_knows_what_a_nested_workspace_sets() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let outer = TempProject::empty(
        r#"{"name":"outer","private":true,"workspaces":["a","inner/packages/*"]}"#,
    );
    outer.write_file(
        "a/package.json",
        r#"{"name":"a","version":"1.0.0","dependencies":{"undeclared-dep":"1.0.0"}}"#,
    );
    let inner = |lpm: &str| {
        outer.write_file(
            "inner/package.json",
            &format!(
                r#"{{"name":"inner","private":true,"workspaces":["packages/*"],"lpm":{lpm}}}"#
            ),
        );
    };
    inner(r#"{"virtualStore":"global"}"#);
    outer.write_file(
        "inner/packages/app/package.json",
        r#"{"name":"app","version":"1.0.0","dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    let app = outer.path().join("inner/packages/app");
    // `--registry` would keep the quick check of an installed workspace out.
    let install = || {
        let output = support::lpm(&outer)
            .args(["install", "--json"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        report["up_to_date"] == serde_json::json!(true)
    };
    let links_globally = || {
        app.join("node_modules/honest-parent")
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .contains("/store/v2/links/")
    };
    // Also leaves the registry in the settings that the later ones read.
    lpm_in(&outer, ".", &registry, &["install"]);
    assert!(links_globally());
    assert!(install(), "nothing changed");

    remove_global_entry(&outer, "honest-parent");
    install();
    assert_eq!(loads(&app, "honest-parent"), "1");

    inner("{}");
    install();
    assert!(!links_globally(), "the nested root no longer asks for it");
    inner(r#"{"virtualStore":"global"}"#);
    install();
    assert!(links_globally());
    assert!(install(), "nothing changed");
}

#[tokio::test]
async fn store_verify_reports_a_global_member_beside_a_local_root_after_store_clean() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let ws = TempProject::empty(
        r#"{"name":"ws","private":true,"workspaces":["packages/*"],"dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    ws.write_file(
        "packages/a/package.json",
        r#"{"name":"a","version":"1.0.0","lpm":{"virtualStore":"global"},"dependencies":{"honest-parent":"1.0.0"}}"#,
    );
    lpm_in(&ws, ".", &registry, &["install"]);
    lpm_in(&ws, ".", &registry, &["store", "clean"]);
    let verify = lpm_with_registry(&ws, &registry.url())
        .args(["store", "verify"])
        .output()
        .unwrap();
    assert!(!verify.status.success(), "{verify:?}");
}

#[tokio::test]
async fn an_unmet_optional_peer_of_one_package_hides_nothing_from_the_others() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    registry
        .with_manifest_package(
            serde_json::json!({
                "name": "wants-another-version",
                "version": "1.0.0",
                "peerDependencies": { "undeclared-dep": "^9.0.0" },
                "peerDependenciesMeta": { "undeclared-dep": { "optional": true } }
            }),
            &[("index.js", b"module.exports = 1;\n")],
        )
        .await;
    for mode in ["local", "global"] {
        let dependencies = r#""dependencies": { "honest-parent": "1.0.0", "sloppy": "1.0.0", "wants-another-version": "1.0.0" }"#;
        let single = TempProject::empty(&format!(
            r#"{{ "name": "single", "version": "1.0.0", "lpm": {{ "virtualStore": "{mode}" }},
                "scripts": {{ "cjs": "node cjs.cjs", "esm": "node esm.mjs" }}, {dependencies} }}"#
        ));
        let workspace = TempProject::empty(&format!(
            r#"{{ "name": "ws", "private": true, "workspaces": ["packages/*"], "lpm": {{ "virtualStore": "{mode}" }} }}"#
        ));
        workspace.write_file(
            "packages/app/package.json",
            &format!(
                r#"{{ "name": "app", "version": "1.0.0",
                    "scripts": {{ "cjs": "node cjs.cjs", "esm": "node esm.mjs" }}, {dependencies} }}"#
            ),
        );
        for (project, folder) in [(&single, "."), (&workspace, "packages/app")] {
            project.write_file(
                &format!("{folder}/cjs.cjs"),
                "console.log('cjs:' + require('sloppy'));\n",
            );
            project.write_file(
                &format!("{folder}/esm.mjs"),
                "import dep from 'sloppy/index.mjs';\nconsole.log('esm:' + dep);\n",
            );
            lpm_with_registry(project, &registry.url())
                .args(["install"])
                .assert()
                .success();
            for script in ["cjs", "esm"] {
                let output = lpm_with_registry(project, &registry.url())
                    .current_dir(project.path().join(folder))
                    .args(["run", script])
                    .output()
                    .unwrap();
                assert!(
                    String::from_utf8_lossy(&output.stdout).contains("found-undeclared"),
                    "{mode} {folder:?} {script}: {output:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn a_project_linked_with_packages_missing_from_the_hidden_fallback_is_linked_again_once() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let dependencies = r#""dependencies": { "honest-parent": "1.0.0", "sloppy": "1.0.0" }"#;
    for mode in ["local", "global"] {
        let single = TempProject::empty(&format!(
            r#"{{ "name": "single", "version": "1.0.0", "lpm": {{ "virtualStore": "{mode}" }}, {dependencies} }}"#
        ));
        let workspace = TempProject::empty(&format!(
            r#"{{ "name": "ws", "private": true, "workspaces": ["packages/*"], "lpm": {{ "virtualStore": "{mode}" }} }}"#
        ));
        workspace.write_file(
            "packages/app/package.json",
            &format!(r#"{{ "name": "app", "version": "1.0.0", {dependencies} }}"#),
        );
        for (project, folder) in [(&single, "."), (&workspace, "packages/app")] {
            let install = || {
                let output = lpm_with_registry(project, &registry.url())
                    .args(["install", "--json"])
                    .output()
                    .unwrap();
                assert!(output.status.success(), "{mode} {folder:?}: {output:?}");
                output
            };
            install();

            // What an earlier release left behind: a fallback without the
            // package, under the install records of that release.
            let fallback = if mode == "global" && folder != "." {
                SHARED_FALLBACK
            } else {
                "node_modules/.lpm/node_modules"
            };
            let link = project.path().join(fallback).join("undeclared-dep");
            assert!(link.exists(), "{mode} {folder:?}");
            if cfg!(windows) {
                std::fs::remove_dir(&link).unwrap();
            } else {
                std::fs::remove_file(&link).unwrap();
            }
            for dir in [".", folder] {
                let record = format!("{dir}/.lpm/install-hash");
                if project.file_exists(&record) {
                    let earlier: String = project
                        .read_file(&record)
                        .lines()
                        .map(|line| if line.starts_with("y:") { "y:1" } else { line })
                        .map(|line| format!("{line}\n"))
                        .collect();
                    project.write_file(&record, &earlier);
                }
            }
            let record = ".lpm/workspace-sync-noop.json";
            if project.file_exists(record) {
                let mut state: serde_json::Value =
                    serde_json::from_str(&project.read_file(record)).unwrap();
                state.as_object_mut().unwrap().remove("layout_epoch");
                project.write_file(record, &state.to_string());
            }

            install();
            assert!(link.exists(), "{mode} {folder:?}: linked again");
            let report: serde_json::Value = serde_json::from_slice(&install().stdout).unwrap();
            assert_eq!(report["up_to_date"], true, "{mode} {folder:?}: {report}");
        }
    }
}

#[tokio::test]
async fn a_production_install_linked_with_an_incomplete_hidden_fallback_is_out_of_date() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let project = sloppy_project();
    lpm_in(&project, ".", &registry, &["install", "--prod"]);
    let run = || {
        lpm_with_registry(&project, &registry.url())
            .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
            .args(["run", "cjs"])
            .output()
            .unwrap()
    };
    let output = run();
    assert!(output.status.success(), "{output:?}");

    let record = ".lpm/install-omit-state.json";
    let mut state: serde_json::Value = serde_json::from_str(&project.read_file(record)).unwrap();
    for earlier in [None, Some("1")] {
        state["layout_epoch"] = serde_json::json!(earlier);
        project.write_file(record, &state.to_string());
        let output = run();
        assert!(!output.status.success(), "{earlier:?}: {output:?}");
    }
}

#[tokio::test]
async fn an_earlier_record_stays_valid_for_a_layout_without_a_hidden_fallback() {
    let registry = MockRegistry::start().await;
    mount_sloppy_packages(&registry).await;
    let drop_epoch = |project: &TempProject, record: &str| {
        let mut state: serde_json::Value =
            serde_json::from_str(&project.read_file(record)).unwrap();
        state.as_object_mut().unwrap().remove("layout_epoch");
        project.write_file(record, &state.to_string());
    };
    let verifies = |project: &TempProject, folder: &str| {
        lpm_with_registry(project, &registry.url())
            .current_dir(project.path().join(folder))
            .env("LPM_VERIFY_DEPS_BEFORE_RUN", "error")
            .args(["run", "ok"])
            .output()
            .unwrap()
            .status
            .success()
    };
    for (lpm, stays_valid) in [
        (r#"{"linker":"hoisted"}"#, true),
        (r#"{"linker":"isolated"}"#, true),
        (r#"{"strictHoist":true}"#, true),
        ("{}", false),
    ] {
        let production = TempProject::empty(&format!(
            r#"{{"name":"app","version":"1.0.0","scripts":{{"ok":"node -e 1"}},"lpm":{lpm},"dependencies":{{"honest-parent":"1.0.0"}}}}"#
        ));
        lpm_in(&production, ".", &registry, &["install", "--prod"]);
        assert!(verifies(&production, "."), "{lpm}");
        drop_epoch(&production, ".lpm/install-omit-state.json");
        assert_eq!(verifies(&production, "."), stays_valid, "--prod {lpm}");

        let ws = workspace(lpm, &[("app", SLOPPY_DEPENDENCIES)]);
        lpm_in(&ws, ".", &registry, &["install"]);
        assert!(verifies(&ws, "packages/app"), "{lpm}");
        drop_epoch(&ws, ".lpm/workspace-sync-noop.json");
        for folder in [".", "packages/app"] {
            let record = format!("{folder}/.lpm/install-hash");
            let earlier = ws.read_file(&record).replace("\ny:2\n", "\ny:1\n");
            ws.write_file(&record, &earlier);
        }
        assert_eq!(
            verifies(&ws, "packages/app"),
            stays_valid,
            "workspace {lpm}"
        );
    }
}
