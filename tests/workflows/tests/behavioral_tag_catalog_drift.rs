//! Drift guard between the source-side `behavioral_tag_catalog()` in
//! `lpm-security` and the query reference that publishes those tags.
//! The security overview links readers to that complete reference.
//!
//! Source of truth: [`lpm_security::query::behavioral_tag_catalog`].
//! Doc tables MUST mirror the catalog exactly — same tokens, same
//! descriptions, same coverage. When this test fails, edit the catalog
//! AND the matching doc tables in lockstep.
//!
//! ## How the test finds the docs dir
//!
//! Cross-repo concern, mirroring the schema-drift gate at
//! `crates/lpm-cli/tests/schema_drift.rs`. Standalone `rust-client` CI
//! doesn't check out `rust-client-docs`, so the gate must not block
//! that workflow.
//!
//! Resolution order:
//!
//! 1. `LPM_DOCS_DIR=<path>` — explicit path to the docs `content/docs/`
//!    directory. **Hard-fails** when the path doesn't exist. Use this
//!    in any CI that wants the drift check enforced.
//! 2. `LPM_DOCS_DIR=skip` — explicit opt-out, with a stderr note.
//! 3. Otherwise: walk up from `CARGO_MANIFEST_DIR` looking for a
//!    descendant `rust-client-docs/content/docs/` under any
//!    intermediate ancestor. Handles both the sibling-under-one-parent
//!    layout (`Projects/lpm-dev/{rust-client,rust-client-docs}/`) and
//!    cross-subtree layouts.
//! 4. When none of the above resolves: **silent skip with stderr
//!    note**. Standalone CI without the docs repo just sees the test
//!    pass.

use lpm_security::query::{
    BehavioralTagInfo, PseudoClass, TagGroup, behavioral_tag_catalog, parse_selector,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const SKIP_SENTINEL: &str = "skip";

enum Located {
    Found(PathBuf),
    Skipped(String),
    ExplicitMissing(PathBuf),
}

fn locate_docs_dir() -> Located {
    if let Ok(explicit) = std::env::var("LPM_DOCS_DIR") {
        if explicit == SKIP_SENTINEL {
            return Located::Skipped(format!("LPM_DOCS_DIR={SKIP_SENTINEL} (explicit opt-out)"));
        }
        let path = PathBuf::from(explicit);
        return if path.is_dir() {
            Located::Found(path)
        } else {
            Located::ExplicitMissing(path)
        };
    }
    let mut cursor = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    loop {
        for candidate in candidate_dirs_under(&cursor) {
            if candidate.is_dir() {
                return Located::Found(candidate);
            }
        }
        if !cursor.pop() {
            return Located::Skipped(
                "no rust-client-docs/content/docs/ found under any ancestor of \
                 CARGO_MANIFEST_DIR. Set LPM_DOCS_DIR=<path> to enforce."
                    .into(),
            );
        }
    }
}

fn candidate_dirs_under(root: &Path) -> Vec<PathBuf> {
    let target = Path::new("rust-client-docs").join("content").join("docs");
    let mut out = vec![root.join(&target)];
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.push(path.join(&target));
            }
        }
    }
    out
}

/// The rows of every Markdown table in `mdx` whose first cell is one code
/// span holding a selector, keyed by that selector, each with its description:
/// the rest of the row, empty cells kept.
///
/// ```markdown
/// | Tag | Detects |
/// | --- | --- |
/// | `:eval` | `eval`, `Function()`, or `vm.runInThisContext` |
/// | `:not(:a)` | The selector does not match. |
/// ```
///
/// Header, separator and prose rows have no such first cell.
fn parse_tag_rows(mdx: &str) -> HashMap<String, Vec<String>> {
    let mut rows = HashMap::new();
    for line in mdx.lines() {
        let Some(inner) = line.trim().strip_prefix('|') else {
            continue;
        };
        let inner = inner.strip_suffix('|').unwrap_or(inner);
        let cells: Vec<&str> = inner.split('|').map(str::trim).collect();
        let [first, rest @ ..] = cells.as_slice() else {
            continue;
        };
        if rest.is_empty() {
            continue;
        }
        let Some(selector) = first
            .strip_prefix('`')
            .and_then(|cell| cell.strip_suffix('`'))
            .filter(|selector| selector.starts_with(':') && !selector.contains('`'))
        else {
            continue;
        };
        rows.entry(selector.to_owned())
            .or_insert_with(Vec::new)
            .push(rest.join(" | "));
    }
    rows
}

/// Where a page's tag rows differ from the catalog.
#[derive(Debug, Default)]
struct CatalogDrift {
    /// Catalog tokens no row names.
    missing: Vec<&'static str>,
    /// Each row naming a catalog token with another description, as the
    /// token and the row's description.
    mismatched: Vec<(&'static str, String)>,
}

/// Compares every row, duplicates included, against the catalog.
fn catalog_drift(
    rows: &HashMap<String, Vec<String>>,
    catalog: &[BehavioralTagInfo],
) -> CatalogDrift {
    let mut drift = CatalogDrift::default();
    for tag in catalog {
        match rows.get(tag.token) {
            None => drift.missing.push(tag.token),
            Some(doc_descriptions) => drift.mismatched.extend(
                doc_descriptions
                    .iter()
                    .filter(|doc_description| *doc_description != tag.description)
                    .map(|doc_description| (tag.token, doc_description.clone())),
            ),
        }
    }
    drift
}

fn assert_doc_covers_catalog(page_label: &str, mdx_path: &Path, catalog: &[BehavioralTagInfo]) {
    let mdx = std::fs::read_to_string(mdx_path).unwrap_or_else(|e| {
        panic!(
            "could not read {}: {e}\nIs LPM_DOCS_DIR pointed at the right place?",
            mdx_path.display()
        )
    });
    let CatalogDrift {
        missing,
        mismatched,
    } = catalog_drift(&parse_tag_rows(&mdx), catalog);
    if !missing.is_empty() || !mismatched.is_empty() {
        let missing_msg = if missing.is_empty() {
            String::new()
        } else {
            format!("\nmissing rows in {page_label}: {missing:?}")
        };
        let mismatched_msg = if mismatched.is_empty() {
            String::new()
        } else {
            let lines: Vec<String> = mismatched
                .iter()
                .map(|(token, doc_description)| {
                    let catalog_description = catalog
                        .iter()
                        .find(|tag| tag.token == *token)
                        .map_or("", |tag| tag.description);
                    format!(
                        "  {token} {page_label}\n    catalog: {catalog_description}\n    doc:     {doc_description}"
                    )
                })
                .collect();
            format!("\ndescription drift in {page_label}:\n{}", lines.join("\n"))
        };
        panic!(
            "behavioral tag catalog drift detected at {}:{}{}\n\n\
             Source of truth: lpm_security::query::behavioral_tag_catalog().\n\
             Edit the catalog AND the matching doc table together.",
            mdx_path.display(),
            missing_msg,
            mismatched_msg,
        );
    }
}

#[test]
fn every_row_naming_a_tag_carries_its_catalog_description_even_when_another_row_does() {
    let catalog = behavioral_tag_catalog();
    let eval = catalog.iter().find(|tag| tag.token == ":eval").unwrap();
    let mdx = format!(
        "| Tag | Detects |\n\
         | --- | --- |\n\
         | `:eval` | Runs code. |\n\
         | `:eval` | |\n\
         | `:eval` | {} |\n",
        eval.description
    );
    let drift = catalog_drift(&parse_tag_rows(&mdx), &catalog);
    assert!(!drift.missing.contains(&":eval"));
    assert_eq!(
        drift.mismatched,
        [(":eval", "Runs code.".to_owned()), (":eval", String::new())]
    );
}

#[test]
fn security_audit_links_to_the_complete_tag_reference() {
    let dir = match locate_docs_dir() {
        Located::Found(d) => d,
        Located::Skipped(reason) => {
            eprintln!("[behavioral_tag_catalog_drift] security-audit: skipped — {reason}");
            return;
        }
        Located::ExplicitMissing(path) => panic!(
            "LPM_DOCS_DIR points at {} which is not a directory. Either fix the \
             path, unset the variable to fall back to the implicit walk-up + \
             silent-skip behavior, or set LPM_DOCS_DIR=skip to opt out.",
            path.display()
        ),
    };
    let overview_path = dir.join("packages").join("security-audit.mdx");
    let overview = std::fs::read_to_string(&overview_path).unwrap();
    assert!(
        overview.contains("](/docs/packages/query)")
            || overview.contains("](/docs/packages/query#behavioral-tags)"),
        "security-audit.mdx must link readers to the complete query tag reference"
    );
    assert_doc_covers_catalog(
        "query.mdx",
        &dir.join("packages").join("query.mdx"),
        &behavioral_tag_catalog(),
    );
}

/// query.mdx splits the catalog into a "Behavioral tags" table (the
/// source and supply-chain tags) and a dependency-state table with the
/// manifest tags and the state selectors (`:scripts`, `:built`, …). Every
/// behavioral tag MUST appear somewhere on the page, and every row naming
/// one MUST carry its catalog description.
#[test]
fn query_mdx_mirrors_catalog() {
    let dir = match locate_docs_dir() {
        Located::Found(d) => d,
        Located::Skipped(reason) => {
            eprintln!("[behavioral_tag_catalog_drift] query: skipped — {reason}");
            return;
        }
        Located::ExplicitMissing(path) => panic!(
            "LPM_DOCS_DIR points at {} which is not a directory. Either fix the \
             path, unset the variable to fall back to the implicit walk-up + \
             silent-skip behavior, or set LPM_DOCS_DIR=skip to opt out.",
            path.display()
        ),
    };
    let mdx_path = dir.join("packages").join("query.mdx");
    assert_doc_covers_catalog("query.mdx", &mdx_path, &behavioral_tag_catalog());

    // Reverse direction: without it, an extra `:bogus-tag` row added to
    // query.mdx would pass as long as none of the real catalog rows go missing.
    let mdx = std::fs::read_to_string(&mdx_path).unwrap();
    let stray = rows_naming_no_selector(&parse_tag_rows(&mdx));
    assert!(
        stray.is_empty(),
        "query.mdx has tag rows that name no selector lpm query evaluates: {stray:?}\n\
         Either add them to lpm_security::query::PseudoClass and its from_name, \
         or remove them from the doc."
    );
}

/// The row selectors `lpm query` doesn't evaluate, sorted: ones it can't
/// parse once their placeholders are filled in, and ones a security verdict
/// decides, which `lpm query` refuses. State, severity and special selectors
/// such as `:skills` need no behavioral catalog entry, only a selector the
/// code knows.
fn rows_naming_no_selector(rows: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut stray: Vec<String> = rows
        .keys()
        .filter(|selector| !lpm_query_evaluates(selector))
        .cloned()
        .collect();
    stray.sort_unstable();
    stray
}

/// Whether `lpm query` evaluates the reference's selector: it parses once its
/// placeholders are filled in, and no security verdict decides it.
fn lpm_query_evaluates(selector: &str) -> bool {
    parse_selector(&with_placeholders_filled(selector))
        .is_ok_and(|parsed| !parsed.uses_pseudo_class(PseudoClass::needs_security_verdict))
}

/// The reference's selector syntax as a selector to parse: its placeholder
/// selectors `:a` and `:b` become real ones, and an argument list's `, ...`
/// tail goes, as `:skill(name, ...)` becomes `:skill(name)`.
fn with_placeholders_filled(template: &str) -> String {
    let template = template.replace(", ...", "");
    let mut filled = String::with_capacity(template.len() + 16);
    let mut rest = template.as_str();
    while let Some(colon) = rest.find(':') {
        filled.push_str(&rest[..=colon]);
        rest = &rest[colon + 1..];
        let name_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(rest.len());
        filled.push_str(match &rest[..name_len] {
            "a" => "eval",
            "b" => "network",
            name => name,
        });
        rest = &rest[name_len..];
    }
    filled.push_str(rest);
    filled
}

#[test]
fn a_query_doc_row_is_stray_unless_it_names_a_selector_lpm_query_evaluates() {
    let mdx = "| Selector | Matches |\n\
               | --- | --- |\n\
               | `:skills` | Packages that ship an Agent Skill. |\n\
               | `:skill(name, ...)` | Packages that ship the named skills. |\n\
               | `:not(:a)` | Packages `:a` doesn't match. |\n\
               | `:a:b` | Both selectors match. |\n\
               | `:a,:b` | Either selector matches. |\n\
               | `:root > :a` | A direct dependency matches `:a`. |\n\
               | `:workspace-root > :a` | A workspace root dependency matches `:a`. |\n\
               | `:workspace-root` | The workspace root. |\n\
               | `:eval` | Uses eval. |\n\
               | `:high` | High severity. |\n\
               | `:malware` | A verdict calls it malicious. |\n\
               | `:root > :malware` | A direct dependency a verdict calls malicious. |\n\
               | `:skil(name)` | Nothing. |\n\
               | `:nto(:a)` | Nothing. |\n\
               | `:bogus-tag` | Nothing. |\n\
               | `:bogus_tag` | Nothing. |\n\
               | `:Bogus` | Nothing. |\n";
    assert_eq!(
        rows_naming_no_selector(&parse_tag_rows(mdx)),
        [
            ":Bogus",
            ":bogus-tag",
            ":bogus_tag",
            ":malware",
            ":nto(:a)",
            ":root > :malware",
            ":skil(name)",
        ]
    );
}

/// Sanity: the catalog itself partitions cleanly into the three
/// expected groups. Catches the case where someone adds a 23rd tag
/// without picking a group, or where two tags share a token.
#[test]
fn catalog_partitions_into_three_groups_with_unique_tokens() {
    let catalog = behavioral_tag_catalog();
    let mut tokens = HashSet::new();
    let mut groups: HashMap<TagGroup, usize> = HashMap::new();
    for tag in &catalog {
        assert!(
            tokens.insert(tag.token),
            "duplicate token in catalog: {}",
            tag.token
        );
        *groups.entry(tag.group).or_insert(0) += 1;
    }
    assert!(
        groups.contains_key(&TagGroup::Source),
        "catalog must have at least one Source tag"
    );
    assert!(
        groups.contains_key(&TagGroup::SupplyChain),
        "catalog must have at least one SupplyChain tag"
    );
    assert!(
        groups.contains_key(&TagGroup::Manifest),
        "catalog must have at least one Manifest tag"
    );
}
