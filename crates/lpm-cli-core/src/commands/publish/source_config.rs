//! The lpm.config.json checks `lpm publish` runs on the files it would
//! upload, so a source package that would trip `lpm add` never ships.

use crate::commands::publish_common::TarballFile;
use lpm_common::LpmError;
use lpm_source_config::TemplateFile;
use std::collections::{BTreeSet, HashMap};
use std::io::Read as _;
use std::ops::ControlFlow;

/// The largest lpm.config.json LPM.dev Registry accepts, as compact JSON.
const MAX_CONFIG_BYTES: usize = 512 * 1024;

/// Checks a package's lpm.config.json against the files it ships, reading
/// its template rules' files from `tarball`, the gzipped tarball the
/// publish uploads. Returns the warnings, or an error that lists every
/// problem `lpm add` would stop on, and with `registry_limits`, every limit
/// LPM.dev Registry would refuse.
pub(crate) fn check_source_config(
    document: &serde_json::Value,
    files: &[TarballFile],
    tarball: &[u8],
    registry_limits: bool,
) -> Result<Vec<String>, LpmError> {
    let config = lpm_source_config::SourceConfig::from_validated(document.clone())?;
    let paths: BTreeSet<String> = files.iter().map(|file| file.path.clone()).collect();
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let compact = serde_json::to_vec(document).map_or(0, |bytes| bytes.len());
    if registry_limits && compact > MAX_CONFIG_BYTES {
        errors.push(format!(
            "lpm.config.json is larger than the {} KiB LPM.dev accepts",
            MAX_CONFIG_BYTES / 1024
        ));
    }
    let packed =
        read_packed_templates(tarball, &lpm_source_config::template_files(&config, &paths))?;
    let read_template = |path: &str| match packed.get(path) {
        Some(PackedTemplate::Text(text)) => TemplateFile::Text(text),
        Some(PackedTemplate::TooLarge) => TemplateFile::TooLarge,
        Some(PackedTemplate::Binary) => TemplateFile::Binary,
        None => unreachable!("every template file was read from the tarball"),
    };
    for problem in lpm_source_config::check(
        &config,
        &paths,
        dependency_name,
        read_template,
        registry_limits,
    ) {
        match problem.severity {
            lpm_source_config::Severity::Error => errors.push(problem.message),
            lpm_source_config::Severity::Warning => warnings.push(problem.message),
        }
    }
    if errors.is_empty() {
        return Ok(warnings);
    }
    let mut message = String::from("lpm.config.json can't be published as it is:");
    for error in &errors {
        message.push_str("\n  - ");
        message.push_str(&lpm_common::sanitize_terminal_inline(error));
    }
    Err(LpmError::SourcePackage(message))
}

/// A template rule's file as the tarball holds it.
enum PackedTemplate {
    Text(String),
    Binary,
    TooLarge,
}

/// Reads the `wanted` files, paths in the package, out of the tarball the
/// publish uploads, which is what `lpm add` fills.
fn read_packed_templates(
    tarball: &[u8],
    wanted: &BTreeSet<String>,
) -> Result<HashMap<String, PackedTemplate>, LpmError> {
    let mut found = HashMap::with_capacity(wanted.len());
    if wanted.is_empty() {
        return Ok(found);
    }
    let unreadable = |path: &str, error: std::io::Error| {
        LpmError::Publish(format!(
            "can't read {path} back from the publish tarball to check its template tokens: {error}"
        ))
    };
    lpm_extractor::visit_tar_archive(
        flate2::read::GzDecoder::new(tarball),
        crate::commands::publish_common::publish_tar_read_limits(),
        |mut entry| {
            let Some(path) = entry
                .path()
                .to_str()
                .and_then(|path| path.strip_prefix("package/"))
                .filter(|path| wanted.contains(*path))
                .map(str::to_string)
            else {
                return Ok(ControlFlow::Continue(()));
            };
            let size = entry.size();
            let packed = if size > lpm_source_config::MAX_TEMPLATE_FILE_BYTES {
                PackedTemplate::TooLarge
            } else {
                let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
                entry
                    .read_to_end(&mut bytes)
                    .map_err(|error| unreadable(&path, error))?;
                String::from_utf8(bytes).map_or(PackedTemplate::Binary, PackedTemplate::Text)
            };
            found.insert(path, packed);
            Ok(if found.len() == wanted.len() {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        },
    )?;
    if let Some(missing) = wanted.iter().find(|path| !found.contains_key(*path)) {
        return Err(LpmError::Publish(format!(
            "can't find {missing} in the publish tarball to check its template tokens"
        )));
    }
    Ok(found)
}

/// The package a dependency specification names, read as `lpm add` reads it.
fn dependency_name(spec: &str) -> Result<String, String> {
    let (name, intent) =
        crate::save_spec::parse_save_intent(spec).map_err(|error| match error {
            crate::save_spec::SaveIntentError::Name(error) => error.to_string(),
            crate::save_spec::SaveIntentError::VersionToken(reason) => {
                format!("'{spec}': {reason}")
            }
        })?;
    if matches!(intent, crate::save_spec::UserSaveIntent::Workspace(_)) {
        return Err(format!(
            "'{spec}' is a workspace: selector, and a source package's dependencies must come from a registry"
        ));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tarball(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        ));
        for (path, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("package/{path}"), *content)
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    fn files(paths: &[&str]) -> Vec<TarballFile> {
        paths
            .iter()
            .map(|path| TarballFile {
                path: path.to_string(),
                size: 1,
            })
            .collect()
    }

    #[test]
    fn every_problem_is_listed_in_one_error() {
        let error = check_source_config(
            &json!({
                "configSchema": {"tests": {"type": "boolean", "default": false}},
                "files": [
                    {"src": "missing.ts"},
                    {"src": "a.ts", "condition": {"tests": true}, "devDependencies": ["vitest@catalog:"]}
                ]
            }),
            &files(&["a.ts"]),
            &tarball(&[]),
            true,
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("lpm.config.json can't be published as it is:"),
            "{error}"
        );
        assert!(
            error.contains("\n  - files[0].src 'missing.ts' names no file in the package"),
            "{error}"
        );
        assert!(error.contains("\n  - files[1] has a condition"), "{error}");
        assert!(
            error.contains(
                "\n  - files[1].devDependencies: 'vitest@catalog:': catalog references are not accepted"
            ),
            "{error}"
        );
        assert_eq!(error.matches("\n  - ").count(), 3, "{error}");
    }

    #[test]
    fn a_consistent_config_returns_its_warnings() {
        let warnings = check_source_config(
            &json!({
                "configSchema": {"note": {"type": "string"}},
                "files": [{"src": "a.ts"}],
                "dependencies": {"note": {"x": ["clsx@^2"]}}
            }),
            &files(&["a.ts"]),
            &tarball(&[]),
            true,
        )
        .unwrap();

        assert_eq!(
            warnings,
            [
                "'note' has no default, and older lpm versions read an unanswered 'note' differently; a default makes every version deliver the same files"
            ]
        );
    }

    fn template_document() -> serde_json::Value {
        json!({
            "configSchema": {"name": {"type": "string", "default": "invoice"}},
            "files": [{"src": "src/*", "template": true}]
        })
    }

    #[test]
    fn template_tokens_are_read_from_the_tarball_the_publish_uploads() {
        let packed = tarball(&[
            ("src/a.ts", b"export const __lpm_name__ = __lpm_typo__;"),
            ("src/logo.png", &[0xff, 0xfe, 0x00]),
        ]);

        let error = check_source_config(
            &template_document(),
            &files(&["src/a.ts", "src/logo.png"]),
            &packed,
            false,
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("files[0] has the token '__lpm_typo__', which names no question"),
            "{error}"
        );
        assert_eq!(error.matches("\n  - ").count(), 1, "{error}");
    }

    #[test]
    fn a_template_file_missing_from_the_tarball_stops_the_publish() {
        let error = check_source_config(
            &template_document(),
            &files(&["src/a.ts"]),
            &tarball(&[("src/other.ts", b"export {};")]),
            false,
        )
        .unwrap_err()
        .to_string();

        assert!(
            error.contains("can't find src/a.ts in the publish tarball"),
            "{error}"
        );
    }

    #[test]
    fn a_tarball_the_check_cant_read_stops_the_publish() {
        let mut packed = tarball(&[(
            "src/a.ts",
            "export const __lpm_name__ = 1;".repeat(200).as_bytes(),
        )]);
        let middle = packed.len() / 2;
        packed.truncate(middle);

        let error =
            check_source_config(&template_document(), &files(&["src/a.ts"]), &packed, false)
                .unwrap_err()
                .to_string();

        assert!(
            error.contains("can't read src/a.ts back from the publish tarball"),
            "{error}"
        );
    }

    #[test]
    fn registry_limits_accept_512_kib_config_and_reject_one_byte_over() {
        let make_doc = |pad_len: usize| {
            let mut doc = serde_json::json!({
                "ecosystem": "js",
                "files": [{"src": "src/a.ts", "dest": "a.ts"}],
                "defaultConfig": {"pad": "x".repeat(pad_len)},
            });
            let current = serde_json::to_vec(&doc).unwrap().len();
            if current < MAX_CONFIG_BYTES {
                doc["defaultConfig"]["pad"] =
                    serde_json::Value::String("x".repeat(pad_len + (MAX_CONFIG_BYTES - current)));
            }
            doc
        };
        let exact = make_doc(1);
        assert_eq!(serde_json::to_vec(&exact).unwrap().len(), MAX_CONFIG_BYTES);
        let packed = tarball(&[("src/a.ts", b"export const a = 1;")]);
        assert!(check_source_config(&exact, &files(&["src/a.ts"]), &packed, true).is_ok());

        let mut over = exact;
        let grown = format!("{}y", over["defaultConfig"]["pad"].as_str().unwrap());
        over["defaultConfig"]["pad"] = serde_json::Value::String(grown);
        assert_eq!(
            serde_json::to_vec(&over).unwrap().len(),
            MAX_CONFIG_BYTES + 1
        );
        let err = check_source_config(&over, &files(&["src/a.ts"]), &packed, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("512 KiB"), "{err}");
    }
}
