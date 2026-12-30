//! Shared license extraction and copyleft classification used across
//! behavioral tags, `lpm licenses`, `lpm query`, and manifest metadata.

use serde_json::Value;

/// Explicit SPDX identifiers treated as copyleft (strong and weak).
///
/// Maintained explicitly rather than using `spdx::LicenseId::is_copyleft()`
/// because the upstream flag omits several OSI copyleft licenses (such as EPL,
/// APSL, SSPL, CPAL, RPL, OFL, and Artistic-2.0) while flagging permissive ones
/// (such as `MS-PL` and `xinetd`).
const COPYLEFT_SPDX_IDS: &[&str] = &[
    // GPL
    "GPL-1.0",
    "GPL-1.0-only",
    "GPL-1.0-or-later",
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-2.0-with-GCC-exception",
    "GPL-2.0-with-autoconf-exception",
    "GPL-2.0-with-bison-exception",
    "GPL-2.0-with-classpath-exception",
    "GPL-2.0-with-font-exception",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "GPL-3.0-with-GCC-exception",
    "GPL-3.0-with-autoconf-exception",
    // AGPL
    "AGPL-1.0",
    "AGPL-1.0-only",
    "AGPL-1.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    // LGPL
    "LGPL-2.0",
    "LGPL-2.0-only",
    "LGPL-2.0-or-later",
    "LGPL-2.1",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
    "LGPLLR",
    // MPL
    "MPL-1.0",
    "MPL-1.1",
    "MPL-2.0",
    "MPL-2.0-no-copyleft-exception",
    // EPL
    "EPL-1.0",
    "EPL-2.0",
    // CDDL
    "CDDL-1.0",
    "CDDL-1.1",
    // CPL
    "CPL-1.0",
    // APSL
    "APSL-1.0",
    "APSL-1.1",
    "APSL-1.2",
    "APSL-2.0",
    // EUPL
    "EUPL-1.0",
    "EUPL-1.1",
    "EUPL-1.2",
    // SSPL / CPAL / OSL
    "SSPL-1.0",
    "CPAL-1.0",
    "OSL-1.0",
    "OSL-1.1",
    "OSL-2.0",
    "OSL-2.1",
    "OSL-3.0",
    // CC-BY-SA and CC-BY-NC-SA
    "CC-BY-SA-1.0",
    "CC-BY-SA-2.0",
    "CC-BY-SA-2.0-UK",
    "CC-BY-SA-2.1-JP",
    "CC-BY-SA-2.5",
    "CC-BY-SA-3.0",
    "CC-BY-SA-3.0-AT",
    "CC-BY-SA-3.0-DE",
    "CC-BY-SA-3.0-IGO",
    "CC-BY-SA-4.0",
    "CC-BY-NC-SA-1.0",
    "CC-BY-NC-SA-2.0",
    "CC-BY-NC-SA-2.0-DE",
    "CC-BY-NC-SA-2.0-FR",
    "CC-BY-NC-SA-2.0-UK",
    "CC-BY-NC-SA-2.5",
    "CC-BY-NC-SA-3.0",
    "CC-BY-NC-SA-3.0-DE",
    "CC-BY-NC-SA-3.0-IGO",
    "CC-BY-NC-SA-4.0",
    // GFDL
    "GFDL-1.1",
    "GFDL-1.1-invariants",
    "GFDL-1.1-invariants-only",
    "GFDL-1.1-invariants-or-later",
    "GFDL-1.1-no-invariants",
    "GFDL-1.1-no-invariants-only",
    "GFDL-1.1-no-invariants-or-later",
    "GFDL-1.1-only",
    "GFDL-1.1-or-later",
    "GFDL-1.2",
    "GFDL-1.2-invariants",
    "GFDL-1.2-invariants-only",
    "GFDL-1.2-invariants-or-later",
    "GFDL-1.2-no-invariants",
    "GFDL-1.2-no-invariants-only",
    "GFDL-1.2-no-invariants-or-later",
    "GFDL-1.2-only",
    "GFDL-1.2-or-later",
    "GFDL-1.3",
    "GFDL-1.3-invariants",
    "GFDL-1.3-invariants-only",
    "GFDL-1.3-invariants-or-later",
    "GFDL-1.3-no-invariants",
    "GFDL-1.3-no-invariants-only",
    "GFDL-1.3-no-invariants-or-later",
    "GFDL-1.3-only",
    "GFDL-1.3-or-later",
    // Artistic 2.0
    "Artistic-2.0",
    // CeCILL (copyleft variants)
    "CECILL-1.0",
    "CECILL-1.1",
    "CECILL-2.0",
    "CECILL-2.1",
    "CECILL-C",
    // OFL
    "OFL-1.0",
    "OFL-1.0-RFN",
    "OFL-1.0-no-RFN",
    "OFL-1.1",
    "OFL-1.1-RFN",
    "OFL-1.1-no-RFN",
    // Reciprocal / other copyleft
    "Sleepycat",
    "Watcom-1.0",
    "RPSL-1.0",
    "RPL-1.1",
    "RPL-1.5",
    "MS-RL",
    "QPL-1.0",
    "IPL-1.0",
    "SPL-1.0",
    "SISSL",
    "SISSL-1.2",
    "NPOSL-3.0",
    "NGPL",
    "NPL-1.0",
    "NPL-1.1",
    "SimPL-2.0",
    "LiLiQ-R-1.1",
    "LiLiQ-Rplus-1.1",
    "Parity-6.0.0",
    "YPL-1.1",
];

/// Whole-word family prefixes used when a license string is not valid SPDX
/// syntax (e.g. `GPLv3`, `GPL v2`, `LGPLv2.1`).
const COPYLEFT_FAMILY_WORDS: &[&str] = &[
    "gpl",
    "agpl",
    "lgpl",
    "mpl",
    "epl",
    "cddl",
    "cpl",
    "apsl",
    "eupl",
    "sspl",
    "cpal",
    "osl",
    "cecill",
    "ofl",
    "sleepycat",
    "watcom",
    "rpsl",
    "rpl",
    "reciprocal",
];

const CLASSIFIER_PARSE_MODE: spdx::ParseMode = spdx::ParseMode {
    allow_slash_as_or_operator: false,
    allow_imprecise_license_names: false,
    allow_postfix_plus_on_gpl: true,
    allow_deprecated: true,
    allow_unknown: true,
};

/// Collect all declared license strings from `license`, `licence`, and
/// `licenses` manifest fields, supporting strings, legacy `{ type / name / url }`
/// objects, and arrays of either.
pub fn extract_manifest_licenses_from_fields(
    license: Option<&Value>,
    licence: Option<&Value>,
    licenses_field: Option<&Value>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(value) = license {
        collect_license_values(value, &mut out);
    }
    if let Some(value) = licence {
        collect_license_values(value, &mut out);
    }
    if let Some(value) = licenses_field {
        collect_license_values(value, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

/// Collect all declared license strings from a parsed `package.json` value.
pub fn extract_manifest_licenses(manifest: &Value) -> Vec<String> {
    extract_manifest_licenses_from_fields(
        manifest.get("license"),
        manifest.get("licence"),
        manifest.get("licenses"),
    )
}

/// Join one or more extracted manifest license entries into a single expression.
/// Multiple legacy entries are joined with `AND`, wrapping entries containing
/// whitespace in parentheses.
pub fn join_license_expressions(licenses: &[String]) -> Option<String> {
    match licenses {
        [] => None,
        [single] => Some(single.clone()),
        many => Some(
            many.iter()
                .map(|license| {
                    if license.contains(char::is_whitespace) {
                        format!("({license})")
                    } else {
                        license.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" AND "),
        ),
    }
}

/// Extract a single combined license expression string from a parsed
/// `package.json` value, returning `None` if no licenses are declared.
pub fn extract_manifest_license_expression(manifest: &Value) -> Option<String> {
    let licenses = extract_manifest_licenses(manifest);
    join_license_expressions(&licenses)
}

fn collect_license_values(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        Value::Object(obj) => {
            if let Some(s) = obj
                .get("type")
                .or_else(|| obj.get("name"))
                .or_else(|| obj.get("url"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push(s.to_string());
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_license_values(item, out);
            }
        }
        _ => {}
    }
}

/// Whether an exact SPDX license identifier is classified as copyleft.
pub fn is_copyleft_spdx_id(id: &str) -> bool {
    COPYLEFT_SPDX_IDS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(id))
}

/// Whether a list of manifest license declarations requires accepting a
/// copyleft license (multiple declarations are combined with `AND`).
pub fn licenses_are_copyleft(licenses: &[String]) -> bool {
    join_license_expressions(licenses)
        .as_deref()
        .is_some_and(license_expression_is_copyleft)
}

/// Evaluate whether a license expression requires accepting a copyleft license.
///
/// For parseable SPDX expressions, evaluates boolean `OR`/`AND` logic: an
/// expression is copyleft iff it contains a copyleft license AND cannot be
/// satisfied using only recognized non-copyleft SPDX identifiers (so
/// `MIT OR GPL-3.0-or-later` is not copyleft, while `GPL-3.0 OR Commercial`
/// stays copyleft).
///
/// For free-text strings that do not parse as SPDX expressions (such as
/// `GPL v2` or `GNU General Public License`), falls back to whole-word family
/// matching so permissive IDs containing copyleft substrings never match.
pub fn license_expression_is_copyleft(license: &str) -> bool {
    let trimmed = license.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed
        .get(..14)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("see license in"))
    {
        return false;
    }

    if let Ok(expr) = spdx::Expression::parse_mode(trimmed, CLASSIFIER_PARSE_MODE) {
        let has_copyleft = expr
            .requirements()
            .any(|expr_req| req_is_copyleft(&expr_req.req));
        if !has_copyleft {
            return false;
        }
        return !expr.evaluate(req_is_recognized_non_copyleft);
    }

    text_matches_copyleft_whole_word(trimmed)
}

fn req_is_copyleft(req: &spdx::LicenseReq) -> bool {
    match req.license.id() {
        Some(id) => is_copyleft_spdx_id(id.name),
        None => text_matches_copyleft_whole_word(&req.license.to_string()),
    }
}

fn req_is_recognized_non_copyleft(req: &spdx::LicenseReq) -> bool {
    req.license
        .id()
        .is_some_and(|id| !is_copyleft_spdx_id(id.name))
}

fn text_matches_copyleft_whole_word(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("cc-by-sa")
        || lower.contains("ms-rl")
        || lower.contains("artistic-2.0")
        || lower.contains("artistic 2.0")
        || lower.contains("gnu general public")
        || lower.contains("gnu lesser general public")
        || lower.contains("gnu affero general public")
    {
        return true;
    }

    for word in lower.split(|ch: char| !ch.is_ascii_alphanumeric()) {
        if word.is_empty() {
            continue;
        }
        if matches_copyleft_family_word(word) {
            return true;
        }
    }
    false
}

fn matches_copyleft_family_word(word: &str) -> bool {
    for &family in COPYLEFT_FAMILY_WORDS {
        if word == family {
            return true;
        }
        if let Some(rest) = word.strip_prefix(family) {
            // Allow version suffixes directly attached to a family name such as
            // `gplv3`, `gpl3`, `lgplv2`, `mplv2`, while refusing unrelated words
            // like `simpl` or `pbmplus`.
            let digits = rest.strip_prefix('v').unwrap_or(rest);
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_permissive_alternative_clears_a_copyleft_expression() {
        for expr in [
            "MIT OR GPL-3.0-or-later",
            "(MIT OR GPL-3.0-or-later)",
            "(MPL-2.0 OR Apache-2.0)",
            "(BSD-3-Clause OR GPL-2.0)",
            "MIT OR (Apache-2.0 AND GPL-3.0-only)",
            "ISC OR EPL-2.0",
            "MIT OR GPLv3",
        ] {
            assert!(
                !license_expression_is_copyleft(expr),
                "{expr} should not be flagged as copyleft"
            );
        }
    }

    #[test]
    fn an_unrecognized_alternative_does_not_clear_a_copyleft_expression() {
        for expr in [
            "GPL-3.0 OR Commercial",
            "(GPL-3.0-only OR LicenseRef-Custom)",
            "MPL-2.0 OR Proprietary",
            "GPLv3 OR Commercial",
        ] {
            assert!(
                license_expression_is_copyleft(expr),
                "{expr} must remain flagged as copyleft"
            );
        }
    }

    #[test]
    fn license_ids_that_only_contain_a_copyleft_name_are_not_copyleft() {
        for expr in [
            "CNRI-Python-GPL-Compatible",
            "HPND-Pbmplus",
            "MS-PL",
            "xinetd",
            "MIT",
            "Apache-2.0",
            "BSD-3-Clause",
        ] {
            assert!(
                !license_expression_is_copyleft(expr),
                "{expr} must not be flagged as copyleft"
            );
        }
    }

    #[test]
    fn every_spdx_copyleft_identifier_is_explicitly_classified() {
        const NON_COPYLEFT_ALLOWLIST: &[&str] = &["BSD-Protection", "CECILL-B", "MS-PL", "xinetd"];
        let mut unclassified = Vec::new();
        for license in spdx::identifiers::LICENSES {
            let id = spdx::license_id(license.name).expect("valid SPDX identifier");
            if id.is_copyleft()
                && !is_copyleft_spdx_id(id.name)
                && !NON_COPYLEFT_ALLOWLIST
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(id.name))
            {
                unclassified.push(id.name);
            }
        }
        assert!(
            unclassified.is_empty(),
            "SPDX copyleft identifiers missing from COPYLEFT_SPDX_IDS or NON_COPYLEFT_ALLOWLIST: {unclassified:?}"
        );
    }

    #[test]
    fn standard_copyleft_families_and_conjunctions_are_detected() {
        for expr in [
            "GPL-3.0",
            "GPL-3.0-only",
            "GPL-2.0-or-later",
            "LGPL-2.1+",
            "AGPL-3.0-or-later",
            "MPL-2.0",
            "EPL-1.0",
            "EPL-2.0",
            "CDDL-1.0",
            "CDDL-1.1",
            "CPL-1.0",
            "APSL-2.0",
            "SSPL-1.0",
            "CPAL-1.0",
            "OFL-1.1",
            "Artistic-2.0",
            "MIT AND GPL-3.0-only",
            "(MIT OR GPL-3.0) AND EPL-2.0",
            "GPL-2.0-with-classpath-exception",
            "GPL-3.0-with-GCC-exception",
            "NGPL",
            "SimPL-2.0",
            "LiLiQ-Rplus-1.1",
            "GPLv3",
            "GPL v2",
            "LGPLv2.1",
        ] {
            assert!(
                license_expression_is_copyleft(expr),
                "{expr} should be flagged as copyleft"
            );
        }
    }

    #[test]
    fn legacy_license_arrays_and_objects_extract_consistently() {
        let array_manifest = json!({
            "licenses": [
                { "type": "GPL-3.0-only", "url": "https://example.com/gpl" },
                { "type": "MIT" }
            ]
        });
        assert_eq!(
            extract_manifest_licenses(&array_manifest),
            vec!["GPL-3.0-only", "MIT"]
        );
        assert_eq!(
            extract_manifest_license_expression(&array_manifest).as_deref(),
            Some("GPL-3.0-only AND MIT")
        );
        assert!(licenses_are_copyleft(&extract_manifest_licenses(
            &array_manifest
        )));

        let singular_array = json!({
            "license": ["GPL-3.0-only"]
        });
        assert_eq!(
            extract_manifest_license_expression(&singular_array).as_deref(),
            Some("GPL-3.0-only")
        );

        let british = json!({
            "licence": [{ "type": "EPL-2.0" }]
        });
        assert_eq!(
            extract_manifest_license_expression(&british).as_deref(),
            Some("EPL-2.0")
        );
    }
}
