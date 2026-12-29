use super::quality_gate::{preflight_score, quality_json};
use super::types::{
    LpmPublicationStatus, PublishResult, PublishTarget, SWIFT_REASON_FALLBACK,
    SWIFT_RELEASE_REJECTED, SWIFT_REMEDY_FALLBACK, swift_rejection_reason, swift_rejection_remedy,
};
use crate::commands::publish_common::TarballFile;
use crate::install_ui;
use lpm_registry::SwiftReleaseState;
use lpm_security::quality::QualityReport;
use std::collections::HashMap;

pub(super) fn publish_result_json(result: &PublishResult) -> serde_json::Value {
    let mut object = serde_json::Map::with_capacity(10);
    object.insert(
        "registry".to_string(),
        serde_json::Value::String(result.target.clone()),
    );
    object.insert(
        "success".to_string(),
        serde_json::Value::Bool(result.success),
    );
    match &result.error {
        Some(failure) => {
            object.insert(
                "error".to_string(),
                serde_json::Value::String(failure.message.clone()),
            );
            object.insert(
                "error_code".to_string(),
                serde_json::Value::String(failure.code.to_string()),
            );
            if let Some(help) = &failure.help {
                object.insert("help".to_string(), serde_json::Value::String(help.clone()));
            }
        }
        None => {
            object.insert("error".to_string(), serde_json::Value::Null);
        }
    }
    if !result.warnings.is_empty() {
        object.insert("warnings".to_string(), serde_json::json!(result.warnings));
        object.insert(
            "warning_details".to_string(),
            serde_json::json!(crate::commands::publish_common::structured_warning_details(
                &result.warnings
            )),
        );
    }
    if let Some(auth) = result.auth {
        object.insert(
            "auth".to_string(),
            serde_json::Value::String(auth.to_string()),
        );
    }
    if let Some(status) = &result.publication_status {
        object.insert(
            "publication_status".to_string(),
            serde_json::Value::String(status.as_str().to_string()),
        );
    }
    if let Some(current_latest_version) = &result.current_latest_version {
        object.insert(
            "current_latest_version".to_string(),
            serde_json::Value::String(current_latest_version.clone()),
        );
    }
    if let Some(wait) = &result.publication_wait {
        object.insert(
            "publication_wait".to_string(),
            serde_json::json!({
                "success": wait.success,
                "status": wait.status.as_ref().map(LpmPublicationStatus::as_str),
                "current_latest_version": wait.current_latest_version.as_deref(),
                "hold": wait.hold.as_ref().map(|hold| serde_json::json!({
                    "reason": hold.reason.as_deref(),
                    "message": hold.message.as_deref(),
                    "final": hold.is_final,
                })),
                "swift": wait.swift.as_ref().map(|swift| serde_json::json!({
                    "status": swift.status,
                    "code": swift.code.as_deref(),
                    "message": swift.message.as_deref(),
                    "remedy": swift.remedy.as_deref(),
                })),
                "error": wait.error.as_deref(),
            }),
        );
    }
    object.insert(
        "duration_ms".to_string(),
        serde_json::json!(result.duration.as_millis() as u64),
    );
    serde_json::Value::Object(object)
}

pub(super) fn publish_check_json(
    quality_report: Option<&QualityReport>,
    targets: &[PublishTarget],
    target_names: &HashMap<String, String>,
    npm_targets: &HashMap<String, NpmTargetPreview>,
    files: &[TarballFile],
    warnings: &[String],
) -> serde_json::Value {
    let mut json = serde_json::json!({
        "quality": quality_report.map(quality_json),
    });

    let obj = json
        .as_object_mut()
        .expect("publish check JSON seed must be an object");
    obj.insert("success".to_string(), serde_json::Value::Bool(true));
    obj.insert("check".to_string(), serde_json::Value::Bool(true));
    obj.insert("files".to_string(), serde_json::json!(files.len()));
    obj.insert("tarball_files".to_string(), tarball_files_json(files));
    obj.insert(
        "targets".to_string(),
        serde_json::Value::Array(
            targets
                .iter()
                .map(|target| {
                    let key = target.key();
                    let mut json = serde_json::json!({
                        "registry": target.output_key(),
                        "name": target_names.get(&key),
                    });
                    add_npm_target_preview(&mut json, npm_targets.get(&key));
                    json
                })
                .collect(),
        ),
    );
    if !warnings.is_empty() {
        obj.insert("warnings".to_string(), serde_json::json!(warnings));
        obj.insert(
            "warning_details".to_string(),
            serde_json::json!(crate::commands::publish_common::structured_warning_details(
                warnings
            )),
        );
    }

    json
}

pub(super) fn format_upload_message(registry: &str) -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!("Uploading tarball to {}", install_ui::yellow(registry))
}

pub(super) fn print_upload_details(
    target_name: &str,
    version: &str,
    visibility: &str,
    dist_tag: &str,
) {
    publish_detail(
        "target",
        install_ui::yellow(&format!("{target_name}@{version}")),
    );
    publish_detail("visibility", format_publish_visibility(visibility));
    publish_detail("dist-tag", install_ui::yellow(dist_tag));
}

pub(super) struct DryRunSummary<'a> {
    pub(super) name: &'a str,
    pub(super) version: &'a str,
    pub(super) target_names: &'a HashMap<String, String>,
    pub(super) npm_targets: &'a HashMap<String, NpmTargetPreview>,
    pub(super) file_count: usize,
    pub(super) tarball_size: usize,
    pub(super) quality_report: Option<&'a QualityReport>,
    pub(super) has_skills: bool,
    pub(super) ecosystem: &'a str,
    pub(super) targets: &'a [PublishTarget],
}

pub(super) fn print_npm_targets(
    targets: &[PublishTarget],
    previews: &HashMap<String, NpmTargetPreview>,
) {
    for target in targets {
        let Some(preview) = previews.get(&target.key()) else {
            continue;
        };
        publish_detail(
            "registry",
            &crate::install_ui::terminal_line!(
                "{} {}",
                install_ui::url(&preview.url),
                install_ui::dim(&format!(
                    "(access: {}, tag: {})",
                    preview.access.as_deref().unwrap_or("registry default"),
                    preview.tag
                ))
            ),
        );
    }
}

pub(super) fn print_dry_run_summary(summary: &DryRunSummary<'_>) {
    install_ui::detail("");
    install_ui::phase("Dry run — no package upload");
    publish_detail(
        "package",
        install_ui::yellow(&format!("{}@{}", summary.name, summary.version)),
    );
    for target in summary.targets {
        let key = target.key();
        if let Some(target_name) = summary.target_names.get(&key) {
            publish_detail(
                &format!("{} name", target.output_key()),
                install_ui::yellow(target_name),
            );
        }
    }
    print_npm_targets(summary.targets, summary.npm_targets);
    publish_detail(
        "files",
        format_dry_run_files_value(summary.file_count, summary.tarball_size),
    );
    if let Some(report) = summary.quality_report {
        let (earned, max) = report.archive_points();
        publish_detail(
            "quality",
            &crate::install_ui::terminal_line!(
                "{}/{} {}",
                install_ui::status_ok(&earned.to_string()),
                max,
                install_ui::dim(&format!("archive points ({}%)", preflight_score(report)))
            ),
        );
    }
    if summary.has_skills {
        publish_detail("skills", install_ui::status_ok("included"));
    }
    publish_detail("ecosystem", install_ui::yellow(summary.ecosystem));
    let target_keys = summary
        .targets
        .iter()
        .map(PublishTarget::output_key)
        .collect::<Vec<_>>();
    publish_detail("targets", install_ui::yellow(&target_keys.join(", ")));
    install_ui::detail("");
}

pub(super) fn publish_detail<T: install_ui::TerminalValue>(label: &str, value: T) {
    let label = format!("{label:<10}");
    install_ui::detail_line(crate::install_ui::terminal_line!(
        "    {} {}",
        install_ui::dim(&label),
        value
    ));
}

/// The files a tarball holds, for `--json` previews, as `{"path", "size"}`.
pub(super) fn tarball_files_json(files: &[TarballFile]) -> serde_json::Value {
    serde_json::Value::Array(
        files
            .iter()
            .map(|file| serde_json::json!({"path": file.path, "size": file.size}))
            .collect(),
    )
}

/// Lists the files a tarball holds, with their sizes, for previews.
pub(super) fn print_tarball_contents(files: &[TarballFile]) {
    install_ui::phase("Package contents");
    let width = files
        .iter()
        .map(|file| file.path.chars().count())
        .max()
        .unwrap_or(0);
    for file in files {
        let path = lpm_common::sanitize_terminal_inline(&file.path);
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "    {}  {}",
            format!("{path:<width$}"),
            install_ui::dim(&lpm_common::format_bytes(file.size))
        ));
    }
    install_ui::detail("");
}

pub(super) fn format_dry_run_files_value(
    file_count: usize,
    tarball_size: usize,
) -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!(
        "{} files {}",
        install_ui::status_ok(&file_count.to_string()),
        install_ui::dim(&format!(
            "({})",
            lpm_common::format_bytes(tarball_size as u64)
        ))
    )
}

pub(super) fn format_publish_retry_detail(target: &PublishTarget) -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim("Retry:"),
        install_ui::yellow(&format!("lpm publish {}", target.retry_flag()))
    )
}

pub(super) fn format_lpm_publication_notice(
    status: &LpmPublicationStatus,
) -> Option<install_ui::TerminalLine> {
    match status {
        LpmPublicationStatus::Active => None,
        LpmPublicationStatus::PendingReview => Some(crate::install_ui::terminal_line!(
            "Upload succeeded. The public version is awaiting LPM.dev Registry publication review."
        )),
        // Held without review, such as a private release in its cooldown.
        LpmPublicationStatus::Processing => Some(crate::install_ui::terminal_line!(
            "Upload succeeded. The version is not available on LPM.dev Registry yet."
        )),
        LpmPublicationStatus::ManualReview => Some(crate::install_ui::terminal_line!(
            "Upload succeeded. LPM.dev Registry publication requires manual review."
        )),
        LpmPublicationStatus::Rejected
        | LpmPublicationStatus::Quarantined
        | LpmPublicationStatus::Unpublished => Some(crate::install_ui::terminal_line!(
            "Upload succeeded, but the version is not publicly available."
        )),
        LpmPublicationStatus::Other(_) => Some(crate::install_ui::terminal_line!(
            "Upload succeeded. LPM.dev Registry returned an unrecognized publication status; public availability was not confirmed."
        )),
    }
}

/// The help a failure gives, as a row under the line that reports it.
pub(crate) fn format_failure_help(help: &str) -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!("  {} {}", install_ui::dim("hint"), install_ui::field(help))
}

/// Where a publish that doesn't wait points the publisher of a Swift
/// release the Registry's Swift job is still preparing. Only `lpm publish`
/// can offer `--wait`.
pub(super) fn format_swift_preparation_hint(offer_wait: bool) -> install_ui::TerminalLine {
    let hint = if offer_wait {
        "LPM.dev Registry is checking the Swift manifests and signing the source archive, usually within a minute. The package page shows whether the release was published or rejected; next time, lpm publish --wait reports it here."
    } else {
        "LPM.dev Registry is checking the Swift manifests and signing the source archive, usually within a minute. The package page shows whether the release was published or rejected."
    };
    crate::install_ui::terminal_line!("  {}", install_ui::dim(hint))
}

/// Says LPM.dev Registry rejected the Swift release, why and what to fix.
/// After a publish to several targets, it also says how to publish the
/// fixed release to LPM.dev alone, waiting for the Swift job again.
pub(super) fn print_swift_release_rejection(rejection: &SwiftReleaseState, other_targets: bool) {
    install_ui::warn(SWIFT_RELEASE_REJECTED);
    for row in format_swift_release_rejection_details(rejection) {
        install_ui::detail_line(row);
    }
    if other_targets {
        install_ui::detail_line(format_swift_republish_detail());
    }
}

pub(super) fn format_swift_republish_detail() -> install_ui::TerminalLine {
    crate::install_ui::terminal_line!(
        "  {} {}",
        install_ui::dim("Publish again:"),
        install_ui::yellow("lpm publish --lpm --wait")
    )
}

/// The `reason` and `fix` rows under a Swift release rejection. A reason
/// that is Swift compiler output keeps its lines, each a row of its own.
pub(super) fn format_swift_release_rejection_details(
    rejection: &SwiftReleaseState,
) -> Vec<install_ui::TerminalLine> {
    let reason = printable_lines(swift_rejection_reason(rejection), SWIFT_REASON_FALLBACK);
    let remedy = printable_lines(swift_rejection_remedy(rejection), SWIFT_REMEDY_FALLBACK);
    let mut rows = Vec::with_capacity(reason.len() + remedy.len());
    push_labeled_block(&mut rows, "reason", reason);
    push_labeled_block(&mut rows, "fix", remedy);
    rows
}

/// The lines of Registry text as they print, without blank lines at either
/// end, or `fallback`'s when sanitizing leaves nothing to read.
fn printable_lines(text: &str, fallback: &'static str) -> Vec<install_ui::TerminalFragment> {
    let mut lines = install_ui::untrusted_lines(text);
    let readable = |line: &install_ui::TerminalFragment| !line.trim().is_empty();
    let Some(first) = lines.iter().position(readable) else {
        return install_ui::untrusted_lines(fallback);
    };
    let last = lines.iter().rposition(readable).unwrap_or(first);
    lines.truncate(last + 1);
    lines.drain(..first);
    lines
}

/// Rows like [`publish_detail`]'s whose value spans lines: the first line
/// follows the label, and the rest line up under it.
fn push_labeled_block(
    rows: &mut Vec<install_ui::TerminalLine>,
    label: &str,
    lines: Vec<install_ui::TerminalFragment>,
) {
    let mut lines = lines.into_iter();
    let Some(first) = lines.next() else {
        return;
    };
    rows.push(crate::install_ui::terminal_line!(
        "    {} {}",
        install_ui::dim(&format!("{label:<10}")),
        first
    ));
    rows.extend(lines.map(|line| {
        if line.is_empty() {
            install_ui::TerminalLine::new("")
        } else {
            crate::install_ui::terminal_line!("               {}", line)
        }
    }));
}

pub(super) fn format_single_publish_success_summary(
    published_name: &str,
    version: &str,
    elapsed: &str,
    publication_status: Option<&LpmPublicationStatus>,
) -> install_ui::TerminalLine {
    let package = install_ui::yellow(&format!("{published_name}@{version}"));
    let elapsed = install_ui::green(elapsed);
    match publication_status {
        Some(LpmPublicationStatus::PendingReview) => crate::install_ui::terminal_line!(
            "Done · uploaded {} in {}; awaiting LPM.dev Registry publication review",
            package,
            elapsed
        ),
        Some(LpmPublicationStatus::Processing) => crate::install_ui::terminal_line!(
            "Done · uploaded {} in {}; version is not available yet",
            package,
            elapsed
        ),
        Some(
            LpmPublicationStatus::ManualReview
            | LpmPublicationStatus::Rejected
            | LpmPublicationStatus::Quarantined
            | LpmPublicationStatus::Unpublished,
        ) => crate::install_ui::terminal_line!(
            "Done · uploaded {} in {}; version is not publicly available",
            package,
            elapsed
        ),
        Some(LpmPublicationStatus::Other(_)) => crate::install_ui::terminal_line!(
            "Done · uploaded {} in {}; LPM.dev Registry publication status unconfirmed",
            package,
            elapsed
        ),
        Some(LpmPublicationStatus::Active) | None => {
            crate::install_ui::terminal_line!("Done · published {} in {}", package, elapsed)
        }
    }
}

pub(super) fn format_multi_publish_success_summary(
    target_count: usize,
    elapsed: &str,
    publication_status: Option<&LpmPublicationStatus>,
) -> install_ui::TerminalLine {
    let elapsed = install_ui::green(elapsed);
    match publication_status {
        Some(LpmPublicationStatus::PendingReview) => crate::install_ui::terminal_line!(
            "Done · completed {} registry uploads in {}; LPM.dev Registry publication review pending",
            target_count,
            elapsed
        ),
        Some(LpmPublicationStatus::Processing) => crate::install_ui::terminal_line!(
            "Done · completed {} registry uploads in {}; LPM.dev version is not available yet",
            target_count,
            elapsed
        ),
        Some(
            LpmPublicationStatus::ManualReview
            | LpmPublicationStatus::Rejected
            | LpmPublicationStatus::Quarantined
            | LpmPublicationStatus::Unpublished,
        ) => crate::install_ui::terminal_line!(
            "Done · completed {} registry uploads in {}; LPM.dev version is not publicly available",
            target_count,
            elapsed
        ),
        Some(LpmPublicationStatus::Other(_)) => crate::install_ui::terminal_line!(
            "Done · completed {} registry uploads in {}; LPM.dev Registry publication status unconfirmed",
            target_count,
            elapsed
        ),
        Some(LpmPublicationStatus::Active) | None => crate::install_ui::terminal_line!(
            "Done · published to {} registries in {}",
            target_count,
            elapsed
        ),
    }
}

pub(super) fn format_multi_publish_partial_summary(
    succeeded: usize,
    target_count: usize,
    publication_status: Option<&LpmPublicationStatus>,
) -> install_ui::TerminalLine {
    match publication_status {
        Some(LpmPublicationStatus::PendingReview) => crate::install_ui::terminal_line!(
            "Completed {} of {} registry uploads. LPM.dev Registry publication review pending.",
            succeeded,
            target_count
        ),
        Some(LpmPublicationStatus::Processing) => crate::install_ui::terminal_line!(
            "Completed {} of {} registry uploads. The LPM.dev version is not available yet.",
            succeeded,
            target_count
        ),
        Some(
            LpmPublicationStatus::ManualReview
            | LpmPublicationStatus::Rejected
            | LpmPublicationStatus::Quarantined
            | LpmPublicationStatus::Unpublished,
        ) => crate::install_ui::terminal_line!(
            "Completed {} of {} registry uploads. The LPM.dev version is not publicly available.",
            succeeded,
            target_count
        ),
        Some(LpmPublicationStatus::Other(_)) => crate::install_ui::terminal_line!(
            "Completed {} of {} registry uploads. LPM.dev Registry publication status unconfirmed.",
            succeeded,
            target_count
        ),
        Some(LpmPublicationStatus::Active) | None => crate::install_ui::terminal_line!(
            "Published to {} of {} registries.",
            succeeded,
            target_count
        ),
    }
}

pub(super) fn lpm_visibility(_pkg_json: &serde_json::Value) -> &'static str {
    "private"
}

/// The visibility an npm publish asks for. Without an access, the registry
/// keeps an existing package's visibility and picks a new one's.
pub(super) fn visibility_from_access(access: Option<&str>) -> &str {
    match access {
        Some("restricted") => "private",
        Some(access) => access,
        None => "registry default",
    }
}

/// Where a publish to an npm-compatible target goes, and what it sets there.
pub(super) struct NpmTargetPreview {
    pub(super) url: String,
    pub(super) access: Option<String>,
    pub(super) tag: String,
}

pub(super) fn add_npm_target_preview(
    json: &mut serde_json::Value,
    preview: Option<&NpmTargetPreview>,
) {
    if let Some(preview) = preview {
        json["url"] = serde_json::json!(preview.url);
        json["access"] = serde_json::json!(preview.access);
        json["tag"] = serde_json::json!(preview.tag);
    }
}

pub(super) fn format_publish_visibility(visibility: &str) -> install_ui::TerminalFragment {
    match visibility {
        "public" => install_ui::status_ok("public"),
        other => install_ui::yellow(other),
    }
}
