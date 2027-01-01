use crate::install_ui;
use std::path::Path;
use std::time::Duration;

pub fn plugin_version_label(bin: &Path, configured_version: Option<&str>) -> String {
    configured_version
        .map(str::to_owned)
        .or_else(|| {
            bin.parent()
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "latest".to_owned())
}

pub fn using_tool(name: &str, version: &str) {
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Using {}",
        install_ui::yellow(&format!("{name} {version}"))
    ));
}

pub fn using_check_engine(binary: &str) {
    install_ui::phase_line(crate::install_ui::terminal_line!(
        "Using {}",
        install_ui::yellow(&format!("{binary} --noEmit"))
    ));
}

pub fn detected_test_runner(runner_name: &str) {
    match runner_name {
        "scripts.test" => install_ui::phase("Using package.json test script"),
        _ => install_ui::phase_line(crate::install_ui::terminal_line!(
            "Auto-detected {}",
            install_ui::yellow(&runner_display_name(runner_name))
        )),
    }
}

pub fn detected_bench_runner(runner_name: &str) {
    match runner_name {
        "vitest" => install_ui::phase_line(crate::install_ui::terminal_line!(
            "Auto-detected {}",
            install_ui::yellow("Vitest bench runner")
        )),
        "scripts.bench" => install_ui::phase("Using package.json bench script"),
        _ => install_ui::phase_line(crate::install_ui::terminal_line!(
            "Auto-detected {}",
            install_ui::yellow(&format!(
                "{} bench runner",
                runner_display_name(runner_name)
            ))
        )),
    }
}

pub fn done_fmt_write_elapsed(elapsed: Duration) {
    let duration = install_ui::format_duration(elapsed);
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Done · codebase is now formatted in {}",
        install_ui::green(&duration)
    ));
}

pub fn done_fmt_check(elapsed: Duration) {
    done_passed("fmt check", elapsed);
}

pub fn done_lint_with_warnings(elapsed: Duration, warnings: usize) {
    if warnings == 0 {
        done_passed("lint", elapsed);
        return;
    }
    let duration = install_ui::format_duration(elapsed);
    let word = if warnings == 1 { "warning" } else { "warnings" };
    install_ui::done_line(crate::install_ui::terminal_line!(
        "lint passed with {} {} in {}",
        install_ui::yellow(&warnings.to_string()),
        word,
        install_ui::green(&duration)
    ));
}

pub fn done_typecheck(elapsed: Duration) {
    done_passed("typecheck", elapsed);
}

pub fn done_test(elapsed: Duration) {
    let duration = install_ui::format_duration(elapsed);
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Tests complete in {}",
        install_ui::green(&duration)
    ));
}

pub fn done_bench(elapsed: Duration) {
    let duration = install_ui::format_duration(elapsed);
    install_ui::done_line(crate::install_ui::terminal_line!(
        "Benchmarks complete in {}",
        install_ui::green(&duration)
    ));
}

pub fn done_no_packages_affected(tool: &str, base_ref: &str) {
    install_ui::done_untrusted(&format!(
        "no packages affected vs {base_ref} — nothing to {tool}"
    ));
}

pub fn warn_no_packages_matched() {
    install_ui::warn("No packages matched");
}

pub fn done_workspace(tool: &str, total: usize, elapsed: Duration) {
    let duration = install_ui::format_duration(elapsed);
    install_ui::done_line(crate::install_ui::terminal_line!(
        "{} passed in {} {} in {}",
        tool,
        install_ui::bold(&total.to_string()),
        install_ui::packages_word(total),
        install_ui::green(&duration)
    ));
}

pub fn failed_workspace(
    tool: &str,
    succeeded: usize,
    failed: usize,
    total: usize,
    elapsed: Duration,
) {
    let duration = install_ui::format_duration(elapsed);
    install_ui::failed_untrusted(&format!(
        "{tool}: {succeeded} passed, {failed} failed out of {total} packages in {duration}"
    ));
}

pub fn failed(label: &str, code: i32) {
    install_ui::failed_untrusted(&format!("{label} failed · exit code {code}"));
}

fn done_passed(label: &str, elapsed: Duration) {
    let duration = install_ui::format_duration(elapsed);
    install_ui::done_line(crate::install_ui::terminal_line!(
        "{} passed in {}",
        label,
        install_ui::green(&duration)
    ));
}

fn runner_display_name(runner_name: &str) -> String {
    match runner_name {
        "vitest" => "Vitest".to_owned(),
        "jest" => "Jest".to_owned(),
        "mocha" => "Mocha".to_owned(),
        "bun" => "Bun test".to_owned(),
        "node" => "Node.js test runner".to_owned(),
        other => other.to_owned(),
    }
}
