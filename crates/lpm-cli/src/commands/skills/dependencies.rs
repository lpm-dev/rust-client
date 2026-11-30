//! `lpm skills deps`, `link`, `unlink` and `sync`: the skills installed
//! dependencies ship, and the policy that links them for agents: the
//! project's, or with `--global` the one for the user's global packages.

use super::{plural, require_confirmation};
use crate::dependency_skills::{
    InspectedSkill, Inspection, InstanceRuling, PlannedChange, PolicyList, ReconcileReport, Scope,
    Settings, SkillDetails, SkillStatus,
};
use crate::install_ui;
use crate::lpm_skills_config::LpmSkillsPreference;
use clap::Args;
use lpm_common::LpmError;
use lpm_skill::SkillPermission;
use std::path::Path;

#[derive(Debug, Args, Default)]
pub struct DepsArgs {
    /// Show only the skills of this package, or the skills with this name.
    #[arg(value_name = "NAME")]
    pub name: Option<String>,
    /// The skills of your global packages, under the global skills policy,
    /// linked into the agent folders in your home folder.
    #[arg(short = 'g', long)]
    pub global: bool,
}

#[derive(Debug, Args, Default)]
pub struct LinkArgs {
    /// Selectors to allow, such as `#agent-browser` or
    /// `#agent-browser:skill(agent-browser)`. Without one, pick from the
    /// skills installed dependencies ship.
    #[arg(value_name = "SELECTOR")]
    pub selectors: Vec<String>,
    /// Print what would be allowed and linked without changing files.
    #[arg(long)]
    pub dry_run: bool,
    /// Confirm a non-interactive change.
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// The skills of your global packages, under the global skills policy,
    /// linked into the agent folders in your home folder.
    #[arg(short = 'g', long)]
    pub global: bool,
}

#[derive(Debug, Args, Default)]
pub struct UnlinkArgs {
    /// Selectors to stop linking: an equal `allow` entry is removed, and
    /// anything else is added to `deny`.
    #[arg(value_name = "SELECTOR", required_unless_present = "all")]
    pub selectors: Vec<String>,
    /// Stop linking every dependency skill: drop every `allow` entry, keep
    /// the `deny` entries, and deny the packages whose skills link without
    /// an entry.
    #[arg(long, conflicts_with = "selectors")]
    pub all: bool,
    /// Print what would change without changing files.
    #[arg(long)]
    pub dry_run: bool,
    /// Confirm a non-interactive change.
    #[arg(short = 'y', long)]
    pub yes: bool,
    /// The skills of your global packages, under the global skills policy,
    /// linked into the agent folders in your home folder.
    #[arg(short = 'g', long)]
    pub global: bool,
}

#[derive(Debug, Args, Default)]
pub struct SyncArgs {
    /// Report whether the links match the policy, and fail when they don't,
    /// without changing files.
    #[arg(long)]
    pub check: bool,
    /// The skills of your global packages, under the global skills policy,
    /// linked into the agent folders in your home folder.
    #[arg(short = 'g', long)]
    pub global: bool,
}

fn settings() -> Result<Settings, LpmError> {
    Ok(
        Settings::resolve(LpmSkillsPreference::Config)?.unwrap_or(Settings {
            lpm_dev_packages: true,
            other_packages: true,
            security_provider: Default::default(),
            offline: false,
            omitted: Default::default(),
        }),
    )
}

pub(super) fn deps(project_dir: &Path, args: &DepsArgs, json_output: bool) -> Result<(), LpmError> {
    let scope = Scope::resolve(project_dir, args.global)?;
    let settings = settings()?;
    let mut inspection = scope
        .inspector(settings)
        .under(&scope.document()?, settings)?;
    if let Some(name) = &args.name {
        inspection
            .skills
            .retain(|skill| &skill.package == name || &skill.skill == name);
    }
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&inspection_json(&scope, &inspection)).unwrap()
        );
        return Ok(());
    }
    print_inspection(&scope, &inspection);
    Ok(())
}

fn inspection_json(scope: &Scope, inspection: &Inspection) -> serde_json::Value {
    let mut report = serde_json::Map::with_capacity(9);
    report.insert("success".into(), serde_json::json!(true));
    match scope {
        Scope::Project(root) => {
            report.insert(
                "project".into(),
                serde_json::json!(root.display().to_string()),
            );
        }
        Scope::Global(_) => {
            report.insert("global".into(), serde_json::json!(true));
        }
    }
    report.insert(
        "enabled".into(),
        serde_json::json!(inspection.other_packages),
    );
    report.insert(
        "policy".into(),
        serde_json::json!({
            "allow": inspection.allow,
            "deny": inspection.deny,
            "targets": inspection.targets,
        }),
    );
    report.insert("problems".into(), serde_json::json!(inspection.problems));
    report.insert(
        "unlisted".into(),
        inspection
            .unlisted
            .iter()
            .map(|(package, detail)| serde_json::json!({ "package": package, "detail": detail }))
            .collect(),
    );
    report.insert("count".into(), serde_json::json!(inspection.skills.len()));
    report.insert(
        "skills".into(),
        inspection.skills.iter().map(skill_json).collect(),
    );
    serde_json::Value::Object(report)
}

fn skill_json(skill: &InspectedSkill) -> serde_json::Value {
    let details = skill.details.as_ref();
    serde_json::json!({
        "skill": skill.skill,
        "package": skill.package,
        "version": skill.version,
        "status": skill.status.as_str(),
        "change": skill.change.map(PlannedChange::as_str),
        "reason": match skill.status {
            SkillStatus::Held(reason) => Some(reason.as_str()),
            _ => skill.blocker.map(|reason| reason.as_str()),
        },
        "detail": skill.detail,
        "description": details.map(|details| details.description.as_str()),
        "hidden": details.is_some_and(|details| details.hidden),
        "allowed_tools": details.map(|details| details.allowed_tools.clone()).unwrap_or_default(),
        "permission": details.map(|details| details.permission.as_str()),
        "warnings": details.map_or(0, |details| details.warnings),
        "review_warning": details.and_then(|details| details.review_warning.as_ref()),
        "suggested_selector": details
            .filter(|_| skill.blocker.is_none())
            .map(|details| details.suggested.as_str()),
        "links": skill.links,
    })
}

fn print_inspection(scope: &Scope, inspection: &Inspection) {
    if inspection.skills.is_empty() {
        crate::output::info(if scope.is_global() {
            "No global package ships a skills/<name>/SKILL.md directory"
        } else {
            "No installed dependency ships a skills/<name>/SKILL.md directory"
        });
    } else {
        let mut table = install_ui::Table::new();
        for skill in &inspection.skills {
            table.row([
                install_ui::field(&skill.skill),
                install_ui::dim(&format!("{}@{}", skill.package, skill.version)),
                status_label(skill),
                install_ui::dim(&skill_note(skill)),
            ]);
        }
        table.print_stdout();
    }
    for skill in &inspection.skills {
        if let Some(note) = skill.details.as_ref().and_then(review_warning_note) {
            install_ui::warn_untrusted(&format!(
                "{} from {}@{}: {note}",
                skill.skill, skill.package, skill.version
            ));
        }
    }
    print_problems(inspection);
    if !inspection.other_packages {
        install_ui::warn(
            "npm and other package skills are turned off for you; turn them on with `lpm config npm-skills --set true`",
        );
    }
    if !inspection.lpm_dev_packages
        && inspection
            .skills
            .iter()
            .any(|skill| skill.package.starts_with("@lpm.dev/"))
    {
        install_ui::warn(
            "LPM.dev package skills are turned off for you; turn them on with `lpm config lpm-skills --set true`",
        );
    }
    if let Some(skill) = inspection.skills.iter().find(|skill| {
        skill.status == SkillStatus::NotAllowed
            && skill.blocker.is_none()
            && skill.details.is_some()
    }) {
        let selector = &skill.details.as_ref().expect("checked above").suggested;
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  Link one with: lpm skills link{} '{}'",
            scope.flag(),
            selector
        ));
    }
}

/// Warns about what keeps the policy from being read in full and about the
/// packages whose skills couldn't be listed.
fn print_problems(inspection: &Inspection) {
    for problem in &inspection.problems {
        install_ui::warn_untrusted(problem);
    }
    for (package, detail) in &inspection.unlisted {
        install_ui::warn_untrusted(&format!(
            "{package}: {detail}; LPM reads it again on the next install"
        ));
    }
}

fn status_label(skill: &InspectedSkill) -> install_ui::TerminalFragment {
    match skill.status {
        SkillStatus::Linked => install_ui::green("linked"),
        SkillStatus::Allowed => install_ui::cyan("allowed"),
        SkillStatus::NotAllowed => install_ui::dim("not allowed"),
        SkillStatus::Denied => install_ui::dim("denied"),
        SkillStatus::Held(_) => install_ui::yellow("held"),
    }
}

fn skill_note(skill: &InspectedSkill) -> String {
    if let Some(detail) = &skill.detail {
        return detail.clone();
    }
    match (&skill.status, &skill.details) {
        (SkillStatus::NotAllowed, Some(details)) => {
            let grant = permission_summary(details.permission, &details.allowed_tools);
            format!("allow `{}`{grant}", details.suggested)
        }
        (SkillStatus::Linked, _) => skill.links.join(", "),
        _ => String::new(),
    }
}

/// What LPM.dev review warned about in a skill, for one terminal row.
fn review_warning_note(details: &SkillDetails) -> Option<String> {
    details
        .review_warning
        .as_deref()
        .map(crate::dependency_skills::review_warning_note)
}

fn permission_summary(permission: SkillPermission, tools: &[String]) -> String {
    match permission {
        SkillPermission::None => String::new(),
        _ if tools.is_empty() => String::new(),
        _ => format!("; pre-approves {}", tools.join(", ")),
    }
}

pub(super) async fn link(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    args: LinkArgs,
    json_output: bool,
) -> Result<(), LpmError> {
    let scope = Scope::resolve(project_dir, args.global)?;
    let settings = settings()?;
    scope.ensure_links_are_ours()?;
    let mut selectors = args
        .selectors
        .iter()
        .map(|text| crate::dependency_skills::validate_selector(text).map_err(LpmError::Registry))
        .collect::<Result<Vec<_>, _>>()?;
    if selectors.is_empty() {
        selectors = pick_selectors(&scope, settings, json_output)?;
        if selectors.is_empty() {
            return Ok(());
        }
    }

    let mut edit = scope.edit()?;
    let before = edit.value.clone();
    let added = edit.add(PolicyList::Allow, &selectors)?;
    let fetches = scope.lpm_dev_sets_to_fetch(&edit.value, settings);
    let inspector = scope.inspector(settings);
    let preview = inspector.under(&edit.value, settings)?;
    let changes = previewed_changes(&preview);
    let previewed = PolicyPreview {
        action: "link",
        removed_or_added: &added,
        denied: &[],
        changes: &changes,
        fetches: &fetches,
    };
    if args.dry_run {
        print_policy_preview(json_output, &previewed);
        return Ok(());
    }
    if !json_output {
        print_policy_preview(false, &previewed);
    }
    if !added.is_empty() {
        let grants = if args.yes || !super::is_interactive(json_output) {
            0
        } else {
            new_grants(&inspector.under(&before, settings)?, &preview)
        };
        let prompt = if grants == 0 {
            format!("Allow these skills for agents in {}?", scope.policy_file())
        } else {
            grants_prompt(grants)
        };
        require_confirmation(
            args.yes,
            json_output,
            "lpm skills link",
            format!("allow {} in {}", added.join(", "), scope.policy_file()),
            &prompt,
        )?;
    }
    let report = scope
        .write_and_reconcile(&edit, !added.is_empty(), settings, Some(client))
        .await?;
    print_mutation_result(&scope, json_output, &added, &[], &report, settings);
    Ok(())
}

/// How many skills pre-approve tools for agents under the policy `after`
/// previews that they didn't pre-approve under the one `before` previews:
/// those that link, or whose hold can clear on its own, and whose allowing
/// entries, decided or not, name them as specifically as their grants need.
/// A release that pre-approves other tools than the one before counts.
fn new_grants(before: &Inspection, after: &Inspection) -> usize {
    let grants = |skill: &InspectedSkill| {
        skill.status.may_grant()
            && skill.details.as_ref().is_some_and(|details| {
                details.permission != SkillPermission::None && skill.naming >= details.requires
            })
    };
    let grant = |skill: &InspectedSkill| {
        (
            skill.skill.clone(),
            skill.package.clone(),
            skill
                .details
                .as_ref()
                .map(|details| details.allowed_tools.clone())
                .unwrap_or_default(),
        )
    };
    let granted: std::collections::BTreeSet<_> = before
        .skills
        .iter()
        .filter(|skill| grants(skill))
        .map(grant)
        .collect();
    after
        .skills
        .iter()
        .filter(|skill| grants(skill) && !granted.contains(&grant(skill)))
        .count()
}

pub(super) async fn unlink(
    project_dir: &Path,
    args: UnlinkArgs,
    json_output: bool,
) -> Result<(), LpmError> {
    let scope = Scope::resolve(project_dir, args.global)?;
    let settings = settings()?;
    scope.ensure_links_are_ours()?;
    let selectors = args
        .selectors
        .iter()
        .map(|text| crate::dependency_skills::validate_selector(text).map_err(LpmError::Registry))
        .collect::<Result<Vec<_>, _>>()?;
    let mut edit = scope.edit()?;
    let shared = Settings {
        lpm_dev_packages: true,
        other_packages: true,
        ..settings
    };
    let inspector = scope.inspector(settings);
    let (removed, denied) = if args.all {
        let removed = edit.clear(PolicyList::Allow);
        let remaining = inspector.under(&edit.value, shared)?;
        let still_linked: Vec<String> = linked_after(&remaining)
            .into_iter()
            .map(|outcome| format!("#{}", outcome.package))
            .chain(
                remaining
                    .automatic_unlisted
                    .iter()
                    .map(|package| format!("#{package}")),
            )
            .collect();
        let denied = edit.add(PolicyList::Deny, &still_linked)?;
        (removed, denied)
    } else {
        let removed = edit.remove(PolicyList::Allow, &selectors);
        let removed_canonical: Vec<String> = removed
            .iter()
            .filter_map(|text| crate::dependency_skills::validate_selector(text).ok())
            .collect();
        let remaining = inspector.under(&edit.value, shared)?;
        let linked = linked_after(&remaining);
        let mut deny = Vec::with_capacity(selectors.len());
        for selector in selectors {
            if !removed_canonical.contains(&selector)
                || crate::dependency_skills::may_match_any(&selector, &remaining.unlisted)
                || {
                    let mut trial = edit.clone();
                    trial.add(PolicyList::Deny, std::slice::from_ref(&selector))?;
                    linked_after(&inspector.under(&trial.value, shared)?) != linked
                }
            {
                deny.push(selector);
            }
        }
        let denied = edit.add(PolicyList::Deny, &deny)?;
        (removed, denied)
    };
    let preview = inspector.under(&edit.value, settings)?;
    let changes = previewed_changes(&preview);
    let previewed = PolicyPreview {
        action: "unlink",
        removed_or_added: &removed,
        denied: &denied,
        changes: &changes,
        fetches: &[],
    };
    if args.dry_run {
        print_policy_preview(json_output, &previewed);
        return Ok(());
    }
    if !json_output {
        print_policy_preview(false, &previewed);
    }
    let changed = !removed.is_empty() || !denied.is_empty();
    if changed {
        require_confirmation(
            args.yes,
            json_output,
            "lpm skills unlink",
            format!("change the skills policy in {}", scope.policy_file()),
            "Stop linking these skills for agents?",
        )?;
    }
    let report = scope
        .write_and_reconcile(&edit, changed, settings, None)
        .await?;
    print_mutation_result(&scope, json_output, &removed, &denied, &report, settings);
    Ok(())
}

pub(super) async fn sync(
    client: &lpm_registry::RegistryClient,
    project_dir: &Path,
    args: &SyncArgs,
    json_output: bool,
) -> Result<(), LpmError> {
    let scope = Scope::resolve(project_dir, args.global)?;
    let settings = settings()?;
    if args.check {
        let differences = scope.drift(settings)?;
        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "success": differences.is_empty(),
                    "in_sync": differences.is_empty(),
                    "differences": differences,
                }))
                .unwrap()
            );
            return if differences.is_empty() {
                Ok(())
            } else {
                Err(LpmError::ExitCode(1))
            };
        }
        if differences.is_empty() {
            install_ui::done(if scope.is_global() {
                "Dependency skill links match the global skills policy"
            } else {
                "Dependency skill links match the project's policy"
            });
            return Ok(());
        }
        for difference in &differences {
            install_ui::warn_untrusted(difference);
        }
        install_ui::failed_untrusted(&format!(
            "{} dependency skill {} out of date; run `lpm skills sync{}`",
            differences.len(),
            plural(differences.len(), "link is", "links are"),
            scope.flag()
        ));
        return Err(LpmError::ExitCode(1));
    }
    let report = scope.sync(settings, client).await?;
    print_mutation_result(&scope, json_output, &[], &[], &report, settings);
    Ok(())
}

/// Lets the user pick skills that direct dependencies ship and the policy
/// doesn't link yet; returns `#<package>:skill(<name>)` for each, so a pick
/// links that skill and none the package adds later.
fn pick_selectors(
    scope: &Scope,
    settings: Settings,
    json_output: bool,
) -> Result<Vec<String>, LpmError> {
    if !super::is_interactive(json_output) {
        let flag = scope.flag();
        return Err(LpmError::Registry(format!(
            "pass a selector, such as `lpm skills link{flag} '#agent-browser'`; `lpm skills deps{flag}` lists the skills installed packages ship"
        )));
    }
    let inspection = scope
        .inspector(settings)
        .under(&scope.document()?, settings)?;
    print_problems(&inspection);
    let choices = pickable(&inspection.skills);
    for skill in inspection
        .skills
        .iter()
        .filter(|skill| skill.direct && skill.blocker.is_some())
    {
        install_ui::warn_untrusted(&format!(
            "{} from {}@{} can't be linked: {}",
            skill.skill,
            skill.package,
            skill.version,
            skill.detail.as_deref().unwrap_or_default()
        ));
    }
    let unfetched = scope.lpm_dev_packages_without_sets(settings);
    if choices.is_empty() && unfetched.is_empty() {
        crate::output::info(if scope.is_global() {
            "No global package ships a skill LPM could link and doesn't yet; name others with `lpm skills link --global '#<package>'`"
        } else {
            "No direct dependency ships a skill this project could link and doesn't yet; name others with `lpm skills link '#<package>'`"
        });
        return Ok(Vec::new());
    }
    let mut prompt =
        cliclack::multiselect("Link skills for agents  (space=toggle  a=all  enter=confirm)");
    for (index, skill) in choices.iter().enumerate() {
        let details = skill.details.as_ref().expect("filtered above");
        prompt = prompt.item(
            index,
            crate::prompt::untrusted(format!(
                "{}  ({}@{})",
                skill.skill, skill.package, skill.version
            )),
            crate::prompt::untrusted(format!(
                "{}{}",
                details.description,
                permission_summary(details.permission, &details.allowed_tools)
            )),
        );
    }
    for (offset, (package, version)) in unfetched.iter().enumerate() {
        prompt = prompt.item(
            choices.len() + offset,
            crate::prompt::untrusted(format!("#{package}  ({package}@{version})")),
            crate::prompt::untrusted(
                "LPM.dev reviewed skills, fetched once you confirm; links each that needs no more specific entry"
                    .to_string(),
            ),
        );
    }
    let picked: Vec<usize> = prompt.interact().map_err(crate::prompt::prompt_err)?;
    let mut selectors: Vec<String> = Vec::with_capacity(picked.len());
    for index in picked {
        let selector = match choices.get(index) {
            Some(choice) => skill_selector(&choice.package, &choice.skill),
            None => format!("#{}", unfetched[index - choices.len()].0),
        };
        if !selectors.contains(&selector) {
            selectors.push(selector);
        }
    }
    Ok(selectors)
}

/// The skills the picker offers: those direct dependencies ship that the
/// policy doesn't allow and nothing keeps from linking.
fn pickable(skills: &[InspectedSkill]) -> Vec<&InspectedSkill> {
    skills
        .iter()
        .filter(|skill| {
            skill.direct
                && skill.status == SkillStatus::NotAllowed
                && skill.blocker.is_none()
                && skill.details.is_some()
        })
        .collect()
}

/// The skills a previewed policy leaves linked or lets link later: those it
/// links now or keeps at an earlier copy, those it allows but holds until
/// the hold clears, and those another installed version of may link, each
/// with the version and status it would have,
/// whether the policy decided it, how many deny entries may still match it,
/// and what the policy decided for each installed instance of its package,
/// so a deny that only swaps one version or one hold for another, leaves
/// the decision open, may deny it once data arrives, or changes another
/// installed version's fate, counts as a change.
fn linked_after(preview: &Inspection) -> std::collections::BTreeSet<Outcome> {
    preview
        .skills
        .iter()
        .filter(|skill| {
            skill.status.allowed_by_policy()
                || skill.change == Some(PlannedChange::Keep)
                || skill.instances.iter().any(|instance| instance.may_link)
        })
        .map(|skill| Outcome {
            skill: skill.skill.clone(),
            package: skill.package.clone(),
            version: skill.version.clone(),
            status: skill.status.detailed(),
            undecided: skill.undecided,
            open_denials: skill.open_denials,
            instances: skill.instances.clone(),
        })
        .collect()
}

/// What a previewed policy makes of one skill it lets link, for telling two
/// previews apart.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Outcome {
    skill: String,
    package: String,
    version: String,
    status: &'static str,
    undecided: bool,
    open_denials: usize,
    instances: Vec<InstanceRuling>,
}

/// The selector that allows exactly one skill of one package.
fn skill_selector(package: &str, skill: &str) -> String {
    format!("#{package}:skill({skill})")
}

/// The skills whose links a policy change would change.
fn previewed_changes(preview: &Inspection) -> Vec<InspectedSkill> {
    preview
        .skills
        .iter()
        .filter(|skill| skill.change.is_some())
        .cloned()
        .collect()
}

/// What a policy change would do, as a dry run or the confirmation
/// prompt shows it.
struct PolicyPreview<'a> {
    action: &'static str,
    removed_or_added: &'a [String],
    denied: &'a [String],
    changes: &'a [InspectedSkill],
    /// The LPM.dev packages, by name and version, whose reviewed skills
    /// applying fetches before deciding what links from them.
    fetches: &'a [(String, String)],
}

fn print_policy_preview(json_output: bool, preview: &PolicyPreview<'_>) {
    let PolicyPreview {
        action,
        removed_or_added,
        denied,
        changes,
        fetches,
    } = *preview;
    if json_output {
        let mut report = serde_json::json!({
            "success": true,
            "dry_run": true,
            "action": action,
            "skills": changes.iter().map(skill_json).collect::<Vec<_>>(),
        });
        if !fetches.is_empty() {
            report["fetches"] = fetches
                .iter()
                .map(|(package, version)| serde_json::json!({ "package": package, "version": version }))
                .collect();
        }
        if action == "link" {
            report["added"] = serde_json::json!(removed_or_added);
        } else {
            report["removed"] = serde_json::json!(removed_or_added);
            report["denied"] = serde_json::json!(denied);
        }
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
        return;
    }
    for entry in removed_or_added {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  {} {}",
            if action == "link" { "allow" } else { "remove" },
            entry
        ));
    }
    for entry in denied {
        install_ui::detail_line(crate::install_ui::terminal_line!("  deny {}", entry));
    }
    for (package, version) in fetches {
        install_ui::detail_line(crate::install_ui::terminal_line!(
            "  fetch the reviewed skills of {}@{} from LPM.dev, then link what the policy allows from them",
            package,
            version
        ));
    }
    for skill in changes {
        let Some(change) = skill.change else {
            continue;
        };
        let grant = skill
            .details
            .as_ref()
            .map(|details| permission_summary(details.permission, &details.allowed_tools))
            .unwrap_or_default();
        let warned = skill
            .details
            .as_ref()
            .and_then(review_warning_note)
            .map(|note| format!("; {note}"))
            .unwrap_or_default();
        let detail = skill.detail.as_deref().unwrap_or_default();
        let line = match change {
            PlannedChange::Link | PlannedChange::Update => format!(
                "  {} {} from {}@{}{grant}{warned}",
                change.as_str(),
                skill.skill,
                skill.package,
                skill.version
            ),
            PlannedChange::Unlink => format!(
                "  unlink {} from {}@{}",
                skill.skill, skill.package, skill.version
            ),
            PlannedChange::Keep => format!(
                "  hold {} from {}@{}, keeping the version linked now: {detail}{grant}",
                skill.skill, skill.package, skill.version
            ),
            PlannedChange::Hold => format!(
                "  hold {} from {}@{}: {detail}{grant}",
                skill.skill, skill.package, skill.version
            ),
        };
        install_ui::detail_line(crate::install_ui::terminal_line!("{}", line));
    }
}

fn print_mutation_result(
    scope: &Scope,
    json_output: bool,
    changed: &[String],
    denied: &[String],
    report: &ReconcileReport,
    settings: Settings,
) {
    if json_output {
        let mut envelope = serde_json::json!({
            "success": true,
            "policy_changes": changed,
            "denied": denied,
            "dependency_skills": crate::dependency_skills::report_json(report),
        });
        if !report.warnings.is_empty() {
            envelope["warnings"] = serde_json::json!(report.warnings);
        }
        println!("{}", serde_json::to_string_pretty(&envelope).unwrap());
        return;
    }
    crate::dependency_skills::print_report(report);
    if !settings.other_packages {
        install_ui::warn(
            "npm and other package skills are turned off for you, so their entries link nothing until you turn them on with `lpm config npm-skills --set true`",
        );
    } else if report.is_quiet() {
        install_ui::done(if scope.is_global() {
            "Dependency skill links already match the global skills policy"
        } else {
            "Dependency skill links already match the project's policy"
        });
    }
}

/// The confirmation `lpm skills link` asks when `grants` of the skills it
/// would link pre-approve commands for agents.
fn grants_prompt(grants: usize) -> String {
    format!(
        "Allow these skills for agents? {grants} {} commands for agents.",
        plural(grants, "skill pre-approves", "skills pre-approve")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dependency_skills::{HoldReason, Naming};

    #[test]
    fn the_link_prompt_counts_the_skills_that_pre_approve_commands_in_agreement() {
        assert_eq!(
            grants_prompt(1),
            "Allow these skills for agents? 1 skill pre-approves commands for agents."
        );
        assert_eq!(
            grants_prompt(2),
            "Allow these skills for agents? 2 skills pre-approve commands for agents."
        );
    }

    fn skill(name: &str, direct: bool, status: SkillStatus) -> InspectedSkill {
        InspectedSkill {
            skill: name.into(),
            package: format!("{name}-package"),
            version: "1.0.0".into(),
            status,
            change: None,
            detail: None,
            blocker: None,
            details: Some(SkillDetails {
                description: String::new(),
                hidden: false,
                allowed_tools: Vec::new(),
                permission: SkillPermission::None,
                warnings: 0,
                review_warning: None,
                suggested: format!("#{name}-package"),
                requires: Naming::None,
            }),
            links: Vec::new(),
            direct,
            undecided: false,
            open_denials: 0,
            naming: Naming::None,
            instances: Vec::new(),
        }
    }

    fn granting(
        name: &str,
        status: SkillStatus,
        requires: Naming,
        naming: Naming,
    ) -> InspectedSkill {
        let mut skill = skill(name, true, status);
        let details = skill.details.as_mut().unwrap();
        details.permission = SkillPermission::Broad;
        details.allowed_tools = vec!["Bash(git:*)".into()];
        details.requires = requires;
        skill.naming = naming;
        skill.change = Some(PlannedChange::Link);
        skill
    }

    fn inspection(skills: Vec<InspectedSkill>) -> Inspection {
        Inspection {
            allow: Vec::new(),
            deny: Vec::new(),
            targets: Vec::new(),
            problems: Vec::new(),
            unlisted: Vec::new(),
            automatic_unlisted: std::collections::BTreeSet::new(),
            other_packages: true,
            lpm_dev_packages: true,
            skills,
        }
    }

    #[test]
    fn only_grants_the_edit_introduces_and_its_naming_allows_are_counted() {
        let waiting_unnamed = || {
            let mut skill = granting(
                "deploy",
                SkillStatus::Held(HoldReason::NeedsData),
                Naming::Skill,
                Naming::None,
            );
            skill.undecided = true;
            skill
        };
        let before = inspection(vec![waiting_unnamed()]);

        assert_eq!(
            new_grants(
                &inspection(vec![granting(
                    "deploy",
                    SkillStatus::NotAllowed,
                    Naming::Skill,
                    Naming::None,
                )]),
                &inspection(vec![waiting_unnamed()]),
            ),
            0,
            "an entry that can't name the skill never grants what it needs named"
        );
        assert_eq!(
            new_grants(
                &before,
                &inspection(vec![granting(
                    "deploy",
                    SkillStatus::Allowed,
                    Naming::Skill,
                    Naming::Skill
                )])
            ),
            1
        );

        let older = granting(
            "tool",
            SkillStatus::Allowed,
            Naming::Package,
            Naming::Package,
        );
        let mut newer = older.clone();
        newer.version = "2.0.0".into();
        newer.details.as_mut().unwrap().allowed_tools =
            vec!["Bash(git:*)".into(), "Bash(rm:*)".into()];
        assert_eq!(
            new_grants(
                &inspection(vec![older.clone()]),
                &inspection(vec![older.clone()])
            ),
            0
        );
        assert_eq!(
            new_grants(&inspection(vec![older]), &inspection(vec![newer])),
            1,
            "a release that pre-approves more is a new grant"
        );
    }

    #[test]
    fn a_policy_that_links_another_version_or_holds_for_another_reason_counts_as_a_change() {
        let newer = skill("tool", true, SkillStatus::Allowed);
        let mut older = newer.clone();
        older.version = "0.9.0".into();
        let mut open = newer.clone();
        open.undecided = true;
        assert_ne!(
            linked_after(&inspection(vec![newer.clone()])),
            linked_after(&inspection(vec![open]))
        );
        let conflicted = skill("tool", true, SkillStatus::Held(HoldReason::NameConflict));
        let waiting = skill("tool", true, SkillStatus::Held(HoldReason::NeedsData));

        assert_ne!(
            linked_after(&inspection(vec![newer.clone()])),
            linked_after(&inspection(vec![older]))
        );
        assert_ne!(
            linked_after(&inspection(vec![conflicted])),
            linked_after(&inspection(vec![waiting]))
        );
        let mut deniable = newer.clone();
        deniable.open_denials = 1;
        assert_ne!(
            linked_after(&inspection(vec![newer.clone()])),
            linked_after(&inspection(vec![deniable]))
        );
        let mut older_instance_denied = newer.clone();
        older_instance_denied.instances = vec![
            InstanceRuling {
                version: "0.9.0".into(),
                ruling: "denied",
                open_denials: 0,
                may_link: false,
            },
            InstanceRuling {
                version: "1.0.0".into(),
                ruling: "allowed",
                open_denials: 0,
                may_link: true,
            },
        ];
        assert_ne!(
            linked_after(&inspection(vec![newer.clone()])),
            linked_after(&inspection(vec![older_instance_denied]))
        );
        assert_eq!(
            linked_after(&inspection(vec![newer.clone()])),
            linked_after(&inspection(vec![newer]))
        );
    }

    #[test]
    fn another_installed_version_counts_while_the_preferred_one_waits_for_naming() {
        let instances = |older: &'static str| {
            vec![
                InstanceRuling {
                    version: "1.0.0".into(),
                    ruling: older,
                    open_denials: 0,
                    may_link: older == "allowed",
                },
                InstanceRuling {
                    version: "2.0.0".into(),
                    ruling: "allowed",
                    open_denials: 0,
                    may_link: false,
                },
            ]
        };
        let mut waiting = skill("tool", true, SkillStatus::Held(HoldReason::NeedsSkillName));
        waiting.version = "2.0.0".into();
        waiting.instances = instances("allowed");
        let mut older_denied = waiting.clone();
        older_denied.instances = instances("denied");

        assert_ne!(
            linked_after(&inspection(vec![waiting])),
            linked_after(&inspection(vec![older_denied]))
        );
    }

    #[test]
    fn the_picker_offers_only_unallowed_linkable_skills_of_direct_dependencies() {
        let mut blocked = skill("blocked", true, SkillStatus::NotAllowed);
        blocked.blocker = Some(HoldReason::Hooks);
        let skills = vec![
            skill("direct", true, SkillStatus::NotAllowed),
            skill("transitive", false, SkillStatus::NotAllowed),
            skill("linked", true, SkillStatus::Linked),
            skill("denied", true, SkillStatus::Denied),
            blocked,
        ];

        let offered: Vec<&str> = pickable(&skills)
            .into_iter()
            .map(|skill| skill.skill.as_str())
            .collect();

        assert_eq!(offered, ["direct"]);
    }

    #[test]
    fn a_pick_allows_only_that_skill_of_its_package() {
        assert_eq!(
            skill_selector("agent-browser", "agent-browser"),
            "#agent-browser:skill(agent-browser)"
        );
        assert_eq!(
            skill_selector("@scope/tool", "deploy"),
            "#@scope/tool:skill(deploy)"
        );
    }
}
