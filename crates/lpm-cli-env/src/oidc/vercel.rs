//! Vercel CI access policies. A Vercel build token carries no branch,
//! workflow or event, so a policy names one deployment environment of one
//! project instead, by the team and project IDs a rename doesn't change.

use lpm_cli_infra::vercel::{ApiCredential, ApiError, BranchMatcher, TeamSelector};
use lpm_common::LpmError;

/// What allowing preview builds lets in. Matches the registry's wording.
pub(super) const PREVIEW_BUILDS_WARNING: &str = "Every push to any branch builds a preview, as does vercel deploy run by any member of the team. So does a pull request from a fork, after a team member approves it, or without approval if the project's Git Fork Protection is off. Each of those builds gets this access.";

/// The Vercel flags of `lpm env oidc allow`, as given.
#[derive(Default)]
pub(super) struct Flags<'a> {
    pub(super) team: Option<&'a str>,
    pub(super) team_id: Option<&'a str>,
    pub(super) project: Option<&'a str>,
    pub(super) project_id: Option<&'a str>,
    pub(super) environment: Option<&'a str>,
    pub(super) allow_preview: bool,
}

impl Flags<'_> {
    /// The Vercel-only flags given, for a policy of another provider to
    /// refuse. `--project-id` is GitLab's too, so it isn't one.
    pub(super) fn vercel_only(&self) -> Vec<&'static str> {
        [
            (self.team.is_some(), "--team"),
            (self.team_id.is_some(), "--team-id"),
            (self.project.is_some(), "--project"),
            (self.environment.is_some(), "--vercel-env"),
            (self.allow_preview, "--allow-preview"),
        ]
        .into_iter()
        .filter_map(|(given, flag)| given.then_some(flag))
        .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Selector<'a> {
    Id(&'a str),
    Name(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnvironmentSelector<'a> {
    Production,
    Preview,
    Custom(Selector<'a>),
}

/// A Vercel policy's flags, checked before anything is sent anywhere.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Request<'a> {
    team: Selector<'a>,
    project: Selector<'a>,
    environment: EnvironmentSelector<'a>,
}

const TEAM_ID_PREFIX: &str = "team_";
const PROJECT_ID_PREFIX: &str = "prj_";
const ENVIRONMENT_ID_PREFIX: &str = "env_";

/// Whether `value` is a Vercel ID with `prefix`, as the registry accepts it.
fn is_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|rest| {
        (1..=64).contains(&rest.len()) && rest.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

/// Whether `value` reads as a Vercel team slug, project name or custom
/// environment name, which is also what this command shows of one. A name
/// of dots alone would move the lookup's URL to another path.
fn is_name(value: &str) -> bool {
    (1..=100).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        && !value.bytes().all(|byte| byte == b'.')
}

fn pick<'a>(
    name: Option<&'a str>,
    id: Option<&'a str>,
    flag: &str,
    prefix: &str,
    what: &str,
    where_to_find: &str,
) -> Result<Selector<'a>, LpmError> {
    match (name, id) {
        (Some(_), Some(_)) => Err(LpmError::Env(format!(
            "pass --{flag}=<name> or --{flag}-id=<{prefix}…>, not both"
        ))),
        (None, None) => Err(LpmError::Env(format!(
            "missing --{flag}=<name> or --{flag}-id=<{prefix}…>; Vercel policies name the {what}. {where_to_find}"
        ))),
        (None, Some(id)) if is_id(id, prefix) => Ok(Selector::Id(id)),
        (None, Some(_)) => Err(LpmError::Env(format!(
            "--{flag}-id must be a Vercel {what} ID: {prefix} followed by letters and digits"
        ))),
        // A team slug can't hold an underscore, so a team ID given as the
        // name is one.
        (Some(name), None) if prefix == TEAM_ID_PREFIX && is_id(name, prefix) => {
            Ok(Selector::Id(name))
        }
        (Some(name), None) if is_name(name) => Ok(Selector::Name(name)),
        (Some(_), None) => Err(LpmError::Env(format!(
            "--{flag} must be the {what}'s name on Vercel: letters, digits, '.', '_' and '-'"
        ))),
    }
}

impl<'a> Request<'a> {
    pub(super) fn from_flags(flags: &Flags<'a>) -> Result<Self, LpmError> {
        let team = pick(
            flags.team,
            flags.team_id,
            "team",
            TEAM_ID_PREFIX,
            "team",
            "`vercel teams ls` lists your teams' slugs.",
        )?;
        let project = pick(
            flags.project,
            flags.project_id,
            "project",
            PROJECT_ID_PREFIX,
            "project",
            "`vercel project ls` lists a team's projects.",
        )?;
        let environment = flags.environment.unwrap_or("production");
        let environment = match environment.to_ascii_lowercase().as_str() {
            "production" => EnvironmentSelector::Production,
            "preview" => EnvironmentSelector::Preview,
            "development" => {
                return Err(LpmError::Env(
                    "Vercel gives development tokens to computers, through `vercel env pull` and \
                     `vercel link`, so LPM refuses them; name production, preview, or a custom \
                     environment with --vercel-env"
                        .into(),
                ));
            }
            _ if environment.starts_with(ENVIRONMENT_ID_PREFIX) => {
                if !is_id(environment, ENVIRONMENT_ID_PREFIX) {
                    return Err(LpmError::Env(
                        "--vercel-env must be production, preview, a custom environment's ID \
                         (env_ followed by letters and digits), or its name"
                            .into(),
                    ));
                }
                EnvironmentSelector::Custom(Selector::Id(environment))
            }
            _ if is_name(environment) => EnvironmentSelector::Custom(Selector::Name(environment)),
            _ => {
                return Err(LpmError::Env(
                    "--vercel-env must be production, preview, a custom environment's ID, or its \
                     name on Vercel: letters, digits, '.', '_' and '-'"
                        .into(),
                ));
            }
        };
        match (environment, flags.allow_preview) {
            (EnvironmentSelector::Preview, false) => {
                return Err(LpmError::Env(format!(
                    "a policy for preview builds needs --allow-preview. {PREVIEW_BUILDS_WARNING} \
                     Give such a policy only envs those builds may read."
                )));
            }
            (EnvironmentSelector::Production | EnvironmentSelector::Custom(_), true) => {
                return Err(LpmError::Env(
                    "--allow-preview applies only to --vercel-env=preview".into(),
                ));
            }
            _ => {}
        }
        Ok(Self {
            team,
            project,
            environment,
        })
    }
}

/// The builds a policy lets in.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Environment {
    Production,
    Preview,
    Custom {
        id: String,
        name: Option<String>,
        branches: Branches,
    },
}

/// Which branches' pushes build in a custom environment, as far as LPM
/// knows.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Branches {
    /// Vercel says it tracks no branch.
    Untracked,
    /// Vercel's rule, in words: "named main", "whose name starts with feature/".
    Tracked(String),
    /// Vercel wasn't asked, or answered with a rule LPM can't read.
    Unknown,
}

/// The longest branch pattern this command shows; a longer one ends in an
/// ellipsis.
const MAX_BRANCH_PATTERN_CHARS: usize = 100;

/// Vercel's `branchMatcher` in words, or `None` for one LPM can't read.
fn branch_rule(kind: &str, pattern: &str) -> Option<String> {
    let pattern = lpm_common::sanitize_server_text(pattern, MAX_BRANCH_PATTERN_CHARS);
    if pattern.is_empty() {
        return None;
    }
    Some(match kind {
        "equals" => format!("named {pattern}"),
        "startsWith" => format!("whose name starts with {pattern}"),
        "endsWith" => format!("whose name ends with {pattern}"),
        _ => return None,
    })
}

impl Environment {
    fn id(&self) -> &str {
        match self {
            Self::Production => "production",
            Self::Preview => "preview",
            Self::Custom { id, .. } => id,
        }
    }

    /// The builds in words: "production builds", "preview builds", or
    /// "builds of the custom environment staging (env_…)", with the branches
    /// that build there when Vercel named them.
    pub(super) fn builds(&self) -> String {
        match self {
            Self::Production => "production builds".into(),
            Self::Preview => "preview builds".into(),
            Self::Custom { id, name, branches } => {
                let environment = labelled(name.as_deref(), id);
                match branches {
                    Branches::Tracked(rule) => format!(
                        "builds of the custom environment {environment}, including every push to a branch {rule}"
                    ),
                    Branches::Untracked | Branches::Unknown => {
                        format!("builds of the custom environment {environment}")
                    }
                }
            }
        }
    }

    /// The Vercel environment whose variables hold this policy's ID.
    fn variables(&self) -> String {
        match self {
            Self::Production => "the Production environment".into(),
            Self::Preview => "the Preview environment".into(),
            Self::Custom {
                name: Some(name), ..
            } => format!("the {name} environment"),
            Self::Custom { id, name: None, .. } => format!("the custom environment {id}"),
        }
    }

    /// What a custom environment's branch rule lets in, unless it tracks
    /// no branch.
    fn branch_warning(&self) -> Option<String> {
        let Self::Custom { id, name, branches } = self else {
            return None;
        };
        let environment = labelled(name.as_deref(), id);
        match branches {
            Branches::Untracked => None,
            Branches::Tracked(rule) => Some(format!(
                "Every push to a branch {rule} builds in the custom environment {environment}, and each of those builds gets this access."
            )),
            Branches::Unknown => Some(format!(
                "If the custom environment {environment} tracks branches, every push to a branch that matches its rule builds there, and each of those builds gets this access."
            )),
        }
    }
}

/// The Vercel project and deployment environment a policy names, by ID,
/// the names Vercel gave for them when it was asked, and what the user
/// should know about how they were found.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Target {
    team_id: String,
    team_slug: Option<String>,
    project_id: String,
    project_name: Option<String>,
    pub(super) environment: Environment,
    pub(super) warnings: Vec<String>,
}

impl Target {
    pub(super) fn subject(&self) -> String {
        format!(
            "team:{}:project:{}:environment:{}",
            self.team_id,
            self.project_id,
            self.environment.id()
        )
    }

    pub(super) fn allows_preview(&self) -> bool {
        self.environment == Environment::Preview
    }

    pub(super) fn team_id(&self) -> &str {
        &self.team_id
    }

    pub(super) fn project_id(&self) -> &str {
        &self.project_id
    }

    pub(super) fn team(&self) -> String {
        labelled(self.team_slug.as_deref(), &self.team_id)
    }

    pub(super) fn project(&self) -> String {
        labelled(self.project_name.as_deref(), &self.project_id)
    }

    /// The project as one line: "web (prj_…) of team acme (team_…)".
    pub(super) fn describe(&self) -> String {
        format!("{} of team {}", self.project(), self.team())
    }

    /// Where CI finds this policy's ID.
    pub(super) fn policy_id_instruction(&self, variable: &str, policy_id: &str) -> String {
        format!(
            "Set {variable}={policy_id} as an environment variable of the Vercel project for {} only, then run `lpm env pull --oidc` in its build command. `lpm setup ci vercel` prints a vercel.json that does.",
            self.environment.variables()
        )
    }

    fn with_branch_warning(mut self) -> Self {
        if let Some(warning) = self.environment.branch_warning() {
            self.warnings.push(warning);
        }
        self
    }
}

fn labelled(name: Option<&str>, id: &str) -> String {
    match name {
        Some(name) => format!("{name} ({id})"),
        None => id.to_owned(),
    }
}

/// The warning for IDs nobody checked with Vercel, and why.
fn unchecked(why: &str) -> String {
    format!(
        "LPM didn't check these IDs with Vercel ({why}). The policy lets in builds of whichever project they name."
    )
}

/// The warning for a custom environment ID nobody checked with Vercel,
/// once its project was.
fn unchecked_environment(why: &str) -> String {
    format!(
        "LPM didn't check the custom environment ID with Vercel ({why}). The policy lets in builds of whichever custom environment of this project it names."
    )
}

/// Turns `request` into IDs. Names are looked up with Vercel's API, through
/// `VERCEL_TOKEN` or the `lpm login --vercel` login; IDs are checked there
/// when either is at hand, and taken as given otherwise, with a warning.
pub(super) async fn resolve(request: Request<'_>) -> Result<Target, LpmError> {
    let base = lpm_cli_infra::vercel::api_base().map_err(LpmError::Env)?;
    let credential = match lpm_cli_infra::vercel::api_credential(&base) {
        Ok(credential) => credential,
        Err(lpm_cli_infra::vercel::CredentialError::UnreadableLogin(reason)) => {
            return match by_ids(&request) {
                Some(mut target) => {
                    target.warnings.push(unchecked(&reason));
                    Ok(target.with_branch_warning())
                }
                None => Err(LpmError::Env(reason)),
            };
        }
        Err(lpm_cli_infra::vercel::CredentialError::Invalid(reason)) => {
            return Err(LpmError::Env(reason));
        }
    };
    let overridden = base != lpm_cli_infra::vercel::API;
    let Some(credential) = credential else {
        let why = if overridden {
            format!(
                "{} points away from Vercel's API, and LPM sends the login it stores only to Vercel; set {} for that endpoint",
                lpm_cli_infra::vercel::API_OVERRIDE,
                lpm_cli_infra::vercel::TOKEN_ENV
            )
        } else {
            format!(
                "there is no {} and no `lpm login --vercel` login",
                lpm_cli_infra::vercel::TOKEN_ENV
            )
        };
        return match by_ids(&request) {
            Some(mut target) => {
                target.warnings.push(unchecked(&why));
                Ok(target.with_branch_warning())
            }
            None => Err(LpmError::Env(format!(
                "LPM looks up Vercel names with Vercel's API, and {why}. Run `lpm login --vercel` or set {}, or pass the IDs: --team-id=team_…, --project-id=prj_… and, for a custom environment, --vercel-env=env_…",
                lpm_cli_infra::vercel::TOKEN_ENV
            ))),
        };
    };
    let mut target = resolve_with(&base, &credential, request).await?;
    if overridden {
        target.warnings.push(format!(
            "LPM looked these up at {} ({}), not at Vercel's API.",
            lpm_common::safe_url_origin(&base),
            lpm_cli_infra::vercel::API_OVERRIDE
        ));
    }
    Ok(target)
}

/// The target `request` names when it names everything by ID, unchecked.
fn by_ids(request: &Request<'_>) -> Option<Target> {
    let id = |selector: Selector<'_>| match selector {
        Selector::Id(id) => Some(id.to_owned()),
        Selector::Name(_) => None,
    };
    Some(Target {
        team_id: id(request.team)?,
        team_slug: None,
        project_id: id(request.project)?,
        project_name: None,
        environment: match request.environment {
            EnvironmentSelector::Production => Environment::Production,
            EnvironmentSelector::Preview => Environment::Preview,
            EnvironmentSelector::Custom(selector) => Environment::Custom {
                id: id(selector)?,
                name: None,
                branches: Branches::Unknown,
            },
        },
        warnings: Vec::new(),
    })
}

async fn resolve_with(
    base: &str,
    credential: &ApiCredential,
    request: Request<'_>,
) -> Result<Target, LpmError> {
    let source = credential.source();
    let mut warnings = Vec::new();
    let team = match request.team {
        Selector::Id(id) => TeamSelector::Id(id),
        Selector::Name(slug) => TeamSelector::Slug(slug),
    };
    let project_selector = match request.project {
        Selector::Id(id) | Selector::Name(id) => id,
    };
    let looked_up = lpm_cli_infra::vercel::project(base, credential, project_selector, team).await;
    let by_id =
        matches!(request.team, Selector::Id(_)) && matches!(request.project, Selector::Id(_));
    let what = format!("project {project_selector} of team {}", team_display(team));
    let missing = format!(
        "Check the names or IDs; if they're right and {source} can't see the project, set {} to a token that can",
        lpm_cli_infra::vercel::TOKEN_ENV
    );
    let project = match found(looked_up, by_id, &what, source, &missing)? {
        Lookup::Found(project) => project,
        Lookup::Unanswered(why) => {
            let Some(mut target) = by_ids(&request) else {
                return Err(LpmError::Env(format!(
                    "LPM can't look up a custom environment's name without Vercel ({why}); pass its ID with --vercel-env=env_…"
                )));
            };
            target.warnings.push(unchecked(&why));
            return Ok(target.with_branch_warning());
        }
    };
    if !is_id(&project.id, PROJECT_ID_PREFIX) {
        return Err(LpmError::Env(format!(
            "Vercel answered the lookup of the {what} with a project ID LPM doesn't recognize"
        )));
    }
    if !is_id(&project.account_id, TEAM_ID_PREFIX) {
        return Err(LpmError::Env(format!(
            "Vercel says project {} isn't owned by a team. A Vercel policy names a team's project, as Vercel's build tokens do",
            project.id
        )));
    }
    let answered_for = match request.project {
        Selector::Id(id) => project.id == id,
        Selector::Name(name) => project.name.eq_ignore_ascii_case(name) || project.id == name,
    };
    if !answered_for {
        return Err(LpmError::Env(format!(
            "Vercel answered the lookup of the {what} with another project, {}",
            project.id
        )));
    }
    if let Selector::Id(id) = request.team
        && project.account_id != id
    {
        return Err(LpmError::Env(format!(
            "Vercel says project {} belongs to team {}, not {id}",
            project.id, project.account_id
        )));
    }
    let typed_slug = match request.team {
        Selector::Name(slug) => Some(slug),
        Selector::Id(_) => None,
    };
    let team_slug = match lpm_cli_infra::vercel::team(base, credential, &project.account_id).await {
        Ok(found) if found.id != project.account_id => {
            return Err(LpmError::Env(format!(
                "Vercel's answers disagree about which team owns project {}",
                project.id
            )));
        }
        Ok(found) => {
            if let Some(slug) = typed_slug
                && is_name(&found.slug)
                && !found.slug.eq_ignore_ascii_case(slug)
            {
                let owner = labelled(is_name(&found.slug).then_some(&found.slug), &found.id);
                return Err(LpmError::Env(format!(
                    "Vercel says project {} belongs to team {owner}, not {slug}",
                    project.id
                )));
            }
            is_name(&found.slug)
                .then_some(found.slug)
                .or_else(|| typed_slug.map(ToOwned::to_owned))
        }
        // A credential that may read the project but not its team: the
        // project lookup named the team by this slug, and Vercel answered
        // for that team.
        Err(_) => typed_slug.map(ToOwned::to_owned),
    };
    let environment = match request.environment {
        EnvironmentSelector::Production => Environment::Production,
        EnvironmentSelector::Preview => Environment::Preview,
        EnvironmentSelector::Custom(selector) => {
            custom_environment(base, credential, &project, selector, &mut warnings).await?
        }
    };
    Ok(Target {
        team_id: project.account_id,
        team_slug,
        project_name: is_name(&project.name).then_some(project.name),
        project_id: project.id,
        environment,
        warnings,
    }
    .with_branch_warning())
}

async fn custom_environment(
    base: &str,
    credential: &ApiCredential,
    project: &lpm_cli_infra::vercel::Project,
    selector: Selector<'_>,
    warnings: &mut Vec<String>,
) -> Result<Environment, LpmError> {
    let (given, by_id) = match selector {
        Selector::Id(id) => (id, true),
        Selector::Name(name) => (name, false),
    };
    let what = format!("custom environment {given} of project {}", project.id);
    let looked_up = lpm_cli_infra::vercel::custom_environment(
        base,
        credential,
        &project.id,
        given,
        &project.account_id,
    )
    .await;
    let missing = "Check the custom environment's name or ID in the project's settings on Vercel";
    let environment = match found(looked_up, by_id, &what, credential.source(), missing)? {
        Lookup::Found(environment) => environment,
        Lookup::Unanswered(why) => {
            warnings.push(unchecked_environment(&why));
            return Ok(Environment::Custom {
                id: given.to_owned(),
                name: None,
                branches: Branches::Unknown,
            });
        }
    };
    if !is_id(&environment.id, ENVIRONMENT_ID_PREFIX) {
        return Err(LpmError::Env(format!(
            "Vercel answered the lookup of the {what} with an environment ID LPM doesn't recognize"
        )));
    }
    let answered_for = if by_id {
        environment.id == given
    } else {
        environment.slug.eq_ignore_ascii_case(given)
    };
    if !answered_for {
        return Err(LpmError::Env(format!(
            "Vercel answered the lookup of the {what} with another environment, {}",
            environment.id
        )));
    }
    let branches = match &environment.branch_matcher {
        BranchMatcher::None => Branches::Untracked,
        BranchMatcher::Rule { kind, pattern } => {
            branch_rule(kind, pattern).map_or(Branches::Unknown, Branches::Tracked)
        }
        BranchMatcher::Unreadable => Branches::Unknown,
    };
    Ok(Environment::Custom {
        name: is_name(&environment.slug).then_some(environment.slug),
        id: environment.id,
        branches,
    })
}

fn team_display(team: TeamSelector<'_>) -> &str {
    match team {
        TeamSelector::Id(id) | TeamSelector::Slug(id) => id,
    }
}

/// What a lookup came to.
enum Lookup<T> {
    Found(T),
    /// Something named by ID that Vercel couldn't be asked about, or turned
    /// the credential down for, and why; it's taken as given.
    Unanswered(String),
}

/// What a lookup found. A name has to be found, and so does an ID Vercel
/// says it doesn't have (`missing` says what to check), or answers for
/// unusably.
fn found<T>(
    looked_up: Result<T, ApiError>,
    by_id: bool,
    what: &str,
    source: &str,
    missing: &str,
) -> Result<Lookup<T>, LpmError> {
    match looked_up {
        Ok(found) => Ok(Lookup::Found(found)),
        Err(ApiError::NotFound(_)) => Err(LpmError::Env(format!(
            "Vercel has no {what} that {source} can see. {missing}"
        ))),
        Err(ApiError::Failed(reason)) => Err(LpmError::Env(format!(
            "LPM couldn't use Vercel's answer for the {what}: {reason}"
        ))),
        Err(error @ (ApiError::Refused(_) | ApiError::Unreachable(_))) if by_id => Ok(
            Lookup::Unanswered(format!("Vercel didn't answer for the {what}: {error}")),
        ),
        Err(ApiError::Unreachable(message)) => Err(LpmError::Network(format!(
            "couldn't look up the {what}: {message}"
        ))),
        Err(ApiError::Refused(reason)) => Err(LpmError::Env(format!(
            "Vercel didn't let {source} look up the {what}: {reason}"
        ))),
    }
}

/// A listed Vercel policy's project and builds, from its subject, and the
/// `<team slug>/<project name>` label the last build token carried.
pub(super) fn listed(subject: &str, label: Option<&str>) -> Option<(String, String)> {
    let rest = subject.strip_prefix("team:")?;
    let (team_id, rest) = rest.split_once(":project:")?;
    let (project_id, environment) = rest.split_once(":environment:")?;
    if !is_id(team_id, TEAM_ID_PREFIX) || !is_id(project_id, PROJECT_ID_PREFIX) {
        return None;
    }
    let builds = match environment {
        "production" => "production".to_owned(),
        "preview" => {
            "preview (every push to any branch, `vercel deploy` by team members, and pull requests from forks)"
                .to_owned()
        }
        id if is_id(id, ENVIRONMENT_ID_PREFIX) => format!("custom environment {id}"),
        _ => return None,
    };
    let ids = format!("team {team_id}, project {project_id}");
    let label = label.filter(|label| {
        label
            .split_once('/')
            .is_some_and(|(team, project)| is_name(team) && is_name(project))
    });
    let identity = match label {
        Some(label) => format!("{label} ({ids})"),
        None => ids,
    };
    Some((identity, builds))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags<'a>() -> Flags<'a> {
        Flags {
            team: Some("acme"),
            project: Some("web"),
            ..Flags::default()
        }
    }

    #[test]
    fn production_is_the_default_deployment_environment() {
        let request = Request::from_flags(&flags()).unwrap();
        assert_eq!(request.environment, EnvironmentSelector::Production);
        assert_eq!(request.team, Selector::Name("acme"));
        assert_eq!(request.project, Selector::Name("web"));
    }

    #[test]
    fn built_in_environments_are_recognized_in_any_case() {
        for (given, expected) in [
            ("Production", EnvironmentSelector::Production),
            ("PRODUCTION", EnvironmentSelector::Production),
        ] {
            let request = Request::from_flags(&Flags {
                environment: Some(given),
                ..flags()
            })
            .unwrap();
            assert_eq!(request.environment, expected, "{given}");
        }
        let preview = Request::from_flags(&Flags {
            environment: Some("Preview"),
            allow_preview: true,
            ..flags()
        })
        .unwrap();
        assert_eq!(preview.environment, EnvironmentSelector::Preview);
        let error = Request::from_flags(&Flags {
            environment: Some("Development"),
            ..flags()
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("development tokens"), "{error}");
    }

    #[test]
    fn a_preview_policy_needs_the_explicit_opt_in_and_names_the_risk() {
        let preview = Flags {
            environment: Some("preview"),
            ..flags()
        };
        let error = Request::from_flags(&preview).unwrap_err().to_string();
        assert!(error.contains("--allow-preview"), "{error}");
        assert!(error.contains("pull request from a fork"), "{error}");

        let allowed = Flags {
            allow_preview: true,
            ..preview
        };
        assert_eq!(
            Request::from_flags(&allowed).unwrap().environment,
            EnvironmentSelector::Preview
        );
    }

    #[test]
    fn the_preview_opt_in_is_refused_for_any_other_environment() {
        for environment in [None, Some("production"), Some("env_abc"), Some("staging")] {
            let error = Request::from_flags(&Flags {
                environment,
                allow_preview: true,
                ..flags()
            })
            .unwrap_err()
            .to_string();
            assert!(error.contains("only to --vercel-env=preview"), "{error}");
        }
    }

    #[test]
    fn development_builds_are_refused_because_laptops_get_those_tokens() {
        let error = Request::from_flags(&Flags {
            environment: Some("development"),
            ..flags()
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("vercel env pull"), "{error}");
    }

    #[test]
    fn a_name_and_an_id_for_the_same_thing_are_refused() {
        let error = Request::from_flags(&Flags {
            team_id: Some("team_abc"),
            ..flags()
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("not both"), "{error}");
    }

    #[test]
    fn ids_must_have_their_prefix_and_only_letters_and_digits() {
        for (team_id, project_id, environment) in [
            ("acme", "prj_abc", None),
            ("team_", "prj_abc", None),
            ("team_abc", "prj_a-b", None),
            ("team_abc", "prj_abc", Some("env_a/b")),
            ("team_abc", "prj_abc", Some("env_")),
        ] {
            let result = Request::from_flags(&Flags {
                team_id: Some(team_id),
                project_id: Some(project_id),
                environment,
                ..Flags::default()
            });
            assert!(result.is_err(), "{team_id} {project_id} {environment:?}");
        }
        let request = Request::from_flags(&Flags {
            team_id: Some("team_abc"),
            project_id: Some("prj_def"),
            environment: Some("env_ghi"),
            ..Flags::default()
        })
        .unwrap();
        assert!(by_ids(&request).is_some());
        assert!(by_ids(&Request::from_flags(&flags()).unwrap()).is_none());
    }

    #[test]
    fn names_that_could_move_a_terminal_or_a_url_are_refused() {
        for name in [
            "",
            ".",
            "..",
            "...",
            "a b",
            "a/b",
            "a\u{1b}[2J",
            "a?b",
            "a%2fb",
            &"x".repeat(101),
        ] {
            for which in ["team", "project", "environment"] {
                let flags = match which {
                    "team" => Flags {
                        team: Some(name),
                        ..flags()
                    },
                    "project" => Flags {
                        project: Some(name),
                        ..flags()
                    },
                    _ => Flags {
                        environment: Some(name),
                        ..flags()
                    },
                };
                assert!(Request::from_flags(&flags).is_err(), "{which} {name:?}");
            }
        }
    }

    #[test]
    fn missing_team_or_project_says_where_to_find_it() {
        let error = Request::from_flags(&Flags {
            team: None,
            ..flags()
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("--team=<name> or --team-id=<team_…>"),
            "{error}"
        );
        assert!(error.contains("vercel teams ls"), "{error}");
    }

    #[test]
    fn the_subject_is_built_from_ids_alone() {
        let target = Target {
            team_id: "team_abc".into(),
            team_slug: Some("acme".into()),
            project_id: "prj_def".into(),
            project_name: Some("web".into()),
            environment: Environment::Custom {
                id: "env_ghi".into(),
                name: Some("staging".into()),
                branches: Branches::Untracked,
            },
            warnings: Vec::new(),
        };
        assert_eq!(
            target.subject(),
            "team:team_abc:project:prj_def:environment:env_ghi"
        );
        assert_eq!(target.describe(), "web (prj_def) of team acme (team_abc)");
        assert_eq!(
            target.environment.builds(),
            "builds of the custom environment staging (env_ghi)"
        );
        assert!(
            target
                .policy_id_instruction("LPM_OIDC_POLICY_ID", "p")
                .contains("for the staging environment only")
        );
        assert!(!target.allows_preview());
    }

    #[test]
    fn a_branch_rule_is_described_without_controls_and_unknown_types_are_not_guessed() {
        assert_eq!(
            branch_rule("startsWith", "feature/"),
            Some("whose name starts with feature/".into())
        );
        assert_eq!(
            branch_rule("equals", "ma\u{1b}[2Jin"),
            Some("named main".into())
        );
        let long = branch_rule("endsWith", &"x".repeat(150)).unwrap();
        assert!(long.ends_with('…'), "{long}");
        assert_eq!(branch_rule("regex", ".*"), None);
        assert_eq!(branch_rule("equals", ""), None);
    }

    fn token() -> ApiCredential {
        ApiCredential::Variable("vcp_token".into())
    }

    async fn answer(
        server: &wiremock::MockServer,
        route: &str,
        status: u16,
        body: serde_json::Value,
    ) {
        wiremock::Mock::given(wiremock::matchers::path_regex(route))
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_json(body))
            .mount(server)
            .await;
    }

    async fn project_answer(server: &wiremock::MockServer, status: u16, body: serde_json::Value) {
        answer(server, "^/v9/projects/[^/]+$", status, body).await;
    }

    async fn team_answer(server: &wiremock::MockServer, slug: &str) {
        answer(
            server,
            "^/v2/teams/team_1$",
            200,
            serde_json::json!({ "id": "team_1", "slug": slug }),
        )
        .await;
    }

    fn web_of_acme() -> serde_json::Value {
        serde_json::json!({ "id": "prj_1", "name": "web", "accountId": "team_1" })
    }

    fn refused() -> serde_json::Value {
        serde_json::json!({ "error": { "message": "Not authorized" } })
    }

    fn by_ids_flags<'a>(environment: Option<&'a str>) -> Flags<'a> {
        Flags {
            team_id: Some("team_1"),
            project_id: Some("prj_1"),
            environment,
            ..Flags::default()
        }
    }

    async fn resolved(server: &wiremock::MockServer, flags: Flags<'_>) -> Result<Target, LpmError> {
        lpm_cli_infra::vercel::disable_client_pooling_for_tests();
        resolve_with(
            &server.uri(),
            &token(),
            Request::from_flags(&flags).unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn names_become_the_ids_vercel_answers_with_and_a_branch_rule_is_warned_about() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/v9/projects/web"))
            .and(wiremock::matchers::query_param("slug", "acme"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(web_of_acme()))
            .expect(1)
            .mount(&server)
            .await;
        team_answer(&server, "acme").await;
        wiremock::Mock::given(wiremock::matchers::path(
            "/v9/projects/prj_1/custom-environments/staging",
        ))
        .and(wiremock::matchers::query_param("teamId", "team_1"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "env_9",
                "slug": "Staging",
                "branchMatcher": { "type": "startsWith", "pattern": "release/" },
            })),
        )
        .expect(1)
        .mount(&server)
        .await;

        let target = resolved(
            &server,
            Flags {
                environment: Some("staging"),
                ..flags()
            },
        )
        .await
        .unwrap();

        assert_eq!(
            target.subject(),
            "team:team_1:project:prj_1:environment:env_9"
        );
        assert_eq!(target.describe(), "web (prj_1) of team acme (team_1)");
        assert_eq!(
            target.warnings,
            [
                "Every push to a branch whose name starts with release/ builds in the custom environment Staging (env_9), and each of those builds gets this access."
            ]
        );
        assert_eq!(
            target.environment.builds(),
            "builds of the custom environment Staging (env_9), including every push to a branch whose name starts with release/"
        );
    }

    #[tokio::test]
    async fn ids_vercel_confirms_get_its_names_and_no_warning() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 200, web_of_acme()).await;
        team_answer(&server, "acme").await;

        let target = resolved(&server, by_ids_flags(None)).await.unwrap();

        assert_eq!(target.describe(), "web (prj_1) of team acme (team_1)");
        assert!(target.warnings.is_empty(), "{:?}", target.warnings);
    }

    #[tokio::test]
    async fn an_answer_for_another_name_is_refused() {
        for (asked, project, environment) in [
            (
                flags(),
                serde_json::json!({ "id": "prj_1", "name": "other", "accountId": "team_1" }),
                None,
            ),
            (
                Flags {
                    environment: Some("staging"),
                    ..flags()
                },
                web_of_acme(),
                Some(serde_json::json!({ "id": "env_9", "slug": "qa" })),
            ),
        ] {
            let server = wiremock::MockServer::start().await;
            project_answer(&server, 200, project).await;
            team_answer(&server, "acme").await;
            if let Some(environment) = environment {
                answer(&server, "/custom-environments/", 200, environment).await;
            }

            let error = resolved(&server, asked).await.unwrap_err().to_string();

            assert!(error.contains("with another"), "{error}");
        }
    }

    #[tokio::test]
    async fn a_team_slug_vercel_says_belongs_to_another_team_is_refused() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 200, web_of_acme()).await;
        team_answer(&server, "other").await;

        let error = resolved(&server, flags()).await.unwrap_err().to_string();

        assert!(
            error.contains("belongs to team other (team_1), not acme"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_project_of_another_team_is_refused() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            200,
            serde_json::json!({ "id": "prj_1", "name": "web", "accountId": "team_2" }),
        )
        .await;

        let error = resolved(&server, by_ids_flags(None))
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("belongs to team team_2, not team_1"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_project_owned_by_a_personal_account_is_refused_by_name() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            200,
            serde_json::json!({ "id": "prj_1", "name": "web", "accountId": "abc123" }),
        )
        .await;

        let error = resolved(&server, flags()).await.unwrap_err().to_string();

        assert!(error.contains("isn't owned by a team"), "{error}");
        assert!(!error.contains("abc123"), "{error}");
    }

    #[tokio::test]
    async fn ids_vercel_has_nothing_for_are_refused_naming_the_credential() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            404,
            serde_json::json!({ "error": { "message": "Project not found" } }),
        )
        .await;

        let error = resolved(&server, by_ids_flags(None))
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("Vercel has no project prj_1 of team team_1 that VERCEL_TOKEN can see"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn ids_are_taken_as_given_with_a_warning_when_vercel_turns_the_credential_away_or_is_unavailable()
     {
        for status in [401, 403, 429, 503] {
            let server = wiremock::MockServer::start().await;
            project_answer(&server, status, refused()).await;

            let target = resolved(&server, by_ids_flags(Some("env_7")))
                .await
                .unwrap();

            assert_eq!(
                target.subject(),
                "team:team_1:project:prj_1:environment:env_7"
            );
            assert_eq!(target.warnings.len(), 2, "{status}: {:?}", target.warnings);
            assert!(
                target.warnings[0].contains("whichever project they name"),
                "{:?}",
                target.warnings
            );
            assert!(
                target.warnings[1].contains("If the custom environment env_7 tracks branches"),
                "{:?}",
                target.warnings
            );
        }
    }

    #[tokio::test]
    async fn ids_are_taken_as_given_when_vercel_cant_be_reached() {
        lpm_cli_infra::vercel::disable_client_pooling_for_tests();
        let target = resolve_with(
            "http://127.0.0.1:1",
            &token(),
            Request::from_flags(&by_ids_flags(None)).unwrap(),
        )
        .await
        .unwrap();

        assert!(
            target.warnings[0].contains("whichever project they name"),
            "{:?}",
            target.warnings
        );
    }

    #[tokio::test]
    async fn an_unreadable_refusal_is_classified_by_its_status() {
        let big = "x".repeat(2 * 1024 * 1024);
        for (status, falls_back) in [(403, true), (400, false), (410, false)] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::path_regex("^/v9/projects/"))
                .respond_with(wiremock::ResponseTemplate::new(status).set_body_string(big.clone()))
                .mount(&server)
                .await;

            let result = resolved(&server, by_ids_flags(None)).await;

            assert_eq!(result.is_ok(), falls_back, "{status}: {result:?}");
        }
    }

    #[tokio::test]
    async fn a_404_that_says_the_token_is_invalid_is_still_missing() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            404,
            serde_json::json!({ "error": { "message": "gone", "invalidToken": true } }),
        )
        .await;

        let error = resolved(&server, by_ids_flags(None))
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("Vercel has no project"), "{error}");
    }

    #[tokio::test]
    async fn a_credential_that_cant_read_the_team_still_resolves_names_by_its_slug() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 200, web_of_acme()).await;
        answer(&server, "^/v2/teams/", 403, refused()).await;

        let target = resolved(&server, flags()).await.unwrap();

        assert_eq!(target.describe(), "web (prj_1) of team acme (team_1)");
        assert!(target.warnings.is_empty(), "{:?}", target.warnings);
    }

    #[tokio::test]
    async fn a_team_answer_for_another_team_is_refused() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 200, web_of_acme()).await;
        answer(
            &server,
            "^/v2/teams/",
            200,
            serde_json::json!({ "id": "team_2", "slug": "acme" }),
        )
        .await;

        let error = resolved(&server, flags()).await.unwrap_err().to_string();

        assert!(error.contains("disagree about which team"), "{error}");
    }

    #[tokio::test]
    async fn a_team_id_given_as_the_team_name_is_looked_up_as_an_id() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/v9/projects/web"))
            .and(wiremock::matchers::query_param("teamId", "team_1"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(web_of_acme()))
            .expect(1)
            .mount(&server)
            .await;
        team_answer(&server, "acme").await;

        let target = resolved(
            &server,
            Flags {
                team: Some("team_1"),
                ..flags()
            },
        )
        .await
        .unwrap();

        assert_eq!(target.team(), "acme (team_1)");
    }

    #[tokio::test]
    async fn a_branch_matcher_lpm_cant_read_is_warned_about_as_unknown() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 200, web_of_acme()).await;
        team_answer(&server, "acme").await;
        answer(
            &server,
            "/custom-environments/",
            200,
            serde_json::json!({
                "id": "env_9",
                "slug": "staging",
                "branchMatcher": { "type": "equals", "pattern": null },
            }),
        )
        .await;

        let target = resolved(
            &server,
            Flags {
                environment: Some("staging"),
                ..flags()
            },
        )
        .await
        .unwrap();

        assert_eq!(
            target.warnings,
            [
                "If the custom environment staging (env_9) tracks branches, every push to a branch that matches its rule builds there, and each of those builds gets this access."
            ]
        );
    }

    #[tokio::test]
    async fn an_unchecked_custom_environment_id_is_called_out_as_that_alone() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 200, web_of_acme()).await;
        team_answer(&server, "acme").await;
        answer(&server, "/custom-environments/", 403, refused()).await;

        let target = resolved(&server, by_ids_flags(Some("env_7")))
            .await
            .unwrap();

        assert!(
            target.warnings[0].starts_with("LPM didn't check the custom environment ID"),
            "{:?}",
            target.warnings
        );
    }

    #[tokio::test]
    async fn a_custom_environment_name_vercel_cant_answer_for_says_why() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 503, refused()).await;

        let error = resolved(&server, by_ids_flags(Some("staging")))
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("--vercel-env=env_") && error.contains("unavailable"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_unreadable_stored_login_leaves_an_all_id_request_unchecked() {
        lpm_cli_infra::vercel::disable_client_pooling_for_tests();
        let home = tempfile::tempdir().unwrap();
        let _env = lpm_cli_test_support::test_env::ScopedEnv::update([
            ("LPM_HOME", Some(home.path().as_os_str().to_owned())),
            ("LPM_FORCE_FILE_AUTH", Some("1".into())),
            (lpm_cli_infra::vercel::TOKEN_ENV, None),
            (lpm_cli_infra::vercel::API_OVERRIDE, None),
        ]);
        lpm_auth::set_vercel_login_with_backend("not a login").unwrap();

        let target = resolve(Request::from_flags(&by_ids_flags(None)).unwrap())
            .await
            .unwrap();
        let named = resolve(Request::from_flags(&flags()).unwrap()).await;

        assert!(
            target.warnings[0].contains("can't be read"),
            "{:?}",
            target.warnings
        );
        assert!(named.is_err());
    }

    #[tokio::test]
    async fn other_failures_for_ids_are_refused_rather_than_taken_as_given() {
        for (status, body) in [
            (400, refused()),
            (410, refused()),
            (200, serde_json::json!({ "id": "prj_1" })),
        ] {
            let server = wiremock::MockServer::start().await;
            project_answer(&server, status, body).await;

            let error = resolved(&server, by_ids_flags(None))
                .await
                .unwrap_err()
                .to_string();

            assert!(
                error.contains("couldn't use Vercel's answer"),
                "{status}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn a_missing_project_stays_missing_when_its_answer_is_too_large_to_read() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path_regex("^/v9/projects/"))
            .respond_with(
                wiremock::ResponseTemplate::new(404).set_body_string("x".repeat(2 * 1024 * 1024)),
            )
            .mount(&server)
            .await;

        let error = resolved(&server, by_ids_flags(None))
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("Vercel has no project"), "{error}");
    }

    #[tokio::test]
    async fn names_vercel_wont_look_up_are_refused() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 403, refused()).await;

        let error = resolved(&server, flags()).await.unwrap_err().to_string();

        assert!(error.contains("didn't let VERCEL_TOKEN look up"), "{error}");
    }

    #[tokio::test]
    async fn a_custom_environment_name_needs_vercel_even_when_the_rest_are_ids() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 403, refused()).await;

        let error = resolved(&server, by_ids_flags(Some("staging")))
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("--vercel-env=env_"), "{error}");
    }

    #[tokio::test]
    async fn an_answer_with_ids_lpm_doesnt_recognize_is_refused_without_repeating_them() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            200,
            serde_json::json!({ "id": "prj_1\nforged", "name": "web", "accountId": "team_1" }),
        )
        .await;

        let error = resolved(&server, flags()).await.unwrap_err().to_string();

        assert!(error.contains("doesn't recognize"), "{error}");
        assert!(!error.contains("forged"), "{error}");
    }

    #[test]
    fn a_listed_policy_shows_its_ids_and_a_well_formed_label() {
        assert_eq!(
            listed(
                "team:team_abc:project:prj_def:environment:preview",
                Some("acme/web")
            ),
            Some((
                "acme/web (team team_abc, project prj_def)".to_owned(),
                "preview (every push to any branch, `vercel deploy` by team members, and pull requests from forks)".to_owned()
            ))
        );
        assert_eq!(
            listed(
                "team:team_abc:project:prj_def:environment:env_x",
                Some("acme/we\u{1b}b")
            ),
            Some((
                "team team_abc, project prj_def".to_owned(),
                "custom environment env_x".to_owned()
            ))
        );
        assert_eq!(listed("team:team_abc:project:prj_def", None), None);
        assert_eq!(
            listed(
                "team:team_abc:project:prj_def:environment:development",
                None
            ),
            None
        );
    }
}
