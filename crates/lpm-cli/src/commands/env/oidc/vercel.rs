//! Vercel CI access policies. A Vercel build token carries no branch,
//! workflow or event, so a policy names one deployment environment of one
//! project instead, by the team and project IDs a rename doesn't change.

use crate::output;
use crate::vercel::{ApiCredential, ApiError, TeamSelector};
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
/// environment name, which is also what this command shows of one.
fn is_name(value: &str) -> bool {
    (1..=100).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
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
        let environment = match flags.environment.unwrap_or("production") {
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
            id if id.starts_with(ENVIRONMENT_ID_PREFIX) => {
                if !is_id(id, ENVIRONMENT_ID_PREFIX) {
                    return Err(LpmError::Env(
                        "--vercel-env must be production, preview, a custom environment's ID \
                         (env_ followed by letters and digits), or its name"
                            .into(),
                    ));
                }
                EnvironmentSelector::Custom(Selector::Id(id))
            }
            name if is_name(name) => EnvironmentSelector::Custom(Selector::Name(name)),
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
    Custom { id: String, name: Option<String> },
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
    /// "builds of the custom environment staging (env_…)".
    pub(super) fn builds(&self) -> String {
        match self {
            Self::Production => "production builds".into(),
            Self::Preview => "preview builds".into(),
            Self::Custom {
                id,
                name: Some(name),
            } => format!("builds of the custom environment {name} ({id})"),
            Self::Custom { id, name: None } => format!("builds of the custom environment {id}"),
        }
    }

    /// The Vercel environment whose variables hold this policy's ID.
    fn variables(&self) -> String {
        match self {
            Self::Production => "Production".into(),
            Self::Preview => "Preview".into(),
            Self::Custom {
                name: Some(name), ..
            } => name.clone(),
            Self::Custom { id, name: None } => format!("custom environment {id}"),
        }
    }
}

/// The Vercel project and deployment environment a policy names, by ID,
/// and the names Vercel gave for them when it was asked.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Target {
    team_id: String,
    team_slug: Option<String>,
    project_id: String,
    project_name: Option<String>,
    pub(super) environment: Environment,
    /// Whether Vercel confirmed that the project belongs to the team, and the
    /// custom environment to the project.
    pub(super) checked: bool,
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
            "Set {variable}={policy_id} as an environment variable of the Vercel project for the {} environment only, then run `lpm env pull --oidc` in its build command. `lpm setup ci vercel` prints a vercel.json that does.",
            self.environment.variables()
        )
    }
}

fn labelled(name: Option<&str>, id: &str) -> String {
    match name {
        Some(name) => format!("{name} ({id})"),
        None => id.to_owned(),
    }
}

/// Turns `request` into IDs. Names are looked up with Vercel's API, through
/// `VERCEL_TOKEN` or the `lpm login --vercel` login; IDs are checked there
/// when either is at hand, and taken as given otherwise.
pub(super) async fn resolve(request: Request<'_>, json_output: bool) -> Result<Target, LpmError> {
    let base = crate::vercel::api_base().map_err(LpmError::Env)?;
    let credential = crate::vercel::api_credential(&base).map_err(LpmError::Env)?;
    let Some(credential) = credential else {
        return by_ids(&request).ok_or_else(|| {
            LpmError::Env(format!(
                "LPM looks up Vercel names with your Vercel login. Run `lpm login --vercel` or set {}, or pass the IDs: --team-id=team_…, --project-id=prj_… and, for a custom environment, --vercel-env=env_…",
                crate::vercel::TOKEN_ENV
            ))
        });
    };
    resolve_with(&base, &credential, request, json_output).await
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
            },
        },
        checked: false,
    })
}

async fn resolve_with(
    base: &str,
    credential: &ApiCredential,
    request: Request<'_>,
    json_output: bool,
) -> Result<Target, LpmError> {
    let team = match request.team {
        Selector::Id(id) => TeamSelector::Id(id),
        Selector::Name(slug) => TeamSelector::Slug(slug),
    };
    let project_selector = match request.project {
        Selector::Id(id) | Selector::Name(id) => id,
    };
    let looked_up = crate::vercel::project(base, credential, project_selector, team).await;
    let by_id =
        matches!(request.team, Selector::Id(_)) && matches!(request.project, Selector::Id(_));
    let what = format!("project {project_selector} of team {}", team_display(team));
    let Some(project) = found(looked_up, by_id, &what, json_output)? else {
        return by_ids(&request).ok_or_else(|| {
            LpmError::Env(
                "without Vercel, LPM can't look up a custom environment's name; pass its ID with --vercel-env=env_…"
                    .into(),
            )
        });
    };
    if !is_id(&project.id, PROJECT_ID_PREFIX) || !is_id(&project.account_id, TEAM_ID_PREFIX) {
        return Err(LpmError::Env(
            "Vercel answered with a project or team ID LPM doesn't recognize".into(),
        ));
    }
    if let Selector::Id(id) = request.project
        && project.id != id
    {
        return Err(LpmError::Env(format!(
            "Vercel answered with project {} for {id}",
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
    let mut checked = true;
    let environment = match request.environment {
        EnvironmentSelector::Production => Environment::Production,
        EnvironmentSelector::Preview => Environment::Preview,
        EnvironmentSelector::Custom(selector) => {
            let (given, by_id) = match selector {
                Selector::Id(id) => (id, true),
                Selector::Name(name) => (name, false),
            };
            let looked_up = crate::vercel::custom_environment(
                base,
                credential,
                &project.id,
                given,
                &project.account_id,
            )
            .await;
            match found(
                looked_up,
                by_id,
                &format!("custom environment {given} of project {}", project.id),
                json_output,
            )? {
                Some(environment) => {
                    if !is_id(&environment.id, ENVIRONMENT_ID_PREFIX)
                        || (by_id && environment.id != given)
                    {
                        return Err(LpmError::Env(format!(
                            "Vercel answered with custom environment {} for {given}",
                            environment.id
                        )));
                    }
                    Environment::Custom {
                        id: environment.id,
                        name: is_name(&environment.slug).then_some(environment.slug),
                    }
                }
                None => {
                    checked = false;
                    Environment::Custom {
                        id: given.to_owned(),
                        name: None,
                    }
                }
            }
        }
    };
    Ok(Target {
        team_slug: match request.team {
            Selector::Name(slug) => Some(slug.to_owned()),
            Selector::Id(_) => None,
        },
        team_id: project.account_id,
        project_name: is_name(&project.name).then_some(project.name),
        project_id: project.id,
        environment,
        checked,
    })
}

fn team_display(team: TeamSelector<'_>) -> &str {
    match team {
        TeamSelector::Id(id) | TeamSelector::Slug(id) => id,
    }
}

/// What a lookup found. Something named by ID that Vercel couldn't be
/// asked about, or turned the login down for, is taken as given, with a
/// warning; a name has to be found, and so does an ID Vercel says it
/// doesn't have.
fn found<T>(
    looked_up: Result<T, ApiError>,
    by_id: bool,
    what: &str,
    json_output: bool,
) -> Result<Option<T>, LpmError> {
    match looked_up {
        Ok(found) => Ok(Some(found)),
        Err(ApiError::NotFound(_)) => Err(LpmError::Env(format!(
            "Vercel has no {what} that your Vercel login can see; check the names or IDs"
        ))),
        Err(error) if by_id => {
            if !json_output {
                output::warn(&format!(
                    "LPM couldn't check the {what} with Vercel ({error}); using the IDs as given"
                ));
            }
            Ok(None)
        }
        Err(ApiError::Unreachable(message)) => Err(LpmError::Network(format!(
            "couldn't look up the {what}: {message}"
        ))),
        Err(error) => Err(LpmError::Env(format!(
            "Vercel didn't let LPM look up the {what}: {error}"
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
        "preview" => "preview (every branch, and approved forks)".to_owned(),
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
        for name in ["", "a b", "a/b", "a\u{1b}[2J", "a?b", &"x".repeat(101)] {
            assert!(
                Request::from_flags(&Flags {
                    team: Some(name),
                    ..flags()
                })
                .is_err(),
                "{name:?}"
            );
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
            },
            checked: true,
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
        assert!(!target.allows_preview());
    }

    fn token() -> ApiCredential {
        ApiCredential::Token("vcp_token".into())
    }

    async fn project_answer(server: &wiremock::MockServer, status: u16, body: serde_json::Value) {
        wiremock::Mock::given(wiremock::matchers::path_regex("^/v9/projects/[^/]+$"))
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_json(body))
            .expect(1)
            .mount(server)
            .await;
    }

    fn web_of_acme() -> serde_json::Value {
        serde_json::json!({ "id": "prj_1", "name": "web", "accountId": "team_1" })
    }

    fn by_ids_flags<'a>(environment: Option<&'a str>) -> Flags<'a> {
        Flags {
            team_id: Some("team_1"),
            project_id: Some("prj_1"),
            environment,
            ..Flags::default()
        }
    }

    #[tokio::test]
    async fn names_become_the_ids_vercel_answers_with() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::path("/v9/projects/web"))
            .and(wiremock::matchers::query_param("slug", "acme"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(web_of_acme()))
            .expect(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(wiremock::matchers::path(
            "/v9/projects/prj_1/custom-environments/staging",
        ))
        .and(wiremock::matchers::query_param("teamId", "team_1"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({ "id": "env_9", "slug": "staging" })),
        )
        .expect(1)
        .mount(&server)
        .await;
        let request = Request::from_flags(&Flags {
            environment: Some("staging"),
            ..flags()
        })
        .unwrap();

        let target = resolve_with(&server.uri(), &token(), request, true)
            .await
            .unwrap();

        assert_eq!(
            target.subject(),
            "team:team_1:project:prj_1:environment:env_9"
        );
        assert_eq!(target.describe(), "web (prj_1) of team acme (team_1)");
        assert_eq!(
            target.environment.builds(),
            "builds of the custom environment staging (env_9)"
        );
        assert!(target.checked);
    }

    #[tokio::test]
    async fn ids_vercel_confirms_get_its_names() {
        let server = wiremock::MockServer::start().await;
        project_answer(&server, 200, web_of_acme()).await;
        let request = Request::from_flags(&by_ids_flags(None)).unwrap();

        let target = resolve_with(&server.uri(), &token(), request, true)
            .await
            .unwrap();

        assert_eq!(target.project(), "web (prj_1)");
        assert_eq!(target.team(), "team_1");
        assert!(target.checked);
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
        let request = Request::from_flags(&by_ids_flags(None)).unwrap();

        let error = resolve_with(&server.uri(), &token(), request, true)
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("belongs to team team_2, not team_1"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn ids_vercel_has_nothing_for_are_refused() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            404,
            serde_json::json!({ "error": { "message": "Project not found" } }),
        )
        .await;
        let request = Request::from_flags(&by_ids_flags(None)).unwrap();

        let error = resolve_with(&server.uri(), &token(), request, true)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("Vercel has no project prj_1"), "{error}");
    }

    #[tokio::test]
    async fn ids_are_taken_as_given_when_vercel_turns_the_login_away() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            403,
            serde_json::json!({ "error": { "message": "Not authorized" } }),
        )
        .await;
        let request = Request::from_flags(&by_ids_flags(Some("env_7"))).unwrap();

        let target = resolve_with(&server.uri(), &token(), request, true)
            .await
            .unwrap();

        assert_eq!(
            target.subject(),
            "team:team_1:project:prj_1:environment:env_7"
        );
        assert!(!target.checked);
    }

    #[tokio::test]
    async fn names_vercel_wont_look_up_are_refused() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            403,
            serde_json::json!({ "error": { "message": "Not authorized" } }),
        )
        .await;
        let request = Request::from_flags(&flags()).unwrap();

        let error = resolve_with(&server.uri(), &token(), request, true)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("didn't let LPM look up"), "{error}");
    }

    #[tokio::test]
    async fn a_custom_environment_name_needs_vercel_even_when_the_rest_are_ids() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            403,
            serde_json::json!({ "error": { "message": "Not authorized" } }),
        )
        .await;
        let request = Request::from_flags(&by_ids_flags(Some("staging"))).unwrap();

        let error = resolve_with(&server.uri(), &token(), request, true)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("--vercel-env=env_"), "{error}");
    }

    #[tokio::test]
    async fn an_answer_with_ids_lpm_doesnt_recognize_is_refused() {
        let server = wiremock::MockServer::start().await;
        project_answer(
            &server,
            200,
            serde_json::json!({ "id": "prj_1", "name": "web", "accountId": "team-1" }),
        )
        .await;
        let request = Request::from_flags(&flags()).unwrap();

        let error = resolve_with(&server.uri(), &token(), request, true)
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains("doesn't recognize"), "{error}");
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
                "preview (every branch, and approved forks)".to_owned()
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
