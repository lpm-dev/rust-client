mod organization;
mod vercel;

use super::github::{github_api_url, validate_repository, validate_repository_id};
use super::prelude::*;

/// The CI provider whose identity tokens a policy accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OidcProvider {
    Github,
    Gitlab,
    Vercel,
}

impl OidcProvider {
    fn parse(value: &str) -> Result<Self, LpmError> {
        match value {
            "github" => Ok(Self::Github),
            "gitlab" => Ok(Self::Gitlab),
            "vercel" => Ok(Self::Vercel),
            unknown => Err(LpmError::Env(format!(
                "unsupported OIDC provider '{unknown}'; available providers: github, gitlab, vercel"
            ))),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::Vercel => "vercel",
        }
    }
}

/// What a policy lets in, by the IDs its subject binds.
enum PolicyIdentity {
    Github {
        full_name: String,
        repository_id: String,
    },
    Gitlab {
        project_id: String,
    },
    Vercel(vercel::Target),
}

/// A policy's identity as the flags give it. A Vercel project's is looked
/// up once the checkout's env project binding is known to be usable, so a
/// command that can't save anything sends nothing to Vercel.
enum PendingIdentity<'a> {
    Ready(PolicyIdentity),
    Vercel(vercel::Request<'a>),
}

impl PolicyIdentity {
    fn subject(&self) -> String {
        match self {
            Self::Github { full_name, .. } => format!("repo:{full_name}"),
            Self::Gitlab { project_id } => format!("project:{project_id}"),
            Self::Vercel(target) => target.subject(),
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Github { full_name, .. } => format!("repository {full_name}"),
            Self::Gitlab { project_id } => format!("project ID {project_id}"),
            Self::Vercel(target) => target.describe(),
        }
    }

    fn destination_parts(&self) -> (&'static str, String, String) {
        match self {
            Self::Github {
                full_name,
                repository_id,
            } => (
                "github",
                full_name.split('/').next().unwrap_or("").to_owned(),
                repository_id.clone(),
            ),
            Self::Gitlab { project_id } => ("gitlab", "gitlab".to_owned(), project_id.clone()),
            Self::Vercel(target) => (
                "vercel",
                target.team_id().to_owned(),
                target.project_id().to_owned(),
            ),
        }
    }
}

const GITHUB_API_VERSION: &str = "2022-11-28";
const GITHUB_OIDC_USER_AGENT: &str = "lpm-env-oidc";
const OIDC_POLICY_ID_ENV: &str = "LPM_OIDC_POLICY_ID";

fn build_oidc_exchange_body(
    oidc_token: &str,
    vault_id: &str,
    env_mode: Option<&str>,
    policy_id: &str,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "oidcToken": oidc_token,
        "vaultId": vault_id,
        "policyId": policy_id,
    });
    if let Some(env_mode) = env_mode {
        body["env"] = serde_json::Value::String(env_mode.to_owned());
    }
    body
}

struct GitHubRepositoryIdentity {
    id: String,
    full_name: String,
}

#[derive(serde::Deserialize)]
struct GitHubRepositoryResponse {
    id: u64,
    full_name: String,
}

fn resolve_oidc_policy_id(explicit: Option<&str>) -> Result<String, LpmError> {
    let value = if let Some(value) = explicit {
        value.to_string()
    } else {
        match std::env::var(OIDC_POLICY_ID_ENV) {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => {
                return Err(LpmError::Env(format!(
                    "OIDC policy selection is required. Set {OIDC_POLICY_ID_ENV} to the policy ID \
                     returned by `lpm env oidc allow`, or pass --policy-id=<uuid>."
                )));
            }
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err(LpmError::Env(format!(
                    "{OIDC_POLICY_ID_ENV} must contain a UTF-8 server-issued version 4 UUID."
                )));
            }
        }
    };
    lpm_common::normalize_policy_id(&value).ok_or_else(|| {
        LpmError::Env(format!(
            "OIDC policy ID must be a server-issued version 4 UUID. Check {OIDC_POLICY_ID_ENV}, \
             --policy-id, or run `lpm env oidc list`."
        ))
    })
}

fn policy_id_from_response(result: &serde_json::Value) -> Result<String, LpmError> {
    result["policyId"]
        .as_str()
        .and_then(lpm_common::normalize_policy_id)
        .ok_or_else(|| {
            LpmError::Env(
                "the server did not return a valid OIDC policy ID. The policy may have been \
                 created, but CI cannot select it safely. Run `lpm env oidc list` to recover \
                 the policy ID before enabling CI pulls."
                    .into(),
            )
        })
}

/// `lpm env oidc allow --allow-server-decryption --provider=github --repo=owner/repo --workflow=.github/workflows/deploy.yml --branch=main --env=production [--events=push,workflow_dispatch] [--allow-forks]`
pub(super) async fn vars_oidc(
    client: &lpm_registry::RegistryClient,
    args: &[&str],
    project_dir: &std::path::Path,
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<(), LpmError> {
    if args.is_empty() {
        return Err(LpmError::Env(
            "usage: lpm env oidc allow --allow-server-decryption --provider=github --repo=<owner/repo> \
             --workflow=.github/workflows/<file>.yml --branch=<branch> --env=<env> \
             [--events=push,workflow_dispatch] [--allow-forks]. Run `lpm env oidc allow --help` \
             for GitLab and Vercel policies"
                .into(),
        ));
    }

    match args[0] {
        "--help" | "-h" | "help" => {
            match args.get(1).copied() {
                Some("allow") => print_oidc_allow_help(),
                Some("list") => println!(
                    "Usage:\n  lpm env oidc list [--org=<slug>]\n\nList configured OIDC CI pull policies for this project."
                ),
                Some("disable") => println!(
                    "Usage:\n  lpm env oidc disable [--org=<slug>]\n\nDisable OIDC server decryption and revoke CI pull credentials."
                ),
                _ => print_oidc_help(),
            }
            Ok(())
        }
        "allow" if args[1..].iter().any(|arg| matches!(*arg, "--help" | "-h")) => {
            print_oidc_allow_help();
            Ok(())
        }
        "list" if args[1..].iter().any(|arg| matches!(*arg, "--help" | "-h")) => {
            println!(
                "Usage:\n  lpm env oidc list [--org=<slug>]\n\nList configured OIDC CI pull policies for this project."
            );
            Ok(())
        }
        "disable" if args[1..].iter().any(|arg| matches!(*arg, "--help" | "-h")) => {
            println!(
                "Usage:\n  lpm env oidc disable [--org=<slug>]\n\nDisable OIDC server decryption and revoke CI pull credentials."
            );
            Ok(())
        }
        "allow" => vars_oidc_allow(client, &args[1..], project_dir, json_output, host).await,
        "list" => vars_oidc_list(client, &args[1..], project_dir, json_output).await,
        "disable" => organization::disable(client, &args[1..], project_dir, json_output).await,
        unknown => Err(LpmError::Env(format!(
            "unknown oidc action: '{unknown}'. Available: allow, list, disable"
        ))),
    }
}

pub(super) const OIDC_HELP_TEXT: &str = "Usage:\n  lpm env oidc allow [OPTIONS]\n  lpm env oidc list [--org=<slug>]\n  lpm env oidc disable [--org=<slug>]\n\n\
     CI pulls use `lpm env pull --oidc`.\n\
     Run `lpm env oidc allow --help` before updating an existing policy.\n";

fn print_oidc_help() {
    print!("{OIDC_HELP_TEXT}");
}

pub(super) fn print_oidc_allow_help() {
    use vercel::PREVIEW_BUILDS_WARNING;
    println!(
        r#"Usage:
  lpm env oidc allow --allow-server-decryption --provider=github --repo=<owner/repo> [--repository-id=<numeric-id>] --workflow=.github/workflows/<file>.yml --branch=<list> --env=<list> [--events=<list>] [--allow-forks]

  lpm env oidc allow --allow-server-decryption --provider=gitlab --project-id=<numeric-project-id> --branch=<list> --env=<list>

  lpm env oidc allow --allow-server-decryption --provider=vercel --team=<slug> | --team-id=<team_…> --project=<name> | --project-id=<prj_…> [--vercel-env=production|preview|<custom environment>] [--allow-preview] --env=<list>

The CLI looks up the immutable ID for a public GitHub repository. For a private repository, set GITHUB_TOKEN or GH_TOKEN, or pass --repository-id.

A Vercel policy names one deployment environment of one project: production builds by default, preview builds with --vercel-env=preview and --allow-preview, or a custom environment by its name or env_ ID. The CLI looks up team, project and custom environment names with VERCEL_TOKEN or the login from `lpm login --vercel`. Without either, pass --team-id, --project-id and, for a custom environment, its env_ ID; with one, the CLI checks those IDs with Vercel too. Preview builds: {PREVIEW_BUILDS_WARNING}

All projects require --allow-server-decryption. Personal projects share an independent project key. Run `lpm env oidc disable` to rotate that key and revoke CI access. For organization projects, add --org=<slug>. An owner or admin must first share or pull the project. The server receives only this project's current content key. Key rotation disables CI access until you enable it again. Use `lpm env oidc disable --org=<slug>` to disable decryption and revoke CI credentials.

Adding or changing an organization project's policy asks you to confirm it's you, so run it in an interactive terminal. Running it again with the policy the project already has asks for nothing, unless the policy is paused.

This command replaces the policy's complete allowlists. Run `lpm env oidc list` first, then supply every branch, environment, workflow, and event that should remain allowed.

A paused policy, which an account recovery leaves behind, resumes when you run this command again with the same settings."#
    );
}

/// `lpm env oidc allow --allow-server-decryption --provider=github --repo=owner/repo --workflow=.github/workflows/deploy.yml --branch=main --env=production`
pub(super) async fn vars_oidc_allow(
    registry_client: &lpm_registry::RegistryClient,
    args: &[&str],
    project_dir: &std::path::Path,
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<(), LpmError> {
    let mut provider = OidcProvider::Github;
    let mut repo: Option<&str> = None;
    let mut repository_id: Option<&str> = None;
    let mut project_id: Option<&str> = None;
    let mut vercel_flags = vercel::Flags::default();
    let mut branches: Vec<String> = vec!["main".to_string()];
    let mut branches_supplied = false;
    let mut envs: Vec<String> = Vec::new();
    let mut workflows: Vec<String> = Vec::new();
    let mut events: Vec<String> = Vec::new();
    let mut events_supplied = false;
    let mut allow_forks = false;
    let mut org = None;
    let mut allow_server_decryption = false;

    for arg in args {
        if let Some(v) = arg.strip_prefix("--org=") {
            organization::validate_selector(v)?;
            if org.replace(v).is_some() {
                return Err(LpmError::Env("supply --org only once".into()));
            }
        } else if *arg == "--allow-server-decryption" {
            allow_server_decryption = true;
        } else if let Some(v) = arg.strip_prefix("--provider=") {
            provider = OidcProvider::parse(v)?;
        } else if let Some(v) = arg.strip_prefix("--repo=") {
            repo = Some(v);
        } else if let Some(v) = arg.strip_prefix("--repository-id=") {
            repository_id = Some(v);
        } else if let Some(v) = arg.strip_prefix("--project-id=") {
            project_id = Some(v);
        } else if let Some(v) = arg.strip_prefix("--team=") {
            vercel_flags.team = Some(v);
        } else if let Some(v) = arg.strip_prefix("--team-id=") {
            vercel_flags.team_id = Some(v);
        } else if let Some(v) = arg.strip_prefix("--project=") {
            vercel_flags.project = Some(v);
        } else if let Some(v) = arg.strip_prefix("--vercel-env=") {
            vercel_flags.environment = Some(v);
        } else if *arg == "--allow-preview" {
            vercel_flags.allow_preview = true;
        } else if let Some(v) = arg.strip_prefix("--branch=") {
            branches = v.split(',').map(|s| s.trim().to_string()).collect();
            branches_supplied = true;
        } else if let Some(v) = arg.strip_prefix("--env=") {
            envs = v.split(',').map(|s| s.trim().to_string()).collect();
        } else if let Some(v) = arg.strip_prefix("--workflow=") {
            workflows = v.split(',').map(|s| s.trim().to_string()).collect();
        } else if let Some(v) = arg.strip_prefix("--events=") {
            events = v.split(',').map(|s| s.trim().to_string()).collect();
            events_supplied = true;
        } else if *arg == "--allow-forks" {
            allow_forks = true;
        } else {
            return Err(LpmError::Env(format!(
                "unknown OIDC policy argument: {arg}"
            )));
        }
    }

    if !allow_server_decryption {
        return Err(LpmError::Env("CI access requires --allow-server-decryption. This shares a key for the current project with the server so authorized CI jobs can read its environments.".into()));
    }

    if envs.is_empty() {
        return Err(LpmError::Env(
            "missing --env flag; name at least one environment this policy may access".into(),
        ));
    }

    if provider != OidcProvider::Vercel {
        let vercel_only = vercel_flags.vercel_only();
        if !vercel_only.is_empty() {
            return Err(LpmError::Env(format!(
                "{} {} only to Vercel OIDC policies (--provider=vercel)",
                vercel_only.join(", "),
                if vercel_only.len() == 1 {
                    "applies"
                } else {
                    "apply"
                },
            )));
        }
    }

    let pending = match provider {
        OidcProvider::Github => {
            if project_id.is_some() {
                return Err(LpmError::Env(
                    "--project-id applies only to GitLab and Vercel OIDC policies".into(),
                ));
            }
            let repo = repo.ok_or_else(|| {
                LpmError::Env(
                    "missing --repo flag. Usage: lpm env oidc allow --allow-server-decryption --provider=github \
                     --repo=owner/repo --workflow=.github/workflows/deploy.yml \
                     --branch=main --env=production"
                        .into(),
                )
            })?;
            validate_repository(repo, "--repo")?;
            if workflows.is_empty() {
                return Err(LpmError::Env(
                    "missing --workflow flag. GitHub policies require \
                     --workflow=.github/workflows/<file>.yml"
                        .into(),
                ));
            }
            for workflow in &workflows {
                let valid = workflow.starts_with(".github/workflows/")
                    && !workflow[".github/workflows/".len()..].contains('/')
                    && (workflow.ends_with(".yml") || workflow.ends_with(".yaml"));
                if !valid {
                    return Err(LpmError::Env(format!(
                        "workflow path '{workflow}' must be of the form \
                         `.github/workflows/<file>.yml`"
                    )));
                }
            }
            if !events_supplied {
                events.push("push".to_string());
            }
            let repository = resolve_github_repository_identity(repo, repository_id).await?;
            PendingIdentity::Ready(PolicyIdentity::Github {
                full_name: repository.full_name,
                repository_id: repository.id,
            })
        }
        OidcProvider::Gitlab => {
            if repo.is_some()
                || repository_id.is_some()
                || !workflows.is_empty()
                || events_supplied
                || allow_forks
            {
                return Err(LpmError::Env(
                    "GitLab OIDC policies do not accept GitHub-only --repo, --repository-id, \
                     --workflow, --events, or --allow-forks flags"
                        .into(),
                ));
            }
            let project_id = project_id.ok_or_else(|| {
                LpmError::Env(
                    "missing --project-id flag. GitLab policies require the numeric project ID"
                        .into(),
                )
            })?;
            if project_id.starts_with('0')
                || project_id.is_empty()
                || !project_id.bytes().all(|byte| byte.is_ascii_digit())
            {
                return Err(LpmError::Env(
                    "--project-id must be a positive numeric GitLab project ID".into(),
                ));
            }
            PendingIdentity::Ready(PolicyIdentity::Gitlab {
                project_id: project_id.to_owned(),
            })
        }
        OidcProvider::Vercel => {
            let refused: Vec<&str> = [
                (repo.is_some(), "--repo"),
                (repository_id.is_some(), "--repository-id"),
                (!workflows.is_empty(), "--workflow"),
                (branches_supplied, "--branch"),
                (events_supplied, "--events"),
                (allow_forks, "--allow-forks"),
            ]
            .into_iter()
            .filter_map(|(given, flag)| given.then_some(flag))
            .collect();
            if !refused.is_empty() {
                return Err(LpmError::Env(format!(
                    "Vercel OIDC policies do not accept {}: a Vercel build token names no \
                     repository, branch, workflow or event, so a policy names one deployment \
                     environment (--vercel-env) of one project instead",
                    refused.join(", ")
                )));
            }
            vercel_flags.project_id = project_id;
            PendingIdentity::Vercel(vercel::Request::from_flags(&vercel_flags)?)
        }
    };

    if !envs.is_empty() {
        let config = lpm_runner::lpm_json::read_lpm_json_preserving_typed_errors(
            project_dir,
            LpmError::Env,
        )?;
        let empty = std::collections::HashMap::new();
        let env_map = config.as_ref().map_or(&empty, |c| &c.env);
        let environments = config.as_ref().and_then(|c| c.environments.as_ref());

        let mut canonical_envs = Vec::with_capacity(envs.len());
        for input in &envs {
            match lpm_env::resolver::resolve_checked(input, env_map, environments) {
                // A Vercel build pulls the env named after its deployment
                // environment, and an lpm.json script alias such as
                // `"preview": ".env.production"` would turn that name into
                // another env without anyone choosing it.
                Ok(resolved)
                    if provider == OidcProvider::Vercel && resolved.canonical != *input =>
                {
                    return Err(LpmError::Env(format!(
                        "--env={input} names the env {} through lpm.json's env entries. A Vercel \
                         policy takes envs by the names they're stored under: pass --env={} if \
                         these builds should read it",
                        resolved.canonical, resolved.canonical
                    )));
                }
                Ok(resolved) => {
                    if resolved.canonical != *input && !json_output {
                        output::info(&format!(
                            "resolved \"{}\" → canonical \"{}\"",
                            input, resolved.canonical
                        ));
                    }
                    canonical_envs.push(resolved.canonical);
                }
                Err(e) => {
                    // Warn on unknown names, don't block — matches spec
                    if !json_output {
                        output::warn(&format!(
                            "\"{}\" is not a known environment name: {}. Storing as-is.",
                            input, e
                        ));
                    }
                    canonical_envs.push(input.clone());
                }
            }
        }
        envs = canonical_envs;
    }

    let manifest = super::sync_payload::CloudManifestSnapshot::read(project_dir)?;
    let expected_principal_id = if let Some(org) = org {
        manifest.vault.org_sync_principal_for_registry(org, registry_client.base_url())
            .map_err(LpmError::Env)?.ok_or_else(|| LpmError::Env("this checkout has no authenticated organization binding; share or pull the env project before configuring OIDC".into()))?
    } else {
        manifest.vault.personal_expected_principal_for_registry(registry_client.base_url())
            .map_err(LpmError::Env)?.ok_or_else(|| LpmError::Env("this checkout has no authenticated personal binding; push or pull the env project before configuring OIDC".into()))?
    };
    let vault_id = manifest
        .vault
        .vault_id()
        .map_err(LpmError::Env)?
        .ok_or_else(|| LpmError::Env("no env project configured".into()))?
        .to_owned();
    // Fail fast before Vercel API discovery when hiding is active and no OIDC
    // destination for this provider on this registry is approved.
    let pre_provider = super::protection::oidc_provider_for_registry(
        provider.as_str(),
        registry_client.base_url(),
    )?;
    super::protection::require_any_approved_destination_for_vault_id(
        &vault_id,
        lpm_vault::DestinationKind::Oidc,
        &pre_provider,
        "*",
        None,
        None,
    )?;
    let identity = match pending {
        PendingIdentity::Ready(identity) => identity,
        PendingIdentity::Vercel(request) => {
            let target = vercel::resolve(request).await?;
            if !json_output {
                for warning in &target.warnings {
                    output::warn(warning);
                }
            }
            branches.clear();
            allow_forks = target.allows_preview();
            PolicyIdentity::Vercel(target)
        }
    };
    let (dest_provider, dest_account, dest_project) = identity.destination_parts();
    let exact_pre_provider =
        super::protection::oidc_provider_for_registry(dest_provider, registry_client.base_url())?;
    super::protection::require_destinations_approved_for_vault_id(
        &vault_id,
        lpm_vault::DestinationKind::Oidc,
        &exact_pre_provider,
        &dest_account,
        &dest_project,
        &envs,
    )?;
    let identity_label = identity.label();
    let mut policy_body = serde_json::json!({
        "vaultId": vault_id,
        "provider": provider.as_str(),
        "subject": identity.subject(),
        "allowedBranches": branches,
        "allowedEnvironments": envs,
        "allowedWorkflows": workflows,
        "allowedEvents": events,
        "allowForks": allow_forks,
        "expectedPrincipalId": expected_principal_id,
    });
    if let Some(org) = org {
        policy_body["org"] = serde_json::Value::String(org.to_owned());
    }
    if let PolicyIdentity::Github { repository_id, .. } = &identity {
        policy_body["repositoryId"] = serde_json::Value::String(repository_id.clone());
    }
    let approval_policy = policy_for_approval(&policy_body);
    let write_policy = |step_up_proof: Option<String>| {
        let policy_body = policy_body.clone();
        let vault_id = vault_id.clone();
        let dest_account = dest_account.clone();
        let dest_project = dest_project.clone();
        let envs = envs.clone();
        super::auth::execute_lpm_with_bearer(registry_client, move |registry_url, auth_token| {
            let policy_body = policy_body.clone();
            let step_up_proof = step_up_proof.clone();
            let vault_id = vault_id.clone();
            let dest_account = dest_account.clone();
            let dest_project = dest_project.clone();
            let envs = envs.clone();
            async move {
                let send_provider =
                    super::protection::oidc_provider_for_registry(dest_provider, &registry_url)?;
                super::protection::require_destinations_approved_for_vault_id(
                    &vault_id,
                    lpm_vault::DestinationKind::Oidc,
                    &send_provider,
                    &dest_account,
                    &dest_project,
                    &envs,
                )?;
                if let Some(org) = org {
                    super::sync_payload::fresh_org_mutation_manifest(
                        project_dir,
                        policy_body["vaultId"].as_str().unwrap_or_default(),
                        org,
                        &registry_url,
                        policy_body["expectedPrincipalId"].as_str(),
                    )
                    .map_err(LpmError::Env)?;
                }
                if org.is_some() {
                    create_oidc_policy(
                        &registry_url,
                        &auth_token,
                        &policy_body,
                        step_up_proof.as_deref(),
                    )
                    .await
                } else {
                    let vault_id = policy_body["vaultId"].as_str().unwrap_or_default();
                    let principal = policy_body["expectedPrincipalId"]
                        .as_str()
                        .unwrap_or_default();
                    super::sync_payload::fresh_personal_mutation_manifest(
                        project_dir,
                        vault_id,
                        &registry_url,
                        Some(principal),
                    )
                    .map_err(LpmError::Env)?;
                    let mut policy = policy_body.clone();
                    if let Some(fields) = policy.as_object_mut() {
                        fields.remove("expectedPrincipalId");
                    }
                    lpm_vault::sync::enable_personal_ci(
                        &registry_url,
                        &auth_token,
                        vault_id,
                        principal,
                        &policy,
                    )
                    .await
                    .map(PolicyWrite::Written)
                    .map_err(|error| {
                        if error.is_unauthorized() {
                            LpmError::AuthRequired
                        } else {
                            LpmError::Env(error.to_string())
                        }
                    })
                }
            }
        })
    };
    let mut access = vec![
        ("Organization", org.unwrap_or_default().to_string()),
        ("Env project", vault_id.clone()),
    ];
    match &identity {
        PolicyIdentity::Github { repository_id, .. } => {
            access.push((
                "Repository",
                format!("github {identity_label} (ID {repository_id})"),
            ));
            access.push(("Branches", branches.join(", ")));
        }
        PolicyIdentity::Gitlab { .. } => {
            access.push(("GitLab project", identity_label.clone()));
            access.push(("Branches", branches.join(", ")));
        }
        PolicyIdentity::Vercel(target) => {
            access.push(("Vercel team", target.team()));
            access.push(("Vercel project", target.project()));
            access.push(("Vercel builds", target.environment.builds()));
        }
    }
    access.push(("Environments", envs.join(", ")));
    if let PolicyIdentity::Vercel(target) = &identity
        && target.allows_preview()
    {
        access.push(("Preview builds", vercel::PREVIEW_BUILDS_WARNING.to_string()));
    }
    if provider == OidcProvider::Github {
        let forks = if allow_forks {
            "allowed"
        } else {
            "not allowed"
        };
        access.push(("Workflows", workflows.join(", ")));
        access.push(("Events", events.join(", ")));
        access.push(("Forks", forks.to_string()));
    }
    let mut result = write_policy_with_confirmation(write_policy, |scope| async move {
        confirm_ci_access(registry_client, &scope, &access, &approval_policy, host).await
    })
    .await?;
    let policy_id = policy_id_from_response(&result)?;

    if let Some(org) = org {
        organization::enable(
            registry_client,
            project_dir,
            org,
            &vault_id,
            &expected_principal_id,
            dest_provider,
            &dest_account,
            &dest_project,
            &envs,
        )
        .await?;
    }

    if json_output {
        if let PolicyIdentity::Vercel(target) = &identity {
            let mut warnings = target.warnings.clone();
            if target.allows_preview() {
                warnings.push(vercel::PREVIEW_BUILDS_WARNING.to_owned());
            }
            if !warnings.is_empty() {
                result["warnings"] = serde_json::json!(warnings);
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&result).unwrap_or_default()
        );
    } else {
        let environment_label = envs.join(", ");
        match &identity {
            PolicyIdentity::Vercel(target) => {
                output::success_line(install_ui::terminal_line!(
                    "OIDC policy set: vercel {} for {} with envs [{}]",
                    install_ui::bold(&identity_label),
                    target.environment.builds(),
                    environment_label,
                ));
                if target.allows_preview() {
                    output::warn(vercel::PREVIEW_BUILDS_WARNING);
                }
            }
            PolicyIdentity::Gitlab { .. } => {
                output::success_line(install_ui::terminal_line!(
                    "OIDC policy set: gitlab {} on branches [{}] for envs [{}]",
                    install_ui::bold(&identity_label),
                    branches.join(", "),
                    environment_label,
                ));
            }
            PolicyIdentity::Github { .. } => {
                output::success_line(install_ui::terminal_line!(
                    "OIDC policy set: github {} on branches [{}] for envs [{}] via workflows [{}] events [{}]",
                    install_ui::bold(&identity_label),
                    branches.join(", "),
                    environment_label,
                    workflows.join(", "),
                    events.join(", "),
                ));
            }
        }
        output::info("CI escrow enabled — secrets will be decrypted server-side for OIDC pulls");
        output::info(&format!("policy ID: {policy_id}"));
        match &identity {
            PolicyIdentity::Vercel(target) => {
                output::info(&target.policy_id_instruction(OIDC_POLICY_ID_ENV, &policy_id));
            }
            PolicyIdentity::Gitlab { .. } => output::info(&format!(
                "Store {OIDC_POLICY_ID_ENV}={policy_id} as a GitLab CI/CD variable. Mark it protected only when every allowed ref is protected."
            )),
            PolicyIdentity::Github { .. } => output::info(&format!(
                "Store {OIDC_POLICY_ID_ENV}={policy_id} as a GitHub Actions repository variable before running `lpm env pull --oidc`."
            )),
        }
    }

    Ok(())
}

async fn resolve_github_repository_identity(
    repository: &str,
    explicit_id: Option<&str>,
) -> Result<GitHubRepositoryIdentity, LpmError> {
    if let Some(repository_id) = explicit_id {
        validate_repository_id(repository_id)?;
        return Ok(GitHubRepositoryIdentity {
            id: repository_id.to_string(),
            full_name: repository.to_string(),
        });
    }

    let client = lpm_http::client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|error| {
            LpmError::Network(format!(
                "failed to build GitHub repository lookup client: {error}"
            ))
        })?;
    let mut request = client
        .get(format!(
            "{}/repos/{repository}",
            github_api_url()?.trim_end_matches('/')
        ))
        .header(reqwest::header::USER_AGENT, GITHUB_OIDC_USER_AGENT)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", GITHUB_API_VERSION);
    if let Some(token) = github_api_token() {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.map_err(|error| {
        LpmError::Network(format!(
            "GitHub repository ID lookup failed: {}",
            lpm_http::display_error(&error)
        ))
    })?;
    let status = response.status();
    if !status.is_success() {
        let remediation = if matches!(status.as_u16(), 403 | 429) {
            "Set GITHUB_TOKEN or GH_TOKEN, or pass --repository-id=<numeric-id>."
        } else {
            "For a private repository, set GITHUB_TOKEN or GH_TOKEN, or pass --repository-id=<numeric-id>."
        };
        return Err(LpmError::Env(format!(
            "GitHub repository ID lookup for {repository} failed with HTTP {status}. {remediation}"
        )));
    }

    let response_identity: GitHubRepositoryResponse =
        super::response::parse_capped_platform_json(response).await?;
    let repository_id = response_identity.id.to_string();
    validate_repository_id(&repository_id)?;
    validate_repository(&response_identity.full_name, "GitHub repository name")?;
    if !response_identity.full_name.eq_ignore_ascii_case(repository) {
        return Err(LpmError::Env(format!(
            "GitHub returned repository {} while {repository} was requested",
            response_identity.full_name
        )));
    }
    Ok(GitHubRepositoryIdentity {
        id: repository_id,
        full_name: response_identity.full_name,
    })
}

fn github_api_token() -> Option<String> {
    ["GITHUB_TOKEN", "GH_TOKEN"].into_iter().find_map(|name| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    })
}

fn oidc_escrow_setup_error(step: &str, error: &str, org: &str) -> LpmError {
    LpmError::Env(format!(
        "The OIDC policy may already be saved, but escrow setup failed while {step}: {error}. \
         If CI decryption was enabled for this project before, the saved policy can already \
         let CI read it; otherwise CI pulls are not ready. Fix the escrow problem, then rerun \
         the same `lpm env oidc allow` command, which safely updates the existing policy. To \
         revoke CI access instead, run `lpm env oidc disable --org={org}`."
    ))
}

async fn parse_authenticated_oidc_response(
    response: reqwest::Response,
) -> Result<serde_json::Value, LpmError> {
    let status = response.status();
    if status.is_redirection() {
        let target = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map_or_else(
                || "another location".to_string(),
                lpm_common::safe_url_origin,
            );
        return Err(LpmError::Env(format!(
            "the registry answered with a redirect (HTTP {}) to {target}, which this command does not follow; check the configured registry URL",
            status.as_u16()
        )));
    }
    if !status.is_success() {
        let body: serde_json::Value =
            super::response::parse_capped_platform_json_or_unknown(response).await;
        if status == reqwest::StatusCode::UNAUTHORIZED {
            return Err(LpmError::AuthRequired);
        }
        return Err(LpmError::Env(
            body["error"].as_str().unwrap_or("failed").to_string(),
        ));
    }
    super::response::parse_capped_platform_json(response).await
}

/// The server's answer to a policy write.
#[derive(Debug)]
enum PolicyWrite {
    Written(serde_json::Value),
    /// The policy isn't written until the user confirms `scope`, which
    /// names the env project and this exact policy.
    NeedsStepUp {
        scope: String,
    },
}

/// Whether `scope` is the confirmation of one CI access policy for one env
/// project: `vault:oidc-policy:<project UUID>:<SHA-256 of the policy>`. The
/// server names the scope, so the prompt that follows is held to this
/// command's own kind of confirmation.
fn is_oidc_policy_step_up_scope(scope: &str) -> bool {
    let Some((project, digest)) = scope
        .strip_prefix("vault:oidc-policy:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    let is_lower_hex = |value: &str| {
        value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let groups: Vec<&str> = project.split('-').collect();
    groups.iter().map(|group| group.len()).eq([8, 4, 4, 4, 12])
        && groups.iter().all(|group| is_lower_hex(group))
        && digest.len() == 64
        && is_lower_hex(digest)
}

/// Writes a policy. When the server first asks for a confirmation, `confirm`
/// gets the scope it named and returns the proof, and the policy is written
/// once more with it. A second refusal ends the attempt: the server didn't
/// take the proof, so asking again here would only repeat it.
async fn write_policy_with_confirmation<Write, Writing, Confirm, Confirming>(
    write: Write,
    confirm: Confirm,
) -> Result<serde_json::Value, LpmError>
where
    Write: Fn(Option<String>) -> Writing,
    Writing: std::future::Future<Output = Result<PolicyWrite, LpmError>>,
    Confirm: FnOnce(String) -> Confirming,
    Confirming: std::future::Future<Output = Result<String, LpmError>>,
{
    let scope = match write(None).await? {
        PolicyWrite::Written(result) => return Ok(result),
        PolicyWrite::NeedsStepUp { scope } => scope,
    };
    let proof = confirm(scope).await?;
    match write(Some(proof)).await? {
        PolicyWrite::Written(result) => Ok(result),
        PolicyWrite::NeedsStepUp { .. } => Err(LpmError::Env(
            "the server didn't accept the confirmation, or it expired before the policy was \
             sent. Nothing was changed. Run this command again to confirm once more."
                .into(),
        )),
    }
}

/// The policy as the confirmation's approval page is told it: the request
/// without the fields that address it, which the scope's digest doesn't
/// cover.
fn policy_for_approval(policy_body: &serde_json::Value) -> serde_json::Value {
    let mut policy = policy_body.clone();
    if let Some(fields) = policy.as_object_mut() {
        fields.remove("org");
        fields.remove("expectedPrincipalId");
    }
    policy
}

/// Has the user confirm that it's them before CI is given access to an env
/// project, and returns the proof the policy write carries. `access` is the
/// policy being confirmed, shown before the prompt, which names only the
/// project. `approval_policy` is the same policy for a browser approval's
/// page to list.
async fn confirm_ci_access(
    registry_client: &lpm_registry::RegistryClient,
    scope: &str,
    access: &[(&'static str, String)],
    approval_policy: &serde_json::Value,
    host: &dyn crate::EnvHost,
) -> Result<String, LpmError> {
    use std::io::IsTerminal as _;

    if !std::io::stdin().is_terminal() {
        return Err(LpmError::Env(
            "giving CI access to this env project needs a confirmation that it's you, which \
             needs an interactive terminal. Run this command in one, or add the policy on the \
             env project's Access page in the dashboard and then run this command again."
                .into(),
        ));
    }
    output::info("Giving CI access to this env project needs a confirmation that it's you.");
    for (label, value) in access {
        output::field(label, value);
    }
    crate::step_up::request_cli_step_up_proof(registry_client, scope, Some(approval_policy), host)
        .await
}

async fn create_oidc_policy(
    registry_url: &str,
    auth_token: &str,
    policy_body: &serde_json::Value,
    step_up_proof: Option<&str>,
) -> Result<PolicyWrite, LpmError> {
    let client = lpm_http::client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| LpmError::Network(format!("failed to build HTTP client: {error}")))?;
    let mut request = client
        .post(format!("{registry_url}/api/vault/oidc/policies"))
        .bearer_auth(auth_token)
        .json(policy_body)
        .timeout(std::time::Duration::from_secs(30));
    if let Some(proof) = step_up_proof {
        request = request.header(lpm_vault::sync::CLI_STEP_UP_HEADER_NAME, proof);
    }
    let response = request.send().await.map_err(|error| {
        LpmError::Network(format!(
            "failed to reach server: {}",
            lpm_http::display_error(&error)
        ))
    })?;
    if response.status() != reqwest::StatusCode::FORBIDDEN {
        return parse_authenticated_oidc_response(response)
            .await
            .map(PolicyWrite::Written);
    }
    let body: serde_json::Value =
        super::response::parse_capped_platform_json_or_unknown(response).await;
    let message = body["error"].as_str().unwrap_or("failed").to_string();
    if body["code"].as_str() != Some("step_up_required") {
        return Err(LpmError::Env(message));
    }
    match body["requiredScope"].as_str() {
        Some(scope) if is_oidc_policy_step_up_scope(scope) => Ok(PolicyWrite::NeedsStepUp {
            scope: scope.to_string(),
        }),
        _ => Err(LpmError::Env(
            "the server asked for a confirmation this LPM CLI doesn't recognize. Update it \
             with `lpm self-update`, or add the policy on the env project's Access page in \
             the dashboard and then run this command again."
                .into(),
        )),
    }
}

async fn list_oidc_policies(
    registry_url: &str,
    auth_token: &str,
    vault_id: &str,
    org: Option<&str>,
) -> Result<serde_json::Value, LpmError> {
    let client = lpm_http::client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| LpmError::Network(format!("failed to build HTTP client: {error}")))?;
    let mut request = client
        .get(format!("{registry_url}/api/vault/oidc/policies"))
        .query(&[("vaultId", vault_id)]);
    if let Some(org) = org {
        request = request.query(&[("org", org)]);
    }
    let response = request
        .bearer_auth(auth_token)
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await
        .map_err(|error| {
            LpmError::Network(format!(
                "failed to reach server: {}",
                lpm_http::display_error(&error)
            ))
        })?;
    parse_authenticated_oidc_response(response).await
}

/// `lpm env oidc list`
pub(super) async fn vars_oidc_list(
    registry_client: &lpm_registry::RegistryClient,
    args: &[&str],
    project_dir: &std::path::Path,
    json_output: bool,
) -> Result<(), LpmError> {
    let org = organization::selector(args)?;
    let vault_id = lpm_vault::vault_id::read_vault_id(project_dir)
        .ok_or_else(|| LpmError::Env("no vault configured".into()))?;
    let result =
        super::auth::execute_lpm_with_bearer(registry_client, |registry_url, auth_token| {
            let vault_id = vault_id.clone();
            async move { list_oidc_policies(&registry_url, &auth_token, &vault_id, org).await }
        })
        .await?;
    let policies = result["policies"]
        .as_array()
        .ok_or_else(|| LpmError::Env("invalid OIDC policy list response".into()))?;
    let policy_ids = policies
        .iter()
        .map(policy_id_from_response_for_list)
        .collect::<Result<Vec<_>, _>>()?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).unwrap_or_default()
        );
        return Ok(());
    }

    if policies.is_empty() {
        output::warn("no OIDC policies configured. Run 'lpm env oidc allow' to add one.");
        return Ok(());
    }

    println!();
    // Render a JSON array field as a comma-joined string. Empty array
    // or missing field collapses to an empty string; the display logic
    // below replaces empty with `"-"` rather than `"all"` so a policy
    // that's missing required fields doesn't read as "wide-open."
    fn render_strings(field: &serde_json::Value) -> String {
        field
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default()
    }
    for (policy, policy_id) in policies.iter().zip(&policy_ids) {
        let provider = policy["provider"].as_str().unwrap_or("?");
        let subject = policy["subject"].as_str().unwrap_or("?");
        let envs = render_strings(&policy["allowedEnvironments"]);
        let ee = if envs.is_empty() { "-" } else { &envs };
        let status = listed_status(policy);
        if provider == "vercel" {
            let (identity, builds) = vercel::listed(subject, policy["subjectLabel"].as_str())
                .unwrap_or_else(|| (format!("{subject} (unrecognized subject)"), "-".to_string()));
            println!(
                "{}",
                install_ui::terminal_line!(
                    "  {} {}\n      policy ID: {}\n      status:    {}\n      builds:    {}\n      envs:      [{}]",
                    install_ui::bold(provider),
                    identity,
                    policy_id,
                    status,
                    builds,
                    ee,
                )
            );
            continue;
        }
        let identity = match (provider, policy["repositoryId"].as_str()) {
            ("github", Some(id)) => format!("{subject} (repository ID {id})"),
            ("github", None) => format!("{subject} (repository ID missing, update required)"),
            _ => subject.to_string(),
        };
        let branches = render_strings(&policy["allowedBranches"]);
        let workflows = render_strings(&policy["allowedWorkflows"]);
        let events = render_strings(&policy["allowedEvents"]);
        let forks = policy["allowForks"].as_bool().unwrap_or(false);

        let bb = if branches.is_empty() { "-" } else { &branches };
        let ww = if workflows.is_empty() {
            "-"
        } else {
            &workflows
        };
        let ev = if events.is_empty() { "-" } else { &events };
        println!(
            "{}",
            install_ui::terminal_line!(
                "  {} {}\n      policy ID: {}\n      status:    {}\n      branches:  [{}]\n      envs:      [{}]\n      workflows: [{}]\n      events:    [{}]{}",
                install_ui::bold(provider),
                identity,
                policy_id,
                status,
                bb,
                ee,
                ww,
                ev,
                if forks {
                    "\n      forks:     allowed"
                } else {
                    ""
                },
            )
        );
    }
    println!();

    Ok(())
}

/// A listed policy's status. A policy an account recovery paused keeps its
/// settings, and running `allow` with them again resumes it.
fn listed_status(policy: &serde_json::Value) -> &'static str {
    if policy["disabledAt"].is_null() {
        "active"
    } else if policy["disabledReason"].as_str() == Some("account_recovery") {
        "paused by an account recovery; run `lpm env oidc allow` with the same settings to resume it"
    } else {
        "disabled"
    }
}

fn policy_id_from_response_for_list(policy: &serde_json::Value) -> Result<String, LpmError> {
    policy["id"]
        .as_str()
        .and_then(lpm_common::normalize_policy_id)
        .ok_or_else(|| {
            LpmError::Env(
                "the server returned an OIDC policy without a valid policy ID; rerun the command after the Registry is updated"
                    .into(),
            )
        })
}

/// `lpm env pull --oidc [--policy-id=<uuid>] [--env=<mode>] [--output=<file>]`
///
/// Exchange CI OIDC token for a short-lived LPM token, then pull vault secrets.
pub(super) async fn vars_oidc_pull(
    registry_client: &lpm_registry::RegistryClient,
    args: &[&str],
    project_dir: &std::path::Path,
    json_output: bool,
    host: &dyn crate::EnvHost,
) -> Result<(), LpmError> {
    registry_client.validate_base_url()?;

    let vault_id = resolve_oidc_pull_vault_id(project_dir)?;

    let registry_url = registry_client.base_url().to_owned();

    let mut env_mode: Option<&str> = None;
    let mut output_file: Option<&str> = None;
    let mut explicit_policy_id: Option<&str> = None;

    for arg in args {
        if *arg == "--oidc" {
            continue;
        } else if let Some(v) = arg.strip_prefix("--env=") {
            env_mode = Some(v);
        } else if let Some(v) = arg.strip_prefix("--output=") {
            output_file = Some(v);
        } else if let Some(v) = arg.strip_prefix("--policy-id=") {
            if explicit_policy_id.replace(v).is_some() {
                return Err(LpmError::Env(
                    "--policy-id may be supplied only once".into(),
                ));
            }
        } else {
            return Err(LpmError::Env(format!("unknown OIDC pull argument: {arg}")));
        }
    }
    if env_mode == Some("") {
        if !json_output {
            output::warn(
                "--env is empty, so the registry picks its default env. In a Vercel build, \
                 VERCEL_TARGET_ENV is empty unless the project exposes system environment \
                 variables to its builds.",
            );
        }
        env_mode = None;
    }
    let canonical_env = env_mode.map(|input| {
        let canonical = canonical_pull_env(project_dir, input);
        if canonical != input && !json_output {
            output::info(&format!("resolved \"{input}\" → canonical \"{canonical}\""));
        }
        canonical
    });
    let env_mode = canonical_env.as_deref();
    let policy_id = resolve_oidc_policy_id(explicit_policy_id)?;

    // The exchange is parsed once: the URL a Vercel token is checked against
    // is the one the request goes to.
    let exchange_url = reqwest::Url::parse(&format!(
        "{registry_url}{}",
        lpm_common::VAULT_OIDC_EXCHANGE_PATH
    ))
    .map_err(|error| LpmError::Env(format!("invalid registry URL: {error}")))?;

    // Get OIDC token from CI environment
    let oidc_token = get_ci_oidc_token(&exchange_url, host).await?;

    // Exchange OIDC token for short-lived LPM token. A loopback registry is
    // reached directly: a proxy has no business seeing the assertion.
    let mut builder = lpm_http::client_builder().redirect(reqwest::redirect::Policy::none());
    if exchange_url
        .host_str()
        .is_some_and(lpm_common::is_loopback_host)
    {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|error| LpmError::Network(format!("failed to build HTTP client: {error}")))?;
    let exchange_response = client
        .post(exchange_url.clone())
        .json(&build_oidc_exchange_body(
            &oidc_token,
            &vault_id,
            env_mode,
            &policy_id,
        ))
        .timeout(std::time::Duration::from_secs(30))
        .send()
        .await
        .map_err(|error| {
            LpmError::Network(format!(
                "OIDC exchange failed: {}",
                lpm_http::display_error(&error)
            ))
        })?;

    if exchange_response.status().is_redirection() {
        let status = exchange_response.status();
        let target = exchange_response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map_or_else(
                || "another location".to_string(),
                lpm_common::safe_url_origin,
            );
        return Err(LpmError::Env(format!(
            "OIDC exchange refused redirect (HTTP {}) to {target}; check the configured registry URL",
            status.as_u16()
        )));
    }
    if !exchange_response.status().is_success() {
        let body: serde_json::Value =
            super::response::parse_capped_platform_json_or_unknown(exchange_response).await;
        // The answer is the server's own text; it must not repeat the token.
        let server_text = |field: &str| {
            body[field]
                .as_str()
                .map(|text| lpm_registry::server_text(text, &[&oidc_token]))
        };
        let error = server_text("error")
            .filter(|error| !error.is_empty())
            .unwrap_or_else(|| "OIDC exchange failed".into());
        let hint = server_text("hint").unwrap_or_default();
        let code = body["code"].as_str().unwrap_or("");
        return Err(LpmError::Env(build_oidc_pull_error_message(
            &error, &hint, code,
        )));
    }

    let exchange_result: serde_json::Value =
        super::response::parse_capped_platform_json(exchange_response).await?;

    let lpm_token = exchange_result["token"]
        .as_str()
        .ok_or_else(|| LpmError::Env("missing token in OIDC response".into()))?;

    // Pull via CI escrow — server decrypts and returns plaintext secrets
    let (vars, env_name) = lpm_vault::sync::ci_pull(&registry_url, lpm_token, &vault_id, env_mode)
        .await
        .map_err(LpmError::Env)?;

    if let Some(file) = output_file {
        let content = format_oidc_dotenv(&vars, &env_name).map_err(LpmError::Env)?;
        let mut keys: Vec<&String> = vars.keys().collect();
        keys.sort();
        let destination = std::path::absolute(file)
            .map_err(|e| LpmError::Env(format!("failed to resolve {file}: {e}")))?;
        let write = lpm_common::project_secret::write_secret_file(
            project_dir,
            &destination,
            content.as_bytes(),
            lpm_common::project_secret::SecretFileOptions {
                ignore_file: lpm_common::project_secret::IgnoreFile::RepositoryExclude,
                on_ignore_failure: lpm_common::project_secret::IgnoreFailure::Refuse,
                existing: lpm_common::project_secret::Existing::Replace,
            },
        )
        .map_err(LpmError::from)?;

        if json_output {
            println!(
                "{}",
                serde_json::json!({
                    "env": env_name,
                    "count": keys.len(),
                    "to": file,
                    "warnings": write.warnings,
                })
            );
        } else {
            super::local::print_secret_file_warnings(&write.warnings);
            output::success_line(install_ui::terminal_line!(
                "wrote {} secret{} to {} (env: {})",
                install_ui::bold(&keys.len().to_string()),
                if keys.len() == 1 { "" } else { "s" },
                file,
                env_name,
            ));
        }
    } else if json_output {
        println!(
            "{}",
            serde_json::json!({ "env": env_name, "vars": vars, "count": vars.len() })
        );
    } else {
        output::success_line(install_ui::terminal_line!(
            "pulled {} secret{} via OIDC (env: {})",
            install_ui::bold(&vars.len().to_string()),
            if vars.len() == 1 { "" } else { "s" },
            env_name,
        ));
    }

    Ok(())
}

/// The env `input` names, as `lpm env oidc allow` and pushes store it: an
/// alias in the checkout's lpm.json resolves to its canonical name. Only
/// the `env` and `environments` fields are read, and loosely, so an lpm.json
/// a newer CLI wrote, or one whose other parts this checkout can't resolve,
/// still pulls; a name it can't resolve stays as given, and the registry
/// refuses a wrong one.
fn canonical_pull_env(project_dir: &std::path::Path, input: &str) -> String {
    let manifest = lpm_common::read_text_file_capped(
        &project_dir.join("lpm.json"),
        lpm_common::CONFIG_FILE_SIZE_CAP_BYTES,
    )
    .ok()
    .and_then(|text| {
        serde_json::from_str::<serde_json::Value>(lpm_common::strip_utf8_bom_str(&text)).ok()
    });
    let Some(manifest) = manifest else {
        return input.to_owned();
    };
    let env_map: std::collections::HashMap<String, String> = manifest["env"]
        .as_object()
        .map(|aliases| {
            aliases
                .iter()
                .filter_map(|(alias, path)| Some((alias.clone(), path.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    // Only the names of `environments` decide what a name resolves to, so
    // an entry a newer CLI shaped differently still counts.
    let environments =
        manifest["environments"]
            .as_object()
            .map(|entries| lpm_env::EnvironmentsConfig {
                envs: entries
                    .keys()
                    .map(|name| (name.clone(), lpm_env::EnvDefinition::File(String::new())))
                    .collect(),
            });
    lpm_env::resolver::resolve_checked(input, &env_map, environments.as_ref())
        .map_or_else(|_| input.to_owned(), |resolved| resolved.canonical)
}

fn format_oidc_dotenv(
    vars: &std::collections::HashMap<String, String>,
    env_name: &str,
) -> Result<String, String> {
    let rendered = lpm_env::try_format_env(
        vars,
        lpm_env::PrintFormat::Dotenv,
        &std::collections::HashSet::new(),
    )?;
    let mut content =
        format!("# LPM vault secrets (env: {env_name})\n# Pulled via OIDC CI escrow\n");
    content.push_str(&rendered);
    if !vars.is_empty() {
        content.push('\n');
    }
    Ok(content)
}

fn resolve_oidc_pull_vault_id(project_dir: &std::path::Path) -> Result<String, LpmError> {
    if let Ok(value) = std::env::var("LPM_VAULT_ID") {
        let vault_id = value.trim();
        if !vault_id.is_empty() {
            if !lpm_vault::vault_id::is_safe_vault_id(vault_id) {
                return Err(LpmError::Env(
                    "LPM_VAULT_ID is unsafe; use a vault ID without path separators, control \
                     characters, or path-traversal components."
                        .into(),
                ));
            }
            return Ok(vault_id.to_owned());
        }
    }

    lpm_vault::vault_id::read_vault_id(project_dir).ok_or_else(|| {
        LpmError::Env(
            "no vault configured. Set a non-empty LPM_VAULT_ID or add `vault` to lpm.json".into(),
        )
    })
}

/// Get the OIDC token from the CI environment for the env-vault flow.
///
/// Audience is `https://lpm.dev` (the vault verifier rejects anything else).
/// Honors `LPM_OIDC_TOKEN` (canonical), GitHub Actions runtime, the legacy
/// `LPM_GITLAB_OIDC_TOKEN` alias, and a Vercel build's token re-issued for
/// LPM, which goes only to LPM's own exchange. A connection that fails stays
/// a network error, and a token that can't be had an OIDC one.
async fn get_ci_oidc_token(
    exchange_url: &reqwest::Url,
    host: &dyn crate::EnvHost,
) -> Result<String, LpmError> {
    host.resolve_vault_exchange_jwt(exchange_url)
        .await
        .map_err(|error| match error {
            LpmError::Network(_) | LpmError::Oidc(_) => error,
            other => LpmError::Env(format!("{other}")),
        })
}

/// Map a server-side error response from `POST /api/vault/oidc` to a
/// user-facing message with a code-specific remediation hint appended.
///
/// The mint endpoint returns a stable machine-readable `code` on
/// every 403/429; this CLI maps each code to an actionable next
/// step so CI logs surface "what to do" rather than just "what failed."
///
/// Precedence:
///   1. If the server sent a `hint` field, use it verbatim.
///   2. Else if the code matches a known taxonomy entry, use the
///      CLI-side mapping.
///   3. Else emit just the server's `error` string.
fn build_oidc_pull_error_message(error: &str, hint: &str, code: &str) -> String {
    let code_hint = match code {
        "policy_not_found" => Some(
            "No OIDC policy matches this selector and CI identity. Verify \
             LPM_OIDC_POLICY_ID with `lpm env oidc list`, or create a policy with \
             `lpm env oidc allow`.",
        ),
        "policy_selector_required" | "policy_selector_invalid" | "policy_ambiguous" => Some(
            "Set LPM_OIDC_POLICY_ID to the policy ID shown by `lpm env oidc allow` or \
             `lpm env oidc list`, or pass --policy-id=<uuid>.",
        ),
        "policy_misconfigured" => Some(
            "The OIDC policy exists but is missing required fields (likely a pre-migration \
             row). Inspect it with `lpm env oidc list`, then replace it with the complete \
             `lpm env oidc allow` command. Owners and admins of an organization project can \
             also replace it on the project's Access tab in the dashboard.",
        ),
        "branch_not_allowed" => Some(
            "The branch claim from your CI's OIDC token isn't in the policy's allowedBranches. \
             Inspect the complete policy with `lpm env oidc list`, then review \
             `lpm env oidc allow --help` before deliberately replacing its allowlists.",
        ),
        "env_not_allowed" => Some(
            "The requested env isn't in the policy's allowedEnvironments. Inspect the complete \
             policy with `lpm env oidc list`, then review `lpm env oidc allow --help` before \
             deliberately replacing its allowlists.",
        ),
        "ref_type_not_allowed" => Some(
            "The GitLab OIDC token identifies a tag or another non-branch ref. Branch allowlists \
             authorize branch pipelines only; run this job from an allowed branch.",
        ),
        "workflow_not_allowed" => Some(
            "The workflow file that minted this token isn't in the policy's allowedWorkflows. \
             Inspect the complete policy with `lpm env oidc list`, then review \
             `lpm env oidc allow --help` before deliberately replacing its allowlists.",
        ),
        "event_not_allowed" => Some(
            "The CI event_name that triggered this run isn't in the policy's allowedEvents. \
             Inspect the complete policy with `lpm env oidc list`, then review \
             `lpm env oidc allow --help` before deliberately replacing its allowlists. \
             Fork-triggerable pull_request_target events run with base-repository secrets, \
             so authorize them only after reviewing that complete policy.",
        ),
        "missing_branch_claim" => Some(
            "The OIDC token from your CI provider has no branch claim. Confirm your provider \
             sets the ref/branch claim correctly (GitHub Actions does by default; some \
             self-hosted runners may not).",
        ),
        "rate_limited" => Some(
            "Rate limit exceeded on /api/vault/oidc. Retry after the Retry-After interval. \
             If this is a sustained issue, check whether multiple CI jobs share a runner IP.",
        ),
        _ => None,
    };
    match (hint.is_empty(), code_hint) {
        (false, _) => format!("{error}\n  Hint: {hint}"),
        (true, Some(h)) => format!("{error}\n  Hint: {h}"),
        (true, None) => error.to_string(),
    }
}

#[cfg(test)]
mod oidc_error_hint_tests {
    use std::collections::{HashMap, HashSet};

    use super::{
        build_oidc_exchange_body, build_oidc_pull_error_message, format_oidc_dotenv, vars_oidc_pull,
    };

    #[tokio::test]
    async fn oidc_pull_rejects_cleartext_non_loopback_registry_before_local_resolution() {
        let project = tempfile::tempdir().unwrap();
        let client = lpm_registry::RegistryClient::new().with_base_url("http://192.0.2.1:3000");

        let error = vars_oidc_pull(&client, &[], project.path(), false, &crate::TestEnvHost)
            .await
            .expect_err("cleartext non-loopback Registry must be rejected");

        let message = error.to_string();
        assert!(message.contains("HTTPS"), "unexpected error: {message}");
        assert!(
            !message.contains("no vault configured"),
            "transport validation must run before vault resolution: {message}"
        );
    }

    #[test]
    fn oidc_pull_transport_accepts_secure_loopback_and_explicitly_insecure_registries() {
        let clients = [
            lpm_registry::RegistryClient::new().with_base_url("https://registry.example"),
            lpm_registry::RegistryClient::new().with_base_url("http://127.0.0.1:3000"),
            lpm_registry::RegistryClient::new()
                .with_base_url("http://registry.example")
                .with_insecure(true),
        ];

        for client in clients {
            client
                .validate_base_url()
                .expect("OIDC pull transport should accept this Registry URL");
        }
    }

    #[test]
    fn default_exchange_request_omits_the_optional_environment() {
        let body = build_oidc_exchange_body(
            "oidc-token",
            "vault-id",
            None,
            "00000000-0000-4000-8000-000000000001",
        );

        assert!(!body.as_object().unwrap().contains_key("env"));
    }

    #[test]
    fn oidc_dotenv_output_round_trips_every_supported_value_character() {
        let vars = HashMap::from([
            ("TAB".to_owned(), "\tleading and trailing\t".to_owned()),
            ("CR".to_owned(), "left\rright".to_owned()),
            ("LF".to_owned(), "left\nright".to_owned()),
            (
                "QUOTES".to_owned(),
                "say \"hello\" and 'goodbye'".to_owned(),
            ),
            ("SLASH".to_owned(), r"C:\vault\secret".to_owned()),
            ("DOLLAR".to_owned(), "$TOKEN".to_owned()),
            ("BACKTICK".to_owned(), "`command`".to_owned()),
        ]);

        let output = format_oidc_dotenv(&vars, "production")
            .expect("all values should serialize losslessly");
        let parsed = lpm_runner::dotenv::parse_env_str(&output);

        assert_eq!(parsed, vars);
        assert_eq!(
            lpm_env::format_env(&vars, lpm_env::PrintFormat::Dotenv, &HashSet::new()),
            output.lines().skip(2).collect::<Vec<_>>().join("\n")
        );

        let unquotable = HashMap::from([(
            "BAD_SECRET".to_owned(),
            "it's `token` and \\n literal".to_owned(),
        )]);
        let err = format_oidc_dotenv(&unquotable, "production")
            .expect_err("unquotable value must fail closed before replacing file");
        assert!(err.contains("BAD_SECRET"), "{err}");
        assert!(!err.contains("token"), "{err}");
    }

    #[test]
    fn server_hint_takes_precedence_over_code_mapping() {
        let msg = build_oidc_pull_error_message(
            "Env not authorized",
            "Run: lpm env oidc allow --env=production",
            "env_not_allowed",
        );
        // Server-supplied `hint` wins; CLI-side mapping is not appended on top.
        assert!(msg.contains("Run: lpm env oidc allow --env=production"));
        // The branch_not_allowed string from the CLI mapping must not leak in.
        assert!(!msg.contains("allowedBranches"));
    }

    #[test]
    fn policy_misconfigured_names_the_commands_and_the_organization_access_tab() {
        let msg = build_oidc_pull_error_message(
            "OIDC policy is misconfigured (no allowed branches set).",
            "",
            "policy_misconfigured",
        );
        assert!(msg.contains("OIDC policy is misconfigured"));
        assert!(msg.contains("lpm env oidc list"), "{msg}");
        assert!(msg.contains("lpm env oidc allow"), "{msg}");
        assert!(msg.contains("Access tab"), "{msg}");
        assert!(!msg.contains("/dashboard/vaults"), "{msg}");
    }

    #[test]
    fn provider_neutral_codes_do_not_invent_github_flags_without_server_hint() {
        for code in [
            "policy_not_found",
            "branch_not_allowed",
            "env_not_allowed",
            "ref_type_not_allowed",
        ] {
            let message = build_oidc_pull_error_message("not allowed", "", code);
            assert!(!message.contains("--repo"), "{code}: {message}");
            assert!(!message.contains("--workflow"), "{code}: {message}");
        }
    }

    #[test]
    fn gitlab_non_branch_ref_code_explains_branch_only_policy() {
        let message =
            build_oidc_pull_error_message("Ref type not authorized", "", "ref_type_not_allowed");
        assert!(message.contains("tag"));
        assert!(message.contains("branch pipelines only"));
    }

    #[test]
    fn workflow_not_allowed_requires_complete_policy_review() {
        let msg =
            build_oidc_pull_error_message("Workflow not authorized", "", "workflow_not_allowed");
        assert!(msg.contains("lpm env oidc list"));
        assert!(msg.contains("lpm env oidc allow --help"));
        assert!(msg.contains("allowedWorkflows"));
    }

    #[test]
    fn complete_policy_denials_require_review_instead_of_authorizing_the_denied_claim() {
        for code in ["workflow_not_allowed", "event_not_allowed"] {
            let message = build_oidc_pull_error_message("not allowed", "", code);
            assert!(message.contains("lpm env oidc list"), "{code}: {message}");
            assert!(
                message.contains("lpm env oidc allow --help"),
                "{code}: {message}"
            );
            assert!(!message.contains("Add it:"), "{code}: {message}");
            assert!(!message.contains("--allow-forks"), "{code}: {message}");
        }
    }

    #[test]
    fn event_not_allowed_warns_about_fork_triggerable_events() {
        let msg = build_oidc_pull_error_message("Event not allowed", "", "event_not_allowed");
        assert!(!msg.contains("--allow-forks"));
        assert!(msg.contains("pull_request_target"), "{msg}");
        assert!(msg.contains("lpm env oidc list"));
    }

    #[test]
    fn rate_limited_mentions_retry_after() {
        let msg = build_oidc_pull_error_message("rate limited", "", "rate_limited");
        assert!(msg.contains("Retry-After"));
    }

    #[test]
    fn unknown_code_falls_through_to_raw_error() {
        let msg = build_oidc_pull_error_message("Something failed", "", "totally_unknown");
        // No "Hint:" prefix because neither server-hint nor known-code matched.
        assert_eq!(msg, "Something failed");
    }

    #[test]
    fn no_code_no_hint_yields_raw_error() {
        let msg = build_oidc_pull_error_message("Boom", "", "");
        assert_eq!(msg, "Boom");
    }
}

#[cfg(test)]
mod policy_id_tests {
    use super::resolve_oidc_policy_id;

    #[test]
    fn a_policy_id_of_another_uuid_version_is_refused_as_not_version_4() {
        let error = resolve_oidc_policy_id(Some("018f3b0c-6d2a-7c1e-9a4b-1f2e3d4c5b6a"))
            .expect_err("a version 7 UUID is not a policy ID")
            .to_string();

        assert!(error.contains("version 4 UUID"), "{error}");
    }

    #[test]
    fn a_version_4_policy_id_is_accepted_and_lowercased() {
        let id = resolve_oidc_policy_id(Some(" 3F2B8C1E-9A4D-4C6B-8E21-5D7F0A9B1C23 "))
            .expect("a version 4 UUID is a policy ID");

        assert_eq!(id, "3f2b8c1e-9a4d-4c6b-8e21-5d7f0a9b1c23");
    }
}

#[cfg(test)]
mod policy_step_up_tests {
    use super::{
        PolicyWrite, create_oidc_policy, is_oidc_policy_step_up_scope,
        write_policy_with_confirmation,
    };
    use lpm_common::LpmError;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SCOPE: &str = "vault:oidc-policy:3f2b8c1e-9a4d-4c6b-8e21-5d7f0a9b1c23:\
        9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn policy() -> serde_json::Value {
        serde_json::json!({ "vaultId": "vault", "provider": "github", "subject": "o/r" })
    }

    async fn server_answering(status: u16, body: serde_json::Value) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/vault/oidc/policies"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&server)
            .await;
        server
    }

    #[test]
    fn the_approval_is_told_the_policy_without_the_fields_that_address_it() {
        let body = serde_json::json!({
            "vaultId": "vault",
            "provider": "github",
            "subject": "repo:acme/api",
            "allowForks": false,
            "org": "acme",
            "expectedPrincipalId": "principal",
        });

        assert_eq!(
            super::policy_for_approval(&body),
            serde_json::json!({
                "vaultId": "vault",
                "provider": "github",
                "subject": "repo:acme/api",
                "allowForks": false,
            })
        );
    }

    #[test]
    fn only_an_oidc_policy_scope_for_one_project_and_policy_is_recognized() {
        assert!(is_oidc_policy_step_up_scope(SCOPE));
        let project = "3f2b8c1e-9a4d-4c6b-8e21-5d7f0a9b1c23";
        let digest = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        for scope in [
            format!("vault:oidc-policy:{project}"),
            format!("vault:oidc-policy:{project}:{}", &digest[1..]),
            format!("vault:oidc-policy:{project}:{}", digest.to_uppercase()),
            format!("vault:oidc-policy:{}:{digest}", project.replace('-', "")),
            format!("vault:oidc-policy:{project}:{digest}:extra"),
            format!("vault:public-key:rotate:{project}:{digest}"),
            format!("vault:oidc-policy:{project}:{digest}\n"),
            format!("vault:oidc-policy:{}:{digest}", project.to_uppercase()),
            format!("vault:oidc-policy:3f2b8c1e9-a4d-4c6b-8e21-5d7f0a9b1c23:{digest}"),
            String::new(),
        ] {
            assert!(!is_oidc_policy_step_up_scope(&scope), "{scope}");
        }
    }

    /// Runs the confirmation flow against scripted answers, and returns its
    /// result with the proof each write carried.
    async fn confirmation_flow(
        answers: Vec<Result<PolicyWrite, LpmError>>,
        confirmation: Result<String, LpmError>,
    ) -> (Result<serde_json::Value, LpmError>, Vec<Option<String>>) {
        let answers = std::sync::Mutex::new(std::collections::VecDeque::from(answers));
        let writes = std::sync::Mutex::new(Vec::new());
        let result = write_policy_with_confirmation(
            |proof| {
                writes.lock().unwrap().push(proof);
                let answer = answers
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("an unexpected write");
                async move { answer }
            },
            |scope| async move {
                assert_eq!(scope, SCOPE);
                confirmation
            },
        )
        .await;
        (result, writes.into_inner().unwrap())
    }

    fn needs_step_up() -> PolicyWrite {
        PolicyWrite::NeedsStepUp {
            scope: SCOPE.into(),
        }
    }

    #[tokio::test]
    async fn a_policy_the_server_takes_at_once_asks_for_nothing() {
        let written = serde_json::json!({ "policyId": "id" });
        let (result, writes) = confirmation_flow(
            vec![Ok(PolicyWrite::Written(written.clone()))],
            Err(LpmError::Env("the user must not be asked".into())),
        )
        .await;

        assert_eq!(result.unwrap(), written);
        assert_eq!(writes, [None]);
    }

    #[tokio::test]
    async fn a_confirmed_policy_is_written_once_more_with_the_proof() {
        let written = serde_json::json!({ "policyId": "id" });
        let (result, writes) = confirmation_flow(
            vec![
                Ok(needs_step_up()),
                Ok(PolicyWrite::Written(written.clone())),
            ],
            Ok("proof".into()),
        )
        .await;

        assert_eq!(result.unwrap(), written);
        assert_eq!(writes, [None, Some("proof".into())]);
    }

    #[tokio::test]
    async fn a_second_refusal_ends_the_attempt_without_asking_again() {
        let (result, writes) = confirmation_flow(
            vec![Ok(needs_step_up()), Ok(needs_step_up())],
            Ok("proof".into()),
        )
        .await;

        let error = result.unwrap_err().to_string();
        assert!(error.contains("didn't accept the confirmation"), "{error}");
        assert_eq!(writes, [None, Some("proof".into())]);
    }

    #[tokio::test]
    async fn a_refused_confirmation_writes_nothing_more() {
        let (result, writes) = confirmation_flow(
            vec![Ok(needs_step_up())],
            Err(LpmError::Env("confirmation refused".into())),
        )
        .await;

        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("confirmation refused")
        );
        assert_eq!(writes, [None]);
    }

    #[tokio::test]
    async fn a_step_up_refusal_names_the_scope_to_confirm() {
        let server = server_answering(
            403,
            serde_json::json!({
                "error": "confirm it's you",
                "code": "step_up_required",
                "requiredScope": SCOPE,
            }),
        )
        .await;

        let answer = create_oidc_policy(&server.uri(), "token", &policy(), None)
            .await
            .unwrap();

        assert!(
            matches!(&answer, PolicyWrite::NeedsStepUp { scope } if scope == SCOPE),
            "{answer:?}"
        );
    }

    #[tokio::test]
    async fn a_step_up_refusal_for_another_kind_of_scope_is_not_confirmed() {
        for scope in [
            serde_json::json!("vault:public-key:set:abc"),
            serde_json::Value::Null,
        ] {
            let server = server_answering(
                403,
                serde_json::json!({
                    "error": "confirm it's you",
                    "code": "step_up_required",
                    "requiredScope": scope,
                }),
            )
            .await;

            let error = create_oidc_policy(&server.uri(), "token", &policy(), None)
                .await
                .unwrap_err();

            assert!(error.to_string().contains("doesn't recognize"), "{error}");
        }
    }

    #[tokio::test]
    async fn another_refusal_is_reported_in_the_servers_words() {
        let server = server_answering(403, serde_json::json!({ "error": "Not an admin" })).await;

        let error = create_oidc_policy(&server.uri(), "token", &policy(), None)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("Not an admin"), "{error}");
    }

    #[tokio::test]
    async fn the_proof_travels_in_the_step_up_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/vault/oidc/policies"))
            .and(header("X-LPM-Step-Up-Proof", "proof-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "status": "ok", "policyId": "id" })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let answer = create_oidc_policy(&server.uri(), "token", &policy(), Some("proof-token"))
            .await
            .unwrap();

        assert!(
            matches!(&answer, PolicyWrite::Written(body) if body["policyId"] == "id"),
            "{answer:?}"
        );
    }

    #[tokio::test]
    async fn oidc_policy_clients_refuse_redirects_without_forwarding_credentials_or_body() {
        let first = MockServer::start().await;
        let second = MockServer::start().await;
        let target = format!("{}/collect", second.uri());
        Mock::given(method("POST"))
            .and(path("/api/vault/oidc/policies"))
            .respond_with(ResponseTemplate::new(307).insert_header("location", target.as_str()))
            .mount(&first)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/vault/oidc/policies"))
            .respond_with(ResponseTemplate::new(308).insert_header("location", target.as_str()))
            .mount(&first)
            .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&second)
            .await;

        let create_err = create_oidc_policy(&first.uri(), "bearer", &policy(), Some("proof"))
            .await
            .expect_err("307 on create_oidc_policy must fail");
        assert!(
            create_err.to_string().contains("redirect (HTTP 307)"),
            "{create_err}"
        );

        let list_err = super::list_oidc_policies(&first.uri(), "bearer", "vault-1", None)
            .await
            .expect_err("308 on list_oidc_policies must fail");
        assert!(
            list_err.to_string().contains("redirect (HTTP 308)"),
            "{list_err}"
        );
        second.verify().await;
    }
}
