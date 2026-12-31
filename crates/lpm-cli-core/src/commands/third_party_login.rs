use crate::commands::web_auth;
use crate::prompt::PromptResultExt as _;
use crate::{auth, install_ui};
use lpm_common::LpmError;
use std::io::IsTerminal;
use std::time::Duration;

const NPM_REGISTRY_URL: &str = "https://registry.npmjs.org";
const NPM_DISPLAY: &str = "npmjs.org";
const GITHUB_DISPLAY: &str = "github.com";
const GITLAB_DISPLAY: &str = "gitlab.com";

fn can_prompt_interactively(json_output: bool, stdin_is_tty: bool, stderr_is_tty: bool) -> bool {
    !json_output && stdin_is_tty && stderr_is_tty
}

fn interactive_prompt_available(json_output: bool) -> bool {
    can_prompt_interactively(
        json_output,
        std::io::stdin().is_terminal(),
        std::io::stderr().is_terminal(),
    )
}

/// `lpm login --socket`: checks the token with Socket.dev and stores it.
/// Which Socket.dev checks run is up to `lpm config socket`.
pub async fn run_socket(token: Option<String>, json_output: bool) -> Result<(), LpmError> {
    let token = match token {
        Some(token) => token,
        None if interactive_prompt_available(json_output) => {
            cliclack::password("Socket.dev API token (an organization token with packages:list)")
                .validate(|value: &String| reject_blank_token(value))
                .interact()
                .map_prompt_err(|e| {
                    LpmError::Io(std::io::Error::new(
                        e.kind(),
                        format!("token prompt failed: {e}"),
                    ))
                })?
        }
        None => {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::MissingRequiredArgument,
                message: "pass the Socket.dev API token with `--token`, or set SOCKET_CLI_API_TOKEN instead of storing one".to_string(),
            });
        }
    };
    let token = token.trim();
    if token.is_empty() {
        return Err(empty_token_error());
    }
    let organization = crate::socket_dev::login_organization(token)
        .await
        .map_err(|reason| LpmError::Skills(format!("Socket.dev refused the token: {reason}")))?;
    let backend = auth::set_socket_token_with_backend(token)
        .map_err(|e| LpmError::CredentialStorage(format!("failed to store token: {e}")))?;
    crate::dependency_skills::socket_credentials_changed();
    crate::socket_dev::credentials_changed();
    let storage = auth::AuthStorageStatus::from_backend(backend);
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "provider": "socket",
                "organization": organization,
                "storage_backend": storage.backend_json_value(),
                "storage_degraded": storage.degraded,
            }))
            .map_err(LpmError::Json)?
        );
    } else {
        install_ui::done_untrusted(&format!("Socket.dev token stored for {organization}"));
        install_ui::detail("Choose which Socket.dev checks run with `lpm config socket`");
        render_storage_backend(storage);
    }
    Ok(())
}

/// `lpm login --vercel`: checks a Vercel access token with Vercel and stores
/// it for the `vercel` remote cache provider. Once LPM's "Sign in with
/// Vercel" app may use Remote Cache, a terminal without `--token` logs in in
/// the browser instead. A login, even one that fails partway, makes the
/// recorded remote cache checks stand for no one.
pub async fn run_vercel(token: Option<String>, json_output: bool) -> Result<(), LpmError> {
    let result = log_in_to_vercel(token, json_output).await;
    crate::commands::remote_cache::forget_session_checks();
    result
}

async fn log_in_to_vercel(token: Option<String>, json_output: bool) -> Result<(), LpmError> {
    use crate::vercel::{self, StoredLogin};

    let base = vercel::api_base().map_err(LpmError::Config)?;
    let interactive = interactive_prompt_available(json_output);
    let path = vercel_login_path(
        token,
        interactive,
        &base,
        vercel::oauth::client_id(),
        cfg!(debug_assertions),
    )?;
    let (login, described) = match path {
        VercelLoginPath::Token(token) => vercel_token_login(&base, token).await?,
        VercelLoginPath::Browser(client_id) => vercel_browser_login(&base, &client_id).await?,
        VercelLoginPath::Paste => {
            install_ui::detail_untrusted(&format!(
                "Create an access token at {}, scoped to the team whose Remote Cache to use",
                vercel::TOKENS_PAGE
            ));
            // The page needs a signed-in browser; a terminal without one
            // still has the address above.
            let _ = open::that_detached(vercel::TOKENS_PAGE);
            let token = cliclack::password("Vercel access token")
                .validate(|value: &String| reject_blank_token(value))
                .interact()
                .map_prompt_err(|e| {
                    LpmError::Io(std::io::Error::new(
                        e.kind(),
                        format!("token prompt failed: {e}"),
                    ))
                })?;
            vercel_token_login(&base, token).await?
        }
    };
    let backend = vercel::with_login_lock(async { vercel::store_login(&login) })
        .await
        .map_err(|e| {
            LpmError::CredentialStorage(format!("failed to store the Vercel login: {e}"))
        })?;
    let storage = auth::AuthStorageStatus::from_backend(backend);
    let account = login.account();
    let method = match login {
        StoredLogin::Token { .. } => "token",
        StoredLogin::Oauth { .. } => "browser",
    };
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "success": true,
                "provider": "vercel",
                "method": method,
                "user": account.username,
                "team": account.team,
                "teams": described.teams,
                "remote_cache": described.remote_cache,
                "storage_backend": storage.backend_json_value(),
                "storage_degraded": storage.degraded,
            }))
            .map_err(LpmError::Json)?
        );
        return Ok(());
    }
    install_ui::done_untrusted(&format!("Vercel login stored for {}", login.describe()));
    match (&account.team, described.remote_cache.as_deref()) {
        (Some(team), Some("enabled")) => {
            install_ui::detail_untrusted(&format!("Remote Cache is enabled for {}", team.slug));
        }
        (Some(team), Some(status)) => install_ui::warn_untrusted(&format!(
            "Vercel Remote Cache is {} for {}; turn it on in the team's settings",
            status.replace('_', " "),
            team.slug
        )),
        _ => {}
    }
    install_ui::detail(
        "Use it in a project with `lpm config vercel`, or set remoteCache.provider to \"vercel\" in lpm.json",
    );
    render_storage_backend(storage);
    Ok(())
}

/// How `lpm login --vercel` gets its token.
#[derive(Debug, PartialEq, Eq)]
enum VercelLoginPath {
    Token(String),
    /// The browser login with LPM's "Sign in with Vercel" app, by client ID.
    Browser(String),
    /// Vercel's token page, then a hidden prompt.
    Paste,
}

/// The login LPM stores goes only to Vercel's own API, so it checks the
/// token there; only a debug build, for tests (`allow_override`), checks one
/// with an `LPM_VERCEL_API_URL` override, and only one from `--token`, since
/// a terminal without one logs in on vercel.com.
fn vercel_login_path(
    token: Option<String>,
    interactive: bool,
    base: &str,
    client_id: Option<String>,
    allow_override: bool,
) -> Result<VercelLoginPath, LpmError> {
    let overridden = base != crate::vercel::API;
    if overridden && !allow_override {
        return Err(LpmError::Config(format!(
            "{} is set, and LPM checks the Vercel token it stores only with Vercel's own API; unset it to log in, or set TURBO_TOKEN for that endpoint instead",
            crate::vercel::API_OVERRIDE
        )));
    }
    if let Some(token) = token {
        return Ok(VercelLoginPath::Token(token));
    }
    if !interactive {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::MissingRequiredArgument,
            message: "pass a Vercel access token with `--token`, or set TURBO_TOKEN instead of storing one".to_string(),
        });
    }
    if overridden {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::MissingRequiredArgument,
            message: format!(
                "{} points away from Vercel's API; pass that API's token with `--token`",
                crate::vercel::API_OVERRIDE
            ),
        });
    }
    Ok(client_id.map_or(VercelLoginPath::Paste, VercelLoginPath::Browser))
}

async fn vercel_token_login(
    base: &str,
    token: String,
) -> Result<(crate::vercel::StoredLogin, crate::vercel::TokenDescription), LpmError> {
    let token = token.trim();
    if token.is_empty() {
        return Err(empty_token_error());
    }
    if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: "a Vercel access token is printable ASCII with no spaces".into(),
        });
    }
    let described = describe_vercel_token(base, token).await?;
    let login = crate::vercel::StoredLogin::Token {
        token: token.to_owned(),
        account: crate::vercel::Account {
            username: described.username.clone(),
            team: described.scoped_team.clone(),
        },
    };
    Ok((login, described))
}

async fn describe_vercel_token(
    base: &str,
    token: &str,
) -> Result<crate::vercel::TokenDescription, LpmError> {
    crate::vercel::describe_token(base, token)
        .await
        .map_err(|error| match error {
            crate::vercel::ApiError::Unreachable(message) => LpmError::Network(message),
            crate::vercel::ApiError::Refused(reason)
            | crate::vercel::ApiError::NotFound(reason) => {
                LpmError::Forbidden(format!("Vercel refused the token: {reason}"))
            }
            crate::vercel::ApiError::Failed(reason) => {
                LpmError::Network(format!("Vercel's answer couldn't be used: {reason}"))
            }
        })
}

/// The browser login: the user approves a code on vercel.com, and picks the
/// team projects use when their lpm.json names none.
async fn vercel_browser_login(
    base: &str,
    client_id: &str,
) -> Result<(crate::vercel::StoredLogin, crate::vercel::TokenDescription), LpmError> {
    use crate::vercel::oauth;

    let device = oauth::start_device_login(base, client_id)
        .await
        .map_err(LpmError::BrowserAuth)?;
    let page = device
        .verification_uri_complete
        .as_deref()
        .unwrap_or(&device.verification_uri);
    install_ui::detail_untrusted(&format!(
        "Open {} and confirm the code {}",
        device.verification_uri, device.user_code
    ));
    let _ = open::that_detached(page);
    let tokens = oauth::finish_device_login(base, client_id, &device)
        .await
        .map_err(LpmError::BrowserAuth)?;
    let refresh_token = tokens.refresh_token.ok_or_else(|| {
        LpmError::BrowserAuth("Vercel's login gave no refresh token to keep the login with".into())
    })?;
    let described = describe_vercel_token(base, &tokens.access_token).await?;
    let team = match described.teams.as_slice() {
        [] => None,
        [only] => Some(only.clone()),
        teams => {
            let mut select = cliclack::select(
                "Which team's Remote Cache should projects use when their lpm.json names none?",
            );
            for (index, team) in teams.iter().enumerate() {
                select = select.item(index, &team.slug, "");
            }
            let none = teams.len();
            select = select.item(none, "None", "name the team in each project");
            let chosen = select.interact().map_err(|e| {
                LpmError::Io(std::io::Error::new(
                    e.kind(),
                    format!("team prompt failed: {e}"),
                ))
            })?;
            teams.get(chosen).cloned()
        }
    };
    let login = crate::vercel::StoredLogin::Oauth {
        access_token: tokens.access_token,
        expires_at: tokens.expires_at,
        refresh_token,
        client_id: client_id.to_owned(),
        account: crate::vercel::Account {
            username: described.username.clone(),
            team,
        },
    };
    Ok((login, described))
}

/// `client` is the registry client the web login's requests take their
/// `.npmrc` TLS settings from; a token given outright needs no request.
pub async fn run_npm(
    client: &lpm_registry::RegistryClient,
    token: Option<String>,
    json_output: bool,
) -> Result<(), LpmError> {
    if let Some(token) = token {
        return store_builtin_token(
            NPM_DISPLAY,
            &token,
            "explicit-token",
            json_output,
            true,
            auth::set_npm_token_with_backend,
        );
    }
    if let Some(token) = env_npm_token() {
        return store_builtin_token(
            NPM_DISPLAY,
            &token,
            "env:NPM_TOKEN",
            json_output,
            true,
            auth::set_npm_token_with_backend,
        );
    }

    if json_output || !web_auth::terminal_is_interactive() {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::MissingRequiredArgument,
            message: "npm web login requires an interactive terminal. Run `lpm login --npm` in a TTY, pass `--token <token>`, or set NPM_TOKEN.".into(),
        });
    }

    let current_dir = std::env::current_dir().map_err(LpmError::Io)?;
    let tls = crate::commands::registry_reads::registry_client_for_directory(
        client,
        &current_dir,
        crate::commands::registry_reads::RegistryReads::NONE,
        json_output,
    )?;
    let http = npm_web_auth_client(tls.tls_client_builder_for(NPM_REGISTRY_URL).await?)?;
    let challenge = web_auth::fetch_npm_web_login_challenge(&http, NPM_REGISTRY_URL).await?;
    let token = web_auth::complete_web_auth_challenge(
        &tls,
        &challenge,
        "log in",
        json_output,
        true,
        Duration::from_secs(5 * 60),
        Duration::from_secs(1),
    )
    .await?;

    let storage_backend = auth::set_npm_token_with_backend(&token)
        .map_err(|e| LpmError::CredentialStorage(format!("failed to store npm token: {e}")))?;
    auth::clear_token_expiry(NPM_DISPLAY);

    if json_output {
        print_success_json(
            NPM_DISPLAY,
            "npm-web",
            true,
            Some(auth::AuthStorageStatus::from_backend(storage_backend)),
        );
    } else {
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Logged in to {} with npm web auth",
            install_ui::bold(NPM_DISPLAY)
        ));
        render_storage_backend(auth::AuthStorageStatus::from_backend(storage_backend));
    }

    Ok(())
}

pub fn run_github(
    token: Option<String>,
    save_env_token: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    if let Some(token) = token {
        return store_builtin_token(
            GITHUB_DISPLAY,
            &token,
            "explicit-token",
            json_output,
            true,
            auth::set_github_token_with_backend,
        );
    }

    if save_env_token {
        let credential = auth::resolve_github_environment_credential().ok_or(
            LpmError::CredentialImportUnavailable {
                command: "lpm login --github --save-env-token",
                expected: "GITHUB_TOKEN",
            },
        )?;
        let source = credential.source();
        return credential.with_exposed_token(|token| {
            store_builtin_token(
                GITHUB_DISPLAY,
                token,
                source.as_json_value(),
                json_output,
                true,
                auth::set_github_token_with_backend,
            )
        });
    }

    let credential = auth::resolve_github_credential().ok_or_else(|| {
        LpmError::CredentialRequired(
            "GitHub Packages auth is not available. Set GITHUB_TOKEN, run `gh auth login --hostname github.com`, or pass `--token <token>`.".into(),
        )
    })?;
    report_available_auth(GITHUB_DISPLAY, credential.source(), json_output);

    Ok(())
}

pub fn run_gitlab(
    token: Option<String>,
    save_env_token: bool,
    json_output: bool,
) -> Result<(), LpmError> {
    if let Some(token) = token {
        return store_builtin_token(
            GITLAB_DISPLAY,
            &token,
            "explicit-token",
            json_output,
            true,
            auth::set_gitlab_token_with_backend,
        );
    }

    if save_env_token {
        let credential = auth::resolve_gitlab_environment_credential().ok_or(
            LpmError::CredentialImportUnavailable {
                command: "lpm login --gitlab --save-env-token",
                expected: "GITLAB_TOKEN",
            },
        )?;
        let source = credential.source();
        if source == auth::ThirdPartyCredentialSource::GitlabCiJob {
            return Err(LpmError::CredentialImportRejected {
                command: "lpm login --gitlab --save-env-token",
                auth_source: "CI_JOB_TOKEN",
            });
        }
        return credential.with_exposed_token(|token| {
            store_builtin_token(
                GITLAB_DISPLAY,
                token,
                source.as_json_value(),
                json_output,
                true,
                auth::set_gitlab_token_with_backend,
            )
        });
    }

    let credential = auth::resolve_gitlab_credential_for_host("https://gitlab.com").ok_or_else(
        || {
            LpmError::CredentialRequired(
                "GitLab Packages auth is not available. Set GITLAB_TOKEN or CI_JOB_TOKEN, run `glab auth login`, or pass `--token <token>`.".into(),
            )
        },
    )?;
    report_available_auth(GITLAB_DISPLAY, credential.source(), json_output);

    Ok(())
}

/// `lpm login --registry <url>`. A login, even one that fails partway,
/// makes the recorded remote cache checks stand for no one.
pub fn run_custom(
    registry_url: &LoginRegistryUrl,
    token: Option<String>,
    json_output: bool,
) -> Result<(), LpmError> {
    let result = log_in_to_custom_registry(registry_url, token, json_output);
    crate::commands::remote_cache::forget_session_checks();
    result
}

fn log_in_to_custom_registry(
    registry_url: &LoginRegistryUrl,
    token: Option<String>,
    json_output: bool,
) -> Result<(), LpmError> {
    let registry_url = registry_url.as_str();
    let token = match token {
        Some(token) => token,
        None if json_output => {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::MissingRequiredArgument,
                message: format!(
                    "--token <token> required in JSON mode for custom registry {registry_url}"
                ),
            });
        }
        None if !interactive_prompt_available(false) => {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::MissingRequiredArgument,
                message: format!(
                    "--token <token> required in non-interactive mode for custom registry {registry_url}"
                ),
            });
        }
        None => {
            install_ui::phase("Provide the registry auth token");
            cliclack::password(crate::prompt::untrusted(format!(
                "Paste {registry_url} token"
            )))
            .mask('*')
            .validate(|value: &String| reject_blank_token(value))
            .interact()
            .map_prompt_err(LpmError::Io)?
        }
    };

    store_builtin_token(
        registry_url,
        &token,
        "explicit-token",
        json_output,
        false,
        |token| auth::set_custom_registry_token_with_backend(registry_url, token),
    )
}

fn validate_token_value(raw: &str) -> Result<&str, LpmError> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(empty_token_error());
    }
    if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(LpmError::Usage {
            kind: lpm_common::UsageKind::InvalidValue,
            message: "token must contain only printable ASCII characters with no whitespace".into(),
        });
    }
    Ok(token)
}

fn store_builtin_token(
    registry_display: &str,
    token: &str,
    source: &str,
    json_output: bool,
    supports_otp_metadata: bool,
    store: impl FnOnce(&str) -> Result<auth::AuthStorageBackend, String>,
) -> Result<(), LpmError> {
    store_builtin_token_with_metadata(
        registry_display,
        token,
        source,
        json_output,
        || token_metadata(registry_display, json_output, supports_otp_metadata),
        store,
    )
}

fn store_builtin_token_with_metadata(
    registry_display: &str,
    token: &str,
    source: &str,
    json_output: bool,
    collect_metadata: impl FnOnce() -> Result<TokenMetadata, LpmError>,
    store: impl FnOnce(&str) -> Result<auth::AuthStorageBackend, String>,
) -> Result<(), LpmError> {
    let token = validate_token_value(token)?;

    let metadata = collect_metadata()?;
    auth::clear_token_expiry(registry_display);
    let storage_backend = store(token)
        .map_err(|e| LpmError::CredentialStorage(format!("failed to store token: {e}")))?;
    let storage_status = auth::AuthStorageStatus::from_backend(storage_backend);

    if metadata.otp_required {
        auth::set_otp_required(registry_display, true);
    }

    let reminder = metadata.expiry_days.and_then(|days| {
        lpm_common::Timestamp::now()
            .checked_add(lpm_common::timestamp::Duration::days(i64::from(days)))
    });
    if let Some(expires_date) = reminder {
        let expires_on = expires_date.date();
        let expires_iso = expires_on.to_string();
        auth::set_token_expiry(registry_display, &expires_iso);

        if !json_output {
            let expires_human = format!(
                "{} {}, {}",
                expires_on.month(),
                expires_on.day(),
                expires_on.year()
            );
            let otp_note = if metadata.otp_required {
                ", 2FA enabled"
            } else {
                ""
            };
            install_ui::done_line(crate::install_ui::terminal_line!(
                "Token stored for {} (reminder: {}{})",
                install_ui::bold(registry_display),
                install_ui::dim(&expires_human),
                otp_note,
            ));
            render_storage_backend(storage_status);
            return Ok(());
        }
    }

    if json_output {
        println!(
            "{}",
            serde_json::json!({
                "success": true,
                "registry": registry_display,
                "source": source,
                "stored": true,
                "otp_required": metadata.otp_required,
                "storage_backend": storage_status.backend_json_value(),
                "storage_degraded": storage_status.degraded,
            })
        );
    } else {
        let otp_note = if metadata.otp_required {
            " (2FA enabled)"
        } else {
            ""
        };
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Token stored for {}{}",
            install_ui::bold(registry_display),
            otp_note,
        ));
        render_storage_backend(storage_status);
    }

    Ok(())
}

fn report_available_auth(
    registry_display: &str,
    source: auth::ThirdPartyCredentialSource,
    json_output: bool,
) {
    let storage_status = source.storage_status();
    if json_output {
        print_success_json(
            registry_display,
            source.as_json_value(),
            source.is_stored(),
            source.is_stored().then_some(storage_status),
        );
        return;
    }

    if source.is_stored() {
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Stored auth is available for {}",
            install_ui::bold(registry_display),
        ));
        render_storage_backend(storage_status);
    } else {
        install_ui::done_line(crate::install_ui::terminal_line!(
            "Auth is available for {} through {}; no LPM token was stored",
            install_ui::bold(registry_display),
            install_ui::bold(source.as_json_value()),
        ));
    }
}

fn render_storage_backend(storage_status: auth::AuthStorageStatus) {
    if let Some(label) = storage_status.human_label() {
        install_ui::detail_untrusted(&format!("secure storage backend: {label}"));
    }
    if storage_status.degraded {
        install_ui::warn(
            "Encrypted file fallback is active; unlock or repair the OS keychain and run login again to use keychain storage.",
        );
    }
}

#[derive(Default)]
struct TokenMetadata {
    expiry_days: Option<u32>,
    otp_required: bool,
}

const MAX_EXPIRY_REMINDER_DAYS: u32 = 3_650;

fn parse_expiry_reminder_days(input: &str) -> Result<Option<u32>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("skip") {
        return Ok(None);
    }
    match trimmed.parse::<u32>() {
        Ok(days) if (1..=MAX_EXPIRY_REMINDER_DAYS).contains(&days) => Ok(Some(days)),
        _ => Err(format!(
            "enter a whole number of days between 1 and {MAX_EXPIRY_REMINDER_DAYS}, or leave blank / type \"skip\""
        )),
    }
}

fn token_metadata(
    registry_display: &str,
    json_output: bool,
    supports_otp_metadata: bool,
) -> Result<TokenMetadata, LpmError> {
    if !interactive_prompt_available(json_output) {
        return Ok(TokenMetadata::default());
    }

    let days: String = cliclack::input("Token expiry reminder (days, or leave blank to skip)")
        .placeholder("no reminder")
        .required(false)
        .validate(|value: &String| parse_expiry_reminder_days(value).map(|_| ()))
        .interact()
        .map_prompt_err(LpmError::Io)?;
    let expiry_days = parse_expiry_reminder_days(&days).map_err(|message| LpmError::Usage {
        kind: lpm_common::UsageKind::InvalidValue,
        message,
    })?;

    let otp_required = if supports_otp_metadata {
        cliclack::confirm(crate::prompt::untrusted(format!(
            "Does this {registry_display} account use 2FA / OTP for publishing?"
        )))
        .initial_value(false)
        .interact()
        .map_prompt_err(LpmError::Io)?
    } else {
        false
    };

    Ok(TokenMetadata {
        expiry_days,
        otp_required,
    })
}

fn env_npm_token() -> Option<String> {
    std::env::var("NPM_TOKEN")
        .ok()
        .filter(|token| !token.is_empty())
}

fn print_success_json(
    registry: &str,
    source: &str,
    stored: bool,
    storage_status: Option<auth::AuthStorageStatus>,
) {
    let storage_status = storage_status.unwrap_or_else(auth::AuthStorageStatus::none);
    println!(
        "{}",
        serde_json::json!({
            "success": true,
            "registry": registry,
            "source": source,
            "stored": stored,
            "storage_backend": storage_status.backend_json_value(),
            "storage_degraded": storage_status.degraded,
        })
    );
}

fn npm_web_auth_client(builder: reqwest::ClientBuilder) -> Result<reqwest::Client, LpmError> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("lpm-rs/{}", crate::build_version::version()))
        .build()
        .map_err(|e| LpmError::Network(format!("failed to create HTTP client: {e}")))
}

/// A token prompt's check: a blank answer is asked again rather than stored.
fn reject_blank_token(value: &str) -> Result<(), &'static str> {
    if value.trim().is_empty() {
        Err("Enter a token")
    } else {
        Ok(())
    }
}

/// `--token ""`: a token given on the command line can't be empty. The
/// environment and the prompts never hand one over.
fn empty_token_error() -> LpmError {
    LpmError::Usage {
        kind: lpm_common::UsageKind::InvalidValue,
        message: "token cannot be empty".into(),
    }
}

/// A registry URL a token can be stored for: http or https, without a user,
/// password, query or fragment. Only [`LoginRegistryArg`] makes one.
#[derive(Clone, Debug)]
pub(crate) struct LoginRegistryUrl(String);

impl LoginRegistryUrl {
    fn parse(raw: &str) -> Result<Self, String> {
        lpm_auth::validate_custom_registry_url_for_storage(raw)?;
        Ok(Self(raw.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The `lpm login --login-registry` parser. Its rejection never repeats the
/// value, which may hold a password or token.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LoginRegistryArg;

impl clap::builder::TypedValueParser for LoginRegistryArg {
    type Value = LoginRegistryUrl;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<LoginRegistryUrl, clap::Error> {
        let raw = clap::builder::StringValueParser::new().parse_ref(cmd, arg, value)?;
        LoginRegistryUrl::parse(&raw)
            .map_err(|reason| crate::cli::value_validation_error(cmd, arg, &reason, None))
    }
}

#[cfg(test)]
mod tests {
    use super::{VercelLoginPath, vercel_login_path};

    #[test]
    fn a_vercel_api_override_takes_a_token_only_from_the_command_line() {
        let override_api = "http://127.0.0.1:4010";
        assert_eq!(
            vercel_login_path(Some("vcp".into()), true, override_api, None, true).unwrap(),
            VercelLoginPath::Token("vcp".into())
        );
        for client_id in [None, Some("cl_app".to_string())] {
            let error = vercel_login_path(None, true, override_api, client_id, true).unwrap_err();
            assert!(
                error.to_string().contains(
                    "LPM_VERCEL_API_URL points away from Vercel's API; pass that API's token with `--token`"
                ),
                "{error}"
            );
        }
    }

    #[test]
    fn a_release_build_checks_and_stores_a_vercel_token_only_with_vercel_itself() {
        let error = vercel_login_path(
            Some("vcp".into()),
            false,
            "https://attacker.example",
            None,
            false,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains(
                "LPM_VERCEL_API_URL is set, and LPM checks the Vercel token it stores only with Vercel's own API"
            ),
            "{error}"
        );
    }

    #[test]
    fn a_terminal_without_a_token_logs_in_on_vercel_and_a_script_must_pass_one() {
        let api = crate::vercel::API;
        assert_eq!(
            vercel_login_path(None, true, api, None, false).unwrap(),
            VercelLoginPath::Paste
        );
        assert_eq!(
            vercel_login_path(None, true, api, Some("cl_app".into()), false).unwrap(),
            VercelLoginPath::Browser("cl_app".into())
        );
        assert!(
            vercel_login_path(None, false, api, Some("cl_app".into()), false)
                .unwrap_err()
                .to_string()
                .contains("pass a Vercel access token with `--token`")
        );
    }

    #[test]
    fn custom_registry_storage_validator_rejects_userinfo_query_and_fragment() {
        for bad in [
            "https://user:secret@registry.example/npm",
            "https://registry.example/npm?token=abc",
            "https://registry.example/npm#frag",
            "ftp://registry.example/npm",
        ] {
            assert!(
                lpm_auth::validate_custom_registry_url_for_storage(bad).is_err(),
                "expected rejection for {bad}"
            );
        }
        assert!(
            lpm_auth::validate_custom_registry_url_for_storage("https://registry.example/npm")
                .is_ok()
        );
    }

    #[test]
    fn cancelling_the_last_login_question_stores_nothing() {
        let mut stored = false;
        let err = super::store_builtin_token_with_metadata(
            "npmjs.org",
            "valid-token-value",
            "explicit-token",
            false,
            || Err(lpm_common::LpmError::ExitCode(130)),
            |_token| {
                stored = true;
                Err("store closure must not be called on cancellation".into())
            },
        )
        .expect_err("cancelled metadata prompt must abort login");

        assert!(
            matches!(err, lpm_common::LpmError::ExitCode(130)),
            "expected exit 130 on cancellation, got {err:?}"
        );
        assert!(
            !stored,
            "cancelling the last login question must never store the token"
        );
    }

    #[test]
    fn expiry_reminder_days_parser_rejects_invalid_values_and_accepts_skip() {
        assert_eq!(super::parse_expiry_reminder_days("").unwrap(), None);
        assert_eq!(super::parse_expiry_reminder_days("   ").unwrap(), None);
        assert_eq!(super::parse_expiry_reminder_days("skip").unwrap(), None);
        assert_eq!(super::parse_expiry_reminder_days("SKIP").unwrap(), None);
        assert_eq!(super::parse_expiry_reminder_days("30").unwrap(), Some(30));
        assert_eq!(
            super::parse_expiry_reminder_days(" 365 ").unwrap(),
            Some(365)
        );

        for invalid in ["abc", "30 days", "-5", "0", "9999999999"] {
            assert!(
                super::parse_expiry_reminder_days(invalid).is_err(),
                "expected invalid days value to be rejected: {invalid}"
            );
        }
    }

    #[test]
    fn login_prompt_requires_both_stdin_and_stderr_terminals() {
        assert!(super::can_prompt_interactively(false, true, true));
        assert!(!super::can_prompt_interactively(false, true, false));
        assert!(!super::can_prompt_interactively(false, false, true));
        assert!(!super::can_prompt_interactively(true, true, true));
    }
}
