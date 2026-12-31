use crate::{auth, install_ui};
use lpm_auth::AuthRequirement;
use lpm_common::LpmError;
use lpm_registry::RegistryClient;
use std::io::IsTerminal;
use std::sync::Arc;

const MAX_CLI_EXCHANGE_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CALLBACKS: usize = 16;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct CliExchangeSession {
    token: String,
    refresh_token: String,
    expires_in: u64,
    expires_at: String,
}

fn parse_cli_exchange_session(body: &[u8]) -> Result<CliExchangeSession, LpmError> {
    let session: CliExchangeSession = serde_json::from_slice(body)
        .map_err(|error| LpmError::Registry(format!("exchange response parse error: {error}")))?;
    if session.expires_in == 0
        || lpm_auth::validate_refresh_backed_session(
            &session.token,
            &session.refresh_token,
            &session.expires_at,
        )
        .is_err()
    {
        return Err(LpmError::Registry(
            "exchange response did not contain a complete refresh session".to_string(),
        ));
    }
    Ok(session)
}

async fn read_capped_exchange_body(mut response: reqwest::Response) -> Result<Vec<u8>, LpmError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_CLI_EXCHANGE_RESPONSE_BYTES as u64)
    {
        return Err(LpmError::Registry(
            "exchange response exceeded the 64 KiB limit".to_string(),
        ));
    }

    let mut body = Vec::with_capacity(
        response
            .content_length()
            .unwrap_or(1024)
            .min(MAX_CLI_EXCHANGE_RESPONSE_BYTES as u64) as usize,
    );
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| LpmError::Network(format!("exchange response read error: {error}")))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_CLI_EXCHANGE_RESPONSE_BYTES {
            return Err(LpmError::Registry(
                "exchange response exceeded the 64 KiB limit".to_string(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Login flow:
/// 1. Start a local HTTP server on a random port
/// 2. Open browser to `{registry}/cli/login?port={port}`
/// 3. User authenticates in browser
/// 4. Browser posts a short-lived exchange code to the loopback callback
/// 5. Redeem the PKCE-bound code, verify the token, and store the session
///
/// A login, even one that fails partway, makes the recorded remote cache
/// checks stand for no one.
pub async fn run(
    client: &RegistryClient,
    registry_url: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    let result = log_in(client, registry_url, json_output).await;
    crate::commands::remote_cache::forget_session_checks();
    result
}

async fn log_in(
    client: &RegistryClient,
    registry_url: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    client.validate_base_url()?;
    let existing_session_client = match client.session() {
        Some(session) => {
            let stored_session = Arc::new(session.stored_session_only());
            match stored_session
                .bearer_string_for(AuthRequirement::SessionRequired)
                .await
            {
                Ok(_) => Some(client.clone_with_session_only(stored_session)),
                Err(LpmError::AuthRequired | LpmError::SessionExpired) => None,
                Err(error) => return Err(error),
            }
        }
        None => None,
    };
    if let Some(existing_session_client) = existing_session_client {
        match existing_session_client.whoami().await {
            Ok(info) => {
                let name = info
                    .profile_username
                    .as_deref()
                    .filter(|name| !name.trim().is_empty())
                    .or_else(|| {
                        info.username
                            .as_deref()
                            .filter(|name| !name.trim().is_empty())
                    })
                    .ok_or_else(|| {
                        LpmError::Registry(
                            "registry whoami response did not include an account identity"
                                .to_string(),
                        )
                    })?;
                if json_output {
                    print_login_json(
                        name,
                        registry_url,
                        lpm_auth::auth_storage_status(registry_url),
                    );
                } else {
                    install_ui::done_line(crate::install_ui::terminal_line!(
                        "Already logged in as {}. Use {} to log out first.",
                        install_ui::cyan(name),
                        install_ui::dim("lpm logout")
                    ));
                }
                return Ok(());
            }
            Err(LpmError::AuthRequired | LpmError::SessionExpired) => {}
            Err(error) => return Err(error),
        }
    }

    if !json_output {
        install_ui::phase("Opening browser for authentication");
    }

    // Start local HTTP server on random port
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(LpmError::Io)?;
    let port = listener.local_addr().map_err(LpmError::Io)?.port();

    // Generate CSRF state parameter
    let state: String = {
        use rand::Rng;
        let mut bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    };

    // Bind the exchange code to this CLI invocation. The browser URL carries
    // only the challenge; the verifier is sent later, when the CLI redeems the
    // callback code.
    let (code_verifier, code_challenge) = generate_pkce_pair();

    // Per-install random fingerprint stored at ~/.lpm/device-id; see
    // `lpm_auth::compute_device_fingerprint` for the L13 rationale.
    let device_fingerprint = lpm_auth::compute_device_fingerprint();
    let device_name = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "CLI".to_string());

    // Open browser
    let login_url = build_login_url(
        registry_url,
        port,
        &state,
        &device_fingerprint,
        &code_challenge,
        &device_name,
    );
    let browser_opened = lpm_common::browser::open(&login_url).is_ok();
    if !browser_opened {
        if json_output || !std::io::stdin().is_terminal() {
            return Err(LpmError::Usage {
                kind: lpm_common::UsageKind::InvalidValue,
                message: "could not open a browser for interactive login; run `lpm login` in a terminal with a browser or set LPM_TOKEN in CI".to_string(),
            });
        }
        install_ui::warn("Could not open browser automatically");
        install_ui::detail_line(login_detail_row("url:", &install_ui::url(&login_url)));
    } else if json_output {
        eprintln!("Open this URL to continue sign-in: {login_url}");
    } else {
        install_ui::detail_line(login_detail_row("browser:", &install_ui::url(&login_url)));
    }

    const LOGIN_CALLBACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10 * 60);

    if !json_output {
        install_ui::detail("Waiting up to 10 minutes for browser sign-in (Ctrl-C to cancel)");
    }

    let mut server_handle = tokio::spawn(wait_for_valid_callback(listener, state));
    let code = match tokio::time::timeout(LOGIN_CALLBACK_TIMEOUT, &mut server_handle).await {
        Ok(Ok(result)) => result?,
        Ok(Err(error)) => {
            return Err(LpmError::Internal(format!(
                "login callback task failed: {error}"
            )));
        }
        Err(_) => {
            server_handle.abort();
            return Err(LpmError::BrowserAuth(
                "login timed out after 10 minutes".to_string(),
            ));
        }
    };

    if !json_output {
        install_ui::phase("Exchanging authorization code");
    }
    let exchange_url = format!("{registry_url}/api/cli/exchange");
    let http_client = exchange_client(
        client.tls_client_builder_for(&exchange_url).await?,
        std::time::Duration::from_secs(30),
    )?;
    let body = exchange_authorization_code(
        &http_client,
        &exchange_url,
        &code,
        &code_verifier,
        EXCHANGE_RETRY_BUDGET,
    )
    .await?;

    let session = parse_cli_exchange_session(&body)?;
    let token = session.token;
    let expires_at = session.expires_at;
    let refresh_token = session.refresh_token;

    // Verify the token via whoami
    let client = verification_client(client, registry_url, &token);

    let info = client.whoami().await.map_err(token_verification_error)?;

    let username = info
        .profile_username
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .or_else(|| {
            info.username
                .as_deref()
                .filter(|name| !name.trim().is_empty())
        })
        .ok_or_else(|| {
            LpmError::Registry(
                "registry whoami response did not include an account identity".to_string(),
            )
        })?
        .to_string();

    let storage_status =
        auth::store_refresh_backed_session(registry_url, &token, &refresh_token, &expires_at)
            .await?;

    if json_output {
        print_login_json(&username, registry_url, storage_status);
    } else {
        let email_str = info.username.as_deref().unwrap_or("");
        emit_browser_login_success(&username, email_str, registry_url, storage_status);
    }

    Ok(())
}

/// How long `lpm login` keeps asking the Registry to redeem an authorization
/// code it answered "try again" for, as while it settles a code's state.
const EXCHANGE_RETRY_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);
/// The longest wait between attempts, whatever `Retry-After` asks.
const EXCHANGE_RETRY_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Redeems the authorization code for a session, and returns the response
/// body. The Registry answers 503 while it can't yet tell whether the code
/// was redeemed, and 429 when the address is rate-limited; both keep the
/// code, so they're asked again after their `Retry-After` while `budget`
/// allows. Any other refusal is final, as the code is spent or invalid.
async fn exchange_authorization_code(
    client: &reqwest::Client,
    exchange_url: &str,
    code: &str,
    code_verifier: &str,
    budget: std::time::Duration,
) -> Result<Vec<u8>, LpmError> {
    let started = std::time::Instant::now();
    loop {
        let response = client
            .post(exchange_url)
            .json(&serde_json::json!({ "code": code, "code_verifier": code_verifier }))
            .send()
            .await
            .map_err(|error| {
                LpmError::Network(format!(
                    "exchange request failed: {}",
                    lpm_http::display_error(&error)
                ))
            })?;
        let status = response.status();
        let retryable = status == reqwest::StatusCode::SERVICE_UNAVAILABLE
            || status == reqwest::StatusCode::TOO_MANY_REQUESTS;
        let wait = exchange_retry_wait(&response);
        let body = read_capped_exchange_body(response).await?;
        if status.is_success() {
            return Ok(body);
        }
        if retryable && started.elapsed() + wait <= budget {
            tokio::time::sleep(wait).await;
            continue;
        }
        let detail = refusal_reason(&body, &[code, code_verifier])
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        return Err(LpmError::Http {
            status: status.as_u16(),
            message: if retryable {
                format!("Failed to exchange authorization code: {detail}. Run `lpm login` again.")
            } else {
                format!(
                    "Failed to exchange authorization code: {detail}. It may have expired — please try again."
                )
            },
        });
    }
}

/// What a refused exchange's body says, for its message: the Registry's
/// own words, without `secrets` the request carried, which it may echo.
fn refusal_reason(body: &[u8], secrets: &[&str]) -> Option<String> {
    let text = lpm_common::registry_error_body_text(&String::from_utf8_lossy(body))?;
    Some(lpm_registry::registry_text_without_secrets(&text, secrets))
        .filter(|text| !text.is_empty())
}

/// The wait a response's `Retry-After` asks, in whole seconds, or a second
/// when it names none, at most `EXCHANGE_RETRY_MAX_WAIT`.
fn exchange_retry_wait(response: &reqwest::Response) -> std::time::Duration {
    retry_after_wait(
        response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
    )
}

fn retry_after_wait(retry_after: Option<&str>) -> std::time::Duration {
    retry_after
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map_or(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs,
        )
        .min(EXCHANGE_RETRY_MAX_WAIT)
}

fn exchange_client(
    builder: reqwest::ClientBuilder,
    timeout: std::time::Duration,
) -> Result<reqwest::Client, LpmError> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|error| LpmError::Network(format!("exchange client build failed: {error}")))
}

/// The error a failed check of the token login was just issued becomes. A
/// refusal of that token is the registry's failure, not a missing login, so
/// it doesn't advise `lpm login` again; any other failure keeps its code.
fn token_verification_error(error: LpmError) -> LpmError {
    if error.is_lpm_credential_failure() {
        return LpmError::Registry(format!("token verification failed: {error}"));
    }
    let (error, unreported) = error.with_note("token verification failed");
    if let Some(note) = unreported {
        crate::output::warn(&note);
    }
    error
}

fn verification_client(client: &RegistryClient, registry_url: &str, token: &str) -> RegistryClient {
    client
        .clone_with_static_token(token)
        .with_base_url(registry_url.to_string())
}

fn print_login_json(username: &str, registry_url: &str, storage: auth::AuthStorageStatus) {
    let json = serde_json::json!({
        "success": true,
        "username": username,
        "registry": registry_url,
        "storage_backend": storage.backend_json_value(),
        "storage_degraded": storage.degraded,
    });
    println!("{}", serde_json::to_string_pretty(&json).unwrap());
}

fn emit_browser_login_success(
    username: &str,
    email: &str,
    registry_url: &str,
    storage_status: auth::AuthStorageStatus,
) {
    install_ui::done("Browser authentication complete");
    install_ui::detail_line(login_detail_row(
        "user:",
        &login_user_value(username, email),
    ));
    install_ui::detail_line(login_detail_row(
        "registry:",
        &install_ui::yellow(&install_ui::short_registry_host(registry_url)),
    ));
    if let Some(label) = storage_status.human_label() {
        install_ui::detail_line(login_detail_row(
            "secure storage backend:",
            &install_ui::field(label),
        ));
    }
    if storage_status.degraded && !lpm_common::key_storage::explicit_file_mode_configured() {
        install_ui::warn(
            "Encrypted file fallback is active; unlock or repair the OS keychain, run `lpm logout`, then run `lpm login` again to use keychain storage.",
        );
    }
}

fn login_user_value(username: &str, email: &str) -> install_ui::TerminalLine {
    if email.is_empty() || email == username {
        return install_ui::terminal_line!("{}", install_ui::cyan(username));
    }
    install_ui::terminal_line!("{} {}", install_ui::cyan(username), install_ui::dim(email),)
}

fn login_detail_row<T: install_ui::TerminalValue + ?Sized>(
    label: &'static str,
    value: &T,
) -> install_ui::TerminalLine {
    install_ui::terminal_line!("    {:<9} {}", install_ui::dim(label), value)
}

fn build_login_url(
    registry_url: &str,
    port: u16,
    state: &str,
    device_fingerprint: &str,
    code_challenge: &str,
    device_name: &str,
) -> String {
    let registry_url = registry_url.trim_end_matches('/');
    format!(
        "{registry_url}/cli/login?port={port}&state={state}&fp={device_fingerprint}&code_challenge={code_challenge}&code_challenge_method=S256&dn={}",
        urlencoding::encode(device_name)
    )
}

fn is_valid_exchange_code(code: &str) -> bool {
    code.len() == 64
        && code
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

async fn wait_for_valid_callback(
    listener: tokio::net::TcpListener,
    expected_state: String,
) -> Result<String, LpmError> {
    let mut handlers = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if handlers.len() < MAX_CONCURRENT_CALLBACKS => {
                let (stream, _) = accepted.map_err(LpmError::Io)?;
                let expected_state = expected_state.clone();
                handlers.spawn(async move { handle_callback(stream, &expected_state).await });
            }
            completed = handlers.join_next(), if !handlers.is_empty() => {
                if let Some(Ok(Some(code))) = completed {
                    return Ok(code);
                }
            }
        }
    }
}

/// Handle the OAuth callback HTTP request.
///
/// Expects: POST /callback with form body code=xxx&state=yyy
///   or:    GET  /callback?code=xxx&state=yyy
/// Responds with a simple HTML page that auto-closes.
async fn handle_callback(stream: tokio::net::TcpStream, expected_state: &str) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = stream;
    let mut buf = vec![0u8; 8192];

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut total = 0;
    let request_end = loop {
        if let Some(header_end) = buf[..total].windows(4).position(|part| part == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>())
                })
                .transpose()
                .ok()?
                .unwrap_or(0);
            if content_length > buf.len().saturating_sub(header_end + 4) {
                return None;
            }
            if total >= header_end + 4 + content_length {
                break header_end + 4 + content_length;
            }
        }
        if total == buf.len() {
            return None;
        }
        match tokio::time::timeout_at(deadline, stream.read(&mut buf[total..])).await {
            Ok(Ok(n)) if n > 0 => total += n,
            _ => return None,
        }
    };

    let request = String::from_utf8_lossy(&buf[..request_end]);

    // Parse request line
    let first_line = request.lines().next().unwrap_or("");
    let method = first_line.split_whitespace().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");

    // Parse key-value pairs from a query/form string
    fn parse_params(data: &str) -> (Option<String>, Option<String>) {
        let mut code = None;
        let mut state = None;
        for param in data.split('&') {
            let mut parts = param.splitn(2, '=');
            let key = parts.next().unwrap_or("");
            let value = parts.next().unwrap_or("");
            // URL-decode '+' → ' ' and %XX sequences for form-encoded bodies
            let decoded = urlencoding::decode(value).unwrap_or(std::borrow::Cow::Borrowed(value));
            match key {
                "code" => code = Some(decoded.into_owned()),
                "state" => state = Some(decoded.into_owned()),
                _ => {}
            }
        }
        (code, state)
    }

    let callback_path = path.split('?').next().unwrap_or("");
    let (code, received_state) = match (method, callback_path) {
        ("POST", "/callback") => {
            let body = request.split("\r\n\r\n").nth(1).unwrap_or("").trim();
            parse_params(body)
        }
        ("GET", "/callback") => {
            let query = path.split_once('?').map_or("", |(_, query)| query);
            parse_params(query)
        }
        _ => (None, None),
    };

    // Verify CSRF state parameter
    let state_ok = received_state.as_deref() == Some(expected_state);
    if !state_ok {
        tracing::warn!("login callback state mismatch — possible CSRF attack");
    }

    let credential = state_ok
        .then_some(code)
        .flatten()
        .filter(|code| is_valid_exchange_code(code));

    let (status, body) = if credential.is_some() {
        ("200 OK", render_login_page(true, None))
    } else {
        ("400 Bad Request", render_login_page(false, None))
    };

    let response = format_callback_response(status, &body);

    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;

    credential
}

/// Render the HTTP response served back to the OAuth callback. The
/// callback is reached by direct browser navigation, not by a
/// cross-origin `fetch` from another tab, so it sends no
/// `Access-Control-Allow-Origin` header — that wildcard previously
/// let any web page the user had open probe the ephemeral callback
/// port and read the success/failure HTML body. The state check
/// still defeats forged callbacks; this removes the probe surface.
fn format_callback_response(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Render the login callback HTML page.
/// Uses the same polished design as the JS CLI for consistent branding.
fn render_login_page(success: bool, _username: Option<&str>) -> String {
    let (title, subtitle, accent, icon_svg, footer_msg) = if success {
        (
            "Access Granted",
            "CLI authentication successful",
            "#22c55e",
            r#"<path class="checkmark-path" d="M5 12l5 5L19 7"/>"#,
            r#"Return to your terminal to continue using <code>lpm</code>"#,
        )
    } else {
        (
            "Login Failed",
            "No authorization code received. Please try again.",
            "#ef4444",
            r#"<path class="checkmark-path" d="M6 6l12 12M6 18L18 6"/>"#,
            r#"Return to your terminal and run <code>lpm login</code> again"#,
        )
    };

    format!(
        r#"<!DOCTYPE html>
<html>
<head>
  <title>LPM - {title}</title>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600&family=Outfit:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
    :root {{
      --bg-primary: #0a0a0b;
      --bg-card: #111113;
      --bg-subtle: #18181b;
      --border: #27272a;
      --text-primary: #fafafa;
      --text-secondary: #a1a1aa;
      --text-muted: #71717a;
      --accent: {accent};
      --accent-glow: rgba(34, 197, 94, 0.15);
    }}
    body {{
      font-family: 'Outfit', system-ui, sans-serif;
      min-height: 100vh;
      display: flex;
      justify-content: center;
      align-items: center;
      background: var(--bg-primary);
      background-image:
        radial-gradient(ellipse 80% 50% at 50% -20%, var(--accent-glow), transparent),
        radial-gradient(circle at 50% 50%, var(--bg-primary), var(--bg-primary));
      padding: 1.5rem;
    }}
    .container {{ width: 100%; max-width: 420px; animation: fadeInUp 0.6s cubic-bezier(0.16, 1, 0.3, 1); }}
    @keyframes fadeInUp {{ from {{ opacity: 0; transform: translateY(20px); }} to {{ opacity: 1; transform: translateY(0); }} }}
    .card {{
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 2.5rem 2rem;
      text-align: center;
      position: relative;
      overflow: hidden;
    }}
    .card::before {{
      content: '';
      position: absolute;
      top: 0; left: 50%;
      transform: translateX(-50%);
      width: 200px; height: 1px;
      background: linear-gradient(90deg, transparent, var(--accent), transparent);
      opacity: 0.6;
    }}
    .icon-wrapper {{
      width: 80px; height: 80px;
      margin: 0 auto 1.5rem;
      position: relative;
      display: flex; align-items: center; justify-content: center;
    }}
    .icon-ring {{
      position: absolute; inset: 0;
      border-radius: 50%;
      border: 2px solid var(--accent);
      opacity: 0;
      animation: ringPulse 2s ease-out 0.3s infinite;
    }}
    .icon-ring:nth-child(2) {{ animation-delay: 0.6s; }}
    @keyframes ringPulse {{ 0% {{ transform: scale(1); opacity: 0.6; }} 100% {{ transform: scale(1.8); opacity: 0; }} }}
    .icon-circle {{
      width: 64px; height: 64px;
      background: var(--accent);
      border-radius: 50%;
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 0 40px var(--accent-glow), 0 0 80px var(--accent-glow);
      animation: scaleIn 0.5s cubic-bezier(0.34, 1.56, 0.64, 1) 0.1s both;
    }}
    @keyframes scaleIn {{ from {{ transform: scale(0); }} to {{ transform: scale(1); }} }}
    .checkmark {{
      width: 32px; height: 32px;
      stroke: var(--bg-primary); stroke-width: 3;
      stroke-linecap: round; stroke-linejoin: round; fill: none;
    }}
    .checkmark-path {{
      stroke-dasharray: 50; stroke-dashoffset: 50;
      animation: drawCheck 0.4s ease-out 0.5s forwards;
    }}
    @keyframes drawCheck {{ to {{ stroke-dashoffset: 0; }} }}
    .title {{
      font-size: 1.5rem; font-weight: 600; color: var(--text-primary);
      margin-bottom: 0.5rem; letter-spacing: -0.02em;
      animation: fadeIn 0.5s ease-out 0.3s both;
    }}
    @keyframes fadeIn {{ from {{ opacity: 0; }} to {{ opacity: 1; }} }}
    .subtitle {{
      font-size: 0.9375rem; color: var(--text-secondary);
      margin-bottom: 1.5rem;
      animation: fadeIn 0.5s ease-out 0.4s both;
    }}
    .divider {{
      height: 1px; background: var(--border); margin: 1.25rem 0;
      animation: fadeIn 0.5s ease-out 0.6s both;
    }}
    .footer {{
      display: flex; align-items: center; justify-content: center; gap: 0.5rem;
      animation: fadeIn 0.5s ease-out 0.7s both;
    }}
    .footer-text {{ font-size: 0.8125rem; color: var(--text-muted); }}
    .countdown {{
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.75rem; font-weight: 500;
      color: var(--accent); background: var(--accent-glow);
      padding: 0.25rem 0.5rem; border-radius: 4px;
    }}
    .terminal-hint {{
      margin-top: 1.5rem; padding: 0.75rem 1rem;
      background: var(--bg-subtle); border-radius: 8px;
      font-family: 'JetBrains Mono', monospace;
      font-size: 0.75rem; color: var(--text-muted);
      animation: fadeIn 0.5s ease-out 0.8s both;
    }}
    .terminal-hint code {{ color: var(--accent); }}
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <div class="icon-wrapper">
        <div class="icon-ring"></div>
        <div class="icon-ring"></div>
        <div class="icon-circle">
          <svg class="checkmark" viewBox="0 0 24 24">
            {icon_svg}
          </svg>
        </div>
      </div>
      <h1 class="title">{title}</h1>
      <p class="subtitle">{subtitle}</p>
      <div class="divider"></div>
      <div class="footer" id="footer">
        <span class="footer-text">Closing in</span>
        <span class="countdown" id="countdown">5s</span>
      </div>
      <div class="terminal-hint" id="hint">
        {footer_msg}
      </div>
    </div>
  </div>
  <script>
    let seconds = 5;
    const countdown = document.getElementById('countdown');
    const footer = document.getElementById('footer');
    const hint = document.getElementById('hint');
    const interval = setInterval(() => {{
      seconds--;
      countdown.textContent = seconds + 's';
      if (seconds <= 0) {{
        clearInterval(interval);
        window.close();
        setTimeout(() => {{
          footer.innerHTML = '<span class="footer-text" style="color: var(--accent);">You can close this tab now</span>';
        }}, 100);
      }}
    }}, 1000);
  </script>
</body>
</html>"#
    )
}

/// Derive the PKCE S256 `code_challenge` from a `code_verifier`:
/// `base64url-no-pad(sha256(verifier-bytes))`. Must match the server's
/// `createHash("sha256").update(verifier).digest("base64url")` exactly, or the
/// exchange-code redemption will reject the verifier.
fn pkce_challenge(verifier: &str) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Generate a fresh PKCE (`code_verifier`, `code_challenge`) pair. The verifier
/// is 32 CSPRNG bytes encoded as base64url-no-pad (43 chars, within the PKCE
/// 43–128-char range). Both values are URL-safe, so they pass through the login
/// URL query string and the exchange JSON body untouched.
fn generate_pkce_pair() -> (String, String) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let challenge = pkce_challenge(&verifier);
    (verifier, challenge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exchange_client_refuses_redirects_that_replay_pkce_secrets() {
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let destination = MockServer::start().await;
        let source = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .mount(&destination)
            .await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(307).insert_header("location", destination.uri()))
            .mount(&source)
            .await;
        let response = exchange_client(
            lpm_http::client_builder(),
            std::time::Duration::from_secs(1),
        )
        .unwrap()
        .post(source.uri())
        .json(&serde_json::json!({"code":"secret-code", "code_verifier":"secret-verifier"}))
        .send()
        .await
        .unwrap();
        assert!(response.status().is_redirection());
        assert!(destination.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn exchange_client_bounds_stalled_headers_and_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for headers in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 4096];
                assert!(stream.read(&mut request).await.unwrap() > 0);
                if headers {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{")
                        .await
                        .unwrap();
                }
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            });
            let client = exchange_client(
                lpm_http::client_builder(),
                std::time::Duration::from_millis(50),
            )
            .unwrap();
            let result = tokio::time::timeout(std::time::Duration::from_secs(1), async {
                match client.post(format!("http://{address}")).send().await {
                    Ok(response) => read_capped_exchange_body(response).await.map(|_| ()),
                    Err(error) => Err(LpmError::Network(error.to_string())),
                }
            })
            .await;
            server.abort();
            assert!(
                matches!(result, Ok(Err(_))),
                "exchange must time out for headers={headers}"
            );
        }
    }

    async fn exchange_server(responses: Vec<wiremock::ResponseTemplate>) -> wiremock::MockServer {
        use wiremock::{Mock, MockServer};
        let server = MockServer::start().await;
        for (index, response) in responses.into_iter().enumerate() {
            Mock::given(wiremock::matchers::method("POST"))
                .respond_with(response)
                .up_to_n_times(1)
                .with_priority(u8::try_from(index + 1).unwrap())
                .mount(&server)
                .await;
        }
        server
    }

    #[tokio::test]
    async fn exchange_retries_while_the_registry_settles_the_code_then_succeeds() {
        use wiremock::ResponseTemplate;
        let unsettled = || {
            ResponseTemplate::new(503)
                .insert_header("retry-after", "0")
                .set_body_json(serde_json::json!({"error": "The sign-in can't be completed right now; try again"}))
        };
        let server = exchange_server(vec![
            unsettled(),
            ResponseTemplate::new(429).insert_header("retry-after", "0"),
            unsettled(),
            ResponseTemplate::new(200).set_body_json(valid_exchange_session()),
        ])
        .await;
        let client = exchange_client(
            lpm_http::client_builder(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();

        let body = exchange_authorization_code(
            &client,
            &server.uri(),
            "the-code",
            "the-verifier",
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();

        assert!(parse_cli_exchange_session(&body).is_ok());
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 4);
        for request in requests {
            let sent: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(
                sent,
                serde_json::json!({"code": "the-code", "code_verifier": "the-verifier"})
            );
        }
    }

    #[tokio::test]
    async fn exchange_stops_retrying_at_its_budget_with_the_registry_message() {
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::method("POST"))
            .respond_with(
                ResponseTemplate::new(503)
                    .insert_header("retry-after", "1")
                    .set_body_json(serde_json::json!({"error": "The sign-in can't be completed right now; try again"})),
            )
            .mount(&server)
            .await;
        let client = exchange_client(
            lpm_http::client_builder(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();
        let started = std::time::Instant::now();

        let error = exchange_authorization_code(
            &client,
            &server.uri(),
            "the-code",
            "the-verifier",
            std::time::Duration::from_millis(1500),
        )
        .await
        .unwrap_err();

        assert!(started.elapsed() < std::time::Duration::from_secs(3));
        assert!(
            error
                .to_string()
                .contains("The sign-in can't be completed right now"),
            "{error}"
        );
        assert!(
            error.to_string().contains("Run `lpm login` again."),
            "{error}"
        );
        assert!(!error.to_string().contains("expired"), "{error}");
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[test]
    fn exchange_waits_what_retry_after_asks_within_its_cap() {
        let second = std::time::Duration::from_secs(1);
        assert_eq!(retry_after_wait(Some("0")), std::time::Duration::ZERO);
        assert_eq!(retry_after_wait(Some(" 2 ")), 2 * second);
        assert_eq!(retry_after_wait(Some("3600")), EXCHANGE_RETRY_MAX_WAIT);
        assert_eq!(
            retry_after_wait(Some("Wed, 21 Oct 2026 07:28:00 GMT")),
            second
        );
        assert_eq!(retry_after_wait(None), second);
    }

    #[tokio::test]
    async fn exchange_does_not_retry_a_refused_code() {
        use wiremock::ResponseTemplate;
        let server = exchange_server(vec![
            ResponseTemplate::new(401)
                .set_body_json(serde_json::json!({"error": "Invalid or expired exchange code"})),
            ResponseTemplate::new(200).set_body_json(valid_exchange_session()),
        ])
        .await;
        let client = exchange_client(
            lpm_http::client_builder(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();

        let error = exchange_authorization_code(
            &client,
            &server.uri(),
            "the-code",
            "the-verifier",
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("Invalid or expired exchange code"),
            "{error}"
        );
        assert_eq!(error.error_code(), "http");
        assert_eq!(error.http_status(), Some(401));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_exchange_refusal_that_echoes_the_code_or_verifier_leaves_both_out() {
        use wiremock::ResponseTemplate;
        const CODE: &str = "code-a7d3f0c2e9b14d58";
        const VERIFIER: &str = "verifier-5c1e8b0f3a9d7e24";
        let server = exchange_server(vec![ResponseTemplate::new(400).set_body_json(
            serde_json::json!({
                "error": format!(
                    "code {CODE} does not match verifier {VERIFIER} at https://user:url-s3cret@lpm.example.test/x"
                )
            }),
        )])
        .await;
        let client = exchange_client(
            lpm_http::client_builder(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();

        let error = exchange_authorization_code(
            &client,
            &server.uri(),
            CODE,
            VERIFIER,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap_err();

        let message = error.to_string();
        for secret in [CODE, VERIFIER, "url-s3cret"] {
            assert!(!message.contains(secret), "{message}");
        }
        assert!(message.contains("does not match verifier"), "{message}");
        assert_eq!(error.http_status(), Some(400));
    }

    #[tokio::test]
    async fn an_exchange_refusal_that_echoes_the_code_split_by_a_terminal_escape_leaves_it_out() {
        use wiremock::ResponseTemplate;
        const CODE: &str = "code-a7d3f0c2e9b14d58";
        const VERIFIER: &str = "verifier-5c1e8b0f3a9d7e24";
        let (head, tail) = CODE.split_at(9);
        let server = exchange_server(vec![ResponseTemplate::new(400).set_body_json(
            serde_json::json!({ "error": format!("code {head}\u{1b}[0m{tail} expired") }),
        )])
        .await;
        let client = exchange_client(
            lpm_http::client_builder(),
            std::time::Duration::from_secs(5),
        )
        .unwrap();

        let error = exchange_authorization_code(
            &client,
            &server.uri(),
            CODE,
            VERIFIER,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap_err();

        let shown = format!("{error}\n{}", crate::cli::json_error_value(&error));
        assert!(!shown.contains(CODE), "{shown}");
        assert!(shown.contains("code <redacted> expired"), "{shown}");
    }

    #[test]
    fn a_refusal_of_the_token_login_just_issued_does_not_advise_logging_in_again() {
        for refusal in [LpmError::AuthRequired, LpmError::SessionExpired] {
            let error = token_verification_error(refusal);

            assert_eq!(error.error_code(), "registry", "{error}");
            assert!(
                error.to_string().contains("token verification failed"),
                "{error}"
            );
        }

        let network = token_verification_error(LpmError::Network("connection reset".into()));
        assert_eq!(network.error_code(), "network");
        assert_eq!(
            network.to_string(),
            "network error: connection reset; token verification failed"
        );
    }

    #[test]
    fn verification_preserves_explicit_insecure_transport_choice() {
        let client = RegistryClient::new().with_insecure(true);
        let verify = verification_client(&client, "http://registry.example.test", "new-token");
        assert!(verify.allow_insecure());
        assert!(verify.validate_base_url().is_ok());
        assert!(
            verification_client(
                &RegistryClient::new(),
                "http://registry.example.test",
                "new-token"
            )
            .validate_base_url()
            .is_err()
        );
    }

    #[tokio::test]
    async fn callback_accepts_fragmented_headers() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_callback(stream, "expected-state").await
        });
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        let code = "a".repeat(64);
        let body = format!("code={code}&state=expected-state");
        client
            .write_all(b"POST /callback HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let _ = client
            .write_all(format!("Content-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
            .await;
        let mut response = String::new();
        let _ = client.read_to_string(&mut response).await;
        assert_eq!(
            server.await.unwrap().as_deref(),
            Some(code.as_str()),
            "{response}"
        );
        assert!(response.starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn callback_ignores_credentials_beyond_declared_body() {
        let request = format!(
            "POST /callback HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\ncode={}&state=expected-state",
            "a".repeat(64)
        );
        let (response, code) = send_callback_request(&request).await;
        assert!(code.is_none());
        assert!(response.starts_with("HTTP/1.1 400"));
    }

    fn valid_exchange_session() -> serde_json::Value {
        serde_json::json!({
            "token": "lpm_access_token",
            "refreshToken": "lpmrt_refresh_token",
            "expiresIn": 3600,
            "expiresAt": "2099-01-01T00:00:00Z",
        })
    }

    async fn send_callback_request(request: &str) -> (String, Option<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind callback test listener");
        let address = listener.local_addr().expect("read callback test address");
        let expected_state = "expected-state".to_string();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept test callback");
            handle_callback(stream, &expected_state).await
        });

        let mut client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect callback test client");
        client
            .write_all(request.as_bytes())
            .await
            .expect("write callback test request");
        client
            .shutdown()
            .await
            .expect("finish callback test request");

        let mut response = String::new();
        client
            .read_to_string(&mut response)
            .await
            .expect("read callback test response");
        let credential = server.await.expect("join callback test server");
        (response, credential)
    }

    async fn send_request(address: std::net::SocketAddr, request: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect callback test client");
        client
            .write_all(request.as_bytes())
            .await
            .expect("write callback test request");
        client
            .shutdown()
            .await
            .expect("finish callback test request");
        let mut response = String::new();
        client
            .read_to_string(&mut response)
            .await
            .expect("read callback test response");
        response
    }

    #[test]
    fn callback_response_has_no_cors_wildcard_header() {
        let resp = format_callback_response("200 OK", "<html>ok</html>");
        let lower = resp.to_ascii_lowercase();
        assert!(
            !lower.contains("access-control-allow-origin"),
            "callback must not emit any CORS header; got:\n{resp}"
        );
        assert!(
            resp.starts_with("HTTP/1.1 200 OK\r\n"),
            "status line preserved",
        );
        assert!(
            resp.contains("Content-Length: 15\r\n"),
            "Content-Length matches body length",
        );
    }

    #[test]
    fn exchange_response_requires_a_complete_refresh_session() {
        for field in ["token", "refreshToken", "expiresIn", "expiresAt"] {
            let mut response = valid_exchange_session();
            response
                .as_object_mut()
                .expect("session object")
                .remove(field);
            let body = serde_json::to_vec(&response).expect("serialize session response");

            assert!(
                parse_cli_exchange_session(&body).is_err(),
                "missing {field}"
            );
        }
    }

    #[test]
    fn exchange_response_rejects_invalid_refresh_session_values() {
        for (field, value) in [
            ("token", serde_json::json!("")),
            ("refreshToken", serde_json::json!("")),
            ("expiresIn", serde_json::json!(0)),
            ("expiresAt", serde_json::json!("not-a-timestamp")),
        ] {
            let mut response = valid_exchange_session();
            response[field] = value;
            let body = serde_json::to_vec(&response).expect("serialize session response");

            assert!(
                parse_cli_exchange_session(&body).is_err(),
                "invalid {field}"
            );
        }
    }

    #[test]
    fn exchange_response_rejects_an_already_expired_session() {
        let mut response = valid_exchange_session();
        response["expiresAt"] = serde_json::json!("2000-01-01T00:00:00Z");
        let body = serde_json::to_vec(&response).expect("serialize expired session response");

        assert!(
            parse_cli_exchange_session(&body).is_err(),
            "an already-expired exchange response must not become the active session"
        );
    }

    #[test]
    fn exchange_response_accepts_a_complete_refresh_session() {
        let body =
            serde_json::to_vec(&valid_exchange_session()).expect("serialize session response");
        let session = parse_cli_exchange_session(&body).expect("parse complete session");

        assert_eq!(session.token, "lpm_access_token");
        assert_eq!(session.refresh_token, "lpmrt_refresh_token");
        assert_eq!(session.expires_in, 3600);
        assert_eq!(session.expires_at, "2099-01-01T00:00:00Z");
    }

    #[test]
    fn callback_response_carries_failure_status_for_400() {
        let resp = format_callback_response("400 Bad Request", "");
        assert!(resp.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(resp.contains("Content-Length: 0\r\n"));
    }

    #[tokio::test]
    async fn callback_rejects_legacy_raw_tokens() {
        let (response, credential) = send_callback_request(
            "GET /callback?token=lpm_attacker_token&state=expected-state HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;

        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(credential.is_none());
    }

    #[tokio::test]
    async fn callback_rejects_a_malformed_exchange_code() {
        let (response, credential) = send_callback_request(
            "GET /callback?code=not-hex&state=expected-state HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;

        assert!(response.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        assert!(credential.is_none());
    }

    #[tokio::test]
    async fn callback_listener_continues_after_wrong_state() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind callback listener");
        let address = listener.local_addr().expect("read callback address");
        let server = tokio::spawn(wait_for_valid_callback(
            listener,
            "expected-state".to_string(),
        ));

        let rejected = send_request(
            address,
            "GET /callback?code=attacker-code&state=wrong-state HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(rejected.starts_with("HTTP/1.1 400 Bad Request\r\n"));

        let accepted = send_request(
            address,
            &format!(
                "GET /callback?code={}&state=expected-state HTTP/1.1\r\nHost: localhost\r\n\r\n",
                "a".repeat(64)
            ),
        )
        .await;
        assert!(accepted.starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(
            server
                .await
                .expect("join callback listener")
                .expect("receive valid callback"),
            "a".repeat(64)
        );
    }

    #[tokio::test]
    async fn callback_listener_continues_after_an_idle_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind callback listener");
        let address = listener.local_addr().expect("read callback address");
        let server = tokio::spawn(wait_for_valid_callback(
            listener,
            "expected-state".to_string(),
        ));

        let _idle = tokio::net::TcpStream::connect(address)
            .await
            .expect("open idle callback connection");
        let accepted = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            send_request(
                address,
                &format!(
                    "GET /callback?code={}&state=expected-state HTTP/1.1\r\nHost: localhost\r\n\r\n",
                    "a".repeat(64)
                ),
            ),
		)
		.await
		.expect("idle callback connection must not block a valid callback");

        assert!(accepted.starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(
            server
                .await
                .expect("join callback listener")
                .expect("receive valid callback"),
            "a".repeat(64)
        );
    }

    #[test]
    fn login_url_declares_s256_pkce() {
        let url = build_login_url(
            "https://lpm.dev",
            49152,
            "state",
            "fingerprint",
            "challenge",
            "Developer Mac",
        );

        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("dn=Developer%20Mac"));
    }

    #[test]
    fn pkce_challenge_matches_known_s256_vector() {
        // base64url-no-pad(sha256("test")).
        assert_eq!(
            pkce_challenge("test"),
            "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg"
        );
    }

    #[test]
    fn generate_pkce_pair_is_s256_consistent_and_url_safe() {
        let (verifier, challenge) = generate_pkce_pair();
        // The challenge we send is the S256 hash of the verifier we keep.
        assert_eq!(challenge, pkce_challenge(&verifier));
        // Both are URL-safe (no +, /, =), so query-param / JSON transport is lossless.
        for s in [&verifier, &challenge] {
            assert!(!s.is_empty());
            assert!(!s.contains('+') && !s.contains('/') && !s.contains('='));
        }
        // Fresh CSPRNG verifier each call.
        let (verifier2, _) = generate_pkce_pair();
        assert_ne!(verifier, verifier2);
    }

    #[test]
    fn login_user_value_keeps_display_name_and_email_when_they_differ() {
        let value = login_user_value("alice", "alice@example.com");
        assert!(value.contains("alice"));
        assert!(value.contains("alice@example.com"));
    }

    #[test]
    fn login_detail_row_keeps_aligned_label_and_value() {
        let row = login_detail_row("registry:", &install_ui::field("lpm.dev"));
        assert!(row.contains("registry:"));
        assert!(row.ends_with("lpm.dev"));
    }
}
