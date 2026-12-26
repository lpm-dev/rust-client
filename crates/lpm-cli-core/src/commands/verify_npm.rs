//! `lpm verify-npm`: prove that this LPM.dev account owns an npm account.
//!
//! LPM.dev holds the usernames of popular npm users for them. The proof is a
//! package published under the npm user's own scope, which only that npm
//! account can publish to: `@<npm user>/lpm-verify`, carrying a token the
//! Registry issued to this account. The Registry reads it from npm, links
//! the npm account, and gives the account the username it waits for when
//! that npm account can claim it. The package is then unpublished. The npm
//! token never leaves this machine.

use crate::commands::npm_auth;
use crate::commands::publish_common::compute_hashes;
use crate::commands::publish_npm::{self, NPM_REGISTRY_URL};
use crate::commands::web_auth;
use crate::{install_ui, output};
use lpm_common::LpmError;
use lpm_registry::{NpmVerificationResult, NpmVerificationToken, RegistryClient};
use std::io::Write as _;
use std::sync::Arc;
use std::time::Duration;

const NPM_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const NPM_RESPONSE_MAX_BYTES: usize = 1024 * 1024;
/// npm frequently holds brand-new packages for 3–5 minutes before serving them.
const PROOF_WAIT: Duration = Duration::from_secs(10 * 60);
/// The Registry allows 12 checks a minute per account.
const PROOF_CHECK_INTERVAL: Duration = Duration::from_secs(6);
const PROOF_SLOW_CHECK_INTERVAL: Duration = Duration::from_secs(12);
const PROOF_HOLDING_NOTICE_AFTER: Duration = Duration::from_secs(45);
/// Registry codes that mean npm hasn't served the package yet.
const NOT_YET_CODES: [&str; 3] = ["PACKAGE_NOT_FOUND", "TOKEN_NOT_FOUND", "NPM_UNAVAILABLE"];
/// Registry codes after which the published package can prove nothing, so
/// it's removed. After any other failure it stays: npm refuses to publish a
/// package for 24 hours after it was unpublished, and "Check npm" in the
/// LPM.dev settings can still find it.
/// `NPM_ACCOUNT_LINKED` isn't one: unlinking the npm account from the other
/// LPM.dev account lets "Check npm" pass with the same package.
const FINAL_CODES: [&str; 4] = [
    "WRONG_PUBLISHER",
    "PUBLISHED_BEFORE_TOKEN",
    "NO_TOKEN",
    "INVALID_NPM_USERNAME",
];
/// The dist-tag of a proof in a package the person already had, so its
/// `latest` stays where it was.
const PROOF_TAG: &str = "lpm-verify";
const COMMAND: &str = "lpm verify-npm";
const SECOND_FACTOR_HELP: &str = "Run `lpm verify-npm` in an interactive terminal, without `--json`, to confirm with npm's second factor.";
const PROOF_PUBLISH_COMMAND: publish_npm::NpmPublishCommand = publish_npm::NpmPublishCommand {
    name: COMMAND,
    otp_help: "Run `lpm verify-npm` in an interactive terminal, without `--json`, to enter npm's one-time password, or sign in to npm with a token that needs none: `lpm login --npm --token <TOKEN>`.",
    browser_approval_help: "Run `lpm verify-npm` in an interactive terminal, without `--json`, to approve the publish in the browser.",
};

/// What became of the proof package after the proof.
#[derive(Debug)]
enum Cleanup {
    Removed,
    Kept,
    Failed(LpmError),
    /// The person cancelled a prompt while it was being removed.
    Cancelled,
}

/// What the command says once the proof is over.
#[derive(Debug)]
enum Conclusion {
    /// The proof went through: its lines, then what became of the package.
    Proved {
        proof: Box<NpmVerificationResult>,
        cleanup: Cleanup,
    },
    /// The proof failed: why, when the command ends with another status
    /// and the failure would go unsaid, then what to do about the package.
    Failed {
        unsaid_error: Option<String>,
        advice: String,
    },
}

pub async fn run(client: &RegistryClient, json_output: bool) -> Result<(), LpmError> {
    let npm_token = npm_auth::resolve_token_auth()?;
    let http = npm_http_client(client.tls_client_builder_for(NPM_REGISTRY_URL).await?)?;

    let npm_username = npm_whoami(&http, NPM_REGISTRY_URL, npm_token.token()).await?;
    if !json_output {
        install_ui::done_untrusted(&format!("Signed in to npm as {npm_username}"));
    }

    let issued = client.npm_verification_token().await?;
    if !json_output {
        explain_waiting_name(&issued, &npm_username);
    }

    let package_name = format!("@{npm_username}/{}", issued.package_name);
    // A package with versions of the person's own keeps them and its
    // `latest`: the proof adds one version and removes only that one. A
    // package holding only proofs, as an earlier run can leave, is lpm's to
    // remove whole.
    let existed = npm_package_document(&http, NPM_REGISTRY_URL, &package_name, npm_token.token())
        .await?
        .is_some_and(|document| has_own_versions(&document, &issued.field));
    let version = proof_version(issued.issued_at.as_deref());
    let manifest = proof_manifest(&package_name, &version, &issued);
    let tarball = proof_tarball(&manifest)?;
    let hashes = compute_hashes(&tarball);

    if !json_output {
        install_ui::phase_untrusted(&format!("Publishing {package_name}@{version} to npm"));
    }
    let published = publish_npm::publish_to_npm(
        client,
        npm_token.token(),
        &package_name,
        &version,
        &manifest,
        &Arc::new(tarball),
        &hashes,
        None,
        Some("public"),
        if existed { PROOF_TAG } else { "latest" },
        NPM_REGISTRY_URL,
        false,
        json_output,
        false,
        PROOF_PUBLISH_COMMAND,
    )
    .await?;
    if let Some(refusal) = published.refusal {
        return Err(proof_publish_refused(&package_name, &refusal));
    }

    if !json_output {
        install_ui::phase("Waiting for LPM.dev to find it on npm");
    }
    let proof = wait_for_proof_with_output(
        client,
        &npm_username,
        PROOF_WAIT,
        PROOF_CHECK_INTERVAL,
        json_output,
    )
    .await;

    let removed = if proof.is_ok() || proof.as_ref().is_err_and(proof_is_final) {
        if !json_output {
            install_ui::phase_untrusted(&format!("Removing {package_name}@{version} from npm"));
        }
        Some(if existed {
            unpublish_npm_version(
                &http,
                client,
                NPM_REGISTRY_URL,
                &package_name,
                &version,
                npm_token.token(),
                json_output,
            )
            .await
        } else {
            unpublish_npm_package(
                &http,
                client,
                NPM_REGISTRY_URL,
                &package_name,
                npm_token.token(),
                json_output,
            )
            .await
        })
    } else {
        None
    };

    let (conclusion, ending) = conclude(proof, removed, &package_name, &version, &npm_username);
    match &conclusion {
        Conclusion::Proved { proof, cleanup } => {
            report(proof, &package_name, &version, cleanup, json_output);
        }
        Conclusion::Failed {
            unsaid_error,
            advice,
        } => {
            if let Some(error) = unsaid_error {
                say_proof_failed(error, json_output);
            }
            say_after_proof(advice, json_output);
        }
    }
    ending
}

/// What the command says after the proof and how it ends, from the proof
/// and how removing its package went, if it was removed. A prompt the
/// person cancelled while the package was being removed ends the command
/// with the cancel's status, after the proof's outcome is said all the
/// same.
fn conclude(
    proof: Result<NpmVerificationResult, LpmError>,
    removed: Option<Result<(), LpmError>>,
    package_name: &str,
    version: &str,
    npm_username: &str,
) -> (Conclusion, Result<(), LpmError>) {
    let (cleanup, cancelled) = match removed.map(cleanup_after) {
        None => (Cleanup::Kept, None),
        Some(Ok(cleanup)) => (cleanup, None),
        Some(Err(cancelled)) => (Cleanup::Cancelled, Some(cancelled)),
    };
    let (conclusion, ending) = match proof {
        Ok(proof) => (
            Conclusion::Proved {
                proof: Box::new(proof),
                cleanup,
            },
            Ok(()),
        ),
        Err(error) => {
            let advice = cleanup_advice(package_name, version, npm_username, &cleanup);
            let unsaid_error = cancelled.is_some().then(|| error.to_string());
            (
                Conclusion::Failed {
                    unsaid_error,
                    advice,
                },
                Err(error),
            )
        }
    };
    match cancelled {
        Some(cancelled) => (conclusion, Err(cancelled)),
        None => (conclusion, ending),
    }
}

/// Tells the person why the proof failed when the command ends with
/// another status, on stderr.
fn say_proof_failed(error: &str, json_output: bool) {
    let line = format!("The proof failed: {error}");
    if json_output {
        eprintln!("{}", lpm_common::sanitize_terminal_inline(&line));
    } else {
        install_ui::failed_untrusted(&line);
    }
}

/// Tells the person what to do about the proof package after the command
/// stops, on stderr, as a warning unless the answer is JSON.
fn say_after_proof(advice: &str, json_output: bool) {
    if json_output {
        eprintln!("{}", lpm_common::sanitize_terminal_inline(advice));
    } else {
        install_ui::warn_untrusted(advice);
    }
}

/// npm's refusal to publish the proof, under the code its status means.
/// A refusal npm's wait after an unpublish may explain gets the reason to
/// try again tomorrow, which npm doesn't say.
fn proof_publish_refused(package_name: &str, refusal: &publish_npm::NpmPublishRefusal) -> LpmError {
    let reason = refusal.message().trim_end_matches('.');
    let wait = if refusal.may_be_npm_republish_wait() {
        " npm refuses to publish a package again for 24 hours after it was unpublished; if that's the reason, try again tomorrow."
    } else {
        ""
    };
    refusal.error_with_message(format!(
        "could not publish {package_name} to npm: {reason}.{wait}"
    ))
}

/// What became of the proof package, from how removing it went. A prompt
/// the person cancelled ends the command with the cancel's status instead
/// of becoming a cleanup failure the command reports and exits 0 after.
fn cleanup_after(removed: Result<(), LpmError>) -> Result<Cleanup, LpmError> {
    match removed {
        Ok(()) => Ok(Cleanup::Removed),
        Err(cancelled @ LpmError::ExitCode(crate::prompt::PROMPT_CANCELLED_EXIT_CODE)) => {
            Err(cancelled)
        }
        Err(error) => Ok(Cleanup::Failed(error)),
    }
}

/// Whether a proof failure is one waiting or trying again won't change.
fn proof_is_final(error: &LpmError) -> bool {
    registry_code(error).is_some_and(|code| FINAL_CODES.contains(&code))
}

fn npm_http_client(builder: reqwest::ClientBuilder) -> Result<reqwest::Client, LpmError> {
    builder
        .redirect(reqwest::redirect::Policy::none())
        .timeout(NPM_REQUEST_TIMEOUT)
        .user_agent(format!("lpm-rs/{}", crate::build_version::version()))
        .build()
        .map_err(|e| LpmError::Network(format!("failed to create HTTP client: {e}")))
}

/// Tells the person which username they wait for, and warns when the npm
/// account they're signed in to can't claim it.
fn explain_waiting_name(issued: &NpmVerificationToken, npm_username: &str) {
    let Some(pending) = issued.pending_username.as_deref() else {
        return;
    };
    let claimants = &issued.pending_username_npm_accounts;
    if claimants.iter().any(|name| name == npm_username) {
        install_ui::detail_untrusted(&format!(
            "You're waiting for the username {pending}; this proof gives it to you."
        ));
    } else if claimants.is_empty() {
        install_ui::warn_untrusted(&format!(
            "{pending} isn't held for an npm user any more. Choose it again under Account in your LPM.dev settings."
        ));
    } else {
        install_ui::warn_untrusted(&format!(
            "{pending} is held for the npm user {}, but you're signed in to npm as {npm_username}. This proves {npm_username} and leaves {pending} waiting.",
            claimants.join(" or ")
        ));
    }
}

/// npm never takes a version number twice, even after an unpublish, so
/// each token's proof gets its own: the second the token was issued, as the
/// website's manual steps use, so "Check npm" and its unpublish command
/// name the version the CLI published.
fn proof_version(issued_at: Option<&str>) -> String {
    let seconds = issued_at
        .and_then(|issued| lpm_common::Timestamp::parse_rfc3339(issued).ok())
        .map(|issued| issued.unix_seconds())
        .filter(|seconds| *seconds > 0)
        .unwrap_or_else(|| lpm_common::Timestamp::now().unix_seconds());
    format!("1.0.{seconds}")
}

/// Whether the package has a version that isn't an lpm proof.
fn has_own_versions(document: &serde_json::Value, field: &str) -> bool {
    document
        .get("versions")
        .and_then(serde_json::Value::as_object)
        .is_some_and(|versions| {
            versions
                .values()
                .any(|manifest| manifest.get(field).is_none())
        })
}

fn proof_manifest(
    package_name: &str,
    version: &str,
    issued: &NpmVerificationToken,
) -> serde_json::Value {
    let mut manifest = serde_json::json!({
        "name": package_name,
        "version": version,
        "description": "Proves this npm account to LPM.dev. Safe to remove.",
    });
    manifest[issued.field.as_str()] = serde_json::Value::String(issued.token.clone());
    manifest
}

/// A package holding only its `package.json`, as npm expects it.
fn proof_tarball(manifest: &serde_json::Value) -> Result<Vec<u8>, LpmError> {
    let contents = serde_json::to_vec_pretty(manifest)
        .map_err(|e| LpmError::Internal(format!("failed to write package.json: {e}")))?;
    let mut archive = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut archive);
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "package/package.json", contents.as_slice())
            .map_err(LpmError::Io)?;
        builder.finish().map_err(LpmError::Io)?;
    }
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&archive).map_err(LpmError::Io)?;
    encoder.finish().map_err(LpmError::Io)
}

/// The npm account the token belongs to.
async fn npm_whoami(
    http: &reqwest::Client,
    registry_url: &str,
    token: &str,
) -> Result<String, LpmError> {
    let url = format!("{}/-/whoami", registry_url.trim_end_matches('/'));
    let response = http
        .get(&url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| LpmError::Network(format!("npm whoami failed: {e}")))?;
    let status = response.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(LpmError::CredentialRequired(
            "npm doesn't accept your npm token. Run `lpm login --npm`, then try again.".into(),
        ));
    }
    if !status.is_success() {
        return Err(LpmError::Registry(format!(
            "npm whoami failed with HTTP {status}"
        )));
    }
    let body = read_capped_json(response).await?;
    body.get("username")
        .and_then(serde_json::Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| LpmError::Registry("npm whoami didn't name an account".into()))
}

async fn read_capped_json(response: reqwest::Response) -> Result<serde_json::Value, LpmError> {
    let bytes = lpm_http::read_body_capped(response, NPM_RESPONSE_MAX_BYTES)
        .await
        .map_err(|error| match error {
            lpm_http::ResponseBodyError::Read(error) => LpmError::Network(format!(
                "failed to read npm's answer: {}",
                lpm_http::display_error(&error)
            )),
            lpm_http::ResponseBodyError::DeclaredTooLarge { .. }
            | lpm_http::ResponseBodyError::StreamedTooLarge { .. } => {
                LpmError::Registry("npm's answer is too large".into())
            }
        })?;
    serde_json::from_slice(&bytes)
        .map_err(|e| LpmError::Registry(format!("npm sent an unexpected answer: {e}")))
}

/// The Registry code of a refusal, such as `PACKAGE_NOT_FOUND`.
fn registry_code(error: &LpmError) -> Option<&str> {
    match error {
        LpmError::RegistryHttp(answer) => answer.code.as_deref(),
        _ => None,
    }
}

/// Asks the Registry to check the proof until it finds the package or
/// refuses for another reason. npm can hold brand-new packages for 3–5 minutes.
#[cfg(test)]
async fn wait_for_proof(
    client: &RegistryClient,
    npm_username: &str,
    wait: Duration,
    interval: Duration,
) -> Result<NpmVerificationResult, LpmError> {
    wait_for_proof_with_output(client, npm_username, wait, interval, true).await
}

fn format_wait_budget(wait: Duration) -> String {
    let secs = wait.as_secs();
    if secs >= 60 && secs.is_multiple_of(60) {
        let mins = secs / 60;
        if mins == 1 {
            "1 minute".to_string()
        } else {
            format!("{mins} minutes")
        }
    } else {
        format!("{secs} seconds")
    }
}

async fn wait_for_proof_with_output(
    client: &RegistryClient,
    npm_username: &str,
    wait: Duration,
    interval: Duration,
    json_output: bool,
) -> Result<NpmVerificationResult, LpmError> {
    let started = tokio::time::Instant::now();
    let deadline = started + wait;
    let mut noticed_hold = false;
    loop {
        let error = match client.npm_verification_verify(npm_username).await {
            Ok(result) => return Ok(result),
            Err(error) => error,
        };
        let elapsed = started.elapsed();
        let current_interval = if elapsed >= PROOF_HOLDING_NOTICE_AFTER {
            interval.max(PROOF_SLOW_CHECK_INTERVAL)
        } else {
            interval
        };
        let mut is_not_yet = false;
        let pause = match &error {
            LpmError::RateLimited { retry_after_secs } => Duration::from_secs(*retry_after_secs),
            LpmError::RegistryHttp(answer)
                if answer.status == 429 || answer.code.as_deref() == Some("RATE_LIMITED") =>
            {
                answer
                    .retry_after_secs
                    .map_or(current_interval, Duration::from_secs)
            }
            other if registry_code(other).is_some_and(|code| NOT_YET_CODES.contains(&code)) => {
                is_not_yet = true;
                current_interval
            }
            LpmError::Network(_) => current_interval,
            LpmError::RegistryHttp(answer) if answer.code.is_none() && answer.status >= 500 => {
                current_interval
            }
            _ => return Err(error),
        };
        if tokio::time::Instant::now() + pause > deadline {
            return Err(error);
        }
        if !json_output && is_not_yet && !noticed_hold && elapsed >= PROOF_HOLDING_NOTICE_AFTER {
            noticed_hold = true;
            install_ui::detail_untrusted(&format!(
                "npm often holds brand-new packages for 3–5 minutes before serving them; continuing to check (up to {}, Ctrl-C to cancel)",
                format_wait_budget(wait)
            ));
        }
        tokio::time::sleep(pause).await;
    }
}

/// npm's own escaping of a scoped name: `@scope%2Fname`.
fn escaped_npm_name(package_name: &str) -> String {
    package_name.replacen('/', "%2F", 1)
}

/// The package's document as npm keeps it for writes, with its revision,
/// or None when npm has no such package.
async fn npm_package_document(
    http: &reqwest::Client,
    registry_url: &str,
    package_name: &str,
    token: &str,
) -> Result<Option<serde_json::Value>, LpmError> {
    let url = format!(
        "{}/{}?write=true",
        registry_url.trim_end_matches('/'),
        escaped_npm_name(package_name)
    );
    let response = http
        .get(&url)
        .bearer_auth(token)
        .header(reqwest::header::CACHE_CONTROL, "no-cache")
        .send()
        .await
        .map_err(|e| LpmError::Network(format!("npm request failed: {e}")))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(LpmError::Registry(format!(
            "npm answered HTTP {} for {package_name}",
            response.status()
        )));
    }
    read_capped_json(response).await.map(Some)
}

fn revision_of(document: &serde_json::Value, package_name: &str) -> Result<String, LpmError> {
    document
        .get("_rev")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| LpmError::Registry(format!("npm sent no revision of {package_name}")))
}

/// Sends an npm write, answering npm's ask for the account's second factor
/// once and keeping the code for the writes after it. A browser challenge's
/// polling uses `tls`'s `.npmrc` TLS settings.
async fn send_npm_write(
    tls: &RegistryClient,
    request: impl Fn(Option<&str>) -> reqwest::RequestBuilder,
    registry_url: &str,
    package_name: &str,
    otp: &mut Option<String>,
    json_output: bool,
) -> Result<(), LpmError> {
    let send = |code: Option<&str>| {
        let request = request(code);
        async move {
            request
                .send()
                .await
                .map_err(|e| LpmError::Network(format!("npm request failed: {e}")))
        }
    };
    let response = send(otp.as_deref()).await?;
    if response.status().is_success() {
        return Ok(());
    }
    if response.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Err(npm_write_refused(package_name, response.status()));
    }

    let asks_for_otp = publish_npm::is_otp_required(response.status(), response.headers());
    let body = read_capped_json(response)
        .await
        .unwrap_or(serde_json::Value::Null);
    let challenge = web_auth::parse_web_auth_challenge_from_body(&body, registry_url);
    if challenge.is_none() && !asks_for_otp {
        return Err(LpmError::Forbidden(format!(
            "npm refused to change {package_name}: the token may lack permission"
        )));
    }
    if json_output || !web_auth::terminal_is_interactive() {
        return Err(if challenge.is_some() {
            LpmError::BrowserApprovalUnavailable {
                action: format!("npm unpublish of {package_name}"),
                help: SECOND_FACTOR_HELP,
            }
        } else {
            LpmError::OtpRequired {
                command: COMMAND,
                help: SECOND_FACTOR_HELP,
            }
        });
    }
    let code = match challenge {
        Some(challenge) => {
            web_auth::complete_web_auth_challenge(
                tls,
                &challenge,
                "unpublish",
                json_output,
                true,
                Duration::from_secs(5 * 60),
                Duration::from_secs(1),
            )
            .await?
        }
        None => publish_npm::prompt_npm_otp()?,
    };
    let retry = send(Some(&code)).await?;
    *otp = Some(code);
    if retry.status().is_success() {
        Ok(())
    } else {
        Err(npm_write_refused(package_name, retry.status()))
    }
}

fn npm_write_refused(package_name: &str, status: reqwest::StatusCode) -> LpmError {
    LpmError::Registry(format!(
        "npm refused to change {package_name} with HTTP {status}"
    ))
}

/// Unpublishes the whole proof package, as `npm unpublish <name> --force`
/// does: reads its revision, then deletes that revision.
async fn unpublish_npm_package(
    http: &reqwest::Client,
    tls: &RegistryClient,
    registry_url: &str,
    package_name: &str,
    token: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    let Some(document) = npm_package_document(http, registry_url, package_name, token).await?
    else {
        return Ok(());
    };
    let revision = revision_of(&document, package_name)?;
    let url = format!(
        "{}/{}/-rev/{}",
        registry_url.trim_end_matches('/'),
        escaped_npm_name(package_name),
        urlencoding::encode(&revision)
    );
    send_npm_write(
        tls,
        |otp| npm_write(http.delete(&url), token, otp),
        registry_url,
        package_name,
        &mut None,
        json_output,
    )
    .await
}

/// Unpublishes one version of a package that keeps others, as
/// `npm unpublish <name>@<version>` does: writes the document without the
/// version and the tags that named it, then deletes the version's tarball.
/// Only the registry's own host gets the token.
async fn unpublish_npm_version(
    http: &reqwest::Client,
    tls: &RegistryClient,
    registry_url: &str,
    package_name: &str,
    version: &str,
    token: &str,
    json_output: bool,
) -> Result<(), LpmError> {
    let registry_url = registry_url.trim_end_matches('/');
    let Some(mut document) = npm_package_document(http, registry_url, package_name, token).await?
    else {
        return Ok(());
    };
    let Some(versions) = document
        .get_mut("versions")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return Err(LpmError::Registry(format!(
            "npm sent no versions of {package_name}"
        )));
    };
    let Some(removed) = versions.remove(version) else {
        return Ok(());
    };
    if versions.is_empty() {
        return unpublish_npm_package(http, tls, registry_url, package_name, token, json_output)
            .await;
    }
    let remaining_highest = versions
        .keys()
        .filter_map(|key| {
            lpm_semver::Version::parse(key)
                .ok()
                .map(|parsed| (parsed, key.clone()))
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .map(|(_, key)| key);
    if let Some(tags) = document
        .get_mut("dist-tags")
        .and_then(serde_json::Value::as_object_mut)
    {
        let was_latest = tags.get("latest").and_then(serde_json::Value::as_str) == Some(version);
        tags.retain(|_, target| target.as_str() != Some(version));
        if was_latest && let Some(highest) = remaining_highest {
            tags.insert("latest".into(), serde_json::Value::String(highest));
        }
    }
    if let Some(object) = document.as_object_mut() {
        object.remove("_revisions");
        object.remove("_attachments");
    }
    let tarball_raw = removed
        .pointer("/dist/tarball")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            LpmError::Registry(format!("npm sent no tarball for {package_name}@{version}"))
        })?;
    let (registry_base, validated_tarball_path) =
        validate_cleanup_tarball_url(registry_url, tarball_raw, package_name, version)?;

    let mut otp = None;
    let revision = revision_of(&document, package_name)?;
    let document_url = format!(
        "{registry_url}/{}/-rev/{}",
        escaped_npm_name(package_name),
        urlencoding::encode(&revision)
    );
    send_npm_write(
        tls,
        |code| npm_write(http.put(&document_url).json(&document), token, code),
        registry_url,
        package_name,
        &mut otp,
        json_output,
    )
    .await?;

    let Some(updated) = npm_package_document(http, registry_url, package_name, token).await? else {
        return Ok(());
    };
    let delete_url = build_cleanup_tarball_delete_url(
        &registry_base,
        &validated_tarball_path,
        &revision_of(&updated, package_name)?,
    );
    send_npm_write(
        tls,
        |code| npm_write(http.delete(delete_url.as_str()), token, code),
        registry_url,
        package_name,
        &mut otp,
        json_output,
    )
    .await
}

fn validate_cleanup_tarball_url(
    registry_url: &str,
    tarball_raw: &str,
    package_name: &str,
    version: &str,
) -> Result<(reqwest::Url, String), LpmError> {
    let registry_base = reqwest::Url::parse(registry_url).map_err(|_| {
        LpmError::Internal(format!(
            "invalid npm registry URL for {package_name}@{version} cleanup"
        ))
    })?;
    let tarball = reqwest::Url::parse(tarball_raw).map_err(|_| {
        LpmError::Registry(format!(
            "npm sent an invalid tarball URL for {package_name}@{version}"
        ))
    })?;
    if !matches!(tarball.scheme(), "http" | "https")
        || !tarball.username().is_empty()
        || tarball.password().is_some()
        || tarball.query().is_some()
        || tarball.fragment().is_some()
        || !lpm_common::url_matches_base_scope(&tarball, &registry_base)
    {
        return Err(LpmError::Registry(format!(
            "npm sent an untrusted tarball URL for {package_name}@{version}; refusing cleanup"
        )));
    }
    let path = tarball.path();
    let base_prefix = registry_base.path().trim_end_matches('/');
    let basename = package_name
        .rsplit_once('/')
        .map_or(package_name, |(_, unscoped)| unscoped);
    let expected_unencoded = format!("{base_prefix}/{package_name}/-/{basename}-{version}.tgz");
    let expected_slash_encoded = format!(
        "{base_prefix}/{}/-/{basename}-{version}.tgz",
        package_name.replace('/', "%2F")
    );
    let expected_full_encoded = format!(
        "{base_prefix}/{}/-/{basename}-{version}.tgz",
        urlencoding::encode(package_name)
    );
    let matches_canonical = path == expected_unencoded
        || ((path.eq_ignore_ascii_case(&expected_slash_encoded)
            || path.eq_ignore_ascii_case(&expected_full_encoded))
            && path.ends_with(&format!("/-/{basename}-{version}.tgz")));
    if !matches_canonical {
        return Err(LpmError::Registry(format!(
            "npm sent a non-canonical tarball path for {package_name}@{version}; refusing cleanup"
        )));
    }
    Ok((registry_base, path.to_owned()))
}

fn build_cleanup_tarball_delete_url(
    registry_base: &reqwest::Url,
    validated_tarball_path: &str,
    revision: &str,
) -> reqwest::Url {
    let mut url = registry_base.clone();
    url.set_query(None);
    url.set_fragment(None);
    url.set_path(&format!(
        "{validated_tarball_path}/-rev/{}",
        urlencoding::encode(revision)
    ));
    url
}

fn npm_write(
    request: reqwest::RequestBuilder,
    token: &str,
    otp: Option<&str>,
) -> reqwest::RequestBuilder {
    let request = web_auth::add_npm_web_auth_headers(
        request.bearer_auth(token),
        web_auth::NPM_COMMAND_UNPUBLISH,
    );
    match otp {
        Some(code) => request.header("npm-otp", code),
        None => request,
    }
}

/// After a failed proof, what became of the proof version and what to do
/// next. The command names only that version, so a package the person
/// already had keeps its others.
fn cleanup_advice(
    package_name: &str,
    version: &str,
    npm_username: &str,
    cleanup: &Cleanup,
) -> String {
    let unpublish = format!("npm unpublish {package_name}@{version} --force");
    match cleanup {
        Cleanup::Removed => format!("Removed {package_name}@{version} from npm."),
        Cleanup::Kept => format!(
            "{package_name}@{version} stays on npm. Once you fix what stopped the proof, open Settings → npm account → \"Prove npm account\" → manual steps → step 4 \"Check npm\" on LPM.dev with the npm username {npm_username} within 24 hours. Then run `{unpublish}`."
        ),
        Cleanup::Failed(error) => format!(
            "Could not remove {package_name}@{version} from npm ({error}). Run `{unpublish}` within 72 hours."
        ),
        Cleanup::Cancelled => {
            format!("{package_name}@{version} stays on npm. Run `{unpublish}` within 72 hours.")
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Tone {
    Done,
    Warn,
    Detail,
}

/// What the proof did to the account's username, and how the account can
/// still get the name held for the npm account, one line each.
fn username_lines(proof: &NpmVerificationResult) -> Vec<(Tone, String)> {
    let held = proof.held_name.as_ref().filter(|_| proof.claimed.is_none());
    let mut lines = Vec::new();
    if let Some(name) = &proof.claimed {
        lines.push((Tone::Done, format!("Your username is now {name}")));
    } else if let Some(name) = &proof.locked
        && held.is_none_or(|held| &held.name != name)
    {
        lines.push((
            Tone::Warn,
            format!(
                "You published under your current username, so it can't change to {name} any more."
            ),
        ));
    } else if let Some(name) = &proof.taken {
        lines.push((
            Tone::Warn,
            format!("{name} was taken before you finished. Choose another username in your LPM.dev settings."),
        ));
    } else if let Some(name) = &proof.unclaimable {
        lines.push((
            Tone::Warn,
            format!("{name} isn't held for this npm account, so you're still waiting for it."),
        ));
    }
    if let Some(held) = held {
        let name = &held.name;
        lines.push(if held.username_locked {
            (
                Tone::Warn,
                format!("{name} is held for this npm account, but your username can't change because you've published under it. To use {name}, unlink this npm account in your LPM.dev settings and prove it from another LPM.dev account."),
            )
        } else {
            (
                Tone::Detail,
                format!("{name} is held for this npm account. To use it, change your username in your LPM.dev settings."),
            )
        });
    }
    lines
}

fn report(
    proof: &NpmVerificationResult,
    package_name: &str,
    version: &str,
    cleanup: &Cleanup,
    json_output: bool,
) {
    let unpublish_error = match cleanup {
        Cleanup::Failed(error) => Some(error.to_string()),
        Cleanup::Cancelled => Some("removing it was cancelled".to_owned()),
        Cleanup::Removed | Cleanup::Kept => None,
    };
    if json_output {
        let answer = serde_json::json!({
            "success": true,
            "npmUsername": proof.npm_username,
            "username": proof.username,
            "claimed": proof.claimed,
            "taken": proof.taken,
            "unclaimable": proof.unclaimable,
            "locked": proof.locked,
            "heldName": proof.held_name,
            "package": package_name,
            "version": version,
            "unpublished": matches!(cleanup, Cleanup::Removed),
            "unpublishError": unpublish_error,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&answer).unwrap_or_default()
        );
        return;
    }

    output::success(&format!(
        "Proved the npm account {}",
        lpm_common::sanitize_terminal_inline(&proof.npm_username)
    ));
    for (tone, line) in username_lines(proof) {
        match tone {
            Tone::Done => install_ui::done_untrusted(&line),
            Tone::Warn => install_ui::warn_untrusted(&line),
            Tone::Detail => install_ui::detail_untrusted(&line),
        }
    }
    match cleanup {
        Cleanup::Removed | Cleanup::Kept => {
            install_ui::done_untrusted(&format!("Removed {package_name}@{version} from npm"));
        }
        Cleanup::Failed(_) | Cleanup::Cancelled => install_ui::warn_untrusted(&cleanup_advice(
            package_name,
            version,
            &proof.npm_username,
            cleanup,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read as _;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn proved(username: &str) -> NpmVerificationResult {
        NpmVerificationResult {
            npm_username: "sindresorhus".into(),
            username: Some(username.into()),
            claimed: None,
            taken: None,
            unclaimable: None,
            locked: None,
            held_name: None,
        }
    }

    fn held(username_locked: bool) -> lpm_registry::NpmHeldName {
        lpm_registry::NpmHeldName {
            name: "sindresorhus".into(),
            username_locked,
        }
    }

    #[test]
    fn tells_a_locked_account_how_another_account_can_take_the_held_name() {
        let proof = NpmVerificationResult {
            held_name: Some(held(true)),
            ..proved("tolga")
        };

        assert_eq!(
            username_lines(&proof),
            vec![(
                Tone::Warn,
                "sindresorhus is held for this npm account, but your username can't change because you've published under it. To use sindresorhus, unlink this npm account in your LPM.dev settings and prove it from another LPM.dev account.".to_string()
            )]
        );
    }

    #[test]
    fn tells_an_account_that_can_rename_which_name_its_npm_account_holds() {
        let proof = NpmVerificationResult {
            held_name: Some(held(false)),
            ..proved("tolga")
        };

        assert_eq!(
            username_lines(&proof),
            vec![(
                Tone::Detail,
                "sindresorhus is held for this npm account. To use it, change your username in your LPM.dev settings.".to_string()
            )]
        );
    }

    #[test]
    fn says_once_that_a_locked_username_can_t_take_the_name_it_waited_for() {
        let proof = NpmVerificationResult {
            locked: Some("sindresorhus".into()),
            held_name: Some(held(true)),
            ..proved("tolga")
        };

        let lines = username_lines(&proof);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].1.contains("prove it from another LPM.dev account"));
    }

    #[test]
    fn reports_the_claimed_name_alone() {
        let proof = NpmVerificationResult {
            claimed: Some("sindresorhus".into()),
            ..proved("sindresorhus")
        };

        assert_eq!(
            username_lines(&proof),
            vec![(Tone::Done, "Your username is now sindresorhus".to_string())]
        );
    }

    #[test]
    fn says_nothing_about_the_username_when_the_proof_changed_nothing() {
        assert!(username_lines(&proved("tolga")).is_empty());
    }

    fn issued() -> NpmVerificationToken {
        NpmVerificationToken {
            token: "a".repeat(32),
            issued_at: Some("2026-11-09T12:00:00.000Z".into()),
            expires_at: "2026-11-10T12:00:00.000Z".into(),
            package_name: "lpm-verify".into(),
            field: "lpmVerification".into(),
            username: None,
            npm_username: None,
            pending_username: Some("blake-regalia".into()),
            pending_username_npm_accounts: vec!["blake.regalia".into()],
        }
    }

    #[test]
    fn proof_package_holds_only_a_package_json_with_the_token() {
        let manifest = proof_manifest("@blake.regalia/lpm-verify", "1.0.7", &issued());
        let tarball = proof_tarball(&manifest).unwrap();

        let mut archive = tar::Archive::new(GzDecoder::new(tarball.as_slice()));
        let mut entries = archive.entries().unwrap();
        let mut entry = entries.next().unwrap().unwrap();
        assert_eq!(entry.path().unwrap().to_str(), Some("package/package.json"));
        let mut contents = String::new();
        entry.read_to_string(&mut contents).unwrap();
        assert!(entries.next().is_none());

        let written: serde_json::Value = serde_json::from_str(&contents).unwrap();
        assert_eq!(written["name"], "@blake.regalia/lpm-verify");
        assert_eq!(written["version"], "1.0.7");
        assert_eq!(written["lpmVerification"], "a".repeat(32));
    }

    #[test]
    fn a_proof_s_version_is_the_second_its_token_was_issued() {
        assert_eq!(
            proof_version(Some("2026-11-09T12:00:00.000Z")),
            "1.0.1794225600"
        );
        let fallback: u64 = proof_version(None)
            .strip_prefix("1.0.")
            .unwrap()
            .parse()
            .unwrap();
        assert!(fallback > 1_790_000_000);
    }

    #[test]
    fn a_package_holding_only_proofs_is_lpm_s_to_remove() {
        let proofs_only = serde_json::json!({
            "versions": {
                "1.0.1": { "lpmVerification": "a" },
                "1.0.2": { "lpmVerification": "b" },
            }
        });
        let with_own = serde_json::json!({
            "versions": {
                "1.0.1": { "lpmVerification": "a" },
                "2.3.0": { "main": "index.js" },
            }
        });
        assert!(!has_own_versions(&proofs_only, "lpmVerification"));
        assert!(has_own_versions(&with_own, "lpmVerification"));
    }

    #[test]
    fn cleanup_advice_names_only_the_proof_s_version() {
        let kept = cleanup_advice("@me/lpm-verify", "1.0.7", "me", &Cleanup::Kept);
        let failed = cleanup_advice(
            "@me/lpm-verify",
            "1.0.7",
            "me",
            &Cleanup::Failed(LpmError::Network("down".into())),
        );
        let removed = cleanup_advice("@me/lpm-verify", "1.0.7", "me", &Cleanup::Removed);
        for advice in [&kept, &failed] {
            assert!(
                advice.contains("npm unpublish @me/lpm-verify@1.0.7 --force"),
                "{advice}"
            );
            assert!(!advice.contains("lpm-verify --force"), "{advice}");
        }
        assert!(kept.contains("Check npm"));
        assert_eq!(removed, "Removed @me/lpm-verify@1.0.7 from npm.");
    }

    #[test]
    fn a_proof_npm_rate_limits_keeps_its_context_and_invents_no_wait() {
        let refused = |headers: &[(&str, &str)]| {
            let mut map = reqwest::header::HeaderMap::new();
            for (name, value) in headers {
                map.insert(
                    reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    value.parse().unwrap(),
                );
            }
            proof_publish_refused(
                "@me/lpm-verify",
                &publish_npm::NpmPublishRefusal::for_test(429, &map, serde_json::json!({}), None),
            )
        };

        let without_wait = refused(&[]);
        assert_eq!(without_wait.error_code(), "http", "{without_wait:?}");
        let message = without_wait.to_string();
        assert!(
            message.contains(
                "could not publish @me/lpm-verify to npm: npm rate limit exceeded. Wait and try again."
            ),
            "{message}"
        );
        assert!(matches!(
            refused(&[("retry-after", "30")]),
            LpmError::RateLimited {
                retry_after_secs: 30
            }
        ));
    }

    #[test]
    fn a_refused_proof_says_to_try_again_tomorrow_only_when_npm_s_republish_wait_may_be_why() {
        let refused = |status: u16, error: &str, looked| {
            proof_publish_refused(
                "@me/lpm-verify",
                &publish_npm::NpmPublishRefusal::for_test(
                    status,
                    &reqwest::header::HeaderMap::new(),
                    serde_json::json!({ "error": error }),
                    looked,
                ),
            )
            .to_string()
        };
        let used_up = "You cannot publish over the previously published versions: 1.0.0.";
        let absent = Ok(publish_npm::NpmPublishVersionPreflight::Available);
        let present = Ok(publish_npm::NpmPublishVersionPreflight::AlreadyPublished);

        let forbidden = refused(403, "You do not have permission to publish", None);
        assert!(forbidden.contains("try again tomorrow"), "{forbidden}");
        for message in [
            refused(403, used_up, Some(&absent)),
            refused(403, used_up, Some(&present)),
            refused(429, "", None),
            refused(401, "", None),
            refused(503, "unavailable", None),
        ] {
            assert!(!message.contains("tomorrow"), "{message}");
        }
    }

    #[test]
    fn a_cancelled_cleanup_still_says_how_the_proof_went_then_ends_with_the_cancel_status() {
        let cancelled = || {
            Some(Err(LpmError::ExitCode(
                crate::prompt::PROMPT_CANCELLED_EXIT_CODE,
            )))
        };
        let conclude = |proof, removed| conclude(proof, removed, "@me/lpm-verify", "1.0.7", "me");

        let (said, ending) = conclude(Ok(proved("tolga")), cancelled());
        assert!(
            matches!(
                &said,
                Conclusion::Proved {
                    cleanup: Cleanup::Cancelled,
                    ..
                }
            ),
            "{said:?}"
        );
        assert!(matches!(ending, Err(LpmError::ExitCode(130))), "{ending:?}");

        let (said, ending) = conclude(Err(LpmError::Network("npm is down".into())), cancelled());
        let Conclusion::Failed {
            unsaid_error: Some(error),
            advice,
        } = &said
        else {
            panic!("a failed proof is said even when the command ends cancelled: {said:?}");
        };
        assert!(error.contains("npm is down"), "{error}");
        assert!(
            advice.contains("npm unpublish @me/lpm-verify@1.0.7 --force"),
            "{advice}"
        );
        assert!(matches!(ending, Err(LpmError::ExitCode(130))), "{ending:?}");
    }

    #[test]
    fn a_failed_proof_ends_the_command_with_its_own_error_when_nothing_was_cancelled() {
        let (said, ending) = conclude(
            Err(LpmError::Network("npm is down".into())),
            Some(Ok(())),
            "@me/lpm-verify",
            "1.0.7",
            "me",
        );

        assert!(
            matches!(
                &said,
                Conclusion::Failed {
                    unsaid_error: None,
                    ..
                }
            ),
            "{said:?}"
        );
        assert!(matches!(ending, Err(LpmError::Network(_))), "{ending:?}");
    }

    #[test]
    fn a_cancelled_cleanup_prompt_ends_the_command_with_the_cancel_status() {
        assert!(matches!(
            cleanup_after(Err(LpmError::ExitCode(
                crate::prompt::PROMPT_CANCELLED_EXIT_CODE
            ))),
            Err(LpmError::ExitCode(130))
        ));
        assert!(matches!(
            cleanup_after(Err(LpmError::Network("down".into()))),
            Ok(Cleanup::Failed(LpmError::Network(_)))
        ));
        assert!(matches!(cleanup_after(Ok(())), Ok(Cleanup::Removed)));
    }

    #[tokio::test]
    async fn whoami_names_the_npm_account_lowercase() {
        let npm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/-/whoami"))
            .and(header("authorization", "Bearer npm_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "username": "TooTallNate"
            })))
            .mount(&npm)
            .await;

        let name = npm_whoami(
            &npm_http_client(lpm_http::client_builder()).unwrap(),
            &npm.uri(),
            "npm_token",
        )
        .await
        .unwrap();
        assert_eq!(name, "tootallnate");
    }

    #[tokio::test]
    async fn whoami_says_to_sign_in_again_when_npm_refuses_the_token() {
        let npm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/-/whoami"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&npm)
            .await;

        let error = npm_whoami(
            &npm_http_client(lpm_http::client_builder()).unwrap(),
            &npm.uri(),
            "stale",
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("lpm login --npm"));
    }

    #[tokio::test]
    async fn unpublish_deletes_the_package_revision() {
        let npm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@me%2Flpm-verify"))
            .and(query_param("write", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "_rev": "3-abc"
            })))
            .mount(&npm)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/@me%2Flpm-verify/-rev/3-abc"))
            .and(header("authorization", "Bearer npm_token"))
            .and(header("npm-command", "unpublish"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "ok": true })),
            )
            .expect(1)
            .mount(&npm)
            .await;

        unpublish_npm_package(
            &npm_http_client(lpm_http::client_builder()).unwrap(),
            &RegistryClient::new(),
            &npm.uri(),
            "@me/lpm-verify",
            "npm_token",
            true,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unpublish_of_a_package_npm_no_longer_has_succeeds() {
        let npm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@me%2Flpm-verify"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&npm)
            .await;

        unpublish_npm_package(
            &npm_http_client(lpm_http::client_builder()).unwrap(),
            &RegistryClient::new(),
            &npm.uri(),
            "@me/lpm-verify",
            "npm_token",
            true,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unpublish_that_needs_a_second_factor_fails_without_a_terminal() {
        let npm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@me%2Flpm-verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "_rev": "1-a"
            })))
            .mount(&npm)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(
                ResponseTemplate::new(401).insert_header("www-authenticate", "OTP required"),
            )
            .mount(&npm)
            .await;

        let error = unpublish_npm_package(
            &npm_http_client(lpm_http::client_builder()).unwrap(),
            &RegistryClient::new(),
            &npm.uri(),
            "@me/lpm-verify",
            "npm_token",
            true,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                error,
                LpmError::OtpRequired {
                    command: "lpm verify-npm",
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn unpublish_that_needs_a_browser_approval_fails_without_a_terminal() {
        let npm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@me%2Flpm-verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "_rev": "1-a"
            })))
            .mount(&npm)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "authUrl": format!("{}/auth/start", npm.uri()),
                "doneUrl": format!("{}/auth/done", npm.uri()),
            })))
            .mount(&npm)
            .await;

        let error = unpublish_npm_package(
            &npm_http_client(lpm_http::client_builder()).unwrap(),
            &RegistryClient::new(),
            &npm.uri(),
            "@me/lpm-verify",
            "npm_token",
            true,
        )
        .await
        .unwrap_err();

        assert_eq!(error.error_code(), "browser_approval_required", "{error}");
        assert_eq!(
            error.to_string(),
            "npm unpublish of @me/lpm-verify needs your approval in the browser"
        );
    }

    fn verify_answer(status: u16, body: serde_json::Value) -> ResponseTemplate {
        ResponseTemplate::new(status).set_body_json(body)
    }

    #[tokio::test]
    async fn waits_while_npm_hasnt_served_the_package_then_takes_the_proof() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(verify_answer(
                422,
                serde_json::json!({ "code": "PACKAGE_NOT_FOUND", "error": "not yet" }),
            ))
            .up_to_n_times(2)
            .mount(&registry)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(verify_answer(
                200,
                serde_json::json!({ "npmUsername": "me", "username": "me", "claimed": "me" }),
            ))
            .expect(1)
            .mount(&registry)
            .await;
        let client = RegistryClient::new()
            .with_base_url(registry.uri())
            .with_token("session-token");

        let proof = wait_for_proof(
            &client,
            "me",
            Duration::from_secs(5),
            Duration::from_millis(5),
        )
        .await
        .unwrap();
        assert_eq!(proof.claimed.as_deref(), Some("me"));
    }

    #[tokio::test]
    async fn stops_at_a_refusal_that_waiting_won_t_change() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(verify_answer(
                409,
                serde_json::json!({ "code": "NPM_ACCOUNT_LINKED", "error": "linked elsewhere" }),
            ))
            .expect(1)
            .mount(&registry)
            .await;
        let client = RegistryClient::new()
            .with_base_url(registry.uri())
            .with_token("session-token");

        let error = wait_for_proof(
            &client,
            "me",
            Duration::from_secs(5),
            Duration::from_millis(5),
        )
        .await
        .unwrap_err();
        assert_eq!(registry_code(&error), Some("NPM_ACCOUNT_LINKED"));
    }

    #[tokio::test]
    async fn gives_up_waiting_for_npm_after_the_deadline() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(verify_answer(
                422,
                serde_json::json!({ "code": "TOKEN_NOT_FOUND", "error": "old token" }),
            ))
            .mount(&registry)
            .await;
        let client = RegistryClient::new()
            .with_base_url(registry.uri())
            .with_token("session-token");

        let error = wait_for_proof(
            &client,
            "me",
            Duration::from_millis(30),
            Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert_eq!(registry_code(&error), Some("TOKEN_NOT_FOUND"));
    }

    #[tokio::test]
    async fn removing_a_proof_from_a_package_the_person_had_keeps_their_versions_and_latest() {
        let npm = MockServer::start().await;
        let tarball = format!("{}/@me/lpm-verify/-/lpm-verify-1.0.99.tgz", npm.uri());
        Mock::given(method("GET"))
            .and(path("/@me%2Flpm-verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "_id": "@me/lpm-verify",
                "_rev": "5-a",
                "dist-tags": { "latest": "1.0.0", "lpm-verify": "1.0.99" },
                "versions": {
                    "1.0.0": { "dist": { "tarball": "https://registry.npmjs.org/@me/lpm-verify/-/lpm-verify-1.0.0.tgz" } },
                    "1.0.99": { "dist": { "tarball": tarball } },
                },
                "_attachments": {},
            })))
            .up_to_n_times(1)
            .mount(&npm)
            .await;
        Mock::given(method("GET"))
            .and(path("/@me%2Flpm-verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "_rev": "6-b",
            })))
            .mount(&npm)
            .await;
        Mock::given(method("PUT"))
            .and(path("/@me%2Flpm-verify/-rev/5-a"))
            .respond_with(ResponseTemplate::new(201))
            .expect(1)
            .mount(&npm)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/@me/lpm-verify/-/lpm-verify-1.0.99.tgz/-rev/6-b"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&npm)
            .await;

        unpublish_npm_version(
            &npm_http_client(lpm_http::client_builder()).unwrap(),
            &RegistryClient::new(),
            &npm.uri(),
            "@me/lpm-verify",
            "1.0.99",
            "npm_token",
            true,
        )
        .await
        .unwrap();

        let requests = npm.received_requests().await.unwrap();
        let written = requests
            .iter()
            .find(|request| request.method == wiremock::http::Method::PUT)
            .unwrap();
        let document: serde_json::Value = serde_json::from_slice(&written.body).unwrap();
        assert_eq!(
            document["versions"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["1.0.0"]
        );
        assert_eq!(
            document["dist-tags"],
            serde_json::json!({ "latest": "1.0.0" })
        );
        assert!(document.get("_attachments").is_none());
        assert!(
            requests
                .iter()
                .all(|request| request.url.path() != "/@me%2Flpm-verify/-rev/5-a"
                    || request.method != wiremock::http::Method::DELETE)
        );
    }

    #[tokio::test]
    async fn removing_the_only_version_unpublishes_the_package() {
        let npm = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/@me%2Flpm-verify"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "_rev": "2-c",
                "versions": { "1.0.99": { "dist": { "tarball": "https://registry.npmjs.org/x.tgz" } } },
            })))
            .mount(&npm)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/@me%2Flpm-verify/-rev/2-c"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&npm)
            .await;

        unpublish_npm_version(
            &npm_http_client(lpm_http::client_builder()).unwrap(),
            &RegistryClient::new(),
            &npm.uri(),
            "@me/lpm-verify",
            "1.0.99",
            "npm_token",
            true,
        )
        .await
        .unwrap();
    }

    #[test]
    fn removes_the_package_only_after_a_refusal_that_trying_again_won_t_change() {
        let refusal = |code: &str| {
            LpmError::RegistryHttp(Box::new(lpm_common::RegistryHttpError {
                status: 422,
                registry: "https://lpm.dev".into(),
                registry_kind: lpm_common::RegistryKind::Lpm,
                code: Some(code.into()),
                message: String::new(),
                message_from_registry: true,
                body_kind: lpm_common::RegistryBodyKind::Json,
                request_id: None,
                retry_after_secs: None,
                notice: None,
                subject: None,
                note: None,
            }))
        };
        for code in ["WRONG_PUBLISHER", "NO_TOKEN"] {
            assert!(proof_is_final(&refusal(code)), "{code}");
        }
        for code in [
            "PACKAGE_NOT_FOUND",
            "TOKEN_NOT_FOUND",
            "NPM_UNAVAILABLE",
            "RATE_LIMITED",
            "NPM_ACCOUNT_LINKED",
        ] {
            assert!(!proof_is_final(&refusal(code)), "{code}");
        }
        assert!(!proof_is_final(&LpmError::Network("timed out".into())));
    }

    #[tokio::test]
    async fn keeps_checking_through_a_server_error_without_a_code() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(ResponseTemplate::new(502).set_body_string("bad gateway"))
            .up_to_n_times(1)
            .mount(&registry)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(verify_answer(
                200,
                serde_json::json!({ "npmUsername": "me", "username": "me", "claimed": "me" }),
            ))
            .mount(&registry)
            .await;
        let client = RegistryClient::new()
            .with_base_url(registry.uri())
            .with_token("session-token");

        let proof = wait_for_proof(
            &client,
            "me",
            Duration::from_secs(30),
            Duration::from_millis(5),
        )
        .await
        .unwrap();
        assert_eq!(proof.claimed.as_deref(), Some("me"));
    }

    #[tokio::test]
    async fn waits_out_the_registry_s_rate_limit() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(
                verify_answer(
                    429,
                    serde_json::json!({ "code": "RATE_LIMITED", "error": "Too many checks." }),
                )
                .insert_header("retry-after", "1"),
            )
            .up_to_n_times(1)
            .mount(&registry)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(verify_answer(
                200,
                serde_json::json!({ "npmUsername": "me", "username": "me", "claimed": "me" }),
            ))
            .mount(&registry)
            .await;
        let client = RegistryClient::new()
            .with_base_url(registry.uri())
            .with_token("session-token");

        let proof = wait_for_proof(
            &client,
            "me",
            Duration::from_secs(10),
            Duration::from_millis(5),
        )
        .await
        .unwrap();
        assert_eq!(proof.claimed.as_deref(), Some("me"));
    }

    #[tokio::test]
    async fn waits_out_a_bare_rate_limit_that_names_no_wait() {
        let registry = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(ResponseTemplate::new(429))
            .up_to_n_times(1)
            .mount(&registry)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/registry/-/npm-verification/verify"))
            .respond_with(verify_answer(
                200,
                serde_json::json!({ "npmUsername": "me", "username": "me", "claimed": "me" }),
            ))
            .mount(&registry)
            .await;
        let client = RegistryClient::new()
            .with_base_url(registry.uri())
            .with_token("session-token");

        let proof = wait_for_proof(
            &client,
            "me",
            Duration::from_secs(10),
            Duration::from_millis(5),
        )
        .await
        .unwrap();
        assert_eq!(proof.claimed.as_deref(), Some("me"));
    }

    #[test]
    fn format_wait_budget_formats_seconds_and_minutes() {
        assert_eq!(format_wait_budget(Duration::from_secs(45)), "45 seconds");
        assert_eq!(format_wait_budget(Duration::from_secs(360)), "6 minutes");
        assert_eq!(format_wait_budget(Duration::from_secs(60)), "1 minute");
        assert_eq!(format_wait_budget(Duration::from_secs(95)), "95 seconds");
    }

    #[test]
    fn reads_the_registry_code_of_a_refusal() {
        let refusal = LpmError::RegistryHttp(Box::new(lpm_common::RegistryHttpError {
            status: 422,
            registry: "https://lpm.dev".into(),
            registry_kind: lpm_common::RegistryKind::Lpm,
            code: Some("PACKAGE_NOT_FOUND".into()),
            message: "npm doesn't have the package yet.".into(),
            message_from_registry: true,
            body_kind: lpm_common::RegistryBodyKind::Json,
            request_id: None,
            retry_after_secs: None,
            notice: None,
            subject: None,
            note: None,
        }));
        assert_eq!(registry_code(&refusal), Some("PACKAGE_NOT_FOUND"));
        assert_eq!(registry_code(&LpmError::AuthRequired), None);
    }

    #[test]
    fn cleanup_tarball_validation_rejects_opaque_foreign_and_non_canonical_urls() {
        let registry = "https://registry.npmjs.org";
        for bad in [
            "mailto:evil@attacker.example/pkg/-/pkg-1.0.0.tgz",
            "data:text/plain,evil",
            "https://attacker.example/pkg/-/pkg-1.0.0.tgz",
            "https://user:pass@registry.npmjs.org/pkg/-/pkg-1.0.0.tgz",
            "https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz?sig=1",
            "https://registry.npmjs.org/admin/delete.tgz",
            "https://registry.npmjs.org/pkg/-/pkg-1.0.0.zip",
            "https://registry.npmjs.org/other/-/other-9.9.9.tgz",
            "https://registry.npmjs.org/pkg/-/pkg-2.0.0.tgz",
        ] {
            assert!(
                validate_cleanup_tarball_url(registry, bad, "pkg", "1.0.0").is_err(),
                "expected rejection for {bad}"
            );
        }

        let (_, scoped_path) = validate_cleanup_tarball_url(
            registry,
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz",
            "@scope/pkg",
            "1.0.0",
        )
        .expect("canonical scoped tarball accepted");
        assert_eq!(scoped_path, "/@scope/pkg/-/pkg-1.0.0.tgz");
        let (_, encoded_scoped_path) = validate_cleanup_tarball_url(
            registry,
            "https://registry.npmjs.org/@scope%2Fpkg/-/pkg-1.0.0.tgz",
            "@scope/pkg",
            "1.0.0",
        )
        .expect("percent-encoded scoped tarball accepted");
        assert_eq!(encoded_scoped_path, "/@scope%2Fpkg/-/pkg-1.0.0.tgz");

        let (base, path) = validate_cleanup_tarball_url(
            "https://corp.example/npm",
            "https://corp.example/npm/pkg/-/pkg-1.0.0.tgz",
            "pkg",
            "1.0.0",
        )
        .expect("canonical same-scope tarball accepted");
        assert_eq!(path, "/npm/pkg/-/pkg-1.0.0.tgz");
        let delete_url = build_cleanup_tarball_delete_url(&base, &path, "1-rev");
        assert_eq!(
            delete_url.as_str(),
            "https://corp.example/npm/pkg/-/pkg-1.0.0.tgz/-rev/1-rev"
        );
        assert!(
            validate_cleanup_tarball_url(
                "https://corp.example/npm",
                "https://corp.example/other/pkg/-/pkg-1.0.0.tgz",
                "pkg",
                "1.0.0",
            )
            .is_err(),
            "sibling path outside registry base must be rejected"
        );
    }
}
