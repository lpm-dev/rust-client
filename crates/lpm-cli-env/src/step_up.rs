//! Asks the user to confirm it's them before a sensitive write, through
//! `/api/auth/cli-step-up`, and returns the proof the write carries.
//!
//! The account's method decides the prompt: a password, an authenticator
//! code, or an approval in the browser, which can also confirm a passkey.
//!
//! Always refuses non-interactive callers: a CI environment piping
//! stdin should never silently advance through a password prompt and
//! then succeed; the failure must be loud so the operator wires a
//! different credential flow (long-lived token, OIDC, etc.) instead.

use lpm_cli_ui::prompt::PromptResultExt as _;
use lpm_vault::sync::{
    CliStepUpCredential, discover_cli_step_up_policy, mint_cli_step_up_proof,
    request_cli_step_up_approval,
};
use std::io::IsTerminal;

use lpm_common::LpmError;

use lpm_cli_ui::output;

/// Acquire a step-up proof for `scope`, prompting the user
/// interactively for the credential the server's policy requires.
///
/// Returns the proof JWT on success. The caller carries it in the
/// `X-LPM-Step-Up-Proof` header on the subsequent sensitive write
/// (e.g. `lpm_vault::sync::upload_public_key(..., Some(&proof))`).
///
/// `approval_policy` is what a browser approval page is told of a scope
/// that names its content only by a digest: the CI access policy of a
/// `vault:oidc-policy` scope. Other scopes pass `None`.
pub fn request_cli_step_up_proof<'fut>(
    client: &'fut lpm_registry::RegistryClient,
    scope: &'fut str,
    approval_policy: Option<&'fut serde_json::Value>,
    host: &'fut dyn crate::EnvHost,
) -> lpm_common::LocalBoxFuture<'fut, Result<String, LpmError>> {
    Box::pin(async move {
        // Refuse non-interactive callers up-front. Prompting for a password
        // without a TTY would either block on stdin forever or silently
        // accept whatever's piped in — both are worse than a clear refusal.
        if !std::io::stdin().is_terminal() {
            return Err(LpmError::Env(format!(
                "step-up reauth is required for `{scope}` but stdin is not a TTY. \
             Run this command from an interactive terminal."
            )));
        }

        let policy =
            crate::auth::execute_sync_with_bearer(client, |registry_url, auth_token| async move {
                discover_cli_step_up_policy(&registry_url, &auth_token).await
            })
            .await?;

        match policy.method.as_str() {
            "approval" => {
                if policy.methods.iter().any(|method| method == "totp") && !approve_in_browser()? {
                    return totp_step_up(client, scope).await;
                }
                approval_step_up(client, scope, approval_policy, host).await
            }
            "password" => {
                output::info(
                    "Confirm your password to authorize this action. This proof is bound to your \
                 current CLI session and expires in 5 minutes.",
                );
                let password: String = cliclack::password("Password")
                    .interact()
                    .map_prompt_err(prompt_failure("password"))?;

                crate::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
                    let password = password.clone();
                    async move {
                        mint_cli_step_up_proof(
                            &registry_url,
                            &auth_token,
                            scope,
                            &CliStepUpCredential::Password {
                                password: &password,
                            },
                        )
                        .await
                    }
                })
                .await
            }
            "totp" => totp_step_up(client, scope).await,
            "unavailable" => {
                let reason = policy.reason.as_deref().unwrap_or("unknown");
                Err(LpmError::Env(format!(
                    "step-up reauth is unavailable for this account: {reason}. \
                 Set an account password or enroll an authenticator in the dashboard \
                 (Settings → Security) and retry."
                )))
            }
            other => Err(unknown_step_up_method(other)),
        }
    })
}

/// A step-up prompt that failed other than by being cancelled.
fn prompt_failure(prompt: &'static str) -> impl FnOnce(std::io::Error) -> LpmError {
    move |error| {
        LpmError::Io(std::io::Error::new(
            error.kind(),
            format!("{prompt} prompt failed: {error}"),
        ))
    }
}

fn unknown_step_up_method(method: &str) -> LpmError {
    LpmError::Env(format!(
        "server returned unknown step-up method `{method}`. This LPM CLI may be too old: \
         update it with `lpm self-update`"
    ))
}

/// Whether to approve in the browser rather than type the password and an
/// authenticator code here, for an account that can do either. The browser,
/// which can confirm a passkey, comes first.
fn approve_in_browser() -> Result<bool, LpmError> {
    let choice: &str = cliclack::select("How do you want to confirm it's you?")
        .item(
            "approval",
            "Approve in your browser",
            "With your passkey or authenticator app",
        )
        .item("totp", "Type your password and an authenticator code", "")
        .initial_value("approval")
        .interact()
        .map_prompt_err(prompt_failure("method"))?;
    Ok(choice == "approval")
}

/// Has the user approve `scope` in the browser, then mints the proof with
/// the approval's one-time token.
async fn approval_step_up(
    client: &lpm_registry::RegistryClient,
    scope: &str,
    policy: Option<&serde_json::Value>,
    host: &dyn crate::EnvHost,
) -> Result<String, LpmError> {
    let approval =
        crate::auth::execute_sync_with_bearer(client, |registry_url, auth_token| async move {
            request_cli_step_up_approval(&registry_url, &auth_token, scope, policy).await
        })
        .await?;
    let token = host
        .complete_lpm_browser_approval(
            client,
            &approval.auth_url,
            &approval.done_url,
            client.base_url(),
            "authorize this action",
        )
        .await?;

    crate::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
        let token = token.clone();
        async move {
            mint_cli_step_up_proof(
                &registry_url,
                &auth_token,
                scope,
                &CliStepUpCredential::Approval { token: &token },
            )
            .await
        }
    })
    .await
}

async fn totp_step_up(
    client: &lpm_registry::RegistryClient,
    scope: &str,
) -> Result<String, LpmError> {
    // The server needs the password as well as the code: the CLI bearer
    // isn't a Supabase session, so `mfa.verify` is reachable only after a
    // transient password sign-in.
    output::info(
        "Confirm your password and a fresh authenticator code to authorize this \
         action. This proof is bound to your current CLI session and expires in 5 \
         minutes.",
    );
    let password: String = cliclack::password("Password")
        .interact()
        .map_prompt_err(prompt_failure("password"))?;
    let code: String = cliclack::input("Authenticator code (6 digits)")
        .validate(|input: &String| {
            if input.chars().all(|c| c.is_ascii_digit()) && input.len() == 6 {
                Ok(())
            } else {
                Err("must be exactly 6 digits")
            }
        })
        .interact()
        .map_prompt_err(prompt_failure("totp"))?;

    crate::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
        let password = password.clone();
        let code = code.clone();
        async move {
            mint_cli_step_up_proof(
                &registry_url,
                &auth_token,
                scope,
                &CliStepUpCredential::Totp {
                    password: &password,
                    code: &code,
                },
            )
            .await
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::unknown_step_up_method;

    #[test]
    fn an_unknown_method_points_to_self_update() {
        let message = unknown_step_up_method("webauthn").to_string();

        assert!(message.contains("`webauthn`"), "{message}");
        assert!(message.contains("lpm self-update"), "{message}");
        assert!(!message.contains("lpm upgrade"), "{message}");
    }
}
