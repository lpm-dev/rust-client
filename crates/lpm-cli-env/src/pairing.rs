use super::prelude::*;

/// Parsed positional + flag form of `lpm env pair`. Two fields:
/// the validated `code` (uppercase, 6 ASCII alphanumeric) and a `yes`
/// flag that bypasses the interactive verification prompt.
#[derive(Debug)]
struct PairArgs {
    code: String,
    yes: bool,
}

fn parse_pair_args(args: &[&str]) -> Result<PairArgs, LpmError> {
    let mut yes = false;
    let mut code: Option<String> = None;
    for arg in args {
        match *arg {
            "--yes" | "-y" => yes = true,
            other if other.starts_with('-') => {
                return Err(LpmError::Env(format!(
                    "unknown flag '{other}' for `lpm env pair`. Supported flags: --yes/-y."
                )));
            }
            other => {
                if code.is_some() {
                    return Err(LpmError::Env(
                        "usage: lpm env pair <CODE> [--yes]\n  Only one pairing code may be passed."
                            .into(),
                    ));
                }
                code = Some(other.to_string());
            }
        }
    }
    let code = code.ok_or_else(|| {
        LpmError::Env(
            "usage: lpm env pair <CODE> [--yes]\n  The 6-character pairing code shown in the dashboard."
                .into(),
        )
    })?;
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(LpmError::Env(
            "invalid pairing code. Expected 6 alphanumeric characters (e.g., ABC123).".into(),
        ));
    }
    Ok(PairArgs {
        code: code.to_ascii_uppercase(),
        yes,
    })
}

/// View-model for the binding-confirmation block printed before every
/// pair approval — interactive or `--yes`. Captures the four values the
/// user needs to glance-compare against the dashboard, plus the three
/// server-side facts that help spot a stranger's session.
struct PairConfirmationView {
    code: String,
    protocol_version: u8,
    fingerprint: Option<String>,
    match_number: String,
    device_label: Option<String>,
    created_at: Option<String>,
    created_from_ip: Option<String>,
}

impl PairConfirmationView {
    fn new(
        code: &str,
        browser_pub_b64: &str,
        match_number: String,
        session: &lpm_vault::sync::PairingSession,
    ) -> Self {
        Self {
            code: code.to_string(),
            protocol_version: session.protocol_version,
            fingerprint: lpm_vault::crypto::browser_key_fingerprint(browser_pub_b64),
            match_number,
            device_label: session
                .device_label
                .as_deref()
                .map(|s| bounded_server_field(s, 80)),
            created_at: session
                .created_at
                .as_deref()
                .map(|s| bounded_server_field(s, 64)),
            created_from_ip: session
                .created_from_ip
                .as_deref()
                .map(|s| bounded_server_field(s, 64)),
        }
    }
}

fn bounded_server_field(value: &str, max_len: usize) -> String {
    let safe = lpm_common::sanitize_terminal_inline(value);
    if safe.chars().count() <= max_len {
        safe.into_owned()
    } else {
        let mut bounded = String::with_capacity(safe.len().min(max_len) + '…'.len_utf8());
        bounded.extend(safe.chars().take(max_len));
        bounded.push('…');
        bounded
    }
}

/// Draws the browser's identity on `out`: standard error, where the prompt
/// asks, so that standard output keeps only the command's answer.
fn write_pair_confirmation(
    out: &mut impl std::io::Write,
    view: &PairConfirmationView,
) -> std::io::Result<()> {
    writeln!(out)?;
    writeln!(
        out,
        "{}",
        install_ui::terminal_line!(
            "  {}",
            install_ui::bold(if view.protocol_version == 4 {
                "Pair this browser for organization env access?"
            } else {
                "Pair this browser for personal env access?"
            })
        )
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "{}",
        install_ui::terminal_line!("    {}: {}", install_ui::dim("Code"), &view.code)
    )?;
    match &view.fingerprint {
        Some(fp) => writeln!(
            out,
            "{}",
            install_ui::terminal_line!(
                "    {}: {}",
                install_ui::dim("Browser key fingerprint"),
                fp
            )
        )?,
        None => writeln!(
            out,
            "{}",
            install_ui::terminal_line!(
                "    {}: {}",
                install_ui::dim("Browser key fingerprint"),
                install_ui::red("unavailable (server returned an invalid key)")
            )
        )?,
    }
    if let Some(label) = &view.device_label
        && !label.is_empty()
    {
        writeln!(
            out,
            "{}",
            install_ui::terminal_line!("    {}: {}", install_ui::dim("Device"), label)
        )?;
    }
    if let Some(created_at) = &view.created_at {
        writeln!(
            out,
            "{}",
            install_ui::terminal_line!("    {}: {}", install_ui::dim("Created"), created_at)
        )?;
    }
    if let Some(ip) = &view.created_from_ip {
        writeln!(
            out,
            "{}",
            install_ui::terminal_line!("    {}: {}", install_ui::dim("From IP"), ip)
        )?;
    }
    writeln!(out)?;
    writeln!(
        out,
        "{}",
        install_ui::terminal_line!(
            "  {} {}",
            install_ui::bold("Verify the dashboard shows the same number:"),
            install_ui::section(&view.match_number)
        )
    )?;
    writeln!(out)?;
    out.flush()
}

/// Whether `lpm env pair` may send the key: `--yes` agreed, it can ask, or
/// it can't ask and refuses with the help for that.
#[derive(Debug, PartialEq, Eq)]
enum PairConsent {
    Given,
    Ask,
    Required(&'static str),
}

/// The prompt shows the browser's identity on standard error and reads the
/// answer from standard input, so it asks only when both are a terminal,
/// and never with `--json`.
fn pair_consent(
    yes: bool,
    json_output: bool,
    stdin_is_terminal: bool,
    stderr_is_terminal: bool,
) -> PairConsent {
    if yes {
        PairConsent::Given
    } else if json_output {
        PairConsent::Required(
            "With `--json` it can't ask. Run it without `--json` from an interactive terminal to verify the browser's identity first; `--yes` skips that check and is not recommended.",
        )
    } else if stdin_is_terminal && stderr_is_terminal {
        PairConsent::Ask
    } else {
        PairConsent::Required(
            "Run it from an interactive terminal to verify the browser's identity first; `--yes` skips that check and is not recommended.",
        )
    }
}

/// Three-state decision parsed from a single line of stdin. `None` signals
/// "neither yes nor no" — the caller re-prompts so a single keystroke can't
/// accidentally approve a security-critical action.
#[derive(Debug, PartialEq, Eq)]
enum PairDecision {
    Approve,
    Decline,
}

fn parse_pair_decision(input: &str) -> Option<PairDecision> {
    match input.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Some(PairDecision::Approve),
        "n" | "no" | "" => Some(PairDecision::Decline),
        _ => None,
    }
}

fn pair_confirmation_required(help: &'static str) -> LpmError {
    LpmError::ConfirmationRequired {
        command: "lpm env pair",
        change: "send this account's key to the browser being paired".into(),
        help,
        agent_command: None,
    }
}

fn prompt_pair_confirmation() -> Result<(), LpmError> {
    read_pair_confirmation(&mut std::io::stdin().lock(), &mut std::io::stderr())
}

fn read_pair_confirmation(
    input: &mut impl std::io::BufRead,
    output: &mut impl std::io::Write,
) -> Result<(), LpmError> {
    let mut line = String::new();
    loop {
        write!(
            output,
            "  {} {} ",
            "Type 'y' to approve, 'n' (or Enter) to abort:".bold(),
            "[y/N]".dimmed()
        )
        .and_then(|()| output.flush())
        .map_err(|e| LpmError::Env(format!("couldn't show the prompt: {e}")))?;
        line.clear();
        let bytes = input
            .read_line(&mut line)
            .map_err(|e| LpmError::Env(format!("read from stdin failed: {e}")))?;
        if bytes == 0 {
            return Err(pair_confirmation_required(
                "No input was received on stdin, so no wrapping key was sent. Run it from an interactive terminal to verify the browser's identity first; `--yes` skips that check and is not recommended.",
            ));
        }
        match parse_pair_decision(&line) {
            Some(PairDecision::Approve) => return Ok(()),
            Some(PairDecision::Decline) => {
                return Err(LpmError::ConfirmationDeclined(
                    "pair aborted by user. No wrapping key was sent.".into(),
                ));
            }
            None => {
                writeln!(output, "  {}", "Please answer 'y' or 'n'.".yellow())
                    .map_err(|e| LpmError::Env(format!("couldn't show the prompt: {e}")))?;
            }
        }
    }
}

fn current_unix_secs() -> Result<u64, LpmError> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| {
            LpmError::env_hidden_weaken_refused(
                "system clock is before the Unix epoch; refusing browser pairing while secret hiding is on",
                None,
                Some("browser-pairing".to_owned()),
            )
        })
}

fn pairing_blocked_error() -> LpmError {
    LpmError::env_hidden_weaken_refused(
        "browser pairing is blocked while secret hiding is on; approve this pairing code in LPM Vault (Pair Browser) first",
        None,
        Some("browser-pairing".to_owned()),
    )
}

fn pairing_verification_error(err: String) -> LpmError {
    LpmError::env_hidden_weaken_refused(
        format!(
            "couldn't verify whether secret hiding is on across this computer's env projects ({err}); refusing browser pairing"
        ),
        None,
        Some("browser-pairing".to_owned()),
    )
}

fn check_pairing_allowance_peek_with_state(
    hiding_enabled: bool,
    code: &str,
    principal: Option<&str>,
    origin: Option<&str>,
) -> Result<(), LpmError> {
    if !hiding_enabled {
        return Ok(());
    }
    let now_secs = current_unix_secs()?;
    match lpm_vault::protection_records::peek_pairing_allowance_matches(
        code, principal, origin, now_secs,
    ) {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(pairing_blocked_error()),
    }
}

fn consume_pairing_allowance_if_hiding(
    code: &str,
    principal: &str,
    origin: &str,
) -> Result<(), LpmError> {
    let hiding_enabled =
        lpm_vault::any_project_has_hiding_enabled().map_err(pairing_verification_error)?;
    if !hiding_enabled {
        return Ok(());
    }
    let now_secs = current_unix_secs()?;
    match lpm_vault::protection_records::take_matching_pairing_allowance(
        code, principal, origin, now_secs,
    ) {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(pairing_blocked_error()),
    }
}

pub(super) async fn env_pair(
    client: &lpm_registry::RegistryClient,
    args: &[&str],
    json_output: bool,
) -> Result<(), LpmError> {
    let parsed = parse_pair_args(args)?;
    let hiding_enabled =
        lpm_vault::any_project_has_hiding_enabled().map_err(pairing_verification_error)?;
    check_pairing_allowance_peek_with_state(hiding_enabled, &parsed.code, None, None)?;

    // Refuse a pair that can't ask before reading the login or sending the
    // social-engineered pairing code to the registry.
    let asks = {
        use std::io::IsTerminal as _;
        match pair_consent(
            parsed.yes,
            json_output,
            std::io::stdin().is_terminal(),
            std::io::stderr().is_terminal(),
        ) {
            PairConsent::Given => false,
            PairConsent::Ask => true,
            PairConsent::Required(help) => return Err(pair_confirmation_required(help)),
        }
    };

    super::auth::resolve_session_bearer(client).await?;

    output::info("fetching pairing session...");
    let (expected_principal_id, expected_origin) =
        super::auth::execute_sync_with_bearer(client, |registry_url, auth_token| async move {
            let state =
                lpm_vault::sync::get_my_public_key_state(&registry_url, &auth_token).await?;
            let origin = lpm_vault::crypto::personal::registry_origin(&registry_url)?;
            Ok((state.principal_id, origin))
        })
        .await?;
    check_pairing_allowance_peek_with_state(
        hiding_enabled,
        &parsed.code,
        Some(&expected_principal_id),
        Some(&expected_origin),
    )?;

    let session = super::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
        let expected_origin = expected_origin.clone();
        let code = parsed.code.clone();
        async move {
            require_pairing_origin(&registry_url, &expected_origin)?;
            lpm_vault::sync::get_pairing_session(&registry_url, &auth_token, &code).await
        }
    })
    .await?;

    if session.status != "pending" {
        return Err(LpmError::Env(format!(
            "pairing session is '{}' (expected 'pending'). The code may have expired or already been used.",
            session.status
        )));
    }

    let browser_pub_b64 = session
        .browser_public_key
        .clone()
        .ok_or_else(|| LpmError::Env("server did not return browser public key".into()))?;

    let protocol_version = session.protocol_version;
    let exchange = lpm_vault::crypto::P256PairingKeyExchange::new_for_protocol(
        &browser_pub_b64,
        protocol_version,
    )
    .map_err(LpmError::Env)?;
    let ephemeral = exchange.ephemeral_public_key_b64().to_string();
    super::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
        let expected_origin = expected_origin.clone();
        let code = parsed.code.clone();
        let expected_principal_id = expected_principal_id.clone();
        let ephemeral = ephemeral.clone();
        async move {
            require_pairing_origin(&registry_url, &expected_origin)?;
            lpm_vault::sync::stage_pairing(
                &registry_url,
                &auth_token,
                &lpm_vault::sync::PairingRequest {
                    code: &code,
                    expected_principal_id: &expected_principal_id,
                    protocol_version,
                },
                &ephemeral,
            )
            .await
        }
    })
    .await?;

    let view = PairConfirmationView::new(
        &parsed.code,
        &browser_pub_b64,
        exchange.short_authentication_string(&parsed.code),
        &session,
    );
    write_pair_confirmation(&mut std::io::stderr().lock(), &view).map_err(|error| {
        LpmError::Env(format!(
            "couldn't show the browser to pair: {error}. No wrapping key was sent."
        ))
    })?;
    if asks {
        prompt_pair_confirmation()?;
    } else {
        output::warn(
            "--yes: skipped browser-identity verification. \
             Only safe when you typed this command yourself from a trusted dashboard.",
        );
    }

    let encrypted = match protocol_version {
        4 => {
            let mut wrapping_key = super::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
            let expected_principal_id = expected_principal_id.clone();
            async move {
                let current = lpm_vault::sync::get_my_public_key_state(&registry_url, &auth_token).await?;
                if current.principal_id != expected_principal_id {
                    return Err("authenticated account changed before organization pairing".into());
                }
                let scope = lpm_vault::sync::SharingKeyScope::new(&registry_url, &expected_principal_id)?;
                let local = lpm_vault::sync::resolve_local_public_key_state(&scope)?;
                if current.public_key_b64() != Some(local.public_key_b64.as_str()) {
                    return Err("this device does not have the registered organization sharing key; run `lpm env pull --org <organization>` on your trusted device before pairing".into());
                }
                Ok(local.private_key)
            }
        }).await?;

            let encrypted = exchange.wrap_key(&wrapping_key);
            wrapping_key.fill(0);
            encrypted.map_err(LpmError::Env)?
        }
        5 => exchange
            .wrap_personal_bundle(&expected_origin, &expected_principal_id)
            .map_err(LpmError::Env)?,
        _ => {
            return Err(LpmError::Env(
                "refresh the dashboard before pairing this browser".into(),
            ));
        }
    };
    consume_pairing_allowance_if_hiding(&parsed.code, &expected_principal_id, &expected_origin)?;
    super::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
        let expected_origin = expected_origin.clone();
        let code = parsed.code.clone();
        let expected_principal_id = expected_principal_id.clone();
        let encrypted = encrypted.clone();
        let ephemeral = ephemeral.clone();
        async move {
            require_pairing_origin(&registry_url, &expected_origin)?;
            lpm_vault::sync::approve_pairing(
                &registry_url,
                &auth_token,
                &lpm_vault::sync::PairingRequest {
                    code: &code,
                    expected_principal_id: &expected_principal_id,
                    protocol_version,
                },
                &encrypted,
                &ephemeral,
            )
            .await
        }
    })
    .await?;

    if json_output {
        println!(
            "{}",
            serde_json::json!({ "success": true, "status": "paired" })
        );
    } else {
        println!();
        output::success("browser paired successfully");
        println!(
            "  {}",
            "The dashboard can now decrypt your env secrets.".dimmed()
        );
        println!();
    }
    Ok(())
}

fn require_pairing_origin(
    registry_url: &str,
    expected: &str,
) -> Result<(), lpm_vault::sync::SyncError> {
    if lpm_vault::crypto::personal::registry_origin(registry_url)? != expected {
        return Err("the active registry changed during browser pairing".into());
    }
    Ok(())
}

pub(super) async fn env_unpair(
    client: &lpm_registry::RegistryClient,
    json_output: bool,
) -> Result<(), LpmError> {
    output::info("revoking all browser pairings...");
    let expected_principal_id =
        super::auth::execute_sync_with_bearer(client, |registry_url, auth_token| async move {
            lpm_vault::sync::get_my_public_key_state(&registry_url, &auth_token).await
        })
        .await?
        .principal_id;

    super::auth::execute_sync_with_bearer(client, |registry_url, auth_token| {
        let expected_principal_id = expected_principal_id.clone();
        async move {
            lpm_vault::sync::unpair_all(&registry_url, &auth_token, &expected_principal_id).await
        }
    })
    .await?;

    if json_output {
        println!(
            "{}",
            serde_json::json!({ "success": true, "status": "revoked" })
        );
    } else {
        println!();
        output::success("all browser pairings revoked");
        println!(
            "  {}",
            "Paired browsers will need to re-pair to access secrets.".dimmed()
        );
        println!();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── env pair: argument parsing + decision + sanitization ─────────────

    #[test]
    fn parse_pair_args_accepts_lowercase_code_and_uppercases_it() {
        let parsed = parse_pair_args(&["abc123"]).expect("valid code must parse");
        assert_eq!(parsed.code, "ABC123");
        assert!(!parsed.yes);
    }

    #[test]
    fn parse_pair_args_recognizes_yes_flag_before_or_after_code() {
        let before = parse_pair_args(&["--yes", "ABC123"]).unwrap();
        let after = parse_pair_args(&["ABC123", "--yes"]).unwrap();
        let short = parse_pair_args(&["-y", "ABC123"]).unwrap();
        for parsed in [before, after, short] {
            assert_eq!(parsed.code, "ABC123");
            assert!(parsed.yes);
        }
    }

    #[test]
    fn parse_pair_args_rejects_missing_code() {
        assert!(parse_pair_args(&[]).is_err());
        assert!(parse_pair_args(&["--yes"]).is_err());
    }

    #[test]
    fn parse_pair_args_rejects_wrong_length_or_non_alnum_code() {
        assert!(parse_pair_args(&["ABC12"]).is_err()); // 5 chars
        assert!(parse_pair_args(&["ABC1234"]).is_err()); // 7 chars
        assert!(parse_pair_args(&["ABC!23"]).is_err()); // punctuation
        assert!(parse_pair_args(&["ABC 23"]).is_err()); // whitespace
    }

    #[test]
    fn parse_pair_args_rejects_duplicate_positional_args() {
        let err = parse_pair_args(&["ABC123", "DEF456"]).unwrap_err();
        let LpmError::Env(msg) = err else {
            panic!("expected Script error");
        };
        assert!(msg.contains("Only one pairing code"));
    }

    #[test]
    fn parse_pair_args_rejects_unknown_flags() {
        let err = parse_pair_args(&["--force", "ABC123"]).unwrap_err();
        let LpmError::Env(msg) = err else {
            panic!("expected Script error");
        };
        assert!(msg.contains("unknown flag '--force'"));
    }

    #[test]
    fn pair_asks_only_without_json_and_with_a_terminal_on_stdin_and_stderr() {
        for (json_output, stdin, stderr) in [
            (false, true, true),
            (true, true, true),
            (false, false, true),
            (false, true, false),
            (true, false, false),
        ] {
            assert_eq!(
                pair_consent(true, json_output, stdin, stderr),
                PairConsent::Given,
                "--yes agrees whatever the streams are"
            );
            let consent = pair_consent(false, json_output, stdin, stderr);
            if !json_output && stdin && stderr {
                assert_eq!(consent, PairConsent::Ask);
            } else {
                assert!(
                    matches!(consent, PairConsent::Required(help) if help.contains("`--yes`")),
                    "json={json_output} stdin={stdin} stderr={stderr}: {consent:?}"
                );
            }
        }
        assert!(matches!(
            pair_consent(false, true, true, true),
            PairConsent::Required(help) if help.contains("without `--json`")
        ));
    }

    #[test]
    fn pair_confirmation_shows_the_browser_and_the_number_to_compare() {
        use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
        let pub_b64 = BASE64.encode([0xAAu8; 65]);
        let session = lpm_vault::sync::PairingSession {
            status: "pending".into(),
            protocol_version: 5,
            browser_public_key: Some(pub_b64.clone()),
            device_label: Some("Safari on iOS".into()),
            created_at: None,
            created_from_ip: Some("203.0.113.0/24".into()),
        };
        let view = PairConfirmationView::new("ABC123", &pub_b64, "1234 5678".into(), &session);
        let mut shown = Vec::new();
        write_pair_confirmation(&mut shown, &view).expect("write to memory");
        let shown = String::from_utf8(shown).expect("UTF-8");
        for expected in [
            "Pair this browser for personal env access?",
            "ABC123",
            "Browser key fingerprint",
            "Safari on iOS",
            "203.0.113.0/24",
            "Verify the dashboard shows the same number:",
            "1234 5678",
        ] {
            assert!(shown.contains(expected), "missing {expected:?}: {shown}");
        }
        assert!(!shown.contains("Created"), "{shown}");
    }

    #[test]
    fn parse_pair_decision_treats_y_yes_case_insensitive_as_approve() {
        for input in ["y", "Y", "yes", "YES", "Yes", "y\n", "  y  "] {
            assert_eq!(
                parse_pair_decision(input),
                Some(PairDecision::Approve),
                "input {input:?} must be Approve"
            );
        }
    }

    #[test]
    fn parse_pair_decision_treats_n_no_and_empty_as_decline() {
        for input in ["n", "N", "no", "NO", "", "\n", "   "] {
            assert_eq!(
                parse_pair_decision(input),
                Some(PairDecision::Decline),
                "input {input:?} must be Decline"
            );
        }
    }

    #[test]
    fn pair_confirmation_at_end_of_input_requires_confirmation_instead_of_declining() {
        let mut output = Vec::new();
        let error = read_pair_confirmation(&mut std::io::Cursor::new(b""), &mut output)
            .expect_err("end of input must not approve");
        assert!(
            matches!(
                error,
                LpmError::ConfirmationRequired {
                    command: "lpm env pair",
                    help,
                    ..
                } if help.contains("so no wrapping key was sent") && !help.contains("nothing was sent")
            ),
            "{error:?}"
        );
    }

    #[test]
    fn pair_confirmation_declines_on_no_and_approves_on_yes_after_reprompting() {
        let mut output = Vec::new();
        let error = read_pair_confirmation(&mut std::io::Cursor::new(b"maybe\nn\n"), &mut output)
            .expect_err("a no must decline");
        assert!(
            matches!(error, LpmError::ConfirmationDeclined(ref message) if message.contains("No wrapping key was sent")),
            "{error:?}"
        );
        assert!(String::from_utf8_lossy(&output).contains("Please answer 'y' or 'n'."));

        read_pair_confirmation(&mut std::io::Cursor::new(b"yes\n"), &mut Vec::new())
            .expect("a yes must approve");
    }

    #[test]
    fn parse_pair_decision_returns_none_for_ambiguous_input_so_caller_re_prompts() {
        for input in ["maybe", "ya", "approve", "abort", "1", "true"] {
            assert_eq!(
                parse_pair_decision(input),
                None,
                "input {input:?} must trigger re-prompt rather than decide"
            );
        }
    }

    #[test]
    fn bounded_server_field_neutralizes_terminal_controls() {
        // An attacker-controlled UA could embed \x1b[2J (clear screen) or
        // \x07 (BEL) to repaint the prompt — neither may remain executable.
        let dirty = "Chrome\x1b[2Jon macOS\x07";
        let clean = bounded_server_field(dirty, 80);
        assert_eq!(clean, "Chromeon macOS?");
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
    }

    #[test]
    fn bounded_server_field_truncates_with_ellipsis_at_char_boundary() {
        let label = "a".repeat(200);
        let clean = bounded_server_field(&label, 10);
        // 10 ASCII chars + "…" marker.
        assert_eq!(clean.chars().count(), 11);
        assert!(clean.ends_with('…'));
    }

    #[test]
    fn bounded_server_field_preserves_legitimate_user_agents() {
        let ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15";
        let clean = bounded_server_field(ua, 80);
        assert_eq!(clean, ua);
    }

    #[test]
    fn pair_confirmation_view_uses_derived_sas_and_fingerprints_browser_key() {
        use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
        let pub_b64 = BASE64.encode([0xAAu8; 65]);
        let session = lpm_vault::sync::PairingSession {
            status: "pending".into(),
            protocol_version: 3,
            browser_public_key: Some(pub_b64.clone()),
            device_label: Some("Safari on iOS".into()),
            created_at: Some("2026-05-20T12:34:56Z".into()),
            created_from_ip: Some("203.0.113.0/24".into()),
        };
        let view = PairConfirmationView::new("ABC123", &pub_b64, "1234 5678".into(), &session);
        assert_eq!(view.code, "ABC123");
        assert_eq!(view.match_number, "1234 5678");
        assert!(view.fingerprint.is_some());
        assert_eq!(view.device_label.as_deref(), Some("Safari on iOS"));
        assert_eq!(view.created_at.as_deref(), Some("2026-05-20T12:34:56Z"));
        assert_eq!(view.created_from_ip.as_deref(), Some("203.0.113.0/24"));
    }

    #[test]
    fn pair_confirmation_view_sanitizes_attacker_controlled_device_label() {
        use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
        let pub_b64 = BASE64.encode([0u8; 65]);
        let session = lpm_vault::sync::PairingSession {
            status: "pending".into(),
            protocol_version: 3,
            browser_public_key: Some(pub_b64.clone()),
            device_label: Some("Chrome\x1b[2J\x07".into()),
            created_at: None,
            created_from_ip: None,
        };
        let view = PairConfirmationView::new("ABC123", &pub_b64, "1234 5678".into(), &session);
        let label = view.device_label.as_deref().unwrap_or_default();
        assert!(!label.contains('\x1b'));
        assert!(!label.contains('\x07'));
    }

    #[test]
    fn pair_confirmation_view_sanitizes_created_at_and_created_from_ip() {
        // Both fields ride the same `PairingSession` JSON response as
        // `device_label`, which the view already sanitizes. Without the
        // same defense on these two, a malicious or MITM-routed server
        // can embed cursor-manipulation escapes (`ESC [2A ESC [2K …`)
        // that erase the genuine fingerprint or match-number line above
        // and repaint a spoofed one — bypassing the visual confirmation
        // that is this command's headline defense.
        use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
        let pub_b64 = BASE64.encode([0u8; 65]);
        let session = lpm_vault::sync::PairingSession {
            status: "pending".into(),
            protocol_version: 3,
            browser_public_key: Some(pub_b64.clone()),
            device_label: None,
            created_at: Some("2026-05-20T12:34:56Z\x1b[2A\x1b[2K".into()),
            created_from_ip: Some("203.0.113.0/24\x07\x1b[1B".into()),
        };
        let view = PairConfirmationView::new("ABC123", &pub_b64, "1234 5678".into(), &session);
        let created_at = view.created_at.as_deref().unwrap_or_default();
        let ip = view.created_from_ip.as_deref().unwrap_or_default();
        for field in [created_at, ip] {
            assert!(
                !field.contains('\x1b'),
                "ESC must be stripped from {field:?}"
            );
            assert!(
                !field.contains('\x07'),
                "BEL must be stripped from {field:?}"
            );
            for c in field.chars() {
                assert!(
                    !c.is_control(),
                    "{field:?} retained control char {c:?} — server-supplied \
                     fields rendered to the terminal must all flow through \
                     the same sanitizer as device_label"
                );
            }
        }
    }
}
