use base64::Engine as _;
use reqwest::header::{AUTHORIZATION, HeaderMap, PROXY_AUTHORIZATION};

/// The answer's body, capped, with the request's credentials redacted.
pub(super) async fn read_error_text_redacting(
    response: reqwest::Response,
    sent: &SentCredentials,
) -> String {
    let mut text = super::read_capped_error_text(response).await;
    sent.redact(&mut text);
    text
}

/// The secrets a request carried, for its caller to keep out of what it
/// shows from the answer, which may echo them: an `Authorization` or
/// `Proxy-Authorization` credential, a basic credential's decoded
/// `user:password` and password, the proof headers' values, any secret its
/// body carried, and the JSON-escaped spelling of each that JSON escapes.
#[derive(Clone, Default)]
pub struct SentCredentials(Vec<String>);

impl SentCredentials {
    pub(super) fn of(headers: &HeaderMap) -> Self {
        let mut credentials = Self::default();
        for name in [AUTHORIZATION, PROXY_AUTHORIZATION] {
            let Some(header) = headers.get(name).and_then(|value| value.to_str().ok()) else {
                continue;
            };
            let Some((scheme, credential)) = header.split_once(' ') else {
                credentials.push(header);
                continue;
            };
            credentials.push(credential);
            if scheme.eq_ignore_ascii_case("basic")
                && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(credential)
                && let Ok(decoded) = std::str::from_utf8(&decoded)
            {
                credentials.push(decoded);
                if let Some((_, password)) = decoded.split_once(':') {
                    credentials.push(password);
                }
            }
        }
        for name in lpm_http::SENSITIVE_PROOF_HEADERS {
            if let Some(secret) = headers.get(name).and_then(|value| value.to_str().ok()) {
                credentials.push(secret);
            }
        }
        credentials
    }

    /// These credentials and `secrets`, which the request carried too, as
    /// in its body.
    pub(super) fn with<'a>(mut self, secrets: impl IntoIterator<Item = &'a str>) -> Self {
        for secret in secrets {
            self.push(secret);
        }
        self
    }

    fn push(&mut self, secret: &str) {
        if secret.trim().is_empty() {
            return;
        }
        if secret
            .bytes()
            .any(|byte| byte == b'"' || byte == b'\\' || byte < 0x20)
            && let Ok(encoded) = serde_json::to_string(secret)
        {
            self.0.push(encoded[1..encoded.len() - 1].to_owned());
        }
        self.0.push(secret.to_owned());
    }

    /// The secrets, for [`crate::registry_text_without_secrets`] to leave
    /// out of what it shows.
    pub fn secrets(&self) -> Vec<&str> {
        self.0.iter().map(String::as_str).collect()
    }

    /// `text` without the secrets, in plain or JSON-escaped form.
    pub fn redact(&self, text: &mut String) {
        if let std::borrow::Cow::Owned(redacted) =
            lpm_common::redact_exact_secrets(text, &self.secrets())
        {
            *text = redacted;
        }
    }
}

impl std::fmt::Debug for SentCredentials {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SentCredentials(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_json_escaped_bearer_and_basic_password() {
        let secret = r#"password\with"quotes"#;
        for authorization in [
            format!("Bearer {secret}"),
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("user:{secret}"))
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, authorization.parse().unwrap());
            let mut text = serde_json::json!({"error": format!("denied {secret}")}).to_string();
            SentCredentials::of(&headers).redact(&mut text);
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(value["error"], "denied <redacted>");
        }
    }

    #[test]
    fn redacts_proxy_and_otp_values_without_dropping_error_context() {
        let mut headers = HeaderMap::new();
        headers.insert(PROXY_AUTHORIZATION, "Bearer proxy-secret".parse().unwrap());
        headers.insert("npm-otp", "654321".parse().unwrap());
        let mut text = "denied proxy-secret with code 654321".to_owned();
        SentCredentials::of(&headers).redact(&mut text);
        assert_eq!(text, "denied <redacted> with code <redacted>");
    }

    #[test]
    fn absent_credentials_do_not_change_an_error() {
        let mut text = "permission denied".to_owned();
        SentCredentials::of(&HeaderMap::new()).redact(&mut text);
        assert_eq!(text, "permission denied");
    }

    #[test]
    fn redacts_approval_and_step_up_proof_headers() {
        let mut headers = HeaderMap::new();
        headers.insert("x-lpm-approval", "approval-tok-123".parse().unwrap());
        headers.insert("x-lpm-step-up-proof", "step-up-tok-456".parse().unwrap());
        let mut text = "refused approval-tok-123 and step-up-tok-456".to_owned();
        SentCredentials::of(&headers).redact(&mut text);
        assert_eq!(text, "refused <redacted> and <redacted>");
    }
}
