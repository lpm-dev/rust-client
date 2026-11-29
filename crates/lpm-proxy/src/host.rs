use super::*;
use std::borrow::Cow;

pub fn canonical_host_from_header(host_header: &str) -> Result<String, ProxyError> {
    canonical_host_from_header_cow(host_header).map(Cow::into_owned)
}

pub(crate) fn canonical_host_from_header_cow(
    host_header: &str,
) -> Result<Cow<'_, str>, ProxyError> {
    let trimmed = host_header.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidHost {
            host: host_header.to_string(),
            reason: "host header is empty",
        });
    }
    if trimmed.starts_with('[') {
        return Err(ProxyError::InvalidHost {
            host: host_header.to_string(),
            reason: "IP literal host headers are not local-domain routes",
        });
    }

    let host = match trimmed.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => trimmed,
    };
    canonical_host_cow(host)
}

pub fn canonical_host(host: &str) -> Result<String, ProxyError> {
    canonical_host_cow(host).map(Cow::into_owned)
}

pub(crate) fn canonical_host_cow(host: &str) -> Result<Cow<'_, str>, ProxyError> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err(ProxyError::InvalidHost {
            host: host.to_string(),
            reason: "host is empty",
        });
    }
    if trimmed.starts_with('.') || trimmed.contains("..") {
        return Err(ProxyError::InvalidHost {
            host: host.to_string(),
            reason: "host must be a bare multi-label hostname",
        });
    }
    let mut has_upper = false;
    for b in trimmed.bytes() {
        if b <= 0x20 || matches!(b, b'/' | b'\\' | b'@' | b'*' | 0x7f) {
            return Err(ProxyError::InvalidHost {
                host: host.to_string(),
                reason: "host contains forbidden characters",
            });
        }
        if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }

    let bare = trimmed.trim_end_matches('.');
    if bare.is_empty() {
        return Err(ProxyError::InvalidHost {
            host: String::new(),
            reason: "host is empty",
        });
    }
    if !bare.contains('.') {
        return Err(ProxyError::InvalidHost {
            host: if has_upper {
                bare.to_ascii_lowercase()
            } else {
                bare.to_string()
            },
            reason: "host must be a bare multi-label hostname",
        });
    }
    if has_upper {
        Ok(Cow::Owned(bare.to_ascii_lowercase()))
    } else {
        Ok(Cow::Borrowed(bare))
    }
}
