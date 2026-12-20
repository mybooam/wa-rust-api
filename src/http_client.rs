//! SSRF-guarded outbound HTTP. Every server-side fetch (webhooks, media
//! URLs, Chatwoot) goes through here:
//! - https only (http allowed solely when the operator opts into private
//!   targets for local development / self-hosted Chatwoot),
//! - host is resolved first and *every* resolved IP must be public,
//! - the connection is pinned to a validated IP (DNS-rebinding TOCTOU),
//! - redirects are never followed automatically; callers re-validate.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub struct GuardedResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

pub async fn guarded_request(
    method: &str,
    url_str: &str,
    headers: &[(String, String)],
    body: Option<Vec<u8>>,
    allow_private: bool,
    timeout: Duration,
    max_body: usize,
) -> Result<GuardedResponse, String> {
    let url = url::Url::parse(url_str).map_err(|_| "invalid URL".to_string())?;
    match url.scheme() {
        "https" => {}
        "http" if allow_private => {}
        _ => return Err("URL scheme must be https".into()),
    }
    let host = url.host_str().ok_or("URL has no host")?.to_string();
    let port = url
        .port()
        .or(match url.scheme() {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        })
        .ok_or("URL has no port")?;

    // Resolve and validate every address.
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("DNS lookup failed: {e}"))?
            .collect()
    };
    if addrs.is_empty() {
        return Err("DNS lookup returned no addresses".into());
    }
    if !allow_private {
        for a in &addrs {
            if crate::util::ip_is_blocked(a.ip()) {
                return Err("URL resolves to a non-public address (SSRF guard)".into());
            }
        }
    }

    // Pin the validated address so a second DNS answer cannot swap in a
    // private IP between check and connect. TLS still verifies `host`.
    let mut builder = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("wa-rust-api/", env!("CARGO_PKG_VERSION")));
    if host.parse::<IpAddr>().is_err() {
        builder = builder.resolve(&host, addrs[0]);
    }
    let client = builder.build().map_err(|e| e.to_string())?;

    let method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|_| "bad method")?;
    let mut req = client.request(method, url);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    if let Some(b) = body {
        req = req.body(b);
    }
    let mut resp = req
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    let status = resp.status().as_u16();
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if out.len() + chunk.len() > max_body {
            return Err("response body too large".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(GuardedResponse { status, body: out })
}

/// Validate a user-supplied URL at registration time (webhook create).
/// Async DNS check happens again at delivery time via `guarded_request`.
pub fn validate_outbound_url(url_str: &str, allow_private: bool) -> Result<(), String> {
    let url = url::Url::parse(url_str).map_err(|_| "invalid URL".to_string())?;
    match url.scheme() {
        "https" => {}
        "http" if allow_private => {}
        _ => return Err("URL must use https".into()),
    }
    let host = url.host_str().ok_or("URL has no host")?;
    if url.username() != "" || url.password().is_some() {
        return Err("URL must not contain credentials".into());
    }
    if !allow_private {
        if host.eq_ignore_ascii_case("localhost") {
            return Err("URL host is not public (SSRF guard)".into());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if crate::util::ip_is_blocked(ip) {
                return Err("URL host is not public (SSRF guard)".into());
            }
        }
    }
    Ok(())
}
