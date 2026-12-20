//! Small security-sensitive helpers: hashing, HMAC signing, identifier
//! validation and SSRF address classification. Kept dependency-light and
//! unit-tested because mistakes here are the expensive kind.

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use subtle::ConstantTimeEq;

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::rng().fill_bytes(&mut buf);
    hex_encode(&buf)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn sha256_hex(input: &str) -> String {
    hex_encode(&Sha256::digest(input.as_bytes()))
}

/// Constant-time equality for secrets / hashes (length leak is acceptable:
/// both sides are fixed-size hex digests or tokens we generated).
pub fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256_hex(secret: &[u8], msg: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(msg);
    hex_encode(&mac.finalize().into_bytes())
}

/// Webhook signature header value: `t=<unix>,v1=<hex>` where the signed
/// payload is `"<t>.<raw body>"` (same scheme Chatwoot uses inbound).
pub fn sign_payload(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut msg = format!("{timestamp}.").into_bytes();
    msg.extend_from_slice(body);
    format!(
        "t={timestamp},v1={}",
        hmac_sha256_hex(secret.as_bytes(), &msg)
    )
}

/// Verify a `t=...,v1=...` signature with a timestamp tolerance window.
#[allow(dead_code)] // reference verifier for webhook receivers; covered by unit tests
pub fn verify_signed_payload(secret: &str, header: &str, body: &[u8], tolerance_secs: i64) -> bool {
    let mut ts: Option<i64> = None;
    let mut sig: Option<&str> = None;
    for part in header.split(',') {
        if let Some(v) = part.trim().strip_prefix("t=") {
            ts = v.parse().ok();
        } else if let Some(v) = part.trim().strip_prefix("v1=") {
            sig = Some(v);
        }
    }
    let (Some(ts), Some(sig)) = (ts, sig) else {
        return false;
    };
    if (now_unix() - ts).abs() > tolerance_secs {
        return false;
    }
    let mut msg = format!("{ts}.").into_bytes();
    msg.extend_from_slice(body);
    ct_eq(&hmac_sha256_hex(secret.as_bytes(), &msg), sig)
}

/// Chatwoot sends the bare hex digest in X-Chatwoot-Signature and the
/// timestamp separately in X-Chatwoot-Timestamp; signed payload is
/// `"<timestamp>.<raw body>"`.
pub fn verify_chatwoot_signature(
    secret: &str,
    timestamp_header: &str,
    signature_header: &str,
    body: &[u8],
    tolerance_secs: i64,
) -> bool {
    let Ok(ts) = timestamp_header.trim().parse::<i64>() else {
        return false;
    };
    if (now_unix() - ts).abs() > tolerance_secs {
        return false;
    }
    let mut msg = format!("{ts}.").into_bytes();
    msg.extend_from_slice(body);
    ct_eq(
        &hmac_sha256_hex(secret.as_bytes(), &msg),
        signature_header.trim(),
    )
}

/// Account ids are strict slugs (safe in URLs, logs and file names).
pub fn valid_account_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
        && !id.starts_with('-')
        && !id.starts_with('_')
}

/// Normalize a phone number / JID to a WhatsApp JID.
/// Accepts E.164-ish input ("+62 812-3456-7890", "6281234567890") or a full
/// JID ("6281234567890@s.whatsapp.net", "120207...@g.us").
pub fn normalize_jid(input: &str) -> Option<String> {
    let s = input.trim();
    if let Some((user, server)) = s.split_once('@') {
        let ok_server = matches!(
            server,
            "s.whatsapp.net" | "g.us" | "lid" | "broadcast" | "newsletter"
        );
        let ok_user = !user.is_empty()
            && user.len() <= 32
            && user.chars().all(|c| c.is_ascii_digit() || c == '-');
        if ok_server && ok_user {
            return Some(format!("{user}@{server}"));
        }
        return None;
    }
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    // E.164: 7..=15 digits, country code never starts with 0.
    if (7..=15).contains(&digits.len()) && !digits.starts_with('0') {
        Some(format!("{digits}@s.whatsapp.net"))
    } else {
        None
    }
}

/// Bias-free 6-digit OTP code from the OS CSPRNG (rejection sampling:
/// values at or above the largest multiple of 10^6 below 2^32 are redrawn,
/// so every code 000000-999999 is equally likely).
pub fn generate_otp_code() -> String {
    const LIMIT: u32 = (u32::MAX / 1_000_000) * 1_000_000;
    loop {
        let mut buf = [0u8; 4];
        rand::rng().fill_bytes(&mut buf);
        let n = u32::from_le_bytes(buf);
        if n < LIMIT {
            return format!("{:06}", n % 1_000_000);
        }
    }
}

/// OTP purpose slug: login, register, reset, checkout, ...
pub fn valid_otp_purpose(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 32
        && p.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

pub fn jid_phone(jid: &str) -> String {
    jid.split('@').next().unwrap_or(jid).to_string()
}

/// True when an IP must never be contacted by server-side fetches
/// (webhooks, media URLs, Chatwoot): loopback, private, link-local
/// (incl. cloud metadata 169.254.169.254), CGNAT, documentation,
/// multicast, reserved and IPv6 equivalents incl. v4-mapped forms.
pub fn ip_is_blocked(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
                || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
                || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
                || o[0] >= 240 // reserved / future use
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return ip_is_blocked(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link local fe80::/10
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jid_normalization() {
        assert_eq!(
            normalize_jid("+62 812-3456-7890").as_deref(),
            Some("6281234567890@s.whatsapp.net")
        );
        assert_eq!(
            normalize_jid("120207123456789@g.us").as_deref(),
            Some("120207123456789@g.us")
        );
        assert_eq!(normalize_jid("081234567890"), None); // leading 0
        assert_eq!(normalize_jid("123"), None);
        assert_eq!(normalize_jid("abc@s.whatsapp.net"), None);
        assert_eq!(normalize_jid("6281234567890@evil.example"), None);
        assert_eq!(normalize_jid("../../etc/passwd"), None);
    }

    #[test]
    fn account_id_slug() {
        assert!(valid_account_id("sales-1"));
        assert!(!valid_account_id("../etc"));
        assert!(!valid_account_id("UPPER"));
        assert!(!valid_account_id(""));
        assert!(!valid_account_id("-lead"));
    }

    #[test]
    fn ssrf_classification() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.1.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(ip_is_blocked(blocked.parse().unwrap()), "{blocked}");
        }
        for allowed in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(!ip_is_blocked(allowed.parse().unwrap()), "{allowed}");
        }
    }

    #[test]
    fn webhook_signature_roundtrip() {
        let body = br#"{"event":"message.received"}"#;
        let header = sign_payload("s3cret", now_unix(), body);
        assert!(verify_signed_payload("s3cret", &header, body, 300));
        assert!(!verify_signed_payload("wrong", &header, body, 300));
        assert!(!verify_signed_payload("s3cret", &header, b"tampered", 300));
        let old = sign_payload("s3cret", now_unix() - 3600, body);
        assert!(!verify_signed_payload("s3cret", &old, body, 300));
    }

    #[test]
    fn otp_code_shape_and_purpose() {
        for _ in 0..200 {
            let code = generate_otp_code();
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()), "{code}");
        }
        assert!(valid_otp_purpose("login"));
        assert!(valid_otp_purpose("password-reset_2"));
        assert!(!valid_otp_purpose(""));
        assert!(!valid_otp_purpose("Login"));
        assert!(!valid_otp_purpose("../etc"));
        assert!(!valid_otp_purpose(&"x".repeat(33)));
    }

    #[test]
    fn chatwoot_signature() {
        let body = b"{}";
        let ts = now_unix();
        let mut msg = format!("{ts}.").into_bytes();
        msg.extend_from_slice(body);
        let sig = hmac_sha256_hex(b"cw-secret", &msg);
        assert!(verify_chatwoot_signature(
            "cw-secret",
            &ts.to_string(),
            &sig,
            body,
            300
        ));
        assert!(!verify_chatwoot_signature(
            "cw-secret",
            &ts.to_string(),
            &sig,
            b"{}x",
            300
        ));
    }
}
