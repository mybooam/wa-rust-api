//! Website OTP over WhatsApp: a website asks us to send a 6-digit login
//! code to the user's WhatsApp, then asks us to verify what the user typed.
//! wa-rust-api never creates the website session — after `verified: true`
//! the calling website issues its own session/token.
//!
//! Security rules enforced here:
//! - Codes are CSPRNG-generated, stored only as HMAC-SHA256 hashes keyed by
//!   a server pepper (WA_OTP_PEPPER / WA_ENCRYPTION_KEY-derived), bound to
//!   account+phone+purpose+challenge. Plaintext is never stored, logged,
//!   audited, put in webhooks, or returned — except `demo_code` on the
//!   clearly-labelled mock demo engine, so the flow can be tried locally.
//! - Single use, short TTL, bounded attempts, constant-time compare,
//!   atomic attempt counting / consumption in SQLite.
//! - Per phone+purpose send cooldown + hourly cap (anti SMS-bombing /
//!   anti cost-abuse: every Authentication template is billed by Meta).
//! - A new challenge invalidates every older open one for the same
//!   phone+purpose.
//! - Cloud sending uses a Meta **Authentication** category template with
//!   copy-code button (body parameter + button parameter). OTP is
//!   user-requested, so the marketing opt-in guard does not apply, but an
//!   explicit opt-out is always honored.

use crate::db::OtpChallenge;
use crate::state::AppState;
use std::sync::Arc;

#[derive(Debug)]
pub struct OtpError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<i64>,
}

impl OtpError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        OtpError {
            status,
            code,
            message: message.into(),
            retry_after: None,
        }
    }
    fn bad(message: impl Into<String>) -> Self {
        Self::new(400, "bad_request", message)
    }
}

pub struct CreateOtp {
    pub to: String,
    pub purpose: Option<String>,
    pub template_name: Option<String>,
    pub language: Option<String>,
    pub ttl_seconds: Option<i64>,
    pub label: Option<String>,
}

fn code_hash(
    state: &AppState,
    account_id: &str,
    phone: &str,
    purpose: &str,
    id: &str,
    code: &str,
) -> String {
    let msg = format!("otp:v1:{account_id}:{phone}:{purpose}:{id}:{code}");
    crate::util::hmac_sha256_hex(state.cfg.otp_pepper.as_bytes(), msg.as_bytes())
}

fn normalize_phone(to: &str) -> Result<(String, String), OtpError> {
    // (phone_e164, jid). Groups/newsletters can never receive an OTP.
    let jid = crate::util::normalize_jid(to)
        .filter(|j| j.ends_with("@s.whatsapp.net"))
        .ok_or_else(|| OtpError::bad("invalid recipient number (E.164, e.g. +6281234567890)"))?;
    let phone = format!("+{}", crate::util::jid_phone(&jid));
    Ok((phone, jid))
}

fn purpose_of(purpose: &Option<String>) -> Result<String, OtpError> {
    let purpose = purpose
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .unwrap_or("login")
        .to_string();
    if !crate::util::valid_otp_purpose(&purpose) {
        return Err(OtpError::bad(
            "purpose must be a slug [a-z0-9_-], max 32 chars (e.g. login, register, reset)",
        ));
    }
    Ok(purpose)
}

fn valid_template_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 512
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn valid_language(lang: &str) -> bool {
    (2..=16).contains(&lang.len())
        && lang
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Meta Authentication template components: the code as body parameter
/// {{1}} and as the copy-code / one-tap button parameter (sub_type url,
/// index 0). This is the exact shape Meta documents for authentication
/// templates; the template itself must exist and be approved in WhatsApp
/// Manager (see docs/OTP.md).
pub fn authentication_components(code: &str) -> serde_json::Value {
    serde_json::json!([
        {"type": "body", "parameters": [{"type": "text", "text": code}]},
        {"type": "button", "sub_type": "url", "index": "0",
         "parameters": [{"type": "text", "text": code}]}
    ])
}

pub async fn create_otp(
    state: &Arc<AppState>,
    actor: &str,
    account_id: &str,
    input: CreateOtp,
) -> Result<serde_json::Value, OtpError> {
    let account = state
        .db
        .get_account(account_id)
        .ok_or_else(|| OtpError::new(404, "not_found", "account not found"))?;
    let engine = account.engine.as_str();
    if !matches!(engine, "cloud" | "mock") {
        return Err(OtpError::new(
            422,
            "engine_error",
            "account engine is not supported (official-only: cloud, plus mock demo)",
        ));
    }
    let (phone, jid) = normalize_phone(&input.to)?;
    let purpose = purpose_of(&input.purpose)?;
    if let Some(label) = &input.label {
        if label.len() > 64 {
            return Err(OtpError::bad("label max 64 chars"));
        }
    }
    let ttl = match input.ttl_seconds {
        Some(t) if (30..=1800).contains(&t) => t,
        Some(_) => return Err(OtpError::bad("ttl_seconds must be 30..=1800")),
        None => state.cfg.otp_ttl_seconds,
    };
    // Explicit opt-out is honored even for user-requested OTP.
    if let Err(e) = state.check_not_opted_out(account_id, &jid) {
        let msg = e
            .strip_prefix("opt_in_required:")
            .map(str::trim)
            .unwrap_or(&e)
            .to_string();
        return Err(OtpError::new(409, "opted_out", msg));
    }
    // Template selection. Cloud: an approved Authentication template is
    // mandatory — fail clearly instead of sending free-form text (which
    // Meta rejects outside the 24h window and which is not the official
    // OTP route). Mock: any name, nothing leaves the machine.
    let template_name = match input
        .template_name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .or_else(|| state.cfg.otp_template_name.clone())
    {
        Some(name) => name,
        None if engine == "mock" => "otp_demo".to_string(),
        None => {
            return Err(OtpError::new(
                422,
                "otp_template_not_configured",
                "no Authentication template configured: create and get approved an \
                 Authentication-category template in WhatsApp Manager, then set \
                 WA_OTP_TEMPLATE_NAME (or pass template_name). See docs/OTP.md",
            ))
        }
    };
    if !valid_template_name(&template_name) {
        return Err(OtpError::bad("template name must be lowercase [a-z0-9_]"));
    }
    let language = input
        .language
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or(&state.cfg.otp_template_language)
        .to_string();
    if !valid_language(&language) {
        return Err(OtpError::bad("language must be a code like id or en_US"));
    }

    // Anti-abuse rate limits per account+phone+purpose. Every challenge row
    // counts, including invalidated ones, so resend loops cannot reset them.
    let now = crate::util::now_unix();
    let (count_hour, oldest_hour, last) =
        state
            .db
            .otp_send_stats(account_id, &phone, &purpose, now - 3600);
    if count_hour >= state.cfg.otp_max_per_hour {
        let retry = oldest_hour.map(|o| (o + 3600 - now).max(1)).unwrap_or(3600);
        let mut e = OtpError::new(
            429,
            "otp_rate_limited",
            "too many OTP codes requested for this number; try again later",
        );
        e.retry_after = Some(retry);
        return Err(e);
    }
    if state.cfg.otp_cooldown_seconds > 0 {
        if let Some(last) = last {
            let wait = last + state.cfg.otp_cooldown_seconds - now;
            if wait > 0 {
                let mut e = OtpError::new(
                    429,
                    "otp_cooldown",
                    "an OTP code was sent recently; wait before requesting another",
                );
                e.retry_after = Some(wait);
                return Err(e);
            }
        }
    }

    let code = crate::util::generate_otp_code();
    let id = format!("otp_{}", crate::util::random_hex(12));
    let challenge = OtpChallenge {
        id: id.clone(),
        account_id: account_id.to_string(),
        phone: phone.clone(),
        purpose: purpose.clone(),
        code_hash: code_hash(state, account_id, &phone, &purpose, &id, &code),
        expires_at: now + ttl,
        attempts: 0,
        max_attempts: state.cfg.otp_max_attempts,
        consumed_at: None,
        invalidated_at: None,
        label: input.label.clone(),
        created_at: now,
    };
    state
        .db
        .create_otp_challenge(&challenge)
        .map_err(|e| OtpError::new(500, "internal", e))?;

    let sent = state
        .send_otp_template(
            account_id,
            &jid,
            &template_name,
            &language,
            authentication_components(&code),
            "otp",
        )
        .await;
    if let Err(e) = sent {
        // The code never arrived: kill the challenge so it cannot be
        // verified, and do not leak the code anywhere in the error.
        state.db.otp_invalidate(&id);
        state.db.audit(actor, "otp.failed", Some(&id));
        state.dispatch_event(
            "otp.failed",
            Some(account_id),
            serde_json::json!({"challenge_id": id, "purpose": purpose, "reason": "send_failed"}),
        );
        return Err(OtpError::new(422, "engine_error", e));
    }

    state.db.audit(actor, "otp.sent", Some(&id));
    state.dispatch_event(
        "otp.sent",
        Some(account_id),
        serde_json::json!({
            "challenge_id": id, "purpose": purpose,
            "expires_at": challenge.expires_at, "channel": "whatsapp",
        }),
    );
    let mut out = serde_json::json!({
        "challenge_id": id,
        "purpose": purpose,
        "channel": "whatsapp",
        "expires_at": challenge.expires_at,
        "ttl_seconds": ttl,
    });
    if engine == "mock" {
        // Demo only: the mock engine never talks to WhatsApp, so the code
        // is returned (clearly labelled) to let the flow be tried locally.
        // Cloud responses NEVER contain the code.
        out["demo_code"] = serde_json::json!(code);
        out["demo"] = serde_json::json!(true);
    }
    Ok(out)
}

pub struct VerifyOtp {
    pub challenge_id: Option<String>,
    pub to: Option<String>,
    pub purpose: Option<String>,
    pub code: String,
}

pub fn verify_otp(
    state: &Arc<AppState>,
    actor: &str,
    account_id: &str,
    input: VerifyOtp,
) -> Result<serde_json::Value, OtpError> {
    if state.db.get_account(account_id).is_none() {
        return Err(OtpError::new(404, "not_found", "account not found"));
    }
    let code = input.code.trim();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(OtpError::bad("code must be 6 digits"));
    }
    let challenge = match &input.challenge_id {
        Some(id) if !id.trim().is_empty() => state
            .db
            .get_otp_challenge(id.trim())
            .filter(|c| c.account_id == account_id),
        _ => {
            let to = input
                .to
                .as_deref()
                .ok_or_else(|| OtpError::bad("challenge_id or to is required"))?;
            let (phone, _) = normalize_phone(to)?;
            let purpose = purpose_of(&input.purpose)?;
            state.db.latest_otp_challenge(account_id, &phone, &purpose)
        }
    };
    // Unknown / consumed / superseded challenges all look the same.
    let Some(challenge) =
        challenge.filter(|c| c.consumed_at.is_none() && c.invalidated_at.is_none())
    else {
        return Err(OtpError::new(
            401,
            "otp_invalid",
            "invalid or already used code",
        ));
    };
    let now = crate::util::now_unix();
    if challenge.expires_at <= now {
        state.db.audit(actor, "otp.failed", Some(&challenge.id));
        state.dispatch_event(
            "otp.failed",
            Some(account_id),
            serde_json::json!({
                "challenge_id": challenge.id, "purpose": challenge.purpose,
                "reason": "expired",
            }),
        );
        return Err(OtpError::new(
            410,
            "otp_expired",
            "code expired; request a new one",
        ));
    }
    if challenge.attempts >= challenge.max_attempts {
        return Err(OtpError::new(
            429,
            "otp_locked",
            "too many wrong attempts; request a new code",
        ));
    }
    let expected = code_hash(
        state,
        account_id,
        &challenge.phone,
        &challenge.purpose,
        &challenge.id,
        code,
    );
    if !crate::util::ct_eq(&expected, &challenge.code_hash) {
        let attempts = state.db.otp_record_failed_attempt(&challenge.id);
        state.db.audit(actor, "otp.failed", Some(&challenge.id));
        state.dispatch_event(
            "otp.failed",
            Some(account_id),
            serde_json::json!({
                "challenge_id": challenge.id, "purpose": challenge.purpose,
                "reason": "invalid_code",
            }),
        );
        if attempts >= challenge.max_attempts {
            return Err(OtpError::new(
                429,
                "otp_locked",
                "too many wrong attempts; request a new code",
            ));
        }
        return Err(OtpError::new(401, "otp_invalid", "invalid code"));
    }
    if !state.db.otp_consume(&challenge.id) {
        return Err(OtpError::new(
            401,
            "otp_invalid",
            "invalid or already used code",
        ));
    }
    state.db.audit(actor, "otp.verified", Some(&challenge.id));
    state.dispatch_event(
        "otp.verified",
        Some(account_id),
        serde_json::json!({
            "challenge_id": challenge.id, "purpose": challenge.purpose,
        }),
    );
    Ok(serde_json::json!({
        "verified": true,
        "challenge_id": challenge.id,
        "purpose": challenge.purpose,
        "phone": challenge.phone,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_components_shape() {
        let c = authentication_components("123456");
        assert_eq!(c[0]["type"], "body");
        assert_eq!(c[0]["parameters"][0]["text"], "123456");
        assert_eq!(c[1]["type"], "button");
        assert_eq!(c[1]["sub_type"], "url");
        assert_eq!(c[1]["index"], "0");
        assert_eq!(c[1]["parameters"][0]["text"], "123456");
    }
}
