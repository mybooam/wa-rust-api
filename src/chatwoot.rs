//! Chatwoot API-channel bridge.
//!
//! Inbound WhatsApp -> Chatwoot: get-or-create contact, conversation
//! (stable `source_id` per account+chat) and an incoming message.
//! Agent replies come back through `POST /chatwoot/webhook`
//! (HMAC-verified in the API layer) and are sent to WhatsApp with
//! `origin=chatwoot`, which is what prevents echo loops: only *incoming*
//! WhatsApp messages are ever forwarded to Chatwoot.

use crate::db::Message;
use crate::state::AppState;
use std::sync::Arc;
use std::time::Duration;

#[allow(dead_code)] // webhook_secret kept for status/debug; verification uses any_webhook_secret
pub struct ResolvedChatwoot {
    pub base_url: String,
    pub account_id: String,
    pub inbox_id: String,
    pub api_token: String,
    pub webhook_secret: Option<String>,
}

pub fn resolve(state: &AppState, wa_account_id: &str) -> Option<ResolvedChatwoot> {
    if let Some(row) = state.db.get_chatwoot_config(wa_account_id) {
        return Some(ResolvedChatwoot {
            base_url: row.base_url.trim_end_matches('/').to_string(),
            account_id: row.chatwoot_account_id,
            inbox_id: row.inbox_id,
            api_token: crate::config::decrypt_secret(&state.cfg, &row.api_token_stored)?,
            webhook_secret: row
                .webhook_secret_stored
                .and_then(|s| crate::config::decrypt_secret(&state.cfg, &s)),
        });
    }
    state.cfg.chatwoot.as_ref().map(|g| ResolvedChatwoot {
        base_url: g.base_url.clone(),
        account_id: g.account_id.clone(),
        inbox_id: g.inbox_id.clone(),
        api_token: g.api_token.clone(),
        webhook_secret: g.webhook_secret.clone(),
    })
}

/// Any configured webhook secret (per-account rows first, then global).
/// Used to verify inbound Chatwoot webhooks before we know the account.
pub fn any_webhook_secret(state: &AppState) -> Option<String> {
    for row in state.db.list_chatwoot_configs() {
        if let Some(s) = row
            .webhook_secret_stored
            .and_then(|s| crate::config::decrypt_secret(&state.cfg, &s))
        {
            return Some(s);
        }
    }
    state
        .cfg
        .chatwoot
        .as_ref()
        .and_then(|g| g.webhook_secret.clone())
}

async fn cw_request(
    state: &AppState,
    cw: &ResolvedChatwoot,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Result<(u16, serde_json::Value), String> {
    let url = format!("{}{}", cw.base_url, path);
    let headers = vec![
        ("content-type".into(), "application/json".into()),
        ("api_access_token".into(), cw.api_token.clone()),
    ];
    let resp = crate::http_client::guarded_request(
        method,
        &url,
        &headers,
        body.map(|b| serde_json::to_vec(&b).unwrap_or_default()),
        state.cfg.chatwoot_allow_private,
        Duration::from_secs(15),
        1024 * 1024,
    )
    .await?;
    let json = serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null);
    Ok((resp.status, json))
}

fn id_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

pub fn forward_incoming_detached(state: Arc<AppState>, msg: Message) {
    tokio::spawn(async move {
        if let Err(e) = forward_incoming(&state, &msg).await {
            state.db.audit("chatwoot", "forward.failed", Some(&e));
        }
    });
}

pub async fn forward_incoming(state: &AppState, msg: &Message) -> Result<(), String> {
    let Some(cw) = resolve(state, &msg.account_id) else {
        return Ok(()); // Chatwoot not configured for this account: no-op.
    };
    let phone = crate::util::jid_phone(&msg.chat_jid);
    let source_id = format!("wa:{}:{}", msg.account_id, msg.chat_jid);

    let (mut contact_id, mut conversation_id, _) = state
        .db
        .get_chatwoot_map(&msg.account_id, &msg.chat_jid)
        .unwrap_or((None, None, None));

    if contact_id.is_none() {
        // Search first so reconnecting an account does not duplicate contacts.
        let search_path = format!(
            "/api/v1/accounts/{}/contacts/search?q={}",
            cw.account_id,
            urlencoding(&format!("+{phone}"))
        );
        if let Ok((200, json)) = cw_request(state, &cw, "GET", &search_path, None).await {
            if let Some(first) = json
                .get("payload")
                .and_then(|p| p.as_array())
                .and_then(|a| a.first())
            {
                contact_id = first.get("id").and_then(id_string);
            }
        }
    }
    if contact_id.is_none() {
        let path = format!("/api/v1/accounts/{}/contacts", cw.account_id);
        let body = serde_json::json!({
            "inbox_id": cw.inbox_id.parse::<i64>().unwrap_or(0),
            "name": format!("+{phone}"),
            "phone_number": format!("+{phone}"),
            "identifier": source_id,
        });
        let (status, json) = cw_request(state, &cw, "POST", &path, Some(body)).await?;
        contact_id = json
            .get("payload")
            .and_then(|p| p.get("contact"))
            .and_then(|c| c.get("id"))
            .and_then(id_string)
            .or_else(|| json.get("id").and_then(id_string));
        if contact_id.is_none() {
            return Err(format!("chatwoot create contact failed: HTTP {status}"));
        }
    }

    if conversation_id.is_none() {
        let path = format!("/api/v1/accounts/{}/conversations", cw.account_id);
        let body = serde_json::json!({
            "source_id": source_id,
            "inbox_id": cw.inbox_id.parse::<i64>().unwrap_or(0),
            "contact_id": contact_id.as_deref().unwrap_or("").parse::<i64>().unwrap_or(0),
        });
        let (status, json) = cw_request(state, &cw, "POST", &path, Some(body)).await?;
        conversation_id = json.get("id").and_then(id_string);
        if conversation_id.is_none() {
            return Err(format!(
                "chatwoot create conversation failed: HTTP {status}"
            ));
        }
    }

    state.db.upsert_chatwoot_map(
        &msg.account_id,
        &msg.chat_jid,
        contact_id.as_deref(),
        conversation_id.as_deref(),
        Some(&source_id),
    );

    let conv = conversation_id.unwrap();
    let path = format!(
        "/api/v1/accounts/{}/conversations/{}/messages",
        cw.account_id, conv
    );
    let content = msg
        .body
        .clone()
        .unwrap_or_else(|| format!("[{} message]", msg.kind));
    let body = serde_json::json!({
        "content": content,
        "message_type": "incoming",
        "private": false,
    });
    let (status, _) = cw_request(state, &cw, "POST", &path, Some(body)).await?;
    if !(200..300).contains(&status) {
        return Err(format!("chatwoot create message failed: HTTP {status}"));
    }
    Ok(())
}

fn urlencoding(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}
