//! Official WhatsApp Cloud API engine (Meta Graph API) + Meta webhook
//! ingestion. This is the only real engine in this project: credentials
//! are a phone_number_id +
//! access token per account (stored AES-256-GCM encrypted, see
//! `cloud_config`), free-form messages obey the 24-hour customer service
//! window, and templates start conversations.
//!
//! Voice: inbound `calls` webhooks drive the existing call state machine.
//! Initiating/answering official calls needs the Calling API media plane
//! (WebRTC/SIP + user permission + messaging limit >= 2000); that signaling
//! payload is NOT guessed here — start/end/reject return an explicit error
//! until it can be implemented and proven with real Meta credentials.

use crate::config::{decrypt_secret, Config};
use crate::db::{Call, CloudConfigRow, Db, Message};
use crate::engine::{EngineEvent, EventTx, WaEngine};
use crate::state::AppState;
use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub struct CloudEngine {
    account_id: String,
    cfg: Config,
    db: Arc<Db>,
    tx: EventTx,
    connected: AtomicBool,
}

struct ResolvedCloud {
    phone_number_id: String,
    access_token: String,
}

impl CloudEngine {
    pub fn new(account_id: String, cfg: Config, db: Arc<Db>, tx: EventTx) -> Self {
        CloudEngine {
            account_id,
            cfg,
            db,
            tx,
            connected: AtomicBool::new(false),
        }
    }

    fn resolve(&self) -> Result<ResolvedCloud, String> {
        let row = self.db.get_cloud_config(&self.account_id).ok_or_else(|| {
            "cloud engine is not configured for this account \
             (PUT /api/v1/accounts/{id}/cloud first)"
                .to_string()
        })?;
        let access_token =
            decrypt_secret(&self.cfg, &row.access_token_stored).ok_or_else(|| {
                "cloud access token cannot be decrypted (WA_ENCRYPTION_KEY changed?)".to_string()
            })?;
        Ok(ResolvedCloud {
            phone_number_id: row.phone_number_id,
            access_token,
        })
    }

    fn graph_url(&self, phone_number_id: &str) -> Result<String, String> {
        validate_graph_base(&self.cfg)?;
        Ok(format!(
            "{}/{}/{}/messages",
            self.cfg.cloud_graph_base, self.cfg.cloud_graph_version, phone_number_id
        ))
    }

    /// POST to Graph with bounded retry: network errors and 5xx retry
    /// (max 3 attempts, exponential backoff); 4xx never retries — a
    /// rejected send must not become a double-paid send.
    async fn graph_post(&self, body: serde_json::Value) -> Result<serde_json::Value, String> {
        let resolved = self.resolve()?;
        let url = self.graph_url(&resolved.phone_number_id)?;
        let headers = vec![
            ("content-type".into(), "application/json".into()),
            (
                "authorization".into(),
                format!("Bearer {}", resolved.access_token),
            ),
        ];
        let payload = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
        let mut last_err = String::new();
        for attempt in 1..=3u32 {
            match crate::http_client::guarded_request(
                "POST",
                &url,
                &headers,
                Some(payload.clone()),
                self.cfg.cloud_allow_custom_base,
                Duration::from_secs(20),
                1024 * 1024,
            )
            .await
            {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    return serde_json::from_slice(&resp.body)
                        .map_err(|_| "meta_error: unparseable Graph response".to_string());
                }
                Ok(resp) if resp.status >= 500 => {
                    last_err = format_meta_error(resp.status, &resp.body, &resolved.access_token);
                }
                Ok(resp) => {
                    // 4xx: definitive rejection, do not retry.
                    return Err(format_meta_error(
                        resp.status,
                        &resp.body,
                        &resolved.access_token,
                    ));
                }
                Err(e) => last_err = format!("meta_error: network: {e}"),
            }
            if attempt < 3 {
                let backoff = self.cfg.cloud_retry_base_ms * (1u64 << (attempt - 1));
                tokio::time::sleep(Duration::from_millis(backoff)).await;
            }
        }
        Err(last_err)
    }

    async fn send_payload(&self, body: serde_json::Value) -> Result<String, String> {
        let json = self.graph_post(body).await?;
        json.get("messages")
            .and_then(|m| m.as_array())
            .and_then(|a| a.first())
            .and_then(|m| m.get("id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "meta_error: Graph response had no messages[0].id (wamid)".into())
    }
}

/// SSRF guard for the Graph base URL: production must be exactly
/// https://graph.facebook.com. A custom base (local mock in tests, or a
/// deliberate proxy) requires WA_CLOUD_ALLOW_CUSTOM_BASE=true.
pub fn validate_graph_base(cfg: &Config) -> Result<(), String> {
    if cfg.cloud_allow_custom_base {
        return crate::http_client::validate_outbound_url(&cfg.cloud_graph_base, true)
            .map_err(|e| format!("WA_CLOUD_GRAPH_BASE rejected: {e}"));
    }
    if cfg.cloud_graph_base == "https://graph.facebook.com" {
        Ok(())
    } else {
        Err("WA_CLOUD_GRAPH_BASE must be https://graph.facebook.com \
             (set WA_CLOUD_ALLOW_CUSTOM_BASE=true only for tests/proxies)"
            .into())
    }
}

/// Map a Meta error body to a flat, token-free string:
/// `meta_error http=400 code=131047 subcode=... message=... fbtrace_id=...`
fn format_meta_error(status: u16, body: &[u8], token: &str) -> String {
    let json: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
    let err = json.get("error").cloned().unwrap_or_default();
    let field = |k: &str| -> String {
        match err.get(k) {
            Some(serde_json::Value::Number(n)) => n.to_string(),
            Some(serde_json::Value::String(s)) => s.clone(),
            _ => "-".into(),
        }
    };
    let mut message = field("message");
    if !token.is_empty() {
        message = message.replace(token, "[redacted]");
    }
    if message.len() > 300 {
        message.truncate(300);
    }
    format!(
        "meta_error http={status} code={} subcode={} type={} message={} fbtrace_id={}",
        field("code"),
        field("error_subcode"),
        field("type"),
        message,
        field("fbtrace_id"),
    )
}

fn recipient(to_jid: &str) -> Result<String, String> {
    let phone = crate::util::jid_phone(to_jid);
    if to_jid.ends_with("@g.us") {
        return Err("official Cloud API does not support group recipients".into());
    }
    if !(7..=15).contains(&phone.len())
        || !phone.chars().all(|c| c.is_ascii_digit())
        || phone.starts_with('0')
    {
        return Err(
            "recipient must be an international number (country code, no leading 0)".into(),
        );
    }
    // Graph expects the "+"-prefixed E.164 form.
    Ok(format!("+{phone}"))
}

#[async_trait]
impl WaEngine for CloudEngine {
    fn kind(&self) -> &'static str {
        "cloud"
    }

    async fn connect(&self) -> Result<(), String> {
        // "Connected" means credentials are present and the
        // Graph base passes the SSRF guard. Webhooks arrive independently.
        let _ = self.resolve()?;
        validate_graph_base(&self.cfg)?;
        self.connected.store(true, Ordering::SeqCst);
        let _ = self
            .tx
            .send(EngineEvent::Status {
                account_id: self.account_id.clone(),
                status: "connected".into(),
            })
            .await;
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), String> {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self
            .tx
            .send(EngineEvent::Status {
                account_id: self.account_id.clone(),
                status: "disconnected".into(),
            })
            .await;
        Ok(())
    }

    async fn send_text(&self, to_jid: &str, text: &str) -> Result<String, String> {
        self.send_payload(serde_json::json!({
            "messaging_product": "whatsapp",
            "recipient_type": "individual",
            "to": recipient(to_jid)?,
            "type": "text",
            "text": {"body": text, "preview_url": false},
        }))
        .await
    }

    async fn send_template(
        &self,
        to_jid: &str,
        name: &str,
        language: &str,
        components: Option<serde_json::Value>,
    ) -> Result<String, String> {
        let mut template = serde_json::json!({
            "name": name,
            "language": {"code": language},
        });
        if let Some(c) = components {
            template["components"] = c;
        }
        self.send_payload(serde_json::json!({
            "messaging_product": "whatsapp",
            "recipient_type": "individual",
            "to": recipient(to_jid)?,
            "type": "template",
            "template": template,
        }))
        .await
    }

    async fn send_media(
        &self,
        to_jid: &str,
        kind: &str,
        media_url: &str,
        caption: Option<&str>,
    ) -> Result<String, String> {
        if !matches!(kind, "image" | "video" | "audio" | "document") {
            return Err("kind must be image|video|audio|document".into());
        }
        let mut media = serde_json::json!({"link": media_url});
        if let Some(c) = caption {
            if kind != "audio" {
                media["caption"] = serde_json::json!(c);
            }
        }
        if kind == "document" {
            let filename = media_url
                .split(['?', '#'])
                .next()
                .and_then(|u| u.rsplit('/').next())
                .filter(|s| !s.is_empty())
                .unwrap_or("document");
            media["filename"] = serde_json::json!(filename);
        }
        let mut body = serde_json::json!({
            "messaging_product": "whatsapp",
            "recipient_type": "individual",
            "to": recipient(to_jid)?,
            "type": kind,
        });
        body[kind] = media;
        self.send_payload(body).await
    }

    async fn presence(&self, to_jid: &str, state: &str) -> Result<(), String> {
        // Official typing indicator rides on a read receipt for the last
        // incoming message. Other presence states have no Cloud API
        // equivalent and are rejected explicitly rather than faked.
        if state != "composing" {
            return Err(format!(
                "official Cloud API has no '{state}' presence; only typing \
                 (composing) via typing_indicator is supported"
            ));
        }
        let message_id = self
            .db
            .last_incoming_message_id(&self.account_id, to_jid)
            .ok_or("typing indicator needs a previous incoming message in this chat")?;
        self.graph_post(serde_json::json!({
            "messaging_product": "whatsapp",
            "status": "read",
            "message_id": message_id,
            "typing_indicator": {"type": "text"},
        }))
        .await
        .map(|_| ())
    }

    async fn mark_read(&self, chat_jid: &str, message_id: Option<&str>) -> Result<(), String> {
        let message_id = match message_id {
            Some(m) => m.to_string(),
            None => self
                .db
                .last_incoming_message_id(&self.account_id, chat_jid)
                .ok_or("mark_read needs message_id (no incoming message in this chat)")?,
        };
        self.graph_post(serde_json::json!({
            "messaging_product": "whatsapp",
            "status": "read",
            "message_id": message_id,
        }))
        .await
        .map(|_| ())
    }

    async fn start_call(&self, _call_id: &str, _to_jid: &str) -> Result<(), String> {
        Err(
            "official Calling API media (WebRTC/SIP) is not implemented yet; \
             inbound call webhooks still drive the call state machine. \
             Business-initiated calls also need user permission and a \
             messaging limit of at least 2000"
                .into(),
        )
    }

    async fn end_call(&self, _call_id: &str) -> Result<(), String> {
        Err("official Calling API media (WebRTC/SIP) is not implemented yet".into())
    }

    async fn reject_call(&self, _call_id: &str) -> Result<(), String> {
        Err("official Calling API media (WebRTC/SIP) is not implemented yet".into())
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
            || self.db.get_cloud_config(&self.account_id).is_some()
    }
}

// ---------------------------------------------------------------------------
// Meta webhook ingestion: GET verification + POST events.
// ---------------------------------------------------------------------------

pub fn masked_last4(secret: &str) -> String {
    let tail: String = secret
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("…{tail}")
}

/// Public masked view of a cloud config (never contains a secret value).
pub fn cloud_config_view(cfg: &Config, row: &CloudConfigRow) -> serde_json::Value {
    let mask = |stored: &Option<String>| -> Option<String> {
        stored
            .as_ref()
            .and_then(|s| decrypt_secret(cfg, s))
            .map(|plain| masked_last4(&plain))
    };
    serde_json::json!({
        "account_id": row.account_id,
        "engine": "cloud",
        "official": true,
        "phone_number_id": row.phone_number_id,
        "waba_id": row.waba_id,
        "access_token_set": true,
        "access_token_last4": mask(&Some(row.access_token_stored.clone())),
        "app_secret_set": row.app_secret_stored.is_some(),
        "app_secret_last4": mask(&row.app_secret_stored),
        "verify_token_set": row.verify_token_stored.is_some(),
        "verify_token_last4": mask(&row.verify_token_stored),
        "webhook_url_path": "/webhooks/meta",
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

/// GET /webhooks/meta — Meta subscription verification handshake.
/// Returns (status, plain-text body).
pub fn meta_webhook_verify(
    state: &AppState,
    mode: Option<&str>,
    verify_token: Option<&str>,
    challenge: Option<&str>,
) -> (u16, String) {
    if mode != Some("subscribe") {
        return (400, "hub.mode must be subscribe".into());
    }
    let (Some(token), Some(challenge)) = (verify_token, challenge) else {
        return (400, "missing hub.verify_token or hub.challenge".into());
    };
    for row in state.db.list_cloud_configs() {
        if let Some(stored) = &row.verify_token_stored {
            if let Some(expected) = decrypt_secret(&state.cfg, stored) {
                if crate::util::ct_eq(token, &expected) {
                    state
                        .db
                        .audit("meta", "webhook.verified", Some(&row.account_id));
                    return (200, challenge.to_string());
                }
            }
        }
    }
    state.db.audit("meta", "webhook.verify_failed", None);
    (403, "verify token mismatch".into())
}

fn first_phone_number_id(payload: &serde_json::Value) -> Option<String> {
    payload
        .get("entry")?
        .as_array()?
        .iter()
        .filter_map(|e| e.get("changes")?.as_array())
        .flatten()
        .find_map(|c| {
            c.get("value")?
                .get("metadata")?
                .get("phone_number_id")?
                .as_str()
                .map(|s| s.to_string())
        })
}

/// POST /webhooks/meta — signed event delivery. Signature is verified over
/// the raw bytes with the app secret of the account routed by
/// phone_number_id, before any event is acted on. Fail closed: unknown
/// phone_number_id or missing app secret refuses the delivery.
/// Returns (status, JSON body). Always answers quickly; processing is
/// local DB writes + bounded fan-out only.
pub fn meta_webhook_post(
    state: &Arc<AppState>,
    signature_header: Option<&str>,
    raw_body: &[u8],
) -> (u16, serde_json::Value) {
    let payload: serde_json::Value = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(_) => return (400, serde_json::json!({"error": "invalid JSON"})),
    };
    if payload.get("object").and_then(|v| v.as_str()) != Some("whatsapp_business_account") {
        return (
            400,
            serde_json::json!({"error": "object must be whatsapp_business_account"}),
        );
    }
    let Some(phone_number_id) = first_phone_number_id(&payload) else {
        return (
            400,
            serde_json::json!({"error": "no metadata.phone_number_id in payload"}),
        );
    };
    let Some(row) = state.db.cloud_config_by_phone_number_id(&phone_number_id) else {
        state.db.audit(
            "meta",
            "webhook.unknown_phone_number_id",
            Some(&phone_number_id),
        );
        return (
            503,
            serde_json::json!({"error": "no cloud account configured for this phone_number_id"}),
        );
    };
    let Some(app_secret) = row
        .app_secret_stored
        .as_ref()
        .and_then(|s| decrypt_secret(&state.cfg, s))
    else {
        return (
            503,
            serde_json::json!({"error": "app secret not configured; refusing unverified webhook"}),
        );
    };
    let expected = format!(
        "sha256={}",
        crate::util::hmac_sha256_hex(app_secret.as_bytes(), raw_body)
    );
    let provided = signature_header.unwrap_or("");
    if !crate::util::ct_eq(provided, &expected) {
        state
            .db
            .audit("meta", "webhook.bad_signature", Some(&row.account_id));
        return (401, serde_json::json!({"error": "bad X-Hub-Signature-256"}));
    }

    let mut stats = serde_json::json!({
        "messages": 0, "duplicates": 0, "statuses": 0, "calls": 0, "other": 0,
    });
    let bump = |stats: &mut serde_json::Value, key: &str| {
        stats[key] = serde_json::json!(stats[key].as_i64().unwrap_or(0) + 1);
    };

    if let Some(entries) = payload.get("entry").and_then(|v| v.as_array()) {
        for entry in entries {
            let Some(changes) = entry.get("changes").and_then(|v| v.as_array()) else {
                continue;
            };
            for change in changes {
                let field = change.get("field").and_then(|v| v.as_str()).unwrap_or("");
                let value = change.get("value").cloned().unwrap_or_default();
                // Route each change by its own phone_number_id when present
                // (a batch could in principle span numbers of one app).
                let account_id = value
                    .get("metadata")
                    .and_then(|m| m.get("phone_number_id"))
                    .and_then(|v| v.as_str())
                    .and_then(|pid| state.db.cloud_config_by_phone_number_id(pid))
                    .map(|r| r.account_id)
                    .unwrap_or_else(|| row.account_id.clone());
                match field {
                    "messages" => {
                        if let Some(messages) = value.get("messages").and_then(|v| v.as_array()) {
                            for m in messages {
                                if handle_meta_message(state, &account_id, &value, m) {
                                    bump(&mut stats, "messages");
                                } else {
                                    bump(&mut stats, "duplicates");
                                }
                            }
                        }
                        if let Some(statuses) = value.get("statuses").and_then(|v| v.as_array()) {
                            for s in statuses {
                                if let (Some(id), Some(status)) = (
                                    s.get("id").and_then(|v| v.as_str()),
                                    s.get("status").and_then(|v| v.as_str()),
                                ) {
                                    state.handle_message_status(&account_id, id, status);
                                    bump(&mut stats, "statuses");
                                }
                            }
                        }
                    }
                    "calls" => {
                        if let Some(calls) = value.get("calls").and_then(|v| v.as_array()) {
                            for c in calls {
                                handle_meta_call(state, &account_id, c);
                                bump(&mut stats, "calls");
                            }
                        }
                    }
                    other => {
                        bump(&mut stats, "other");
                        state.dispatch_event(
                            &format!("meta.{other}"),
                            Some(&account_id),
                            serde_json::json!({"field": other, "value": value}),
                        );
                    }
                }
            }
        }
    }
    (200, serde_json::json!({"ok": true, "processed": stats}))
}

fn handle_meta_message(
    state: &Arc<AppState>,
    account_id: &str,
    value: &serde_json::Value,
    m: &serde_json::Value,
) -> bool {
    let Some(wamid) = m.get("id").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(from) = m.get("from").and_then(|v| v.as_str()) else {
        return false;
    };
    let Some(chat_jid) = crate::util::normalize_jid(from) else {
        return false;
    };
    let kind = m
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let body = extract_body(&kind, m);
    let _ = value; // contacts/profile name available in value.contacts[]
    let ts = m
        .get("timestamp")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or_else(crate::util::now_unix);
    let msg = Message {
        id: 0,
        account_id: account_id.to_string(),
        chat_jid,
        message_id: wamid.to_string(),
        direction: "incoming".into(),
        kind,
        body,
        media_url: None,
        status: "received".into(),
        origin: "cloud".into(),
        created_at: ts,
    };
    state.handle_incoming_message(msg)
}

/// Human-readable body for the message kinds Meta delivers. Media payloads
/// carry a media id (download needs a separate Graph call — future work);
/// the caption/id is preserved in the body so nothing is silently lost.
fn extract_body(kind: &str, m: &serde_json::Value) -> Option<String> {
    let get = |path: &[&str]| -> Option<String> {
        let mut cur = m;
        for p in path {
            cur = cur.get(p)?;
        }
        cur.as_str().map(|s| s.to_string())
    };
    match kind {
        "text" => get(&["text", "body"]),
        "image" | "video" | "document" | "audio" | "sticker" => {
            let caption = get(&[kind, "caption"]);
            let media_id = get(&[kind, "id"]);
            let filename = get(&[kind, "filename"]);
            Some(match (caption, filename, media_id) {
                (Some(c), _, _) => c,
                (None, Some(f), _) => format!("[{kind}: {f}]"),
                (None, None, Some(id)) => format!("[{kind} media_id={id}]"),
                _ => format!("[{kind}]"),
            })
        }
        "interactive" => get(&["interactive", "button_reply", "title"])
            .or_else(|| get(&["interactive", "list_reply", "title"]))
            .or_else(|| get(&["interactive", "button_reply", "id"]))
            .or_else(|| get(&["interactive", "list_reply", "id"])),
        "button" => get(&["button", "text"]).or_else(|| get(&["button", "payload"])),
        "location" => {
            let lat = m.get("location").and_then(|l| l.get("latitude"));
            let lon = m.get("location").and_then(|l| l.get("longitude"));
            let name = get(&["location", "name"]);
            Some(match (name, lat, lon) {
                (Some(n), Some(lat), Some(lon)) => format!("[location: {n} {lat},{lon}]"),
                (_, Some(lat), Some(lon)) => format!("[location: {lat},{lon}]"),
                _ => "[location]".into(),
            })
        }
        "contacts" => {
            let name = m
                .get("contacts")
                .and_then(|c| c.as_array())
                .and_then(|a| a.first())
                .and_then(|c| c.get("name"))
                .and_then(|n| n.get("formatted_name"))
                .and_then(|v| v.as_str());
            Some(match name {
                Some(n) => format!("[contact: {n}]"),
                None => "[contact]".into(),
            })
        }
        "reaction" => get(&["reaction", "emoji"]).map(|e| format!("[reaction: {e}]")),
        other => Some(format!("[{other}]")),
    }
}

/// Inbound official call webhook -> existing call state machine.
/// Meta call objects carry id/from/to/event|status; exact media signaling
/// is out of scope (see module docs), state transitions are not guessed
/// beyond the documented event names.
fn handle_meta_call(state: &Arc<AppState>, account_id: &str, c: &serde_json::Value) {
    let Some(call_id) = c.get("id").and_then(|v| v.as_str()) else {
        return;
    };
    let peer_raw = c
        .get("from")
        .and_then(|v| v.as_str())
        .or_else(|| c.get("to").and_then(|v| v.as_str()))
        .unwrap_or("");
    let peer_jid = crate::util::normalize_jid(peer_raw).unwrap_or_else(|| peer_raw.to_string());
    let event = c
        .get("event")
        .and_then(|v| v.as_str())
        .or_else(|| c.get("status").and_then(|v| v.as_str()))
        .unwrap_or("connect")
        .to_ascii_lowercase();
    let new_state = match event.as_str() {
        "connect" | "ringing" | "initiated" => "ringing",
        "accept" | "accepted" | "connected" | "in_progress" => "connected",
        "reject" | "rejected" => "rejected",
        "terminate" | "terminated" | "ended" | "completed" | "failed" => "ended",
        _ => "ringing",
    };
    if state.db.get_call(call_id).is_none() {
        let now = crate::util::now_unix();
        state.db.insert_call(&Call {
            id: call_id.to_string(),
            account_id: account_id.to_string(),
            peer_jid: peer_jid.clone(),
            direction: "incoming".into(),
            state: new_state.to_string(),
            created_at: now,
            updated_at: now,
        });
    } else {
        state.db.set_call_state(call_id, new_state);
    }
    state.dispatch_event(
        &format!("call.{new_state}"),
        Some(account_id),
        serde_json::json!({
            "call_id": call_id, "state": new_state,
            "peer_jid": peer_jid, "direction": "incoming", "engine": "cloud",
        }),
    );
}

// ---------------------------------------------------------------------------
// Embedded Signup (Tech Provider onboarding of a customer's own WABA).
// Server steps per Meta's Tech Provider flow: exchange the short-lived
// code for a customer-scoped business token, subscribe this app to the
// customer's Messaging account webhooks, optionally register the number.
// NOT yet proven against real Meta credentials (mock-Graph tested only).
// ---------------------------------------------------------------------------

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn graph_call(
    cfg: &Config,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    validate_graph_base(cfg)?;
    let url = format!(
        "{}/{}{}",
        cfg.cloud_graph_base, cfg.cloud_graph_version, path
    );
    let mut headers = vec![("content-type".into(), "application/json".into())];
    if let Some(token) = bearer {
        headers.push(("authorization".into(), format!("Bearer {token}")));
    }
    let payload = body.map(|b| serde_json::to_vec(&b).unwrap_or_default());
    let resp = crate::http_client::guarded_request(
        method,
        &url,
        &headers,
        payload,
        cfg.cloud_allow_custom_base,
        Duration::from_secs(20),
        1024 * 1024,
    )
    .await
    .map_err(|e| format!("meta_error: network: {e}"))?;
    if (200..300).contains(&resp.status) {
        if resp.body.is_empty() {
            return Ok(serde_json::json!({}));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|_| "meta_error: unparseable Graph response".to_string())
    } else {
        Err(format_meta_error(
            resp.status,
            &resp.body,
            bearer.unwrap_or(""),
        ))
    }
}

pub struct EmbeddedSignupInput {
    pub account_id: String,
    pub code: String,
    pub waba_id: String,
    pub phone_number_id: String,
    pub pin: Option<String>,
    pub verify_token: Option<String>,
}

/// Complete Embedded Signup for an existing local account. Stores the
/// customer token + app secret + verify token AES-256-GCM encrypted and
/// returns a masked summary (verify_token is returned once, to the admin
/// caller only, so it can be pasted into Meta's webhook configuration).
pub async fn embedded_signup_complete(
    state: &Arc<AppState>,
    input: EmbeddedSignupInput,
) -> Result<serde_json::Value, String> {
    let app_id = state
        .cfg
        .meta_app_id
        .clone()
        .ok_or("WA_META_APP_ID is not configured (Embedded Signup disabled)")?;
    let app_secret = state
        .cfg
        .meta_app_secret
        .clone()
        .ok_or("WA_META_APP_SECRET is not configured (Embedded Signup disabled)")?;
    if state.cfg.meta_config_id.is_none() {
        return Err("WA_META_CONFIG_ID is not configured (Embedded Signup disabled)".into());
    }
    // 1. Exchange code -> customer-scoped business token.
    let exchange_path = format!(
        "/oauth/access_token?client_id={}&client_secret={}&code={}",
        percent_encode(&app_id),
        percent_encode(&app_secret),
        percent_encode(&input.code)
    );
    let token_json = graph_call(&state.cfg, "GET", &exchange_path, None, None).await?;
    let access_token = token_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or("meta_error: token exchange returned no access_token")?
        .to_string();
    // 2. Subscribe this app to the customer's Messaging account webhooks.
    graph_call(
        &state.cfg,
        "POST",
        &format!("/{}/subscribed_apps", input.waba_id),
        Some(&access_token),
        Some(serde_json::json!({})),
    )
    .await?;
    // 3. Optionally register the number for Cloud API (skip for
    //    coexistence numbers, which are already registered).
    let mut registered = false;
    if let Some(pin) = &input.pin {
        graph_call(
            &state.cfg,
            "POST",
            &format!("/{}/register", input.phone_number_id),
            Some(&access_token),
            Some(serde_json::json!({
                "messaging_product": "whatsapp",
                "pin": pin,
            })),
        )
        .await?;
        registered = true;
    }
    let verify_token = input
        .verify_token
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| format!("wa-verify-{}", crate::util::random_hex(12)));
    let now = crate::util::now_unix();
    let existing = state.db.get_cloud_config(&input.account_id);
    let row = CloudConfigRow {
        account_id: input.account_id.clone(),
        phone_number_id: input.phone_number_id.clone(),
        waba_id: Some(input.waba_id.clone()),
        access_token_stored: crate::config::encrypt_secret_strict(&state.cfg, &access_token)?,
        app_secret_stored: Some(crate::config::encrypt_secret_strict(
            &state.cfg,
            &app_secret,
        )?),
        verify_token_stored: Some(crate::config::encrypt_secret_strict(
            &state.cfg,
            &verify_token,
        )?),
        created_at: existing.map(|r| r.created_at).unwrap_or(now),
        updated_at: now,
    };
    state.db.upsert_cloud_config(&row)?;
    state.db.set_account_engine(&input.account_id, "cloud");
    state.db.set_account_status(&input.account_id, "connected");
    state.drop_engine(&input.account_id);
    state.db.audit(
        "embedded-signup",
        "cloud.embedded_signup",
        Some(&input.account_id),
    );
    Ok(serde_json::json!({
        "account_id": input.account_id,
        "engine": "cloud",
        "official": true,
        "phone_number_id": input.phone_number_id,
        "waba_id": input.waba_id,
        "subscribed": true,
        "registered": registered,
        "webhook_url_path": "/webhooks/meta",
        "verify_token": verify_token,
        "note": "Set the Meta webhook callback to <your-https-origin>/webhooks/meta with this verify token; subscribe fields: messages, calls.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recipient_e164() {
        assert_eq!(
            recipient("6281234567890@s.whatsapp.net").unwrap(),
            "+6281234567890"
        );
        assert!(recipient("120207123@g.us").is_err());
        assert!(recipient("0812@s.whatsapp.net").is_err());
    }

    #[test]
    fn meta_error_mapping_redacts_token() {
        let body = br#"{"error":{"message":"bad token SECRETTOKEN here","type":"OAuthException","code":190,"error_subcode":463,"fbtrace_id":"AbC123"}}"#;
        let s = format_meta_error(401, body, "SECRETTOKEN");
        assert!(s.contains("code=190"));
        assert!(s.contains("subcode=463"));
        assert!(s.contains("fbtrace_id=AbC123"));
        assert!(!s.contains("SECRETTOKEN"));
    }

    #[test]
    fn extract_bodies() {
        let m = serde_json::json!({"type":"interactive","interactive":{"button_reply":{"id":"yes","title":"Yes please"}}});
        assert_eq!(
            extract_body("interactive", &m).as_deref(),
            Some("Yes please")
        );
        let m = serde_json::json!({"type":"image","image":{"id":"123","caption":"hi"}});
        assert_eq!(extract_body("image", &m).as_deref(), Some("hi"));
        let m = serde_json::json!({"type":"location","location":{"latitude":-6.2,"longitude":106.8,"name":"Jakarta"}});
        assert!(extract_body("location", &m).unwrap().contains("Jakarta"));
    }
}
