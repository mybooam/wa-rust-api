use crate::config::{Config, EngineKind};
use crate::db::{Call, Db, Message, Webhook};
use crate::engine::{EngineEvent, EventTx, MockEngine, WaEngine};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, mpsc};

#[derive(Default)]
pub struct Metrics {
    pub http_requests: AtomicU64,
    pub messages_sent: AtomicU64,
    pub messages_received: AtomicU64,
    pub webhook_delivered: AtomicU64,
    pub webhook_failed: AtomicU64,
    pub webhook_dropped: AtomicU64,
    pub calls_started: AtomicU64,
}

/// Bounded in-memory token bucket. The map is capped; when full it is
/// cleared wholesale (a rate limiter must never become a memory leak).
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, (f64, std::time::Instant)>>,
    per_min: u32,
}

impl RateLimiter {
    pub fn new(per_min: u32) -> Self {
        RateLimiter {
            buckets: Mutex::new(HashMap::new()),
            per_min: per_min.max(1),
        }
    }

    /// Returns Err(retry_after_secs) when the bucket is empty.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        let cap = self.per_min as f64;
        let refill_per_sec = cap / 60.0;
        let now = std::time::Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() > 10_000 {
            map.clear();
        }
        let entry = map.entry(key.to_string()).or_insert((cap, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * refill_per_sec).min(cap);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - entry.0) / refill_per_sec).ceil() as u64)
        }
    }
}

pub struct WebhookJob {
    pub delivery_id: String,
    pub webhook: Webhook,
    pub event: String,
    pub payload: Vec<u8>,
}

pub struct AppState {
    pub cfg: Config,
    pub db: Arc<Db>,
    pub engines: RwLock<HashMap<String, Arc<dyn WaEngine>>>,
    pub mocks: RwLock<HashMap<String, Arc<MockEngine>>>,
    pub event_tx: EventTx,
    pub sse_tx: broadcast::Sender<String>,
    pub webhook_tx: mpsc::Sender<WebhookJob>,
    pub rate_limiter: RateLimiter,
    pub login_limiter: RateLimiter,
    pub metrics: Metrics,
    /// Generated when no admin credential is configured; printed once.
    pub generated_admin_token: Option<String>,
}

impl AppState {
    /// Build state plus the receivers the caller must spawn workers for
    /// (`start_background` does that).
    pub fn new(
        cfg: Config,
        db: Db,
    ) -> (
        Arc<Self>,
        mpsc::Receiver<EngineEvent>,
        mpsc::Receiver<WebhookJob>,
    ) {
        let (event_tx, event_rx) = mpsc::channel::<EngineEvent>(512);
        let (webhook_tx, webhook_rx) = mpsc::channel::<WebhookJob>(1024);
        let (sse_tx, _) = broadcast::channel::<String>(256);
        let generated_admin_token =
            if cfg.admin_password_hash.is_none() && cfg.admin_token.is_none() {
                Some(format!("wa-admin-{}", crate::util::random_hex(16)))
            } else {
                None
            };
        let rate = cfg.rate_limit_per_min;
        let state = Arc::new(AppState {
            cfg,
            db: Arc::new(db),
            engines: RwLock::new(HashMap::new()),
            mocks: RwLock::new(HashMap::new()),
            event_tx,
            sse_tx,
            webhook_tx,
            rate_limiter: RateLimiter::new(rate),
            login_limiter: RateLimiter::new(10),
            metrics: Metrics::default(),
            generated_admin_token,
        });
        (state, event_rx, webhook_rx)
    }

    pub fn start_background(
        self: &Arc<Self>,
        mut event_rx: mpsc::Receiver<EngineEvent>,
        mut webhook_rx: mpsc::Receiver<WebhookJob>,
    ) {
        let st = self.clone();
        tokio::spawn(async move {
            while let Some(ev) = event_rx.recv().await {
                st.handle_engine_event(ev).await;
            }
        });
        let st = self.clone();
        tokio::spawn(async move {
            while let Some(job) = webhook_rx.recv().await {
                st.deliver_webhook(job).await;
            }
        });
    }

    pub fn engine_kind_str(&self) -> &'static str {
        match self.cfg.engine {
            EngineKind::Mock => "mock",
            EngineKind::Cloud => "cloud",
        }
    }

    /// Engine for a specific account (`cloud` official, or `mock` demo).
    pub fn account_engine_str(&self, account_id: &str) -> String {
        self.db
            .get_account(account_id)
            .map(|a| a.engine)
            .unwrap_or_else(|| self.engine_kind_str().to_string())
    }

    pub fn get_or_create_engine(&self, account_id: &str) -> Result<Arc<dyn WaEngine>, String> {
        if let Some(e) = self
            .engines
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(account_id)
        {
            return Ok(e.clone());
        }
        let kind = self.account_engine_str(account_id);
        let engine: Arc<dyn WaEngine> = match kind.as_str() {
            "cloud" => Arc::new(crate::cloud::CloudEngine::new(
                account_id.to_string(),
                self.cfg.clone(),
                self.db.clone(),
                self.event_tx.clone(),
            )),
            "mock" => {
                let mock = Arc::new(MockEngine::new(
                    account_id.to_string(),
                    self.event_tx.clone(),
                ));
                self.mocks
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(account_id.to_string(), mock.clone());
                mock
            }
            other => {
                return Err(format!(
                    "account engine '{other}' is not supported: this build is official-only \
                     (cloud) plus the mock demo. Legacy unofficial accounts must be \
                     recreated as official cloud accounts; they are never run silently."
                ));
            }
        };
        self.engines
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(account_id.to_string(), engine.clone());
        Ok(engine)
    }

    pub fn drop_engine(&self, account_id: &str) {
        self.engines
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(account_id);
        self.mocks
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(account_id);
    }

    /// Fan an event out to SSE subscribers and webhook subscriptions.
    pub fn dispatch_event(&self, event: &str, account_id: Option<&str>, data: serde_json::Value) {
        let payload = serde_json::json!({
            "event": event,
            "account_id": account_id,
            "ts": crate::util::now_unix(),
            "data": data,
        });
        let _ = self.sse_tx.send(payload.to_string());
        let body = serde_json::to_vec(&payload).unwrap_or_default();
        for wh in self.db.list_webhooks() {
            if !wh.enabled {
                continue;
            }
            if !(wh.events.iter().any(|e| e == "*" || e == event)) {
                continue;
            }
            let delivery_id = format!("dlv_{}", crate::util::random_hex(10));
            self.db.insert_delivery(&delivery_id, &wh.id, event);
            let job = WebhookJob {
                delivery_id: delivery_id.clone(),
                webhook: wh,
                event: event.to_string(),
                payload: body.clone(),
            };
            if self.webhook_tx.try_send(job).is_err() {
                // Bounded queue full: drop loudly, never grow memory.
                self.metrics.webhook_dropped.fetch_add(1, Ordering::Relaxed);
                self.db
                    .update_delivery(&delivery_id, "dropped", 0, Some("queue full"));
                self.db
                    .audit("system", "webhook.dropped", Some(&delivery_id));
            }
        }
    }

    async fn deliver_webhook(&self, job: WebhookJob) {
        let secret = crate::config::decrypt_secret(&self.cfg, &job.webhook.secret_stored)
            .unwrap_or_default();
        let mut last_err = String::new();
        for attempt in 1..=5i64 {
            let ts = crate::util::now_unix();
            let headers = vec![
                ("content-type".into(), "application/json".into()),
                ("x-wa-event".into(), job.event.clone()),
                ("x-wa-delivery".into(), job.delivery_id.clone()),
                (
                    "x-wa-signature".into(),
                    crate::util::sign_payload(&secret, ts, &job.payload),
                ),
            ];
            match crate::http_client::guarded_request(
                "POST",
                &job.webhook.url,
                &headers,
                Some(job.payload.clone()),
                self.cfg.allow_private_webhooks,
                std::time::Duration::from_secs(10),
                64 * 1024,
            )
            .await
            {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    self.metrics
                        .webhook_delivered
                        .fetch_add(1, Ordering::Relaxed);
                    self.db
                        .update_delivery(&job.delivery_id, "delivered", attempt, None);
                    return;
                }
                Ok(resp) => last_err = format!("HTTP {}", resp.status),
                Err(e) => last_err = e,
            }
            if attempt < 5 {
                let backoff = self.cfg.webhook_retry_base_ms * (1u64 << (attempt - 1));
                let jitter = (crate::util::random_hex(2).parse::<u64>().unwrap_or(0)) % 250;
                tokio::time::sleep(std::time::Duration::from_millis(backoff + jitter)).await;
            }
        }
        self.metrics.webhook_failed.fetch_add(1, Ordering::Relaxed);
        self.db
            .update_delivery(&job.delivery_id, "failed", 5, Some(&last_err));
    }

    async fn handle_engine_event(self: &Arc<Self>, ev: EngineEvent) {
        match ev {
            EngineEvent::Status { account_id, status } => {
                self.db.set_account_status(&account_id, &status);
                self.dispatch_event(
                    "account.status",
                    Some(&account_id),
                    serde_json::json!({"status": status}),
                );
            }
            EngineEvent::IncomingMessage {
                account_id,
                chat_jid,
                message_id,
                kind,
                body,
            } => {
                let msg = Message {
                    id: 0,
                    account_id: account_id.clone(),
                    chat_jid,
                    message_id,
                    direction: "incoming".into(),
                    kind,
                    body,
                    media_url: None,
                    status: "received".into(),
                    origin: self.account_engine_str(&account_id),
                    created_at: crate::util::now_unix(),
                };
                self.handle_incoming_message(msg);
            }
            EngineEvent::CallState {
                account_id,
                call_id,
                state,
            } => {
                if let Some(call) = self.db.get_call(&call_id) {
                    if !matches!(call.state.as_str(), "ended" | "rejected" | "failed") {
                        self.db.set_call_state(&call_id, &state);
                        self.dispatch_event(
                            &format!("call.{state}"),
                            Some(&account_id),
                            serde_json::json!({"call_id": call_id, "state": state}),
                        );
                    }
                }
            }
        }
    }

    /// Persist an incoming message (dedupe by message_id — Meta retries
    /// webhooks and batches up to 1000 entries), fan out `message.received`
    /// and forward to Chatwoot. Returns false when it was a duplicate.
    pub fn handle_incoming_message(self: &Arc<Self>, mut msg: Message) -> bool {
        if self.db.message_exists(&msg.account_id, &msg.message_id) {
            return false;
        }
        self.metrics
            .messages_received
            .fetch_add(1, Ordering::Relaxed);
        msg.id = self.db.insert_message(&msg);
        // Consent bookkeeping: STOP/BERHENTI opts the contact out
        // immediately; a user-initiated message records implicit opt-in
        // (service conversation) when no consent record exists yet. An
        // explicit opt-out is never silently reversed by a later message.
        let keyword = msg
            .body
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        if matches!(
            keyword.as_str(),
            "STOP" | "BERHENTI" | "UNSUBSCRIBE" | "OPT OUT" | "OPTOUT"
        ) {
            let consent = self.db.upsert_consent(
                &msg.account_id,
                &msg.chat_jid,
                "opted_out",
                "inbound_keyword",
                Some("keyword opt-out"),
            );
            self.dispatch_event(
                "contact.opt_out",
                Some(&msg.account_id),
                serde_json::to_value(&consent).unwrap_or_default(),
            );
        } else if self
            .db
            .get_consent(&msg.account_id, &msg.chat_jid)
            .is_none()
        {
            let consent = self.db.upsert_consent(
                &msg.account_id,
                &msg.chat_jid,
                "opted_in",
                "inbound_message",
                Some("user-initiated conversation (24h window)"),
            );
            self.dispatch_event(
                "contact.opt_in",
                Some(&msg.account_id),
                serde_json::to_value(&consent).unwrap_or_default(),
            );
        }
        self.dispatch_event(
            "message.received",
            Some(&msg.account_id),
            serde_json::to_value(&msg).unwrap_or_default(),
        );
        crate::chatwoot::forward_incoming_detached(self.clone(), msg);
        true
    }

    /// Delivery-status update from the official webhook (sent/delivered/
    /// read/failed for a wamid we sent).
    pub fn handle_message_status(&self, account_id: &str, message_id: &str, status: &str) {
        let updated = self
            .db
            .update_message_status(account_id, message_id, status);
        self.dispatch_event(
            "message.status",
            Some(account_id),
            serde_json::json!({
                "message_id": message_id, "status": status, "known": updated,
            }),
        );
    }

    /// Official-engine 24h window guard for free-form messages.
    pub fn check_cloud_window(&self, account_id: &str, to_jid: &str) -> Result<(), String> {
        if self.account_engine_str(account_id) != "cloud" || !self.cfg.cloud_enforce_window {
            return Ok(());
        }
        let open = self
            .db
            .last_inbound_at(account_id, to_jid)
            .map(|t| t + 86_400 > crate::util::now_unix())
            .unwrap_or(false);
        if open {
            Ok(())
        } else {
            Err(
                "window_closed: the 24-hour customer service window is closed for this                  recipient; send an approved template via                  POST /api/v1/accounts/{id}/messages/template instead"
                    .into(),
            )
        }
    }

    /// Business-initiated sends require recorded opt-in (default on).
    pub fn check_opt_in(&self, account_id: &str, to_jid: &str) -> Result<(), String> {
        if !self.cfg.require_opt_in {
            return Ok(());
        }
        match self.db.get_consent(account_id, to_jid) {
            Some(c) if c.status == "opted_in" => Ok(()),
            Some(_) => Err("opt_in_required: contact has opted out; do not message them".into()),
            None => Err(
                "opt_in_required: no recorded opt-in for this contact; record consent \
                 via POST /api/v1/accounts/{id}/consents before business-initiated sends"
                    .into(),
            ),
        }
    }

    pub fn check_not_opted_out(&self, account_id: &str, to_jid: &str) -> Result<(), String> {
        if let Some(c) = self.db.get_consent(account_id, to_jid) {
            if c.status == "opted_out" {
                return Err("opt_in_required: contact has opted out; do not message them".into());
            }
        }
        Ok(())
    }

    /// Send an approved template message (official cloud engine only;
    /// allowed outside the 24h window).
    pub async fn send_template(
        &self,
        account_id: &str,
        to_jid: &str,
        name: &str,
        language: &str,
        components: Option<serde_json::Value>,
        origin: &str,
    ) -> Result<Message, String> {
        // Templates are allowed outside the 24h window: no window check,
        // but business-initiated template sends require recorded opt-in.
        self.check_opt_in(account_id, to_jid)?;
        let engine = self.get_or_create_engine(account_id)?;
        let message_id = engine
            .send_template(to_jid, name, language, components)
            .await?;
        self.metrics.messages_sent.fetch_add(1, Ordering::Relaxed);
        let mut msg = Message {
            id: 0,
            account_id: account_id.to_string(),
            chat_jid: to_jid.to_string(),
            message_id,
            direction: "outgoing".into(),
            kind: "template".into(),
            body: Some(format!("template:{name}:{language}")),
            media_url: None,
            status: "sent".into(),
            origin: origin.to_string(),
            created_at: crate::util::now_unix(),
        };
        msg.id = self.db.insert_message(&msg);
        self.dispatch_event(
            "message.sent",
            Some(account_id),
            serde_json::to_value(&msg).unwrap_or_default(),
        );
        Ok(msg)
    }

    /// Send a WhatsApp Authentication-template OTP. Unlike marketing
    /// templates this is user-requested (the user asked the website for a
    /// login code), so the marketing opt-in guard does not apply — but an
    /// explicit opt-out is always honored. The code lives only inside the
    /// template components handed to Meta; the persisted message body and
    /// the `message.sent` event carry template name/language only.
    pub async fn send_otp_template(
        &self,
        account_id: &str,
        to_jid: &str,
        name: &str,
        language: &str,
        components: serde_json::Value,
        origin: &str,
    ) -> Result<Message, String> {
        self.check_not_opted_out(account_id, to_jid)?;
        let engine = self.get_or_create_engine(account_id)?;
        let message_id = engine
            .send_template(to_jid, name, language, Some(components))
            .await?;
        self.metrics.messages_sent.fetch_add(1, Ordering::Relaxed);
        let mut msg = Message {
            id: 0,
            account_id: account_id.to_string(),
            chat_jid: to_jid.to_string(),
            message_id,
            direction: "outgoing".into(),
            kind: "template".into(),
            body: Some(format!("template:{name}:{language}:authentication")),
            media_url: None,
            status: "sent".into(),
            origin: origin.to_string(),
            created_at: crate::util::now_unix(),
        };
        msg.id = self.db.insert_message(&msg);
        self.dispatch_event(
            "message.sent",
            Some(account_id),
            serde_json::to_value(&msg).unwrap_or_default(),
        );
        Ok(msg)
    }

    /// Send a text/media message through the account engine, persist it and
    /// fan out `message.sent`. Shared by REST, Chatwoot and MCP paths.
    pub async fn send_message(
        &self,
        account_id: &str,
        to_jid: &str,
        text: Option<&str>,
        media: Option<(&str, &str, Option<&str>)>, // (kind, url, caption)
        origin: &str,
    ) -> Result<Message, String> {
        self.check_not_opted_out(account_id, to_jid)?;
        self.check_cloud_window(account_id, to_jid)?;
        let engine = self.get_or_create_engine(account_id)?;
        let (kind, body, media_url, message_id) = match (text, media) {
            (Some(t), _) => {
                let id = engine.send_text(to_jid, t).await?;
                ("text".to_string(), Some(t.to_string()), None, id)
            }
            (None, Some((k, url, caption))) => {
                if self.account_engine_str(account_id) == "cloud" {
                    // Meta fetches the link itself; we only validate it is a
                    // public https URL (SSRF guard), no local download.
                    crate::http_client::validate_outbound_url(url, self.cfg.allow_private_webhooks)
                        .map_err(|e| format!("media URL rejected: {e}"))?;
                } else {
                    // Validate the media URL is fetchable and public before we
                    // hand it to WhatsApp (SSRF guard + size cap).
                    crate::http_client::guarded_request(
                        "GET",
                        url,
                        &[],
                        None,
                        self.cfg.allow_private_webhooks,
                        std::time::Duration::from_secs(15),
                        16 * 1024 * 1024,
                    )
                    .await
                    .map_err(|e| format!("media URL rejected: {e}"))?;
                }
                let id = engine.send_media(to_jid, k, url, caption).await?;
                (
                    k.to_string(),
                    caption.map(|c| c.to_string()),
                    Some(url.to_string()),
                    id,
                )
            }
            _ => return Err("either text or media_url is required".into()),
        };
        self.metrics.messages_sent.fetch_add(1, Ordering::Relaxed);
        let mut msg = Message {
            id: 0,
            account_id: account_id.to_string(),
            chat_jid: to_jid.to_string(),
            message_id,
            direction: "outgoing".into(),
            kind,
            body,
            media_url,
            status: "sent".into(),
            origin: origin.to_string(),
            created_at: crate::util::now_unix(),
        };
        msg.id = self.db.insert_message(&msg);
        self.dispatch_event(
            "message.sent",
            Some(account_id),
            serde_json::to_value(&msg).unwrap_or_default(),
        );
        Ok(msg)
    }

    pub async fn start_call(&self, account_id: &str, to_jid: &str) -> Result<Call, String> {
        let engine = self.get_or_create_engine(account_id)?;
        let call = Call {
            id: format!("call_{}", crate::util::random_hex(10)),
            account_id: account_id.to_string(),
            peer_jid: to_jid.to_string(),
            direction: "outgoing".into(),
            state: "ringing".into(),
            created_at: crate::util::now_unix(),
            updated_at: crate::util::now_unix(),
        };
        self.db.insert_call(&call);
        match engine.start_call(&call.id, to_jid).await {
            Ok(()) => {
                self.metrics.calls_started.fetch_add(1, Ordering::Relaxed);
                self.dispatch_event(
                    "call.ringing",
                    Some(account_id),
                    serde_json::to_value(&call).unwrap_or_default(),
                );
                Ok(call)
            }
            Err(e) => {
                self.db.set_call_state(&call.id, "failed");
                Err(e)
            }
        }
    }

    pub async fn transition_call(&self, call_id: &str, action: &str) -> Result<Call, String> {
        let call = self.db.get_call(call_id).ok_or("call not found")?;
        let engine = self.get_or_create_engine(&call.account_id)?;
        let new_state = match action {
            "end" => {
                engine.end_call(call_id).await?;
                "ended"
            }
            "reject" => {
                engine.reject_call(call_id).await?;
                "rejected"
            }
            "accept" => "connected",
            _ => return Err("unknown call action".into()),
        };
        self.db.set_call_state(call_id, new_state);
        self.dispatch_event(
            &format!("call.{new_state}"),
            Some(&call.account_id),
            serde_json::json!({"call_id": call_id, "state": new_state}),
        );
        self.db
            .get_call(call_id)
            .ok_or_else(|| "call vanished".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_blocks_after_capacity() {
        let rl = RateLimiter::new(3);
        assert!(rl.check("k").is_ok());
        assert!(rl.check("k").is_ok());
        assert!(rl.check("k").is_ok());
        assert!(rl.check("k").is_err());
        assert!(rl.check("other").is_ok());
    }
}
