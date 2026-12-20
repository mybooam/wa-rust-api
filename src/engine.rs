//! WhatsApp engine abstraction. The REST layer only talks to this trait, so
//! the mock engine (default, for demos/CI) and the real whatsapp-rust
//! adapter (`--features whatsapp`) are interchangeable per account.

use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc;

#[derive(Clone, Debug)]
pub enum EngineEvent {
    QrCode {
        account_id: String,
        payload: String,
    },
    PairCode {
        account_id: String,
        code: String,
    },
    Status {
        account_id: String,
        status: String, // pairing | connected | disconnected | logged_out
    },
    IncomingMessage {
        account_id: String,
        chat_jid: String,
        message_id: String,
        kind: String,
        body: Option<String>,
    },
    CallState {
        account_id: String,
        call_id: String,
        state: String,
    },
}

pub type EventTx = mpsc::Sender<EngineEvent>;

#[async_trait]
pub trait WaEngine: Send + Sync {
    fn kind(&self) -> &'static str;
    async fn connect(&self) -> Result<(), String>;
    async fn disconnect(&self) -> Result<(), String>;
    /// Start pairing with a phone number; returns the 8-char pair code when
    /// the engine can produce one synchronously-ish.
    async fn pair_code(&self, phone: &str) -> Result<String, String>;
    async fn send_text(&self, to_jid: &str, text: &str) -> Result<String, String>;
    async fn send_media(
        &self,
        to_jid: &str,
        kind: &str,
        media_url: &str,
        caption: Option<&str>,
    ) -> Result<String, String>;
    /// Official Cloud API template message (only the `cloud` engine
    /// implements this; other engines return an explicit error).
    async fn send_template(
        &self,
        _to_jid: &str,
        _name: &str,
        _language: &str,
        _components: Option<serde_json::Value>,
    ) -> Result<String, String> {
        Err("template messages require the official cloud engine".into())
    }
    async fn presence(&self, to_jid: &str, state: &str) -> Result<(), String>;
    async fn mark_read(&self, chat_jid: &str, message_id: Option<&str>) -> Result<(), String>;
    async fn start_call(&self, call_id: &str, to_jid: &str) -> Result<(), String>;
    async fn end_call(&self, call_id: &str) -> Result<(), String>;
    async fn reject_call(&self, call_id: &str) -> Result<(), String>;
    fn is_connected(&self) -> bool;
}

/// Deterministic demo engine: no WhatsApp account needed. Pairing produces a
/// clearly-marked demo QR; `simulate_scan` (via the mock REST endpoints)
/// completes pairing. Sending "ping" earns a mock reply so webhooks,
/// Chatwoot and the UI can be exercised end to end.
pub struct MockEngine {
    account_id: String,
    tx: EventTx,
    connected: AtomicBool,
}

impl MockEngine {
    pub fn new(account_id: String, tx: EventTx) -> Self {
        MockEngine {
            account_id,
            tx,
            connected: AtomicBool::new(false),
        }
    }

    pub async fn simulate_scan(&self) {
        self.connected.store(true, Ordering::SeqCst);
        let _ = self
            .tx
            .send(EngineEvent::Status {
                account_id: self.account_id.clone(),
                status: "connected".into(),
            })
            .await;
    }

    pub async fn simulate_incoming(&self, from_jid: &str, text: &str) {
        let _ = self
            .tx
            .send(EngineEvent::IncomingMessage {
                account_id: self.account_id.clone(),
                chat_jid: from_jid.to_string(),
                message_id: format!("mock-in-{}", crate::util::random_hex(6)),
                kind: "text".into(),
                body: Some(text.to_string()),
            })
            .await;
    }

    fn require_connected(&self) -> Result<(), String> {
        if self.connected.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err("account is not connected (mock: POST /mock/scan first)".into())
        }
    }
}

#[async_trait]
impl WaEngine for MockEngine {
    fn kind(&self) -> &'static str {
        "mock"
    }

    async fn connect(&self) -> Result<(), String> {
        let _ = self
            .tx
            .send(EngineEvent::Status {
                account_id: self.account_id.clone(),
                status: "pairing".into(),
            })
            .await;
        let _ = self
            .tx
            .send(EngineEvent::QrCode {
                account_id: self.account_id.clone(),
                payload: format!(
                    "MOCK-DEMO-QR:{}:{}",
                    self.account_id,
                    crate::util::random_hex(8)
                ),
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

    async fn pair_code(&self, _phone: &str) -> Result<String, String> {
        let code = crate::util::random_hex(4).to_uppercase();
        let _ = self
            .tx
            .send(EngineEvent::Status {
                account_id: self.account_id.clone(),
                status: "pairing".into(),
            })
            .await;
        let _ = self
            .tx
            .send(EngineEvent::PairCode {
                account_id: self.account_id.clone(),
                code: code.clone(),
            })
            .await;
        Ok(code)
    }

    async fn send_text(&self, to_jid: &str, text: &str) -> Result<String, String> {
        self.require_connected()?;
        let id = format!("mock-{}", crate::util::random_hex(8));
        if text.trim().eq_ignore_ascii_case("ping") {
            let tx = self.tx.clone();
            let account_id = self.account_id.clone();
            let from = to_jid.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                let _ = tx
                    .send(EngineEvent::IncomingMessage {
                        account_id,
                        chat_jid: from,
                        message_id: format!("mock-in-{}", crate::util::random_hex(6)),
                        kind: "text".into(),
                        body: Some("pong (mock reply)".into()),
                    })
                    .await;
            });
        }
        Ok(id)
    }

    async fn send_media(
        &self,
        _to_jid: &str,
        _kind: &str,
        _media_url: &str,
        _caption: Option<&str>,
    ) -> Result<String, String> {
        self.require_connected()?;
        Ok(format!("mock-media-{}", crate::util::random_hex(8)))
    }

    async fn presence(&self, _to_jid: &str, _state: &str) -> Result<(), String> {
        self.require_connected()
    }

    async fn mark_read(&self, _chat_jid: &str, _message_id: Option<&str>) -> Result<(), String> {
        self.require_connected()
    }

    async fn start_call(&self, call_id: &str, _to_jid: &str) -> Result<(), String> {
        self.require_connected()?;
        // Simulate the peer answering after ~1s so call webhooks fire.
        let tx = self.tx.clone();
        let account_id = self.account_id.clone();
        let call_id = call_id.to_string();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
            let _ = tx
                .send(EngineEvent::CallState {
                    account_id,
                    call_id,
                    state: "connected".into(),
                })
                .await;
        });
        Ok(())
    }

    async fn end_call(&self, _call_id: &str) -> Result<(), String> {
        Ok(())
    }

    async fn reject_call(&self, _call_id: &str) -> Result<(), String> {
        Ok(())
    }

    fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}
