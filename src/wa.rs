//! Real WhatsApp adapter on the `whatsapp-rust` crate (feature `whatsapp`).
//!
//! Implemented against the verified 0.9.0 API (examples/demo.rs in the
//! crate): `Bot::builder().with_backend(SqliteStore).on_qr_code(..)
//! .on_pair_code(..).on_connected(..).on_message(..)`, `bot.spawn()`,
//! `bot.client().send_message(jid, wa::Message::text(..))`.
//!
//! Honest limits of this adapter version: text send/receive + pairing are
//! wired; media send, presence, read receipts and VoIP call media are not
//! yet (they return an explicit error instead of pretending). Call
//! *signaling* state lives in the core state machine; bridging WhatsApp
//! VoIP audio to a browser is future work — see README "Voice calls".

use crate::engine::{EngineEvent, EventTx, WaEngine};
use async_trait::async_trait;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use whatsapp_rust::pair_code::PairCodeOptions;
use whatsapp_rust::prelude::*;

pub struct WhatsAppEngine {
    account_id: String,
    session_dir: PathBuf,
    tx: EventTx,
    client: Mutex<Option<Arc<Client>>>,
    handle: Mutex<Option<BotHandle>>,
    connected: AtomicBool,
    last_pair_code: Arc<Mutex<Option<String>>>,
}

impl WhatsAppEngine {
    pub fn new(account_id: String, session_dir: PathBuf, tx: EventTx) -> Self {
        WhatsAppEngine {
            account_id,
            session_dir,
            tx,
            client: Mutex::new(None),
            handle: Mutex::new(None),
            connected: AtomicBool::new(false),
            last_pair_code: Arc::new(Mutex::new(None)),
        }
    }

    async fn start_bot(&self, pair_phone: Option<&str>) -> Result<(), String> {
        // Session files are full account credentials: 0700 directory.
        std::fs::create_dir_all(&self.session_dir).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.session_dir, std::fs::Permissions::from_mode(0o700));
        }
        let db_path = self.session_dir.join("whatsapp.db");
        let store = SqliteStore::open(db_path.to_string_lossy().as_ref())
            .await
            .map_err(|e| format!("open session store: {e}"))?;

        let account_id = self.account_id.clone();
        let tx = self.tx.clone();
        let tx_qr = tx.clone();
        let id_qr = account_id.clone();
        let tx_pair = tx.clone();
        let id_pair = account_id.clone();
        let pair_slot = self.last_pair_code.clone();
        let tx_conn = tx.clone();
        let id_conn = account_id.clone();
        let tx_out = tx.clone();
        let id_out = account_id.clone();
        let tx_msg = tx.clone();
        let id_msg = account_id.clone();

        let mut builder = Bot::builder()
            .with_backend(store)
            .on_qr_code(move |code, _timeout| {
                let tx = tx_qr.clone();
                let id = id_qr.clone();
                async move {
                    let _ = tx
                        .send(EngineEvent::QrCode {
                            account_id: id,
                            payload: code,
                        })
                        .await;
                }
            })
            .on_pair_code(move |code, _timeout| {
                let tx = tx_pair.clone();
                let id = id_pair.clone();
                let slot = pair_slot.clone();
                async move {
                    *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(code.clone());
                    let _ = tx
                        .send(EngineEvent::PairCode {
                            account_id: id,
                            code,
                        })
                        .await;
                }
            })
            .on_connected(move |_client| {
                let tx = tx_conn.clone();
                let id = id_conn.clone();
                async move {
                    let _ = tx
                        .send(EngineEvent::Status {
                            account_id: id,
                            status: "connected".into(),
                        })
                        .await;
                }
            })
            .on_logged_out(move |_info| {
                let tx = tx_out.clone();
                let id = id_out.clone();
                async move {
                    let _ = tx
                        .send(EngineEvent::Status {
                            account_id: id,
                            status: "logged_out".into(),
                        })
                        .await;
                }
            })
            .on_message(move |ctx| {
                let tx = tx_msg.clone();
                let id = id_msg.clone();
                async move {
                    if ctx.info.source.is_from_me {
                        return;
                    }
                    let body = ctx.message.text_content().map(|s| s.to_string());
                    let kind = if body.is_some() { "text" } else { "media" };
                    let _ = tx
                        .send(EngineEvent::IncomingMessage {
                            account_id: id,
                            chat_jid: ctx.info.source.chat.to_string(),
                            message_id: format!("{:?}", ctx.info.id),
                            kind: kind.into(),
                            body,
                        })
                        .await;
                }
            });

        if let Some(phone) = pair_phone {
            builder = builder.with_pair_code(PairCodeOptions {
                phone_number: phone.to_string(),
                ..Default::default()
            });
        }

        let bot = builder
            .build()
            .await
            .map_err(|e| format!("build whatsapp bot: {e}"))?;
        *self.client.lock().unwrap_or_else(|p| p.into_inner()) = Some(bot.client());
        *self.handle.lock().unwrap_or_else(|p| p.into_inner()) = Some(bot.spawn());
        let _ = self
            .tx
            .send(EngineEvent::Status {
                account_id: self.account_id.clone(),
                status: "pairing".into(),
            })
            .await;
        Ok(())
    }

    fn client(&self) -> Result<Arc<Client>, String> {
        self.client
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .ok_or_else(|| "account is not connected".to_string())
    }
}

#[async_trait]
impl WaEngine for WhatsAppEngine {
    fn kind(&self) -> &'static str {
        "whatsapp"
    }

    async fn connect(&self) -> Result<(), String> {
        if self
            .handle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
        {
            return Ok(());
        }
        self.start_bot(None).await
    }

    async fn disconnect(&self) -> Result<(), String> {
        self.connected.store(false, Ordering::SeqCst);
        let handle = self.handle.lock().unwrap_or_else(|p| p.into_inner()).take();
        if let Some(h) = handle {
            let _ = h.shutdown().await;
        }
        *self.client.lock().unwrap_or_else(|p| p.into_inner()) = None;
        let _ = self
            .tx
            .send(EngineEvent::Status {
                account_id: self.account_id.clone(),
                status: "disconnected".into(),
            })
            .await;
        Ok(())
    }

    async fn pair_code(&self, phone: &str) -> Result<String, String> {
        // Pair-code options are builder-time in whatsapp-rust, so restart
        // the bot with them and wait briefly for the callback.
        let _ = self.disconnect().await;
        *self
            .last_pair_code
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
        self.start_bot(Some(phone)).await?;
        for _ in 0..100 {
            if let Some(code) = self
                .last_pair_code
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                return Ok(code);
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Err("pair code not received within 10s; check account status".into())
    }

    async fn send_text(&self, to_jid: &str, text: &str) -> Result<String, String> {
        let client = self.client()?;
        let jid: Jid = to_jid.parse().map_err(|e| format!("invalid JID: {e}"))?;
        let sent = client
            .send_message(jid, wa::Message::text(text))
            .await
            .map_err(|e| format!("send failed: {e}"))?;
        self.connected.store(true, Ordering::SeqCst);
        Ok(format!("{:?}", sent.message_id))
    }

    async fn send_media(
        &self,
        _to_jid: &str,
        _kind: &str,
        _media_url: &str,
        _caption: Option<&str>,
    ) -> Result<String, String> {
        Err("media send is not implemented in the whatsapp adapter yet (text only)".into())
    }

    async fn presence(&self, _to_jid: &str, _state: &str) -> Result<(), String> {
        Err("presence is not implemented in the whatsapp adapter yet".into())
    }

    async fn mark_read(&self, _chat_jid: &str, _message_id: Option<&str>) -> Result<(), String> {
        Err("read receipts are not implemented in the whatsapp adapter yet".into())
    }

    async fn start_call(&self, _call_id: &str, _to_jid: &str) -> Result<(), String> {
        Err(
            "WhatsApp VoIP media is not bridged yet; call signaling is available in mock mode. \
             See README 'Voice calls'."
                .into(),
        )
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
