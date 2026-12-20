//! SQLite store (rusqlite, bundled). One connection behind a Mutex: queries
//! are short and indexed, which keeps memory tiny and avoids a pool. WAL
//! mode so reads don't block the writer during webhook bursts.

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;

pub struct Db(pub Mutex<Connection>);

#[derive(Serialize, Clone, Debug)]
pub struct Account {
    pub id: String,
    pub name: String,
    pub phone: Option<String>,
    pub status: String,
    pub engine: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Message {
    pub id: i64,
    pub account_id: String,
    pub chat_jid: String,
    pub message_id: String,
    pub direction: String,
    pub kind: String,
    pub body: Option<String>,
    pub media_url: Option<String>,
    pub status: String,
    pub origin: String,
    pub created_at: i64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Webhook {
    pub id: String,
    pub url: String,
    pub events: Vec<String>,
    pub enabled: bool,
    pub created_at: i64,
    #[serde(skip)]
    pub secret_stored: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Call {
    pub id: String,
    pub account_id: String,
    pub peer_jid: String,
    pub direction: String,
    pub state: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Serialize, Clone, Debug)]
pub struct ApiKeyRow {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
    pub revoked: bool,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    #[serde(skip)]
    pub hash: String,
}

/// Official Cloud API credentials for one account. Secret fields hold
/// AES-256-GCM ciphertext (`enc:...`); plaintext is never stored or
/// serialized (this struct deliberately does not derive Serialize).
#[derive(Clone, Debug)]
pub struct CloudConfigRow {
    pub account_id: String,
    pub phone_number_id: String,
    pub waba_id: Option<String>,
    pub access_token_stored: String,
    pub app_secret_stored: Option<String>,
    pub verify_token_stored: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct ChatwootConfigRow {
    pub account_id: String,
    pub base_url: String,
    pub chatwoot_account_id: String,
    pub inbox_id: String,
    pub api_token_stored: String,
    pub webhook_secret_stored: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Consent {
    pub account_id: String,
    pub chat_jid: String,
    pub status: String, // opted_in | opted_out
    pub source: String,
    pub note: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Website OTP challenge. Only the HMAC hash of the code is stored —
/// the plaintext code exists only in memory and in the WhatsApp message.
/// Deliberately no Serialize derive: code_hash must never leave the DB layer.
#[derive(Clone, Debug)]
pub struct OtpChallenge {
    pub id: String,
    pub account_id: String,
    pub phone: String, // E.164, e.g. +6281234567890
    pub purpose: String,
    pub code_hash: String,
    pub expires_at: i64,
    pub attempts: i64,
    pub max_attempts: i64,
    pub consumed_at: Option<i64>,
    pub invalidated_at: Option<i64>,
    pub label: Option<String>,
    pub created_at: i64,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS accounts(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, phone TEXT,
  status TEXT NOT NULL DEFAULT 'disconnected', engine TEXT NOT NULL DEFAULT 'cloud',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys(
  id TEXT PRIMARY KEY, name TEXT NOT NULL, prefix TEXT NOT NULL, hash TEXT NOT NULL,
  scopes TEXT NOT NULL, expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, last_used_at INTEGER);
CREATE TABLE IF NOT EXISTS webhooks(
  id TEXT PRIMARY KEY, url TEXT NOT NULL, events TEXT NOT NULL,
  secret_stored TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS webhook_deliveries(
  id TEXT PRIMARY KEY, webhook_id TEXT NOT NULL, event TEXT NOT NULL,
  status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT, created_at INTEGER NOT NULL, delivered_at INTEGER);
CREATE INDEX IF NOT EXISTS idx_deliveries_webhook ON webhook_deliveries(webhook_id, created_at DESC);
CREATE TABLE IF NOT EXISTS messages(
  id INTEGER PRIMARY KEY AUTOINCREMENT, account_id TEXT NOT NULL,
  chat_jid TEXT NOT NULL, message_id TEXT NOT NULL, direction TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'text', body TEXT, media_url TEXT,
  status TEXT NOT NULL DEFAULT 'sent', origin TEXT NOT NULL DEFAULT 'api',
  created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(account_id, chat_jid, id DESC);
CREATE TABLE IF NOT EXISTS calls(
  id TEXT PRIMARY KEY, account_id TEXT NOT NULL, peer_jid TEXT NOT NULL,
  direction TEXT NOT NULL, state TEXT NOT NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, csrf TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS chatwoot_config(
  account_id TEXT PRIMARY KEY, base_url TEXT NOT NULL,
  chatwoot_account_id TEXT NOT NULL, inbox_id TEXT NOT NULL,
  api_token_stored TEXT NOT NULL, webhook_secret_stored TEXT);
CREATE TABLE IF NOT EXISTS chatwoot_map(
  account_id TEXT NOT NULL, chat_jid TEXT NOT NULL,
  contact_id TEXT, conversation_id TEXT, source_id TEXT,
  PRIMARY KEY(account_id, chat_jid));
CREATE INDEX IF NOT EXISTS idx_cw_map_conv ON chatwoot_map(conversation_id);
CREATE TABLE IF NOT EXISTS cloud_config(
  account_id TEXT PRIMARY KEY, phone_number_id TEXT NOT NULL,
  waba_id TEXT, access_token_stored TEXT NOT NULL,
  app_secret_stored TEXT, verify_token_stored TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cloud_phone ON cloud_config(phone_number_id);
CREATE INDEX IF NOT EXISTS idx_messages_wamid ON messages(account_id, message_id);
CREATE TABLE IF NOT EXISTS idempotency_keys(
  key TEXT PRIMARY KEY, account_id TEXT NOT NULL,
  message_row_id INTEGER NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS consents(
  account_id TEXT NOT NULL, chat_jid TEXT NOT NULL,
  status TEXT NOT NULL, source TEXT NOT NULL, note TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
  PRIMARY KEY(account_id, chat_jid));
CREATE TABLE IF NOT EXISTS otp_challenges(
  id TEXT PRIMARY KEY, account_id TEXT NOT NULL, phone TEXT NOT NULL,
  purpose TEXT NOT NULL, code_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL, consumed_at INTEGER, invalidated_at INTEGER,
  label TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_otp_lookup
  ON otp_challenges(account_id, phone, purpose, created_at DESC);
";

impl Db {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;",
        )
        .map_err(|e| e.to_string())?;
        conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        // Official-only migration: drop legacy linked-device columns from
        // databases created by older builds (no-op when absent). Legacy
        // accounts themselves are kept but refuse to run (see state.rs).
        for col in ["qr_payload", "pair_code"] {
            let _ = conn.execute(&format!("ALTER TABLE accounts DROP COLUMN {col}"), []);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Db(Mutex::new(conn)))
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn audit(&self, actor: &str, action: &str, detail: Option<&str>) {
        let _ = self.conn().execute(
            "INSERT INTO audit(actor,action,detail,created_at) VALUES(?1,?2,?3,?4)",
            params![actor, action, detail, crate::util::now_unix()],
        );
    }

    pub fn list_audit(&self, limit: i64) -> Vec<serde_json::Value> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT id,actor,action,detail,created_at FROM audit ORDER BY id DESC LIMIT ?1",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt.query_map(params![limit.clamp(1, 500)], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?,
                "action": r.get::<_, String>(2)?, "detail": r.get::<_, Option<String>>(3)?,
                "created_at": r.get::<_, i64>(4)?,
            }))
        });
        match rows {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }

    // ---- accounts ----
    pub fn create_account(&self, a: &Account) -> Result<(), String> {
        self.conn()
            .execute(
                "INSERT INTO accounts(id,name,phone,status,engine,created_at,updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    a.id,
                    a.name,
                    a.phone,
                    a.status,
                    a.engine,
                    a.created_at,
                    a.updated_at
                ],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn get_account(&self, id: &str) -> Option<Account> {
        self.conn()
            .query_row(
                "SELECT id,name,phone,status,engine,created_at,updated_at FROM accounts WHERE id=?1",
                params![id],
                row_account,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_accounts(&self) -> Vec<Account> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT id,name,phone,status,engine,created_at,updated_at FROM accounts ORDER BY created_at",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let out = match stmt.query_map([], row_account) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        };
        out
    }

    pub fn delete_account(&self, id: &str) -> bool {
        let conn = self.conn();
        let _ = conn.execute(
            "DELETE FROM chatwoot_config WHERE account_id=?1",
            params![id],
        );
        let _ = conn.execute("DELETE FROM chatwoot_map WHERE account_id=?1", params![id]);
        let _ = conn.execute("DELETE FROM cloud_config WHERE account_id=?1", params![id]);
        let _ = conn.execute("DELETE FROM consents WHERE account_id=?1", params![id]);
        let _ = conn.execute(
            "DELETE FROM otp_challenges WHERE account_id=?1",
            params![id],
        );
        conn.execute("DELETE FROM accounts WHERE id=?1", params![id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn set_account_status(&self, id: &str, status: &str) {
        let _ = self.conn().execute(
            "UPDATE accounts SET status=?2, updated_at=?3 WHERE id=?1",
            params![id, status, crate::util::now_unix()],
        );
    }

    // ---- api keys ----
    pub fn insert_api_key(&self, k: &ApiKeyRow) -> Result<(), String> {
        self.conn()
            .execute(
                "INSERT INTO api_keys(id,name,prefix,hash,scopes,expires_at,revoked,created_at)
                 VALUES(?1,?2,?3,?4,?5,?6,0,?7)",
                params![
                    k.id,
                    k.name,
                    k.prefix,
                    k.hash,
                    k.scopes.join(","),
                    k.expires_at,
                    k.created_at
                ],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn find_api_key_by_prefix(&self, prefix: &str) -> Option<ApiKeyRow> {
        self.conn()
            .query_row(
                "SELECT id,name,prefix,scopes,expires_at,revoked,created_at,last_used_at,hash
                 FROM api_keys WHERE prefix=?1",
                params![prefix],
                row_api_key,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_api_keys(&self) -> Vec<ApiKeyRow> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT id,name,prefix,scopes,expires_at,revoked,created_at,last_used_at,hash
             FROM api_keys ORDER BY created_at DESC",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let out = match stmt.query_map([], row_api_key) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        };
        out
    }

    pub fn revoke_api_key(&self, id: &str) -> bool {
        self.conn()
            .execute("UPDATE api_keys SET revoked=1 WHERE id=?1", params![id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn touch_api_key(&self, id: &str) {
        let _ = self.conn().execute(
            "UPDATE api_keys SET last_used_at=?2 WHERE id=?1",
            params![id, crate::util::now_unix()],
        );
    }

    // ---- sessions ----
    pub fn create_session(&self, token_hash: &str, csrf: &str, expires_at: i64) {
        let _ = self.conn().execute(
            "INSERT INTO sessions(token_hash,csrf,expires_at) VALUES(?1,?2,?3)",
            params![token_hash, csrf, expires_at],
        );
    }

    pub fn get_session_csrf(&self, token_hash: &str) -> Option<String> {
        self.conn()
            .query_row(
                "SELECT csrf FROM sessions WHERE token_hash=?1 AND expires_at>?2",
                params![token_hash, crate::util::now_unix()],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn delete_session(&self, token_hash: &str) {
        let _ = self.conn().execute(
            "DELETE FROM sessions WHERE token_hash=?1",
            params![token_hash],
        );
    }

    // ---- messages / chats ----
    pub fn insert_message(&self, m: &Message) -> i64 {
        let conn = self.conn();
        let _ = conn.execute(
            "INSERT INTO messages(account_id,chat_jid,message_id,direction,kind,body,media_url,status,origin,created_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                m.account_id, m.chat_jid, m.message_id, m.direction, m.kind, m.body,
                m.media_url, m.status, m.origin, m.created_at
            ],
        );
        conn.last_insert_rowid()
    }

    pub fn list_chats(&self, account_id: &str) -> Vec<serde_json::Value> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT chat_jid, COUNT(*), MAX(created_at),
                    (SELECT body FROM messages m2 WHERE m2.account_id=m.account_id AND m2.chat_jid=m.chat_jid ORDER BY m2.id DESC LIMIT 1),
                    (SELECT MAX(created_at) FROM messages m3 WHERE m3.account_id=m.account_id AND m3.chat_jid=m.chat_jid AND m3.direction='incoming')
             FROM messages m WHERE account_id=?1 GROUP BY chat_jid ORDER BY MAX(created_at) DESC LIMIT 200",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt.query_map(params![account_id], |r| {
            Ok(serde_json::json!({
                "chat_jid": r.get::<_, String>(0)?,
                "message_count": r.get::<_, i64>(1)?,
                "last_at": r.get::<_, i64>(2)?,
                "last_body": r.get::<_, Option<String>>(3)?,
                "last_inbound_at": r.get::<_, Option<i64>>(4)?,
                // Official Cloud API 24h customer-service window.
                "window_open": r.get::<_, Option<i64>>(4)?
                    .map(|t| t + 86_400 > crate::util::now_unix()).unwrap_or(false),
                "window_expires_at": r.get::<_, Option<i64>>(4)?.map(|t| t + 86_400),
            }))
        });
        match rows {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }

    pub fn list_messages(&self, account_id: &str, chat_jid: &str, limit: i64) -> Vec<Message> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT id,account_id,chat_jid,message_id,direction,kind,body,media_url,status,origin,created_at
             FROM messages WHERE account_id=?1 AND chat_jid=?2 ORDER BY id DESC LIMIT ?3",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let mut out: Vec<Message> = match stmt.query_map(
            params![account_id, chat_jid, limit.clamp(1, 500)],
            row_message,
        ) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        };
        out.reverse();
        out
    }

    // ---- webhooks ----
    pub fn insert_webhook(&self, w: &Webhook) -> Result<(), String> {
        self.conn()
            .execute(
                "INSERT INTO webhooks(id,url,events,secret_stored,enabled,created_at)
                 VALUES(?1,?2,?3,?4,1,?5)",
                params![
                    w.id,
                    w.url,
                    w.events.join(","),
                    w.secret_stored,
                    w.created_at
                ],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn list_webhooks(&self) -> Vec<Webhook> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT id,url,events,enabled,created_at,secret_stored FROM webhooks ORDER BY created_at",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let out = match stmt.query_map([], row_webhook) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        };
        out
    }

    pub fn delete_webhook(&self, id: &str) -> bool {
        self.conn()
            .execute("DELETE FROM webhooks WHERE id=?1", params![id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn insert_delivery(&self, id: &str, webhook_id: &str, event: &str) {
        let _ = self.conn().execute(
            "INSERT INTO webhook_deliveries(id,webhook_id,event,status,attempts,created_at)
             VALUES(?1,?2,?3,'pending',0,?4)",
            params![id, webhook_id, event, crate::util::now_unix()],
        );
    }

    pub fn update_delivery(&self, id: &str, status: &str, attempts: i64, last_error: Option<&str>) {
        let delivered = if status == "delivered" {
            Some(crate::util::now_unix())
        } else {
            None
        };
        let _ = self.conn().execute(
            "UPDATE webhook_deliveries SET status=?2,attempts=?3,last_error=?4,delivered_at=?5 WHERE id=?1",
            params![id, status, attempts, last_error, delivered],
        );
    }

    pub fn list_deliveries(&self, webhook_id: &str) -> Vec<serde_json::Value> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT id,webhook_id,event,status,attempts,last_error,created_at,delivered_at
             FROM webhook_deliveries WHERE webhook_id=?1 ORDER BY created_at DESC LIMIT 100",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt.query_map(params![webhook_id], |r| {
            Ok(serde_json::json!({
                "id": r.get::<_, String>(0)?, "webhook_id": r.get::<_, String>(1)?,
                "event": r.get::<_, String>(2)?, "status": r.get::<_, String>(3)?,
                "attempts": r.get::<_, i64>(4)?, "last_error": r.get::<_, Option<String>>(5)?,
                "created_at": r.get::<_, i64>(6)?, "delivered_at": r.get::<_, Option<i64>>(7)?,
            }))
        });
        match rows {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }

    // ---- calls ----
    pub fn insert_call(&self, c: &Call) {
        let _ = self.conn().execute(
            "INSERT INTO calls(id,account_id,peer_jid,direction,state,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                c.id,
                c.account_id,
                c.peer_jid,
                c.direction,
                c.state,
                c.created_at,
                c.updated_at
            ],
        );
    }

    pub fn get_call(&self, id: &str) -> Option<Call> {
        self.conn()
            .query_row(
                "SELECT id,account_id,peer_jid,direction,state,created_at,updated_at FROM calls WHERE id=?1",
                params![id],
                row_call,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_calls(&self, account_id: &str) -> Vec<Call> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT id,account_id,peer_jid,direction,state,created_at,updated_at
             FROM calls WHERE account_id=?1 ORDER BY created_at DESC LIMIT 100",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let out = match stmt.query_map(params![account_id], row_call) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        };
        out
    }

    pub fn set_call_state(&self, id: &str, state: &str) {
        let _ = self.conn().execute(
            "UPDATE calls SET state=?2, updated_at=?3 WHERE id=?1",
            params![id, state, crate::util::now_unix()],
        );
    }

    // ---- cloud (official) config ----
    pub fn upsert_cloud_config(&self, c: &CloudConfigRow) -> Result<(), String> {
        self.conn()
            .execute(
                "INSERT INTO cloud_config(account_id,phone_number_id,waba_id,access_token_stored,app_secret_stored,verify_token_stored,created_at,updated_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)
                 ON CONFLICT(account_id) DO UPDATE SET phone_number_id=?2,waba_id=?3,
                   access_token_stored=?4,app_secret_stored=?5,verify_token_stored=?6,updated_at=?8",
                params![
                    c.account_id, c.phone_number_id, c.waba_id, c.access_token_stored,
                    c.app_secret_stored, c.verify_token_stored, c.created_at, c.updated_at
                ],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn get_cloud_config(&self, account_id: &str) -> Option<CloudConfigRow> {
        self.conn()
            .query_row(
                "SELECT account_id,phone_number_id,waba_id,access_token_stored,app_secret_stored,verify_token_stored,created_at,updated_at
                 FROM cloud_config WHERE account_id=?1",
                params![account_id],
                row_cloud_config,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn cloud_config_by_phone_number_id(&self, phone_number_id: &str) -> Option<CloudConfigRow> {
        self.conn()
            .query_row(
                "SELECT account_id,phone_number_id,waba_id,access_token_stored,app_secret_stored,verify_token_stored,created_at,updated_at
                 FROM cloud_config WHERE phone_number_id=?1",
                params![phone_number_id],
                row_cloud_config,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_cloud_configs(&self) -> Vec<CloudConfigRow> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT account_id,phone_number_id,waba_id,access_token_stored,app_secret_stored,verify_token_stored,created_at,updated_at FROM cloud_config",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let out = match stmt.query_map([], row_cloud_config) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        };
        out
    }

    pub fn delete_cloud_config(&self, account_id: &str) -> bool {
        self.conn()
            .execute(
                "DELETE FROM cloud_config WHERE account_id=?1",
                params![account_id],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn set_account_engine(&self, id: &str, engine: &str) {
        let _ = self.conn().execute(
            "UPDATE accounts SET engine=?2, updated_at=?3 WHERE id=?1",
            params![id, engine, crate::util::now_unix()],
        );
    }

    // ---- message dedupe / status / window ----
    pub fn message_exists(&self, account_id: &str, message_id: &str) -> bool {
        self.conn()
            .query_row(
                "SELECT 1 FROM messages WHERE account_id=?1 AND message_id=?2 LIMIT 1",
                params![account_id, message_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .is_some()
    }

    pub fn update_message_status(&self, account_id: &str, message_id: &str, status: &str) -> bool {
        self.conn()
            .execute(
                "UPDATE messages SET status=?3 WHERE account_id=?1 AND message_id=?2",
                params![account_id, message_id, status],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn last_inbound_at(&self, account_id: &str, chat_jid: &str) -> Option<i64> {
        self.conn()
            .query_row(
                "SELECT MAX(created_at) FROM messages
                 WHERE account_id=?1 AND chat_jid=?2 AND direction='incoming'",
                params![account_id, chat_jid],
                |r| r.get::<_, Option<i64>>(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten()
    }

    pub fn last_incoming_message_id(&self, account_id: &str, chat_jid: &str) -> Option<String> {
        self.conn()
            .query_row(
                "SELECT message_id FROM messages
                 WHERE account_id=?1 AND chat_jid=?2 AND direction='incoming'
                 ORDER BY id DESC LIMIT 1",
                params![account_id, chat_jid],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn get_message_by_row_id(&self, row_id: i64) -> Option<Message> {
        self.conn()
            .query_row(
                "SELECT id,account_id,chat_jid,message_id,direction,kind,body,media_url,status,origin,created_at
                 FROM messages WHERE id=?1",
                params![row_id],
                row_message,
            )
            .optional()
            .ok()
            .flatten()
    }

    // ---- idempotency (avoid double-paid sends on client retries) ----
    pub fn idempotency_lookup(&self, key: &str) -> Option<Message> {
        let row_id: Option<i64> = self
            .conn()
            .query_row(
                "SELECT message_row_id FROM idempotency_keys WHERE key=?1",
                params![key],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten();
        row_id.and_then(|id| self.get_message_by_row_id(id))
    }

    pub fn idempotency_store(&self, key: &str, account_id: &str, message_row_id: i64) {
        let _ = self.conn().execute(
            "INSERT OR IGNORE INTO idempotency_keys(key,account_id,message_row_id,created_at)
             VALUES(?1,?2,?3,?4)",
            params![key, account_id, message_row_id, crate::util::now_unix()],
        );
    }

    // ---- chatwoot ----
    pub fn upsert_chatwoot_config(&self, c: &ChatwootConfigRow) {
        let _ = self.conn().execute(
            "INSERT INTO chatwoot_config(account_id,base_url,chatwoot_account_id,inbox_id,api_token_stored,webhook_secret_stored)
             VALUES(?1,?2,?3,?4,?5,?6)
             ON CONFLICT(account_id) DO UPDATE SET base_url=?2,chatwoot_account_id=?3,inbox_id=?4,api_token_stored=?5,webhook_secret_stored=?6",
            params![
                c.account_id, c.base_url, c.chatwoot_account_id, c.inbox_id,
                c.api_token_stored, c.webhook_secret_stored
            ],
        );
    }

    pub fn get_chatwoot_config(&self, account_id: &str) -> Option<ChatwootConfigRow> {
        self.conn()
            .query_row(
                "SELECT account_id,base_url,chatwoot_account_id,inbox_id,api_token_stored,webhook_secret_stored
                 FROM chatwoot_config WHERE account_id=?1",
                params![account_id],
                |r| {
                    Ok(ChatwootConfigRow {
                        account_id: r.get(0)?,
                        base_url: r.get(1)?,
                        chatwoot_account_id: r.get(2)?,
                        inbox_id: r.get(3)?,
                        api_token_stored: r.get(4)?,
                        webhook_secret_stored: r.get(5)?,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn list_chatwoot_configs(&self) -> Vec<ChatwootConfigRow> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT account_id,base_url,chatwoot_account_id,inbox_id,api_token_stored,webhook_secret_stored FROM chatwoot_config",
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt.query_map([], |r| {
            Ok(ChatwootConfigRow {
                account_id: r.get(0)?,
                base_url: r.get(1)?,
                chatwoot_account_id: r.get(2)?,
                inbox_id: r.get(3)?,
                api_token_stored: r.get(4)?,
                webhook_secret_stored: r.get(5)?,
            })
        });
        match rows {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        }
    }

    pub fn get_chatwoot_map(
        &self,
        account_id: &str,
        chat_jid: &str,
    ) -> Option<(Option<String>, Option<String>, Option<String>)> {
        self.conn()
            .query_row(
                "SELECT contact_id,conversation_id,source_id FROM chatwoot_map
                 WHERE account_id=?1 AND chat_jid=?2",
                params![account_id, chat_jid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn upsert_chatwoot_map(
        &self,
        account_id: &str,
        chat_jid: &str,
        contact_id: Option<&str>,
        conversation_id: Option<&str>,
        source_id: Option<&str>,
    ) {
        let _ = self.conn().execute(
            "INSERT INTO chatwoot_map(account_id,chat_jid,contact_id,conversation_id,source_id)
             VALUES(?1,?2,?3,?4,?5)
             ON CONFLICT(account_id,chat_jid) DO UPDATE SET
               contact_id=COALESCE(?3,contact_id),
               conversation_id=COALESCE(?4,conversation_id),
               source_id=COALESCE(?5,source_id)",
            params![account_id, chat_jid, contact_id, conversation_id, source_id],
        );
    }

    pub fn find_chatwoot_by_conversation(&self, conversation_id: &str) -> Option<(String, String)> {
        self.conn()
            .query_row(
                "SELECT account_id,chat_jid FROM chatwoot_map WHERE conversation_id=?1",
                params![conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()
            .flatten()
    }
    // ---- consents (opt-in / opt-out) ----
    pub fn upsert_consent(
        &self,
        account_id: &str,
        chat_jid: &str,
        status: &str,
        source: &str,
        note: Option<&str>,
    ) -> Consent {
        let now = crate::util::now_unix();
        let _ = self.conn().execute(
            "INSERT INTO consents(account_id,chat_jid,status,source,note,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?6)
             ON CONFLICT(account_id,chat_jid) DO UPDATE SET status=?3, source=?4, note=?5, updated_at=?6",
            params![account_id, chat_jid, status, source, note, now],
        );
        self.get_consent(account_id, chat_jid).unwrap_or(Consent {
            account_id: account_id.into(),
            chat_jid: chat_jid.into(),
            status: status.into(),
            source: source.into(),
            note: note.map(|s| s.to_string()),
            created_at: now,
            updated_at: now,
        })
    }
    pub fn get_consent(&self, account_id: &str, chat_jid: &str) -> Option<Consent> {
        self.conn().query_row(
            "SELECT account_id,chat_jid,status,source,note,created_at,updated_at FROM consents WHERE account_id=?1 AND chat_jid=?2",
            params![account_id, chat_jid],
            |r| Ok(Consent { account_id: r.get(0)?, chat_jid: r.get(1)?, status: r.get(2)?, source: r.get(3)?, note: r.get(4)?, created_at: r.get(5)?, updated_at: r.get(6)? }),
        ).optional().ok().flatten()
    }
    pub fn list_consents(&self, account_id: &str) -> Vec<Consent> {
        let conn = self.conn();
        let mut stmt = match conn.prepare(
            "SELECT account_id,chat_jid,status,source,note,created_at,updated_at FROM consents WHERE account_id=?1 ORDER BY updated_at DESC LIMIT 500") {
            Ok(s) => s, Err(_) => return vec![],
        };
        let out = match stmt.query_map(params![account_id], |r| {
            Ok(Consent {
                account_id: r.get(0)?,
                chat_jid: r.get(1)?,
                status: r.get(2)?,
                source: r.get(3)?,
                note: r.get(4)?,
                created_at: r.get(5)?,
                updated_at: r.get(6)?,
            })
        }) {
            Ok(it) => it.filter_map(|r| r.ok()).collect(),
            Err(_) => vec![],
        };
        out
    }
    // ---- OTP challenges (website login codes) ----
    /// (count, oldest_created_at, last_created_at) for rate limiting.
    pub fn otp_send_stats(
        &self,
        account_id: &str,
        phone: &str,
        purpose: &str,
        since: i64,
    ) -> (i64, Option<i64>, Option<i64>) {
        self.conn()
            .query_row(
                "SELECT COUNT(*), MIN(created_at), MAX(created_at) FROM otp_challenges \
                 WHERE account_id=?1 AND phone=?2 AND purpose=?3 AND created_at>=?4",
                params![account_id, phone, purpose, since],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, None, None))
    }

    /// Insert a challenge, invalidating every still-open challenge for the
    /// same account+phone+purpose (only the newest code can ever verify).
    pub fn create_otp_challenge(&self, c: &OtpChallenge) -> Result<(), String> {
        let conn = self.conn();
        let now = crate::util::now_unix();
        conn.execute(
            "UPDATE otp_challenges SET invalidated_at=?4 WHERE account_id=?1 AND phone=?2 \
             AND purpose=?3 AND consumed_at IS NULL AND invalidated_at IS NULL",
            params![c.account_id, c.phone, c.purpose, now],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO otp_challenges(id,account_id,phone,purpose,code_hash,expires_at,\
             attempts,max_attempts,consumed_at,invalidated_at,label,created_at) \
             VALUES(?1,?2,?3,?4,?5,?6,0,?7,NULL,NULL,?8,?9)",
            params![
                c.id,
                c.account_id,
                c.phone,
                c.purpose,
                c.code_hash,
                c.expires_at,
                c.max_attempts,
                c.label,
                c.created_at
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_otp_challenge(&self, id: &str) -> Option<OtpChallenge> {
        self.conn()
            .query_row(
                "SELECT id,account_id,phone,purpose,code_hash,expires_at,attempts,\
                 max_attempts,consumed_at,invalidated_at,label,created_at \
                 FROM otp_challenges WHERE id=?1",
                params![id],
                row_otp_challenge,
            )
            .optional()
            .ok()
            .flatten()
    }

    pub fn latest_otp_challenge(
        &self,
        account_id: &str,
        phone: &str,
        purpose: &str,
    ) -> Option<OtpChallenge> {
        self.conn()
            .query_row(
                "SELECT id,account_id,phone,purpose,code_hash,expires_at,attempts,\
                 max_attempts,consumed_at,invalidated_at,label,created_at \
                 FROM otp_challenges WHERE account_id=?1 AND phone=?2 AND purpose=?3 \
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![account_id, phone, purpose],
                row_otp_challenge,
            )
            .optional()
            .ok()
            .flatten()
    }

    /// Atomically count a failed attempt; returns the new attempt count.
    pub fn otp_record_failed_attempt(&self, id: &str) -> i64 {
        let conn = self.conn();
        let _ = conn.execute(
            "UPDATE otp_challenges SET attempts=attempts+1 WHERE id=?1 \
             AND consumed_at IS NULL AND invalidated_at IS NULL",
            params![id],
        );
        conn.query_row(
            "SELECT attempts FROM otp_challenges WHERE id=?1",
            params![id],
            |r| r.get(0),
        )
        .unwrap_or(i64::MAX)
    }

    /// Atomically consume a challenge (single use). False when a concurrent
    /// verify already consumed/invalidated it or it expired meanwhile.
    pub fn otp_consume(&self, id: &str) -> bool {
        let now = crate::util::now_unix();
        self.conn()
            .execute(
                "UPDATE otp_challenges SET consumed_at=?2 WHERE id=?1 \
                 AND consumed_at IS NULL AND invalidated_at IS NULL AND expires_at>?2 \
                 AND attempts<max_attempts",
                params![id, now],
            )
            .map(|n| n > 0)
            .unwrap_or(false)
    }

    pub fn otp_invalidate(&self, id: &str) {
        let _ = self.conn().execute(
            "UPDATE otp_challenges SET invalidated_at=?2 WHERE id=?1 \
             AND consumed_at IS NULL AND invalidated_at IS NULL",
            params![id, crate::util::now_unix()],
        );
    }
}

fn row_otp_challenge(r: &rusqlite::Row) -> rusqlite::Result<OtpChallenge> {
    Ok(OtpChallenge {
        id: r.get(0)?,
        account_id: r.get(1)?,
        phone: r.get(2)?,
        purpose: r.get(3)?,
        code_hash: r.get(4)?,
        expires_at: r.get(5)?,
        attempts: r.get(6)?,
        max_attempts: r.get(7)?,
        consumed_at: r.get(8)?,
        invalidated_at: r.get(9)?,
        label: r.get(10)?,
        created_at: r.get(11)?,
    })
}

fn row_cloud_config(r: &rusqlite::Row) -> rusqlite::Result<CloudConfigRow> {
    Ok(CloudConfigRow {
        account_id: r.get(0)?,
        phone_number_id: r.get(1)?,
        waba_id: r.get(2)?,
        access_token_stored: r.get(3)?,
        app_secret_stored: r.get(4)?,
        verify_token_stored: r.get(5)?,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

fn row_account(r: &rusqlite::Row) -> rusqlite::Result<Account> {
    Ok(Account {
        id: r.get(0)?,
        name: r.get(1)?,
        phone: r.get(2)?,
        status: r.get(3)?,
        engine: r.get(4)?,
        created_at: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

fn row_message(r: &rusqlite::Row) -> rusqlite::Result<Message> {
    Ok(Message {
        id: r.get(0)?,
        account_id: r.get(1)?,
        chat_jid: r.get(2)?,
        message_id: r.get(3)?,
        direction: r.get(4)?,
        kind: r.get(5)?,
        body: r.get(6)?,
        media_url: r.get(7)?,
        status: r.get(8)?,
        origin: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn row_webhook(r: &rusqlite::Row) -> rusqlite::Result<Webhook> {
    let events: String = r.get(2)?;
    Ok(Webhook {
        id: r.get(0)?,
        url: r.get(1)?,
        events: events.split(',').map(|s| s.to_string()).collect(),
        enabled: r.get::<_, i64>(3)? != 0,
        created_at: r.get(4)?,
        secret_stored: r.get(5)?,
    })
}

fn row_call(r: &rusqlite::Row) -> rusqlite::Result<Call> {
    Ok(Call {
        id: r.get(0)?,
        account_id: r.get(1)?,
        peer_jid: r.get(2)?,
        direction: r.get(3)?,
        state: r.get(4)?,
        created_at: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

fn row_api_key(r: &rusqlite::Row) -> rusqlite::Result<ApiKeyRow> {
    let scopes: String = r.get(3)?;
    Ok(ApiKeyRow {
        id: r.get(0)?,
        name: r.get(1)?,
        prefix: r.get(2)?,
        scopes: scopes.split(',').map(|s| s.to_string()).collect(),
        expires_at: r.get(4)?,
        revoked: r.get::<_, i64>(5)? != 0,
        created_at: r.get(6)?,
        last_used_at: r.get(7)?,
        hash: r.get(8)?,
    })
}
