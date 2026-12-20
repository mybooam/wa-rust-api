use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq)]
pub enum EngineKind {
    Mock,
    WhatsApp,
    Cloud,
}

#[derive(Clone, Debug)]
pub struct ChatwootGlobal {
    pub base_url: String,
    pub account_id: String,
    pub inbox_id: String,
    pub api_token: String,
    pub webhook_secret: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub bind: String,
    pub data_dir: PathBuf,
    pub engine: EngineKind,
    pub admin_password_hash: Option<String>,
    pub admin_token: Option<String>,
    pub bootstrap_api_key: Option<String>,
    /// 32-byte key for encrypting stored secrets (webhook / Chatwoot).
    pub encryption_key: Option<[u8; 32]>,
    pub allow_private_webhooks: bool,
    pub chatwoot_allow_private: bool,
    pub rate_limit_per_min: u32,
    pub chatwoot: Option<ChatwootGlobal>,
    pub webhook_retry_base_ms: u64,
    pub mcp_allow_send: bool,
    pub mcp_api_url: Option<String>,
    pub mcp_api_key: Option<String>,
    /// Official Cloud API (Graph) settings. Per-account credentials live in
    /// the DB (encrypted); these are only transport-level knobs.
    pub cloud_graph_version: String,
    pub cloud_graph_base: String,
    pub cloud_allow_custom_base: bool,
    pub cloud_enforce_window: bool,
    pub cloud_retry_base_ms: u64,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn env_bool(name: &str, default: bool) -> bool {
    env(name)
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(default)
}

impl Config {
    pub fn from_env() -> Self {
        let engine = match env("WA_ENGINE").as_deref() {
            Some("whatsapp") => EngineKind::WhatsApp,
            Some("cloud") => EngineKind::Cloud,
            _ => EngineKind::Mock,
        };
        let encryption_key = env("WA_ENCRYPTION_KEY").and_then(|v| {
            let bytes = crate::util::hex_decode(v.trim())?;
            bytes.try_into().ok()
        });
        let chatwoot = match (
            env("WA_CHATWOOT_BASE_URL"),
            env("WA_CHATWOOT_ACCOUNT_ID"),
            env("WA_CHATWOOT_INBOX_ID"),
            env("WA_CHATWOOT_API_TOKEN"),
        ) {
            (Some(base_url), Some(account_id), Some(inbox_id), Some(api_token)) => {
                Some(ChatwootGlobal {
                    base_url: base_url.trim_end_matches('/').to_string(),
                    account_id,
                    inbox_id,
                    api_token,
                    webhook_secret: env("WA_CHATWOOT_WEBHOOK_SECRET"),
                })
            }
            _ => None,
        };
        Config {
            bind: env("WA_BIND").unwrap_or_else(|| "127.0.0.1:8080".into()),
            data_dir: PathBuf::from(env("WA_DATA_DIR").unwrap_or_else(|| "./data".into())),
            engine,
            admin_password_hash: env("WA_ADMIN_PASSWORD_HASH"),
            admin_token: env("WA_ADMIN_TOKEN"),
            bootstrap_api_key: env("WA_BOOTSTRAP_API_KEY"),
            encryption_key,
            allow_private_webhooks: env_bool("WA_ALLOW_PRIVATE_WEBHOOKS", false),
            chatwoot_allow_private: env_bool("WA_CHATWOOT_ALLOW_PRIVATE", false),
            rate_limit_per_min: env("WA_RATE_LIMIT_PER_MIN")
                .and_then(|v| v.parse().ok())
                .unwrap_or(120),
            chatwoot,
            webhook_retry_base_ms: env("WA_WEBHOOK_RETRY_BASE_MS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000),
            mcp_allow_send: env_bool("WA_MCP_ALLOW_SEND", false),
            mcp_api_url: env("WA_MCP_API_URL").map(|v| v.trim_end_matches('/').to_string()),
            mcp_api_key: env("WA_MCP_API_KEY"),
            cloud_graph_version: env("WA_CLOUD_GRAPH_VERSION").unwrap_or_else(|| "v27.0".into()),
            cloud_graph_base: env("WA_CLOUD_GRAPH_BASE")
                .unwrap_or_else(|| "https://graph.facebook.com".into())
                .trim_end_matches('/')
                .to_string(),
            cloud_allow_custom_base: env_bool("WA_CLOUD_ALLOW_CUSTOM_BASE", false),
            cloud_enforce_window: env_bool("WA_CLOUD_ENFORCE_WINDOW", true),
            cloud_retry_base_ms: env("WA_CLOUD_RETRY_BASE_MS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(500),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("wa-rust-api.db")
    }

    pub fn account_dir(&self, account_id: &str) -> PathBuf {
        // account_id is a validated slug, so this cannot escape data_dir.
        self.data_dir.join("accounts").join(account_id)
    }
}

/// Encrypt a stored secret when WA_ENCRYPTION_KEY is set; otherwise store it
/// with a `plain:` marker (the DB file itself is 0600 and the operator is
/// warned at startup). Format: `enc:<base64 nonce+ciphertext>`.
pub fn encrypt_secret(cfg: &Config, plain: &str) -> String {
    use aes_gcm::aead::{Aead, KeyInit};
    use base64::Engine;
    match cfg.encryption_key {
        Some(key) => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).expect("32-byte key");
            let nonce_bytes = crate::util::hex_decode(&crate::util::random_hex(12)).unwrap();
            let nonce = aes_gcm::Nonce::from_slice(&nonce_bytes);
            match cipher.encrypt(nonce, plain.as_bytes()) {
                Ok(ct) => {
                    let mut blob = nonce_bytes;
                    blob.extend_from_slice(&ct);
                    format!(
                        "enc:{}",
                        base64::engine::general_purpose::STANDARD.encode(blob)
                    )
                }
                Err(_) => format!("plain:{plain}"),
            }
        }
        None => format!("plain:{plain}"),
    }
}

/// Like `encrypt_secret` but refuses to store plaintext: official Cloud API
/// access tokens / app secrets must never sit unencrypted in the DB, so a
/// missing WA_ENCRYPTION_KEY is a hard error here.
pub fn encrypt_secret_strict(cfg: &Config, plain: &str) -> Result<String, String> {
    if cfg.encryption_key.is_none() {
        return Err(
            "WA_ENCRYPTION_KEY is required before storing Cloud API credentials              (refusing to store an official access token in plaintext)"
                .into(),
        );
    }
    let stored = encrypt_secret(cfg, plain);
    if stored.starts_with("plain:") {
        return Err("failed to encrypt Cloud API credential".into());
    }
    Ok(stored)
}

pub fn decrypt_secret(cfg: &Config, stored: &str) -> Option<String> {
    use aes_gcm::aead::{Aead, KeyInit};
    use base64::Engine;
    if let Some(p) = stored.strip_prefix("plain:") {
        return Some(p.to_string());
    }
    let b64 = stored.strip_prefix("enc:")?;
    let key = cfg.encryption_key?;
    let blob = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    if blob.len() <= 12 {
        return None;
    }
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&key).ok()?;
    let pt = cipher
        .decrypt(aes_gcm::Nonce::from_slice(&blob[..12]), &blob[12..])
        .ok()?;
    String::from_utf8(pt).ok()
}
