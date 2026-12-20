use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq)]
pub enum EngineKind {
    Mock,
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
    /// Require recorded opt-in before business-initiated template sends.
    pub require_opt_in: bool,
    /// Embedded Signup (Tech Provider onboarding). App/config IDs are
    /// public identifiers shown to the browser; the app secret never is.
    pub meta_app_id: Option<String>,
    pub meta_config_id: Option<String>,
    pub meta_app_secret: Option<String>,
    /// Website OTP (WhatsApp Authentication template). `otp_pepper` is the
    /// resolved HMAC key material for code hashes: WA_OTP_PEPPER when set,
    /// else derived from WA_ENCRYPTION_KEY, else an ephemeral per-process
    /// value (outstanding codes then die on restart; set WA_OTP_PEPPER in
    /// production). The pepper itself is never logged or returned.
    pub otp_pepper: String,
    pub otp_template_name: Option<String>,
    pub otp_template_language: String,
    pub otp_cooldown_seconds: i64,
    pub otp_max_per_hour: i64,
    pub otp_ttl_seconds: i64,
    pub otp_max_attempts: i64,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn env_i64(name: &str, default: i64, min: i64, max: i64) -> i64 {
    env(name)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

fn env_bool(name: &str, default: bool) -> bool {
    env(name)
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(default)
}

impl Config {
    pub fn from_env() -> Self {
        // Official-only: the default engine is the Cloud API. `mock` is a
        // clearly-labelled demo that never talks to WhatsApp. Any other
        // value (including legacy unofficial values) falls back to cloud.
        let engine = match env("WA_ENGINE").as_deref() {
            Some("mock") => EngineKind::Mock,
            _ => EngineKind::Cloud,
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
            require_opt_in: env_bool("WA_REQUIRE_OPT_IN", true),
            meta_app_id: env("WA_META_APP_ID"),
            meta_config_id: env("WA_META_CONFIG_ID"),
            meta_app_secret: env("WA_META_APP_SECRET"),
            otp_pepper: match env("WA_OTP_PEPPER") {
                Some(v) => v,
                None => match encryption_key {
                    Some(key) => crate::util::hmac_sha256_hex(&key, b"wa-rust-api/otp-pepper/v1"),
                    None => crate::util::random_hex(32),
                },
            },
            otp_template_name: env("WA_OTP_TEMPLATE_NAME"),
            otp_template_language: env("WA_OTP_TEMPLATE_LANGUAGE").unwrap_or_else(|| "id".into()),
            otp_cooldown_seconds: env_i64("WA_OTP_COOLDOWN_SECONDS", 60, 0, 3600),
            otp_max_per_hour: env_i64("WA_OTP_MAX_PER_HOUR", 5, 1, 100),
            otp_ttl_seconds: env_i64("WA_OTP_TTL_SECONDS", 300, 30, 1800),
            otp_max_attempts: env_i64("WA_OTP_MAX_ATTEMPTS", 5, 1, 10),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("wa-rust-api.db")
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
