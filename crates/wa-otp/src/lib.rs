//! Website OTP login codes over the **official WhatsApp Business Platform
//! (Cloud API)**.
//!
//! `wa-otp` is the small, auditable core behind the OTP feature of
//! [wa-rust-api](https://github.com/mybooam/wa-rust-api): a website asks for
//! a one-time code, the code is delivered to the user's WhatsApp through a
//! Meta **Authentication** category template (copy-code / one-tap button),
//! and the website later verifies what the user typed. After a successful
//! verify the *calling website* issues its own session — this crate never
//! creates sessions.
//!
//! > **Third-party software — not affiliated with Meta or WhatsApp.**
//! > It connects to WhatsApp only through the official Cloud API using
//! > credentials you obtain from Meta. The Authentication template must be
//! > created and approved in WhatsApp Manager by you; see the crate README.
//!
//! # Security rules
//!
//! - Codes are generated with the OS CSPRNG, bias-free (rejection sampling).
//! - Only an HMAC-SHA256 hash of the code is stored, keyed by a server
//!   pepper and bound to challenge + phone + purpose. Plaintext is returned
//!   exactly once to the caller so it can be sent — never log it, never
//!   return it to the end user, never put it in webhooks or audit trails.
//! - Single use, short TTL, bounded attempts, constant-time comparison.
//! - Per phone+purpose send cooldown and hourly cap (anti bombing and anti
//!   cost abuse: every Authentication template message is billed by Meta).
//! - A new challenge invalidates every older open one for the same
//!   phone+purpose.
//!
//! # Example
//!
//! ```
//! use wa_otp::{InMemoryStore, OtpConfig, OtpService};
//!
//! let service = OtpService::new(
//!     InMemoryStore::new(),
//!     OtpConfig::default(),
//!     b"a-long-random-server-pepper".to_vec(),
//! );
//! let now = 1_766_200_000;
//! // 1. The user typed their number on your website: issue a code and
//! //    send `issued.code` to WhatsApp (see `cloud_api` payload builders).
//! let issued = service.request_code("+6281234567890", "login", now).unwrap();
//! assert_eq!(issued.code.len(), 6);
//! // 2. The user typed the code back into your website: verify it.
//! let verified = service
//!     .verify(&issued.challenge_id, &issued.code, now + 30)
//!     .unwrap();
//! assert_eq!(verified.phone, "+6281234567890");
//! // 3. Codes are single-use.
//! assert!(service.verify(&issued.challenge_id, &issued.code, now + 31).is_err());
//! ```
//!
//! Time is passed in as Unix seconds (`now`) so the core is deterministic
//! and testable; wrap it with your clock of choice.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

#[cfg(feature = "cloud-api")]
pub mod cloud_api;

/// Tunable OTP policy. [`OtpConfig::default`] is the production-sane set:
/// 6-digit codes, 5-minute TTL, 5 attempts, 60-second resend cooldown,
/// at most 5 codes per phone+purpose per hour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpConfig {
    /// Seconds a code stays valid. Default `300`.
    pub ttl_seconds: i64,
    /// Wrong guesses allowed before the challenge locks. Default `5`.
    pub max_attempts: u32,
    /// Minimum seconds between two sends to the same phone+purpose.
    /// Default `60`. Set `0` to disable (not recommended in production).
    pub cooldown_seconds: i64,
    /// Maximum codes per phone+purpose per rolling hour. Default `5`.
    pub max_per_hour: usize,
    /// Digits in the code. Default `6` (Meta Authentication templates
    /// expect 4–8; 6 is the common choice).
    pub code_length: usize,
}

impl Default for OtpConfig {
    fn default() -> Self {
        OtpConfig {
            ttl_seconds: 300,
            max_attempts: 5,
            cooldown_seconds: 60,
            max_per_hour: 5,
            code_length: 6,
        }
    }
}

impl OtpConfig {
    /// Reject configurations that would silently weaken security.
    pub fn validate(&self) -> Result<(), OtpError> {
        if !(30..=1800).contains(&self.ttl_seconds) {
            return Err(OtpError::InvalidConfig("ttl_seconds must be 30..=1800"));
        }
        if self.max_attempts == 0 || self.max_attempts > 20 {
            return Err(OtpError::InvalidConfig("max_attempts must be 1..=20"));
        }
        if self.cooldown_seconds < 0 {
            return Err(OtpError::InvalidConfig("cooldown_seconds must be >= 0"));
        }
        if self.max_per_hour == 0 {
            return Err(OtpError::InvalidConfig("max_per_hour must be >= 1"));
        }
        if !(4..=8).contains(&self.code_length) {
            return Err(OtpError::InvalidConfig("code_length must be 4..=8"));
        }
        Ok(())
    }
}

/// Everything that can go wrong. Variants are deliberately coarse where
/// distinguishing them would help an attacker (unknown, consumed and
/// superseded challenges all report [`OtpError::Invalid`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtpError {
    /// Bad caller input (phone, purpose, code shape).
    InvalidInput(&'static str),
    /// Bad [`OtpConfig`].
    InvalidConfig(&'static str),
    /// Wrong, already used, superseded, or unknown code/challenge.
    Invalid,
    /// The code's TTL elapsed; request a new one.
    Expired,
    /// Too many wrong attempts; request a new code.
    Locked,
    /// A code was sent recently; wait `retry_after` seconds.
    Cooldown {
        /// Seconds until another send is allowed.
        retry_after: i64,
    },
    /// Hourly send cap reached; wait `retry_after` seconds.
    RateLimited {
        /// Seconds until the oldest send leaves the rolling hour.
        retry_after: i64,
    },
}

impl fmt::Display for OtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OtpError::InvalidInput(m) => write!(f, "invalid input: {m}"),
            OtpError::InvalidConfig(m) => write!(f, "invalid config: {m}"),
            OtpError::Invalid => write!(f, "invalid or already used code"),
            OtpError::Expired => write!(f, "code expired; request a new one"),
            OtpError::Locked => write!(f, "too many wrong attempts; request a new code"),
            OtpError::Cooldown { retry_after } => {
                write!(f, "code sent recently; retry in {retry_after}s")
            }
            OtpError::RateLimited { retry_after } => {
                write!(f, "too many codes requested; retry in {retry_after}s")
            }
        }
    }
}

impl std::error::Error for OtpError {}

/// Generate a numeric code of `length` digits from the OS CSPRNG,
/// bias-free via rejection sampling (every code is equally likely,
/// including ones with leading zeros).
pub fn generate_code(length: usize) -> String {
    assert!((1..=10).contains(&length), "code length must be 1..=10");
    let space: u64 = 10u64.pow(length as u32);
    let limit = (u64::MAX / space) * space;
    loop {
        let mut buf = [0u8; 8];
        rand::rng().fill_bytes(&mut buf);
        let n = u64::from_le_bytes(buf);
        if n < limit {
            return format!("{:0width$}", n % space, width = length);
        }
    }
}

/// Normalize a phone number to E.164 (`+6281234567890`). Accepts `+…`,
/// `00…`, bare digits, and a WhatsApp JID (`628…@s.whatsapp.net`).
/// Spaces, dashes and parentheses are ignored. Group/newsletter JIDs and
/// anything that is not 7–15 digits are rejected.
pub fn normalize_phone(input: &str) -> Result<String, OtpError> {
    let trimmed = input.trim();
    let raw = match trimmed.split_once('@') {
        Some((digits, "s.whatsapp.net")) => digits,
        Some(_) => {
            return Err(OtpError::InvalidInput(
                "only individual WhatsApp numbers can receive an OTP",
            ))
        }
        None => trimmed,
    };
    let mut digits = String::new();
    for (i, c) in raw.chars().enumerate() {
        match c {
            '+' if i == 0 => {}
            '0'..='9' => digits.push(c),
            ' ' | '-' | '(' | ')' | '.' => {}
            _ => return Err(OtpError::InvalidInput("invalid phone number")),
        }
    }
    let digits = digits.strip_prefix("00").unwrap_or(&digits).to_string();
    if !(7..=15).contains(&digits.len()) || digits.starts_with('0') {
        return Err(OtpError::InvalidInput(
            "phone must be E.164, e.g. +6281234567890",
        ));
    }
    Ok(format!("+{digits}"))
}

/// A purpose slug: `login`, `register`, `reset`, … (`[a-z0-9_-]`, ≤ 32).
pub fn valid_purpose(purpose: &str) -> bool {
    !purpose.is_empty()
        && purpose.len() <= 32
        && purpose
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Hash a code for storage: HMAC-SHA256 keyed by `pepper`, bound to
/// challenge + phone + purpose so a hash cannot be replayed across
/// challenges, numbers, or flows. The pepper is a server secret — keep it
/// out of git and out of the database.
pub fn hash_code(
    pepper: &[u8],
    challenge_id: &str,
    phone: &str,
    purpose: &str,
    code: &str,
) -> String {
    let msg = format!("wa-otp:v1:{challenge_id}:{phone}:{purpose}:{code}");
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper).expect("HMAC accepts any key length");
    mac.update(msg.as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

/// Constant-time check of a typed code against a stored [`hash_code`].
pub fn verify_code_hash(
    pepper: &[u8],
    challenge_id: &str,
    phone: &str,
    purpose: &str,
    code: &str,
    stored_hash: &str,
) -> bool {
    let expected = hash_code(pepper, challenge_id, phone, purpose, code);
    expected.as_bytes().ct_eq(stored_hash.as_bytes()).into()
}

/// One issued OTP challenge as stored. Contains only the code hash —
/// never the plaintext code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpChallenge {
    /// Unique challenge id (return this to your website frontend).
    pub id: String,
    /// E.164 phone the code was sent to.
    pub phone: String,
    /// Purpose slug (`login`, `register`, …).
    pub purpose: String,
    /// [`hash_code`] of the code. Never the code itself.
    pub code_hash: String,
    /// Unix seconds when the code stops being valid.
    pub expires_at: i64,
    /// Wrong guesses so far.
    pub attempts: u32,
    /// Wrong guesses allowed before locking.
    pub max_attempts: u32,
    /// Unix seconds when the code was successfully verified (single use).
    pub consumed_at: Option<i64>,
    /// Unix seconds when superseded/invalidated (e.g. a newer code, or a
    /// failed send).
    pub invalidated_at: Option<i64>,
    /// Unix seconds when issued.
    pub created_at: i64,
}

impl OtpChallenge {
    /// Still verifiable at `now` (not consumed, not invalidated, not expired).
    pub fn is_open(&self, now: i64) -> bool {
        self.consumed_at.is_none() && self.invalidated_at.is_none() && self.expires_at > now
    }
}

/// Storage backend for challenges. Implement this over your database
/// (SQLite/Postgres/…) for production; [`InMemoryStore`] is for tests,
/// demos, and single-process tools. Methods must be safe to call from
/// multiple threads.
pub trait OtpStore: Send + Sync {
    /// Insert or replace a challenge (keyed by `challenge.id`).
    fn put(&self, challenge: OtpChallenge);
    /// Fetch one challenge by id.
    fn get(&self, id: &str) -> Option<OtpChallenge>;
    /// Newest challenge for phone+purpose, open or not.
    fn latest(&self, phone: &str, purpose: &str) -> Option<OtpChallenge>;
    /// All challenges for phone+purpose (for cooldown/hourly accounting;
    /// invalidated ones still count, so resend loops cannot reset limits).
    fn for_phone_purpose(&self, phone: &str, purpose: &str) -> Vec<OtpChallenge>;
}

/// Thread-safe in-memory [`OtpStore`].
#[derive(Debug, Default)]
pub struct InMemoryStore {
    inner: Mutex<HashMap<String, OtpChallenge>>,
}

impl InMemoryStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl OtpStore for InMemoryStore {
    fn put(&self, challenge: OtpChallenge) {
        self.inner
            .lock()
            .expect("otp store lock")
            .insert(challenge.id.clone(), challenge);
    }
    fn get(&self, id: &str) -> Option<OtpChallenge> {
        self.inner.lock().expect("otp store lock").get(id).cloned()
    }
    fn latest(&self, phone: &str, purpose: &str) -> Option<OtpChallenge> {
        self.for_phone_purpose(phone, purpose)
            .into_iter()
            .max_by_key(|c| c.created_at)
    }
    fn for_phone_purpose(&self, phone: &str, purpose: &str) -> Vec<OtpChallenge> {
        self.inner
            .lock()
            .expect("otp store lock")
            .values()
            .filter(|c| c.phone == phone && c.purpose == purpose)
            .cloned()
            .collect()
    }
}

/// A freshly issued code. `code` is plaintext: send it to WhatsApp, then
/// drop it. Never log it or return it to the end user.
#[derive(Debug, Clone)]
pub struct IssuedOtp {
    /// Challenge id to hand to your frontend / verify call.
    pub challenge_id: String,
    /// Plaintext code, for the sender only.
    pub code: String,
    /// Normalized E.164 phone.
    pub phone: String,
    /// Purpose slug.
    pub purpose: String,
    /// Unix seconds when the code expires.
    pub expires_at: i64,
}

/// Result of a successful verify. Your website now issues its own session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOtp {
    /// Challenge that was consumed.
    pub challenge_id: String,
    /// Verified E.164 phone.
    pub phone: String,
    /// Purpose slug.
    pub purpose: String,
}

/// The OTP core: issue and verify codes against an [`OtpStore`].
pub struct OtpService<S: OtpStore> {
    store: S,
    config: OtpConfig,
    pepper: Vec<u8>,
}

impl<S: OtpStore> OtpService<S> {
    /// `pepper` is a server secret (≥ 32 random bytes recommended).
    /// Losing/rotating it invalidates outstanding codes — acceptable,
    /// they live for minutes.
    pub fn new(store: S, config: OtpConfig, pepper: Vec<u8>) -> Self {
        OtpService {
            store,
            config,
            pepper,
        }
    }

    /// The policy in use.
    pub fn config(&self) -> &OtpConfig {
        &self.config
    }

    /// Issue a new code for `phone`+`purpose` at time `now` (Unix seconds).
    ///
    /// Enforces cooldown + hourly cap, invalidates older open challenges
    /// for the same phone+purpose, and stores only the code hash. The
    /// caller sends `issued.code` (see [`cloud_api`]) and must call
    /// [`OtpService::invalidate`] if sending fails, so an undelivered code
    /// cannot be verified.
    pub fn request_code(
        &self,
        phone: &str,
        purpose: &str,
        now: i64,
    ) -> Result<IssuedOtp, OtpError> {
        self.config.validate()?;
        let phone = normalize_phone(phone)?;
        if !valid_purpose(purpose) {
            return Err(OtpError::InvalidInput(
                "purpose must be a slug [a-z0-9_-], max 32 chars",
            ));
        }
        let history = self.store.for_phone_purpose(&phone, purpose);
        let in_hour: Vec<&OtpChallenge> = history
            .iter()
            .filter(|c| c.created_at > now - 3600)
            .collect();
        if in_hour.len() >= self.config.max_per_hour {
            let oldest = in_hour.iter().map(|c| c.created_at).min().unwrap_or(now);
            return Err(OtpError::RateLimited {
                retry_after: (oldest + 3600 - now).max(1),
            });
        }
        if self.config.cooldown_seconds > 0 {
            if let Some(last) = history.iter().map(|c| c.created_at).max() {
                let wait = last + self.config.cooldown_seconds - now;
                if wait > 0 {
                    return Err(OtpError::Cooldown { retry_after: wait });
                }
            }
        }
        // Supersede every older open challenge for this phone+purpose.
        for mut old in history {
            if old.consumed_at.is_none() && old.invalidated_at.is_none() {
                old.invalidated_at = Some(now);
                self.store.put(old);
            }
        }
        let code = generate_code(self.config.code_length);
        let mut id_bytes = [0u8; 12];
        rand::rng().fill_bytes(&mut id_bytes);
        let id = format!("otp_{}", hex_encode(&id_bytes));
        let challenge = OtpChallenge {
            code_hash: hash_code(&self.pepper, &id, &phone, purpose, &code),
            id: id.clone(),
            phone: phone.clone(),
            purpose: purpose.to_string(),
            expires_at: now + self.config.ttl_seconds,
            attempts: 0,
            max_attempts: self.config.max_attempts,
            consumed_at: None,
            invalidated_at: None,
            created_at: now,
        };
        let expires_at = challenge.expires_at;
        self.store.put(challenge);
        Ok(IssuedOtp {
            challenge_id: id,
            code,
            phone,
            purpose: purpose.to_string(),
            expires_at,
        })
    }

    /// Verify a typed `code` for `challenge_id` at time `now`.
    /// Single-use: success consumes the challenge.
    pub fn verify(
        &self,
        challenge_id: &str,
        code: &str,
        now: i64,
    ) -> Result<VerifiedOtp, OtpError> {
        let code = code.trim();
        if code.len() != self.config.code_length || !code.chars().all(|c| c.is_ascii_digit()) {
            return Err(OtpError::InvalidInput(
                "code must be digits of the configured length",
            ));
        }
        let mut challenge = match self.store.get(challenge_id) {
            Some(c) if c.consumed_at.is_none() && c.invalidated_at.is_none() => c,
            _ => return Err(OtpError::Invalid),
        };
        if challenge.expires_at <= now {
            return Err(OtpError::Expired);
        }
        if challenge.attempts >= challenge.max_attempts {
            return Err(OtpError::Locked);
        }
        let ok = verify_code_hash(
            &self.pepper,
            &challenge.id,
            &challenge.phone,
            &challenge.purpose,
            code,
            &challenge.code_hash,
        );
        if !ok {
            challenge.attempts += 1;
            let locked = challenge.attempts >= challenge.max_attempts;
            self.store.put(challenge);
            return Err(if locked {
                OtpError::Locked
            } else {
                OtpError::Invalid
            });
        }
        challenge.consumed_at = Some(now);
        let verified = VerifiedOtp {
            challenge_id: challenge.id.clone(),
            phone: challenge.phone.clone(),
            purpose: challenge.purpose.clone(),
        };
        self.store.put(challenge);
        Ok(verified)
    }

    /// Verify by phone+purpose (newest challenge) instead of challenge id.
    pub fn verify_for_phone(
        &self,
        phone: &str,
        purpose: &str,
        code: &str,
        now: i64,
    ) -> Result<VerifiedOtp, OtpError> {
        let phone = normalize_phone(phone)?;
        let challenge = self
            .store
            .latest(&phone, purpose)
            .ok_or(OtpError::Invalid)?;
        self.verify(&challenge.id, code, now)
    }

    /// Kill a challenge (e.g. the WhatsApp send failed).
    pub fn invalidate(&self, challenge_id: &str, now: i64) {
        if let Some(mut c) = self.store.get(challenge_id) {
            if c.consumed_at.is_none() && c.invalidated_at.is_none() {
                c.invalidated_at = Some(now);
                self.store.put(c);
            }
        }
    }
}
