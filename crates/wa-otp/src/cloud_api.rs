//! Official WhatsApp Business Platform (Cloud API) sending for OTP codes.
//!
//! OTP codes must go through a Meta **Authentication** category template
//! (copy-code / one-tap autofill button) that you created and got approved
//! in WhatsApp Manager. The payload builders here are pure functions — no
//! HTTP — so you can send them with any client. Enable the `reqwest`
//! feature for a ready-made async sender.

use serde_json::{json, Value};

/// Template components for an Authentication template: the code as body
/// parameter `{{1}}` and as the copy-code button parameter
/// (`sub_type: "url"`, `index: "0"`). This is the exact shape Meta
/// documents for authentication templates.
pub fn authentication_components(code: &str) -> Value {
    json!([
        {"type": "body", "parameters": [{"type": "text", "text": code}]},
        {"type": "button", "sub_type": "url", "index": "0",
         "parameters": [{"type": "text", "text": code}]}
    ])
}

/// Full `POST /{phone_number_id}/messages` body for an OTP code.
///
/// `phone` is E.164 (with or without `+`); Meta wants digits with country
/// code. `template_name` is your approved Authentication template (e.g.
/// `otp_login`), `language` its language code (e.g. `id`, `en_US`).
///
/// ```
/// let payload = wa_otp::cloud_api::authentication_template_payload(
///     "+6281234567890", "otp_login", "id", "123456",
/// );
/// assert_eq!(payload["to"], "6281234567890");
/// assert_eq!(payload["template"]["name"], "otp_login");
/// assert_eq!(payload["template"]["components"][0]["parameters"][0]["text"], "123456");
/// assert_eq!(payload["template"]["components"][1]["sub_type"], "url");
/// ```
pub fn authentication_template_payload(
    phone: &str,
    template_name: &str,
    language: &str,
    code: &str,
) -> Value {
    json!({
        "messaging_product": "whatsapp",
        "recipient_type": "individual",
        "to": phone.trim_start_matches('+'),
        "type": "template",
        "template": {
            "name": template_name,
            "language": {"code": language},
            "components": authentication_components(code),
        }
    })
}

/// Records codes instead of sending them — for tests and local demos.
/// Never use in production: codes stay in process memory.
#[derive(Debug, Default)]
pub struct MockSender {
    sent: std::sync::Mutex<Vec<(String, String)>>,
}

impl MockSender {
    /// Empty mock sender.
    pub fn new() -> Self {
        Self::default()
    }

    /// Pretend to send `code` to `phone`; returns a fake message id.
    pub fn send_otp(&self, phone: &str, code: &str) -> String {
        let mut sent = self.sent.lock().expect("mock sender lock");
        sent.push((phone.to_string(), code.to_string()));
        format!("wamid.mock.{}", sent.len())
    }

    /// Everything "sent" so far as `(phone, code)` pairs.
    pub fn sent(&self) -> Vec<(String, String)> {
        self.sent.lock().expect("mock sender lock").clone()
    }
}

/// Async Cloud API sender (feature `reqwest`, rustls).
///
/// Holds your Meta credentials: the `phone_number_id` of your registered
/// WhatsApp number and an access token (system-user token recommended).
/// Keep both secret; never log the token or the code.
#[cfg(feature = "reqwest")]
pub struct CloudApiClient {
    http: reqwest::Client,
    phone_number_id: String,
    access_token: String,
    graph_version: String,
    template_name: String,
    language: String,
}

#[cfg(feature = "reqwest")]
impl CloudApiClient {
    /// `template_name`/`language` identify your approved Authentication
    /// template. Graph version defaults to `v27.0`.
    pub fn new(
        phone_number_id: impl Into<String>,
        access_token: impl Into<String>,
        template_name: impl Into<String>,
        language: impl Into<String>,
    ) -> Self {
        CloudApiClient {
            http: reqwest::Client::new(),
            phone_number_id: phone_number_id.into(),
            access_token: access_token.into(),
            graph_version: "v27.0".to_string(),
            template_name: template_name.into(),
            language: language.into(),
        }
    }

    /// Override the Graph API version (e.g. `v27.0`).
    pub fn with_graph_version(mut self, version: impl Into<String>) -> Self {
        self.graph_version = version.into();
        self
    }

    /// Send `code` to `phone` (E.164) via the Authentication template.
    /// Returns Meta's message id (`wamid.…`) on success.
    pub async fn send_otp(&self, phone: &str, code: &str) -> Result<String, SendError> {
        let url = format!(
            "https://graph.facebook.com/{}/{}/messages",
            self.graph_version, self.phone_number_id
        );
        let payload =
            authentication_template_payload(phone, &self.template_name, &self.language, code);
        let resp = self
            .http
            .post(url)
            .bearer_auth(&self.access_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| SendError::Transport(e.to_string()))?;
        let status = resp.status();
        let body: Value = resp
            .json()
            .await
            .map_err(|e| SendError::Transport(e.to_string()))?;
        if !status.is_success() {
            // Meta error object: code/subcode/fbtrace_id. The token and the
            // OTP code are never included.
            let err = &body["error"];
            return Err(SendError::Meta {
                status: status.as_u16(),
                code: err["code"].as_i64(),
                message: err["message"]
                    .as_str()
                    .unwrap_or("Meta rejected the send")
                    .to_string(),
                fbtrace_id: err["fbtrace_id"].as_str().map(str::to_string),
            });
        }
        body["messages"][0]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| SendError::Transport("missing message id in Meta response".into()))
    }
}

/// Why a Cloud API send failed (feature `reqwest`).
#[cfg(feature = "reqwest")]
#[derive(Debug)]
pub enum SendError {
    /// Network/parse failure.
    Transport(String),
    /// Meta returned an error. Contains no token and no OTP code.
    Meta {
        /// HTTP status from Meta.
        status: u16,
        /// Meta error code, when present.
        code: Option<i64>,
        /// Meta error message.
        message: String,
        /// Meta trace id for support, when present.
        fbtrace_id: Option<String>,
    },
}

#[cfg(feature = "reqwest")]
impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Transport(m) => write!(f, "transport error: {m}"),
            SendError::Meta {
                status,
                code,
                message,
                ..
            } => write!(f, "Meta error {status} (code {code:?}): {message}"),
        }
    }
}

#[cfg(feature = "reqwest")]
impl std::error::Error for SendError {}
