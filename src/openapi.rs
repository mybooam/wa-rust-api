//! Hand-written OpenAPI 3.1 document (no utoipa: keeps the binary small).
//! Paths are generated from a compact table; schemas describe the shapes
//! documented in the README.

pub fn spec() -> serde_json::Value {
    let ops: &[(&str, &str, &str)] = &[
        ("get", "/accounts", "List accounts"),
        ("post", "/accounts", "Create account {id?,name,phone?,engine?:cloud|mock}"),
        ("get", "/accounts/{id}", "Get account"),
        (
            "delete",
            "/accounts/{id}",
            "Delete account and stored credentials (admin)",
        ),
        ("post", "/accounts/{id}/connect", "Connect (cloud: verify config; mock: demo)"),
        ("post", "/accounts/{id}/disconnect", "Disconnect"),
        (
            "post",
            "/accounts/{id}/mock/connect",
            "Mock demo only: simulate connect",
        ),
        (
            "post",
            "/accounts/{id}/mock/incoming",
            "Mock demo only: simulate incoming {from,text}",
        ),
        (
            "post",
            "/accounts/{id}/messages",
            "Send text {to,text} or media {to,media_url,kind,caption?}",
        ),
        (
            "post",
            "/accounts/{id}/messages/template",
            "Send approved template (official cloud) {to,name,language,components?}; Idempotency-Key header supported",
        ),
        (
            "get",
            "/accounts/{id}/cloud",
            "Official Cloud API config, masked secrets (admin)",
        ),
        (
            "put",
            "/accounts/{id}/cloud",
            "Set official Cloud API config {phone_number_id,waba_id?,access_token,app_secret?,verify_token?} (admin)",
        ),
        (
            "delete",
            "/accounts/{id}/cloud",
            "Delete official Cloud API config (admin)",
        ),
        ("get", "/accounts/{id}/consents", "List contact opt-in/opt-out records"),
        (
            "post",
            "/accounts/{id}/consents",
            "Record consent {to,status:opted_in|opted_out,source?,note?}",
        ),
        (
            "get",
            "/embedded-signup/config",
            "Embedded Signup availability + public app/config IDs",
        ),
        (
            "post",
            "/embedded-signup/complete",
            "Complete Embedded Signup {account_id,code,waba_id,phone_number_id,pin?} (admin)",
        ),
        (
            "post",
            "/accounts/{id}/otp",
            "Send website OTP login code via Authentication template {to,purpose?,template_name?,language?,ttl_seconds?,label?} (write). Response never contains the code (mock demo: demo_code). 429 otp_cooldown/otp_rate_limited, 409 opted_out",
        ),
        (
            "post",
            "/accounts/{id}/otp/verify",
            "Verify OTP code {challenge_id|to,purpose?,code} (write). 200 {verified:true}; 401 otp_invalid, 410 otp_expired, 429 otp_locked",
        ),
        ("get", "/accounts/{id}/chats", "List chats (incl. 24h window state)"),
        (
            "get",
            "/accounts/{id}/chats/{jid}/messages",
            "List messages in a chat",
        ),
        ("post", "/accounts/{id}/presence", "Presence {to,state}"),
        (
            "post",
            "/accounts/{id}/read",
            "Mark read {chat_jid,message_id?}",
        ),
        ("get", "/accounts/{id}/calls", "List calls"),
        ("post", "/accounts/{id}/calls", "Start voice call {to}"),
        ("post", "/calls/{call_id}/end", "End call"),
        ("post", "/calls/{call_id}/reject", "Reject call"),
        ("post", "/calls/{call_id}/accept", "Accept call"),
        ("get", "/webhooks", "List webhooks (admin)"),
        (
            "post",
            "/webhooks",
            "Create webhook {url,events,secret?} (admin)",
        ),
        ("delete", "/webhooks/{id}", "Delete webhook (admin)"),
        (
            "get",
            "/webhooks/{id}/deliveries",
            "Webhook delivery log (admin)",
        ),
        ("get", "/api-keys", "List API keys (admin)"),
        (
            "post",
            "/api-keys",
            "Create API key {name,scopes,expires_in_days?} (admin)",
        ),
        ("delete", "/api-keys/{id}", "Revoke API key (admin)"),
        ("get", "/chatwoot/status", "Chatwoot configuration status"),
        (
            "put",
            "/accounts/{id}/chatwoot",
            "Set per-account Chatwoot config (admin)",
        ),
        ("get", "/audit", "Audit log (admin)"),
        ("get", "/events", "Server-sent events stream"),
    ];
    let mut paths = serde_json::Map::new();
    for (method, path, summary) in ops {
        let entry = paths
            .entry(path.to_string())
            .or_insert_with(|| serde_json::json!({}));
        entry[method] = serde_json::json!({
            "summary": summary,
            "responses": {
                "200": {"description": "OK"},
                "201": {"description": "Created"},
                "400": {"description": "Bad request"},
                "401": {"description": "Unauthorized"},
                "403": {"description": "Insufficient scope"},
                "404": {"description": "Not found"},
                "409": {"description": "Conflict / window_closed / opt_in_required / opted_out"},
                "410": {"description": "Gone / otp_expired"},
                "422": {"description": "Engine error (incl. mapped Meta Graph errors)"},
                "429": {"description": "Rate limited"}
            }
        });
    }
    serde_json::json!({
        "openapi": "3.1.0",
        "info": {
            "title": "wa-rust-api",
            "version": env!("CARGO_PKG_VERSION"),
            "description": "Third-party platform for the official WhatsApp Business Platform (Cloud API), in full Rust. Not affiliated with Meta or WhatsApp. Timestamps are unix seconds. \
                            Errors: {error:{code,message,request_id}}. Webhooks are signed \
                            X-Wa-Signature: t=<unix>,v1=<hmac-sha256(secret, \"<t>.<body>\")>."
        },
        "servers": [{"url": "/api/v1"}],
        "components": {
            "securitySchemes": {
                "apiKey": {"type": "http", "scheme": "bearer",
                           "description": "API key wa_<prefix>_<secret> (or X-Api-Key header)"}
            },
            "schemas": {
                "Account": {"type": "object", "properties": {
                    "id": {"type": "string"}, "name": {"type": "string"},
                    "phone": {"type": ["string", "null"]},
                    "status": {"enum": ["disconnected", "connected"]},
                    "engine": {"enum": ["cloud", "mock"]}, "official": {"type": "boolean"},
                    "created_at": {"type": "integer"}, "updated_at": {"type": "integer"}}},
                "Message": {"type": "object", "properties": {
                    "id": {"type": "integer"}, "account_id": {"type": "string"},
                    "chat_jid": {"type": "string"}, "message_id": {"type": "string"},
                    "direction": {"enum": ["incoming", "outgoing"]},
                    "kind": {"type": "string"}, "body": {"type": ["string", "null"]},
                    "media_url": {"type": ["string", "null"]},
                    "status": {"type": "string"}, "origin": {"type": "string"},
                    "created_at": {"type": "integer"}}},
                "Consent": {"type": "object", "properties": {
                    "account_id": {"type": "string"}, "chat_jid": {"type": "string"},
                    "status": {"enum": ["opted_in", "opted_out"]},
                    "source": {"type": "string"}, "note": {"type": ["string", "null"]},
                    "created_at": {"type": "integer"}, "updated_at": {"type": "integer"}}},
                "OtpChallenge": {"type": "object", "properties": {
                    "challenge_id": {"type": "string"}, "purpose": {"type": "string"},
                    "channel": {"enum": ["whatsapp"]},
                    "expires_at": {"type": "integer"}, "ttl_seconds": {"type": "integer"}}},
                "Call": {"type": "object", "properties": {
                    "id": {"type": "string"}, "account_id": {"type": "string"},
                    "peer_jid": {"type": "string"}, "direction": {"type": "string"},
                    "state": {"enum": ["ringing", "connected", "ended", "rejected", "failed"]},
                    "created_at": {"type": "integer"}, "updated_at": {"type": "integer"}}}
            }
        },
        "security": [{"apiKey": []}],
        "paths": paths
    })
}
