//! Hand-written OpenAPI 3.1 document (no utoipa: keeps the binary small).
//! Paths are generated from a compact table; schemas describe the shapes
//! documented in the README.

pub fn spec() -> serde_json::Value {
    let ops: &[(&str, &str, &str)] = &[
        ("get", "/accounts", "List accounts"),
        ("post", "/accounts", "Create account {id?,name,phone?}"),
        ("get", "/accounts/{id}", "Get account"),
        (
            "delete",
            "/accounts/{id}",
            "Delete account and its session files (admin)",
        ),
        ("post", "/accounts/{id}/connect", "Connect / start pairing"),
        ("post", "/accounts/{id}/disconnect", "Disconnect"),
        (
            "get",
            "/accounts/{id}/qr",
            "Current pairing QR payload + SVG",
        ),
        (
            "post",
            "/accounts/{id}/pair-code",
            "Pair with phone number {phone}",
        ),
        (
            "post",
            "/accounts/{id}/mock/scan",
            "Mock only: simulate QR scan",
        ),
        (
            "post",
            "/accounts/{id}/mock/incoming",
            "Mock only: simulate incoming {from,text}",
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
                "409": {"description": "Conflict / 24h window_closed (send a template)"},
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
            "description": "WhatsApp REST API in full Rust. Timestamps are unix seconds. \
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
                    "status": {"enum": ["disconnected", "pairing", "connected", "logged_out"]},
                    "engine": {"enum": ["mock", "whatsapp", "cloud"]}, "official": {"type": "boolean"},
                    "created_at": {"type": "integer"}, "updated_at": {"type": "integer"}}},
                "Message": {"type": "object", "properties": {
                    "id": {"type": "integer"}, "account_id": {"type": "string"},
                    "chat_jid": {"type": "string"}, "message_id": {"type": "string"},
                    "direction": {"enum": ["incoming", "outgoing"]},
                    "kind": {"type": "string"}, "body": {"type": ["string", "null"]},
                    "media_url": {"type": ["string", "null"]},
                    "status": {"type": "string"}, "origin": {"type": "string"},
                    "created_at": {"type": "integer"}}},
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
