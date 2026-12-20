//! MCP (Model Context Protocol) stdio server: `wa-rust-api mcp`.
//!
//! Implemented directly on JSON-RPC 2.0 (newline-delimited) instead of
//! pulling the rmcp SDK: the surface we need (initialize, ping, tools/list,
//! tools/call) is small, and a hand-rolled implementation keeps the binary
//! lean and auditable. Protocol version negotiated: 2024-11-05.
//!
//! Safety: read-only by default. `send_message`, `send_otp`, `start_call`
//! and `end_call` refuse to run unless WA_MCP_ALLOW_SEND=true. There is
//! deliberately NO verify_otp tool: verification is a security decision
//! for the calling website, not something an AI agent should perform. Every tool call
//! is audit-logged. When WA_MCP_API_URL + WA_MCP_API_KEY are set, tools
//! proxy to a running server (recommended: one process owns the official
//! Cloud API accounts); otherwise they operate on the local SQLite store.

use crate::state::AppState;
use std::io::{BufRead, Write};
use std::sync::Arc;

const TOOLS: &[(&str, &str)] = &[
    ("list_accounts", "List WhatsApp accounts and their status"),
    ("list_chats", "List chats for an account (account_id)"),
    (
        "send_message",
        "Send a WhatsApp text message (account_id, to, text). Requires WA_MCP_ALLOW_SEND=true",
    ),
    (
        "start_call",
        "Start a voice call (account_id, to). Requires WA_MCP_ALLOW_SEND=true",
    ),
    (
        "end_call",
        "End a voice call (call_id). Requires WA_MCP_ALLOW_SEND=true",
    ),
    ("list_webhooks", "List webhook subscriptions"),
    (
        "send_otp",
        "Send a website OTP login code to a WhatsApp number via the official Authentication template (account_id, to, purpose?). The code is never returned. Requires WA_MCP_ALLOW_SEND=true",
    ),
    (
        "send_template_message",
        "Send an approved WhatsApp template via the official cloud engine (account_id, to, name, language, components?). Requires WA_MCP_ALLOW_SEND=true",
    ),
];

fn tools_json() -> serde_json::Value {
    let schema = |props: serde_json::Value, required: &[&str]| serde_json::json!({"type": "object", "properties": props, "required": required});
    serde_json::json!([
        {"name": TOOLS[0].0, "description": TOOLS[0].1, "inputSchema": schema(serde_json::json!({}), &[])},
        {"name": TOOLS[1].0, "description": TOOLS[1].1, "inputSchema": schema(
            serde_json::json!({"account_id": {"type": "string"}}), &["account_id"])},
        {"name": TOOLS[2].0, "description": TOOLS[2].1, "inputSchema": schema(
            serde_json::json!({"account_id": {"type": "string"}, "to": {"type": "string"}, "text": {"type": "string"}}),
            &["account_id", "to", "text"])},
        {"name": TOOLS[3].0, "description": TOOLS[3].1, "inputSchema": schema(
            serde_json::json!({"account_id": {"type": "string"}, "to": {"type": "string"}}),
            &["account_id", "to"])},
        {"name": TOOLS[4].0, "description": TOOLS[4].1, "inputSchema": schema(
            serde_json::json!({"call_id": {"type": "string"}}), &["call_id"])},
        {"name": TOOLS[5].0, "description": TOOLS[5].1, "inputSchema": schema(serde_json::json!({}), &[])},
        {"name": TOOLS[6].0, "description": TOOLS[6].1, "inputSchema": schema(
            serde_json::json!({"account_id": {"type": "string"}, "to": {"type": "string"},
                "purpose": {"type": "string"}}),
            &["account_id", "to"])},
        {"name": TOOLS[7].0, "description": TOOLS[7].1, "inputSchema": schema(
            serde_json::json!({"account_id": {"type": "string"}, "to": {"type": "string"},
                "name": {"type": "string"}, "language": {"type": "string"},
                "components": {"type": "array"}}),
            &["account_id", "to", "name", "language"])},
    ])
}

pub async fn run(state: Arc<AppState>) -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let req: serde_json::Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        // Notifications have no id and get no reply.
        let Some(id) = id else { continue };
        let result = handle(&state, method, req.get("params")).await;
        let reply = match result {
            Ok(value) => serde_json::json!({"jsonrpc": "2.0", "id": id, "result": value}),
            Err((code, message)) => serde_json::json!({
                "jsonrpc": "2.0", "id": id,
                "error": {"code": code, "message": message}
            }),
        };
        writeln!(stdout, "{reply}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn handle(
    state: &Arc<AppState>,
    method: &str,
    params: Option<&serde_json::Value>,
) -> Result<serde_json::Value, (i64, String)> {
    match method {
        "initialize" => Ok(serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "wa-rust-api", "version": env!("CARGO_PKG_VERSION")},
        })),
        "ping" => Ok(serde_json::json!({})),
        "tools/list" => Ok(serde_json::json!({"tools": tools_json()})),
        "tools/call" => {
            let params = params.ok_or((-32602, "missing params".to_string()))?;
            let name = params
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or((-32602, "missing tool name".to_string()))?;
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or(serde_json::json!({}));
            match call_tool(state, name, &args).await {
                Ok(text) => Ok(serde_json::json!({
                    "content": [{"type": "text", "text": text}],
                    "isError": false,
                })),
                Err(message) => Ok(serde_json::json!({
                    "content": [{"type": "text", "text": message}],
                    "isError": true,
                })),
            }
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    }
}

fn arg_str(args: &serde_json::Value, key: &str) -> Result<String, String> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing argument: {key}"))
}

async fn proxy(
    state: &AppState,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> Option<Result<String, String>> {
    let base = state.cfg.mcp_api_url.as_ref()?;
    let key = state.cfg.mcp_api_key.clone().unwrap_or_default();
    let url = format!("{base}{path}");
    let headers = vec![
        ("content-type".into(), "application/json".into()),
        ("authorization".into(), format!("Bearer {key}")),
    ];
    // The proxy target is operator-configured (often localhost), so private
    // addresses are allowed here by design.
    let result = crate::http_client::guarded_request(
        method,
        &url,
        &headers,
        body.map(|b| serde_json::to_vec(&b).unwrap_or_default()),
        true,
        std::time::Duration::from_secs(15),
        1024 * 1024,
    )
    .await
    .map(|r| String::from_utf8_lossy(&r.body).to_string());
    Some(result)
}

async fn call_tool(
    state: &Arc<AppState>,
    name: &str,
    args: &serde_json::Value,
) -> Result<String, String> {
    let mutating = matches!(
        name,
        "send_message" | "send_template_message" | "send_otp" | "start_call" | "end_call"
    );
    state.db.audit("mcp", &format!("tool.{name}"), None);
    if mutating && !state.cfg.mcp_allow_send {
        return Err(
            "refused: mutating MCP tools are disabled; set WA_MCP_ALLOW_SEND=true to enable".into(),
        );
    }
    match name {
        "list_accounts" => {
            if let Some(r) = proxy(state, "GET", "/api/v1/accounts", None).await {
                return r;
            }
            Ok(serde_json::to_string_pretty(&state.db.list_accounts()).unwrap())
        }
        "list_chats" => {
            let account_id = arg_str(args, "account_id")?;
            if let Some(r) = proxy(
                state,
                "GET",
                &format!("/api/v1/accounts/{account_id}/chats"),
                None,
            )
            .await
            {
                return r;
            }
            Ok(serde_json::to_string_pretty(&state.db.list_chats(&account_id)).unwrap())
        }
        "list_webhooks" => {
            if let Some(r) = proxy(state, "GET", "/api/v1/webhooks", None).await {
                return r;
            }
            Ok(serde_json::to_string_pretty(&state.db.list_webhooks()).unwrap())
        }
        "send_message" => {
            let account_id = arg_str(args, "account_id")?;
            let to_raw = arg_str(args, "to")?;
            let text = arg_str(args, "text")?;
            if let Some(r) = proxy(
                state,
                "POST",
                &format!("/api/v1/accounts/{account_id}/messages"),
                Some(serde_json::json!({"to": to_raw, "text": text})),
            )
            .await
            {
                return r;
            }
            let to = crate::util::normalize_jid(&to_raw)
                .ok_or_else(|| "invalid recipient number/JID".to_string())?;
            let msg = state
                .send_message(&account_id, &to, Some(&text), None, "mcp")
                .await?;
            Ok(serde_json::to_string_pretty(&msg).unwrap())
        }
        "send_template_message" => {
            let account_id = arg_str(args, "account_id")?;
            let to_raw = arg_str(args, "to")?;
            let name = arg_str(args, "name")?;
            let language = arg_str(args, "language")?;
            let components = args.get("components").cloned();
            if let Some(r) = proxy(
                state,
                "POST",
                &format!("/api/v1/accounts/{account_id}/messages/template"),
                Some(serde_json::json!({
                    "to": to_raw, "name": name, "language": language,
                    "components": components,
                })),
            )
            .await
            {
                return r;
            }
            let to = crate::util::normalize_jid(&to_raw)
                .ok_or_else(|| "invalid recipient number/JID".to_string())?;
            let msg = state
                .send_template(&account_id, &to, &name, &language, components, "mcp")
                .await?;
            Ok(serde_json::to_string_pretty(&msg).unwrap())
        }
        "send_otp" => {
            let account_id = arg_str(args, "account_id")?;
            let to_raw = arg_str(args, "to")?;
            let purpose = args
                .get("purpose")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            if let Some(r) = proxy(
                state,
                "POST",
                &format!("/api/v1/accounts/{account_id}/otp"),
                Some(serde_json::json!({"to": to_raw, "purpose": purpose})),
            )
            .await
            {
                // Never surface a demo_code through MCP either.
                return r.map(|text| {
                    let mut v: serde_json::Value =
                        serde_json::from_str(&text).unwrap_or(serde_json::json!({"raw": text}));
                    if let Some(obj) = v.as_object_mut() {
                        obj.remove("demo_code");
                    }
                    v.to_string()
                });
            }
            let mut out = crate::otp::create_otp(
                state,
                "mcp",
                &account_id,
                crate::otp::CreateOtp {
                    to: to_raw,
                    purpose,
                    template_name: None,
                    language: None,
                    ttl_seconds: None,
                    label: Some("mcp".into()),
                },
            )
            .await
            .map_err(|e| e.message)?;
            if let Some(obj) = out.as_object_mut() {
                obj.remove("demo_code");
            }
            Ok(serde_json::to_string_pretty(&out).unwrap())
        }
        "start_call" => {
            let account_id = arg_str(args, "account_id")?;
            let to_raw = arg_str(args, "to")?;
            if let Some(r) = proxy(
                state,
                "POST",
                &format!("/api/v1/accounts/{account_id}/calls"),
                Some(serde_json::json!({"to": to_raw})),
            )
            .await
            {
                return r;
            }
            let to = crate::util::normalize_jid(&to_raw)
                .ok_or_else(|| "invalid recipient number/JID".to_string())?;
            let call = state.start_call(&account_id, &to).await?;
            Ok(serde_json::to_string_pretty(&call).unwrap())
        }
        "end_call" => {
            let call_id = arg_str(args, "call_id")?;
            if let Some(r) = proxy(
                state,
                "POST",
                &format!("/api/v1/calls/{call_id}/end"),
                Some(serde_json::json!({})),
            )
            .await
            {
                return r;
            }
            let call = state.transition_call(&call_id, "end").await?;
            Ok(serde_json::to_string_pretty(&call).unwrap())
        }
        _ => Err(format!("unknown tool: {name}")),
    }
}
