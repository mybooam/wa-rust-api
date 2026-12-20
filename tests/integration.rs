//! End-to-end tests against the real binary in mock engine mode, with a
//! local webhook receiver and a local mock Chatwoot server.

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

const ADMIN_KEY: &str = "wa_testprefix_testsecret_testsecret_testsecret";

struct Server {
    child: Child,
    base: String,
    data_dir: std::path::PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn start_server(extra_env: &[(&str, &str)]) -> Server {
    let port = free_port();
    let data_dir =
        std::env::temp_dir().join(format!("wa-rust-api-test-{}-{}", std::process::id(), port));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wa-rust-api"));
    cmd.env("WA_BIND", format!("127.0.0.1:{port}"))
        .env("WA_DATA_DIR", &data_dir)
        .env("WA_ADMIN_TOKEN", "test-admin-token")
        .env("WA_BOOTSTRAP_API_KEY", ADMIN_KEY)
        .env("WA_ALLOW_PRIVATE_WEBHOOKS", "true")
        .env("WA_CHATWOOT_ALLOW_PRIVATE", "true")
        .env("WA_WEBHOOK_RETRY_BASE_MS", "50")
        .env("WA_RATE_LIMIT_PER_MIN", "10000")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let child = cmd.spawn().expect("spawn server");
    let base = format!("http://127.0.0.1:{port}");
    let client = reqwest::Client::new();
    for _ in 0..100 {
        if let Ok(r) = client.get(format!("{base}/healthz")).send().await {
            if r.status().is_success() {
                return Server {
                    child,
                    base,
                    data_dir,
                };
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("server did not become healthy");
}

fn client() -> reqwest::Client {
    reqwest::Client::new()
}

async fn api(
    server: &Server,
    method: &str,
    path: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let mut req = client()
        .request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{}", server.base, path),
        )
        .header("authorization", format!("Bearer {ADMIN_KEY}"));
    if let Some(b) = body {
        req = req.json(&b);
    }
    let resp = req.send().await.expect("request");
    let status = resp.status().as_u16();
    let json = resp.json().await.unwrap_or(serde_json::Value::Null);
    (status, json)
}

async fn connected_account(server: &Server, id: &str) {
    let (status, _) = api(
        server,
        "POST",
        "/api/v1/accounts",
        Some(serde_json::json!({"id": id, "name": "Test"})),
    )
    .await;
    assert_eq!(status, 201);
    let (status, _) = api(
        server,
        "POST",
        &format!("/api/v1/accounts/{id}/connect"),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, 200);
    let (status, qr) = api(server, "GET", &format!("/api/v1/accounts/{id}/qr"), None).await;
    assert_eq!(status, 200);
    assert_eq!(qr["demo"], true);
    assert!(qr["qr_payload"]
        .as_str()
        .unwrap()
        .starts_with("MOCK-DEMO-QR"));
    assert!(qr["qr_svg"].as_str().unwrap().contains("<svg"));
    let (status, account) = api(
        server,
        "POST",
        &format!("/api/v1/accounts/{id}/mock/scan"),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(account["status"], "connected");
}

#[tokio::test]
async fn auth_required_and_account_message_flow() {
    let server = start_server(&[]).await;
    // No key -> 401 with structured error.
    let resp = client()
        .get(format!("{}/api/v1/accounts", server.base))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "unauthorized");
    assert!(body["error"]["request_id"].is_string());

    // Security headers on UI.
    let resp = client().get(&server.base).send().await.unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("default-src 'self'"));

    connected_account(&server, "sales").await;

    // Send ping -> mock reply arrives.
    let (status, msg) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/messages",
        Some(serde_json::json!({"to": "+62 812-3456-7890", "text": "ping"})),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(msg["chat_jid"], "6281234567890@s.whatsapp.net");
    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    let (status, messages) = api(
        &server,
        "GET",
        "/api/v1/accounts/sales/chats/6281234567890%40s.whatsapp.net/messages",
        None,
    )
    .await;
    assert_eq!(status, 200);
    let arr = messages.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[1]["body"], "pong (mock reply)");

    // Invalid recipient rejected.
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/messages",
        Some(serde_json::json!({"to": "08123", "text": "hi"})),
    )
    .await;
    assert_eq!(status, 400);

    // Voice call signaling state machine.
    let (status, call) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/calls",
        Some(serde_json::json!({"to": "6281234567890"})),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(call["state"], "ringing");
    let call_id = call["id"].as_str().unwrap().to_string();
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
    let (_, calls) = api(&server, "GET", "/api/v1/accounts/sales/calls", None).await;
    assert_eq!(calls[0]["state"], "connected");
    let (status, call) = api(
        &server,
        "POST",
        &format!("/api/v1/calls/{call_id}/end"),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(call["state"], "ended");

    // API key scopes: read-only key cannot write.
    let (status, created) = api(
        &server,
        "POST",
        "/api/v1/api-keys",
        Some(serde_json::json!({"name": "reader", "scopes": ["read"]})),
    )
    .await;
    assert_eq!(status, 201);
    let read_key = created["key"].as_str().unwrap().to_string();
    let resp = client()
        .post(format!("{}/api/v1/accounts", server.base))
        .header("authorization", format!("Bearer {read_key}"))
        .json(&serde_json::json!({"name": "Nope"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);
}

#[tokio::test]
async fn webhook_delivery_is_signed() {
    // Local receiver capturing headers + body.
    let captured: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = captured.clone();
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let cap = cap.clone();
                async move {
                    let sig = headers
                        .get("x-wa-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    cap.lock()
                        .unwrap()
                        .push((sig, String::from_utf8_lossy(&body).to_string()));
                    axum::http::StatusCode::OK
                }
            },
        ),
    );
    let port = free_port();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let server = start_server(&[]).await;
    connected_account(&server, "hooks").await;
    let (status, wh) = api(
        &server,
        "POST",
        "/api/v1/webhooks",
        Some(serde_json::json!({
            "url": format!("http://127.0.0.1:{port}/hook"),
            "events": ["message.received"],
            "secret": "test-webhook-secret-123"
        })),
    )
    .await;
    assert_eq!(status, 201);
    let wh_id = wh["id"].as_str().unwrap().to_string();

    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/hooks/mock/incoming",
        Some(serde_json::json!({"from": "6281234567890", "text": "hello webhook"})),
    )
    .await;
    assert_eq!(status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;

    let got = captured.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "expected one webhook delivery, got {got:?}");
    let (sig_header, body) = &got[0];
    assert!(body.contains("hello webhook"));
    // Verify HMAC independently.
    let ts: i64 = sig_header
        .split(',')
        .find_map(|p| p.strip_prefix("t="))
        .unwrap()
        .parse()
        .unwrap();
    let v1 = sig_header
        .split(',')
        .find_map(|p| p.strip_prefix("v1="))
        .unwrap();
    use hmac::Mac;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(b"test-webhook-secret-123").unwrap();
    mac.update(format!("{ts}.").as_bytes());
    mac.update(body.as_bytes());
    let expected: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(v1, expected);

    let (_, deliveries) = api(
        &server,
        "GET",
        &format!("/api/v1/webhooks/{wh_id}/deliveries"),
        None,
    )
    .await;
    assert_eq!(deliveries[0]["status"], "delivered");
}

#[tokio::test]
async fn chatwoot_bridge_both_directions() {
    // Mock Chatwoot API server recording calls.
    let calls: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let mk = |calls: Arc<Mutex<Vec<(String, String, String)>>>| {
        move |method: axum::http::Method,
              uri: axum::http::Uri,
              headers: axum::http::HeaderMap,
              body: axum::body::Bytes| {
            let calls = calls.clone();
            async move {
                let token = headers
                    .get("api_access_token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                assert_eq!(token, "cw-token");
                let path = uri.path().to_string();
                calls.lock().unwrap().push((
                    method.to_string(),
                    path.clone(),
                    String::from_utf8_lossy(&body).to_string(),
                ));
                if path.ends_with("/contacts/search") {
                    axum::Json(serde_json::json!({"payload": []}))
                } else if path.ends_with("/contacts") {
                    axum::Json(serde_json::json!({"payload": {"contact": {"id": 42}}}))
                } else if path.ends_with("/conversations") {
                    axum::Json(serde_json::json!({"id": 777}))
                } else {
                    axum::Json(serde_json::json!({"id": 1}))
                }
            }
        }
    };
    let app = axum::Router::new()
        .route(
            "/api/v1/accounts/{a}/contacts/search",
            axum::routing::get(mk(calls.clone())),
        )
        .route(
            "/api/v1/accounts/{a}/contacts",
            axum::routing::post(mk(calls.clone())),
        )
        .route(
            "/api/v1/accounts/{a}/conversations",
            axum::routing::post(mk(calls.clone())),
        )
        .route(
            "/api/v1/accounts/{a}/conversations/{c}/messages",
            axum::routing::post(mk(calls.clone())),
        );
    let cw_port = free_port();
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", cw_port))
        .await
        .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let server = start_server(&[
        (
            "WA_CHATWOOT_BASE_URL",
            &format!("http://127.0.0.1:{cw_port}"),
        ),
        ("WA_CHATWOOT_ACCOUNT_ID", "1"),
        ("WA_CHATWOOT_INBOX_ID", "2"),
        ("WA_CHATWOOT_API_TOKEN", "cw-token"),
        ("WA_CHATWOOT_WEBHOOK_SECRET", "cw-webhook-secret"),
    ])
    .await;
    connected_account(&server, "support").await;

    // Incoming WA -> forwarded to Chatwoot (contact, conversation, message).
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/support/mock/incoming",
        Some(serde_json::json!({"from": "6281234567890", "text": "need help"})),
    )
    .await;
    assert_eq!(status, 200);
    tokio::time::sleep(std::time::Duration::from_millis(800)).await;
    let recorded = calls.lock().unwrap().clone();
    assert!(
        recorded
            .iter()
            .any(|(_, p, b)| p.ends_with("/contacts") && b.contains("6281234567890")),
        "contact create missing: {recorded:?}"
    );
    assert!(recorded
        .iter()
        .any(|(_, p, _)| p.ends_with("/conversations")));
    assert!(recorded.iter().any(|(_, p, b)| p.contains("/messages")
        && b.contains("need help")
        && b.contains("incoming")));

    // Agent reply webhook with valid HMAC -> sent to WhatsApp.
    let payload = serde_json::json!({
        "event": "message_created",
        "message_type": "outgoing",
        "private": false,
        "content": "agent reply here",
        "conversation": {"id": 777},
        "sender": {"type": "user"}
    });
    let body = serde_json::to_vec(&payload).unwrap();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    use hmac::Mac;
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(b"cw-webhook-secret").unwrap();
    mac.update(format!("{ts}.").as_bytes());
    mac.update(&body);
    let sig: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let resp = client()
        .post(format!("{}/chatwoot/webhook", server.base))
        .header("content-type", "application/json")
        .header("x-chatwoot-timestamp", ts.to_string())
        .header("x-chatwoot-signature", &sig)
        .body(body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);

    // Bad signature -> 401.
    let resp = client()
        .post(format!("{}/chatwoot/webhook", server.base))
        .header("content-type", "application/json")
        .header("x-chatwoot-timestamp", ts.to_string())
        .header("x-chatwoot-signature", "deadbeef")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 401);

    // The agent reply is in the local message store with origin=chatwoot.
    let (_, messages) = api(
        &server,
        "GET",
        "/api/v1/accounts/support/chats/6281234567890%40s.whatsapp.net/messages",
        None,
    )
    .await;
    let arr = messages.as_array().unwrap();
    assert!(arr
        .iter()
        .any(|m| m["body"] == "agent reply here" && m["origin"] == "chatwoot"));
}

#[test]
fn mcp_stdio_tools_list_and_guard() {
    let data_dir = std::env::temp_dir().join(format!("wa-rust-api-mcp-{}", std::process::id()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_wa-rust-api"))
        .arg("mcp")
        .env("WA_DATA_DIR", &data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcp");
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .unwrap();
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#).unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"send_message","arguments":{{"account_id":"x","to":"6281234567890","text":"hi"}}}}}}"#
        )
        .unwrap();
    }
    let output = child.wait_with_output().expect("mcp output");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        text.contains("\"protocolVersion\":\"2024-11-05\""),
        "{text}"
    );
    assert!(text.contains("list_accounts"), "{text}");
    assert!(text.contains("send_message"), "{text}");
    // Mutating tool refused without WA_MCP_ALLOW_SEND=true.
    assert!(text.contains("WA_MCP_ALLOW_SEND"), "{text}");
    assert!(text.contains("\"isError\":true"), "{text}");
    let _ = std::fs::remove_dir_all(&data_dir);
}
