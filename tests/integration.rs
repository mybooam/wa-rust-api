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

#[allow(clippy::zombie_processes)] // Server::drop kills + waits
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
        .env("WA_ENGINE", "mock")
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
        Some(serde_json::json!({"id": id, "name": "Test", "engine": "mock"})),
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
    let (status, account) = api(
        server,
        "POST",
        &format!("/api/v1/accounts/{id}/mock/connect"),
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(account["status"], "connected");
    assert_eq!(account["engine"], "mock");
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

    // Official-only: legacy linked-device engine and routes are gone.
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts",
        Some(serde_json::json!({"id": "legacy", "name": "Legacy", "engine": "whatsapp"})),
    )
    .await;
    assert_eq!(status, 400, "{err}");
    let (status, _) = api(&server, "GET", "/api/v1/accounts/sales/qr", None).await;
    assert_eq!(status, 404);
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/pair-code",
        Some(serde_json::json!({"phone": "6281234567890"})),
    )
    .await;
    assert_eq!(status, 404);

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
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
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
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let cw_port = listener.local_addr().unwrap().port();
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
    assert!(text.contains("send_template_message"), "{text}");
    assert!(text.contains("send_otp"), "{text}");
    assert!(
        !text.contains("verify_otp"),
        "no verify tool by design: {text}"
    );
    // Mutating tool refused without WA_MCP_ALLOW_SEND=true.
    assert!(text.contains("WA_MCP_ALLOW_SEND"), "{text}");
    assert!(text.contains("\"isError\":true"), "{text}");
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn cloud_engine_official_flow() {
    // Mock Meta Graph API recording (auth, body) and scripting failures
    // by message text: "fail400" -> Meta 4xx, "fail500" -> 500 twice then OK.
    let graph_calls: Arc<Mutex<Vec<(String, serde_json::Value)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let gc = graph_calls.clone();
    let fail500_seen = Arc::new(Mutex::new(0u32));
    let fs = fail500_seen.clone();
    let embedded_calls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ec1 = embedded_calls.clone();
    let ec2 = embedded_calls.clone();
    let ec3 = embedded_calls.clone();
    let app = axum::Router::new().route(
        "/v27.0/{phone_number_id}/messages",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let gc = gc.clone();
                let fs = fs.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                    gc.lock().unwrap().push((auth, json.clone()));
                    let text = json
                        .get("text")
                        .and_then(|t| t.get("body"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if text == "fail400" {
                        return (
                            axum::http::StatusCode::BAD_REQUEST,
                            axum::Json(serde_json::json!({"error": {
                                "message": "Re-engagement message",
                                "type": "OAuthException", "code": 131047,
                                "error_subcode": 0, "fbtrace_id": "trace400"
                            }})),
                        );
                    }
                    if text == "fail500" {
                        let mut n = fs.lock().unwrap();
                        *n += 1;
                        if *n < 3 {
                            return (
                                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(serde_json::json!({"error": {
                                    "message": "boom", "code": 1, "fbtrace_id": "trace500"
                                }})),
                            );
                        }
                    }
                    let n = gc.lock().unwrap().len();
                    (
                        axum::http::StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "messaging_product": "whatsapp",
                            "contacts": [{"input": "+6281234567890", "wa_id": "6281234567890"}],
                            "messages": [{"id": format!("wamid.out{n}")}]
                        })),
                    )
                }
            },
        ),
    );
    let app = app
        .route(
            "/v27.0/oauth/access_token",
            axum::routing::get(move |uri: axum::http::Uri| {
                let ec = ec1.clone();
                async move {
                    ec.lock().unwrap().push(format!(
                        "GET oauth/access_token?{}",
                        uri.query().unwrap_or("")
                    ));
                    axum::Json(serde_json::json!({
                        "access_token": "BISU-TOKEN-9999", "token_type": "bearer"
                    }))
                }
            }),
        )
        .route(
            "/v27.0/{waba_id}/subscribed_apps",
            axum::routing::post(
                move |axum::extract::Path(waba_id): axum::extract::Path<String>,
                      headers: axum::http::HeaderMap| {
                    let ec = ec2.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        ec.lock()
                            .unwrap()
                            .push(format!("POST {waba_id}/subscribed_apps {auth}"));
                        axum::Json(serde_json::json!({"success": true}))
                    }
                },
            ),
        )
        .route(
            "/v27.0/{phone_number_id}/register",
            axum::routing::post(
                move |axum::extract::Path(pn): axum::extract::Path<String>,
                      body: axum::body::Bytes| {
                    let ec = ec3.clone();
                    async move {
                        ec.lock().unwrap().push(format!(
                            "POST {pn}/register {}",
                            String::from_utf8_lossy(&body)
                        ));
                        axum::Json(serde_json::json!({"success": true}))
                    }
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let graph_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let server = start_server(&[
        (
            "WA_ENCRYPTION_KEY",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        (
            "WA_CLOUD_GRAPH_BASE",
            &format!("http://127.0.0.1:{graph_port}"),
        ),
        ("WA_CLOUD_ALLOW_CUSTOM_BASE", "true"),
        ("WA_CLOUD_RETRY_BASE_MS", "10"),
        ("WA_META_APP_ID", "1234567890"),
        ("WA_META_CONFIG_ID", "9876543210"),
        ("WA_META_APP_SECRET", "meta-app-secret"),
    ])
    .await;

    // Create official account + config; secrets masked, never echoed.
    let (status, account) = api(
        &server,
        "POST",
        "/api/v1/accounts",
        Some(serde_json::json!({"id": "official", "name": "Official", "engine": "cloud"})),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(account["engine"], "cloud");
    let (status, view) = api(
        &server,
        "PUT",
        "/api/v1/accounts/official/cloud",
        Some(serde_json::json!({
            "phone_number_id": "111222333",
            "waba_id": "444555666",
            "access_token": "SECRETTOKEN1234",
            "app_secret": "app-secret-xyz",
            "verify_token": "verify-me-123"
        })),
    )
    .await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["official"], true);
    assert_eq!(view["access_token_last4"], "…1234");
    assert!(!view.to_string().contains("SECRETTOKEN1234"));
    assert!(!view.to_string().contains("app-secret-xyz"));
    let (status, view) = api(&server, "GET", "/api/v1/accounts/official/cloud", None).await;
    assert_eq!(status, 200);
    assert!(!view.to_string().contains("SECRETTOKEN"));

    // Meta webhook verification handshake.
    let resp = client()
        .get(format!(
            "{}/webhooks/meta?hub.mode=subscribe&hub.verify_token=verify-me-123&hub.challenge=CH42",
            server.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(resp.text().await.unwrap(), "CH42");
    let resp = client()
        .get(format!(
            "{}/webhooks/meta?hub.mode=subscribe&hub.verify_token=wrong&hub.challenge=CH42",
            server.base
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 403);

    // Free-form text outside the 24h window: 409, Graph never called.
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/messages",
        Some(serde_json::json!({"to": "6281234567890", "text": "hello"})),
    )
    .await;
    assert_eq!(status, 409, "{err}");
    assert_eq!(err["error"]["code"], "window_closed");
    assert_eq!(graph_calls.lock().unwrap().len(), 0);

    // Business-initiated template without recorded opt-in: 409, no Graph call.
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/messages/template",
        Some(serde_json::json!({
            "to": "6281234567890", "name": "hello_world", "language": "en_US"
        })),
    )
    .await;
    assert_eq!(status, 409, "{err}");
    assert_eq!(err["error"]["code"], "opt_in_required");
    assert_eq!(graph_calls.lock().unwrap().len(), 0);
    // Record opt-in with source + evidence note, then list it back.
    let (status, consent) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/consents",
        Some(serde_json::json!({
            "to": "+6281234567890", "status": "opted_in",
            "source": "website_form", "note": "checkout checkbox"
        })),
    )
    .await;
    assert_eq!(status, 201, "{consent}");
    assert_eq!(consent["status"], "opted_in");
    assert_eq!(consent["source"], "website_form");
    let (_, consents) = api(&server, "GET", "/api/v1/accounts/official/consents", None).await;
    assert_eq!(consents.as_array().unwrap().len(), 1);

    // Template works outside the window; idempotency prevents double-send.
    let send_template = |key: &str| {
        let base = server.base.clone();
        let key = key.to_string();
        async move {
            let resp = client()
                .post(format!("{base}/api/v1/accounts/official/messages/template"))
                .header("authorization", format!("Bearer {ADMIN_KEY}"))
                .header("idempotency-key", key)
                .json(&serde_json::json!({
                    "to": "6281234567890", "name": "hello_world", "language": "en_US"
                }))
                .send()
                .await
                .unwrap();
            let status = resp.status().as_u16();
            let json: serde_json::Value = resp.json().await.unwrap();
            (status, json)
        }
    };
    let (status, msg) = send_template("tpl-1").await;
    assert_eq!(status, 201, "{msg}");
    assert!(msg["message_id"].as_str().unwrap().starts_with("wamid."));
    let template_wamid = msg["message_id"].as_str().unwrap().to_string();
    let (status, again) = send_template("tpl-1").await;
    assert_eq!(status, 200);
    assert_eq!(again["message_id"], template_wamid);
    {
        let calls = graph_calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "idempotent retry must not re-send");
        assert_eq!(calls[0].0, "Bearer SECRETTOKEN1234");
        assert_eq!(calls[0].1["type"], "template");
        assert_eq!(calls[0].1["to"], "+6281234567890");
        assert_eq!(calls[0].1["template"]["name"], "hello_world");
        assert_eq!(calls[0].1["template"]["language"]["code"], "en_US");
    }

    // Inbound Meta webhook: bad signature 401, good signature stored,
    // duplicate delivery deduped by wamid.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payload = serde_json::json!({
        "object": "whatsapp_business_account",
        "entry": [{"id": "444555666", "changes": [{
            "field": "messages",
            "value": {
                "messaging_product": "whatsapp",
                "metadata": {"display_phone_number": "15550001", "phone_number_id": "111222333"},
                "contacts": [{"profile": {"name": "Budi"}, "wa_id": "6281234567890"}],
                "messages": [{
                    "from": "6281234567890", "id": "wamid.in1",
                    "timestamp": now.to_string(), "type": "text",
                    "text": {"body": "halo resmi"}
                }]
            }
        }]}]
    });
    let body = serde_json::to_vec(&payload).unwrap();
    let sign = |secret: &[u8], body: &[u8]| -> String {
        use hmac::Mac;
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(secret).unwrap();
        mac.update(body);
        let hex: String = mac
            .finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("sha256={hex}")
    };
    let post_meta = |sig: String, body: Vec<u8>| {
        let base = server.base.clone();
        async move {
            let resp = client()
                .post(format!("{base}/webhooks/meta"))
                .header("content-type", "application/json")
                .header("x-hub-signature-256", sig)
                .body(body)
                .send()
                .await
                .unwrap();
            let status = resp.status().as_u16();
            let json: serde_json::Value = resp.json().await.unwrap_or_default();
            (status, json)
        }
    };
    let (status, _) = post_meta(sign(b"wrong-secret", &body), body.clone()).await;
    assert_eq!(status, 401);
    let (status, res) = post_meta(sign(b"app-secret-xyz", &body), body.clone()).await;
    assert_eq!(status, 200, "{res}");
    assert_eq!(res["processed"]["messages"], 1);
    let (status, res) = post_meta(sign(b"app-secret-xyz", &body), body.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(res["processed"]["duplicates"], 1);

    // Window now open: chats show it, free-form text sends.
    let (_, chats) = api(&server, "GET", "/api/v1/accounts/official/chats", None).await;
    assert_eq!(chats[0]["window_open"], true);
    let (status, msg) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/messages",
        Some(serde_json::json!({"to": "6281234567890", "text": "balasan resmi"})),
    )
    .await;
    assert_eq!(status, 201, "{msg}");

    // Meta 4xx: mapped error, exactly one Graph call (no retry).
    let before = graph_calls.lock().unwrap().len();
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/messages",
        Some(serde_json::json!({"to": "6281234567890", "text": "fail400"})),
    )
    .await;
    assert_eq!(status, 422);
    assert!(err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("code=131047"));
    assert!(!err.to_string().contains("SECRETTOKEN"));
    assert_eq!(graph_calls.lock().unwrap().len(), before + 1);

    // Meta 5xx: bounded retry then success (3 Graph calls).
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/messages",
        Some(serde_json::json!({"to": "6281234567890", "text": "fail500"})),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(graph_calls.lock().unwrap().len(), before + 1 + 3);

    // Media by link, mark-read and typing indicator payloads.
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/messages",
        Some(serde_json::json!({
            "to": "6281234567890", "kind": "image",
            "media_url": "https://example.com/photo.jpg", "caption": "foto"
        })),
    )
    .await;
    assert_eq!(status, 201);
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/read",
        Some(serde_json::json!({"chat_jid": "6281234567890@s.whatsapp.net"})),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/presence",
        Some(serde_json::json!({"to": "6281234567890", "state": "composing"})),
    )
    .await;
    assert_eq!(status, 200);
    {
        let calls = graph_calls.lock().unwrap();
        let bodies: Vec<&serde_json::Value> = calls.iter().map(|c| &c.1).collect();
        assert!(bodies.iter().any(|b| b["type"] == "image"
            && b["image"]["link"] == "https://example.com/photo.jpg"
            && b["image"]["caption"] == "foto"));
        assert!(bodies
            .iter()
            .any(|b| b["status"] == "read" && b["message_id"] == "wamid.in1"));
        assert!(bodies
            .iter()
            .any(|b| b["typing_indicator"]["type"] == "text"));
    }

    // Status webhook updates the template message to delivered.
    let payload = serde_json::json!({
        "object": "whatsapp_business_account",
        "entry": [{"id": "444555666", "changes": [{
            "field": "messages",
            "value": {
                "metadata": {"phone_number_id": "111222333"},
                "statuses": [{
                    "id": template_wamid, "status": "delivered",
                    "timestamp": now.to_string(), "recipient_id": "6281234567890"
                }]
            }
        }]}]
    });
    let body = serde_json::to_vec(&payload).unwrap();
    let (status, res) = post_meta(sign(b"app-secret-xyz", &body), body).await;
    assert_eq!(status, 200);
    assert_eq!(res["processed"]["statuses"], 1);
    let (_, messages) = api(
        &server,
        "GET",
        "/api/v1/accounts/official/chats/6281234567890%40s.whatsapp.net/messages",
        None,
    )
    .await;
    let arr = messages.as_array().unwrap();
    assert!(arr
        .iter()
        .any(|m| m["message_id"] == template_wamid && m["status"] == "delivered"));
    assert_eq!(
        arr.iter()
            .filter(|m| m["message_id"] == "wamid.in1")
            .count(),
        1,
        "duplicate webhook must not duplicate the message"
    );

    // Inbound official call webhook drives the call state machine.
    let call_payload = |event: &str| {
        serde_json::to_vec(&serde_json::json!({
            "object": "whatsapp_business_account",
            "entry": [{"id": "444555666", "changes": [{
                "field": "calls",
                "value": {
                    "metadata": {"phone_number_id": "111222333"},
                    "calls": [{"id": "call-meta-1", "from": "6281234567890",
                               "to": "15550001", "event": event,
                               "timestamp": now.to_string()}]
                }
            }]}]
        }))
        .unwrap()
    };
    let body = call_payload("connect");
    let (status, res) = post_meta(sign(b"app-secret-xyz", &body), body).await;
    assert_eq!(status, 200);
    assert_eq!(res["processed"]["calls"], 1);
    let (_, calls) = api(&server, "GET", "/api/v1/accounts/official/calls", None).await;
    assert_eq!(calls[0]["id"], "call-meta-1");
    assert_eq!(calls[0]["state"], "ringing");
    assert_eq!(calls[0]["direction"], "incoming");
    let body = call_payload("terminate");
    let (status, _) = post_meta(sign(b"app-secret-xyz", &body), body).await;
    assert_eq!(status, 200);
    let (_, calls) = api(&server, "GET", "/api/v1/accounts/official/calls", None).await;
    assert_eq!(calls[0]["state"], "ended");

    // Routing: a second cloud account receives only its own number's events.
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts",
        Some(serde_json::json!({"id": "official2", "name": "Official 2", "engine": "cloud"})),
    )
    .await;
    assert_eq!(status, 201);
    let (status, _) = api(
        &server,
        "PUT",
        "/api/v1/accounts/official2/cloud",
        Some(serde_json::json!({
            "phone_number_id": "999888777", "access_token": "TOKEN2SECRET",
            "app_secret": "app-secret-2", "verify_token": "verify-2"
        })),
    )
    .await;
    assert_eq!(status, 200);
    let payload = serde_json::json!({
        "object": "whatsapp_business_account",
        "entry": [{"id": "x", "changes": [{
            "field": "messages",
            "value": {
                "metadata": {"phone_number_id": "999888777"},
                "messages": [{
                    "from": "628999888777", "id": "wamid.in2",
                    "timestamp": now.to_string(), "type": "text",
                    "text": {"body": "untuk akun dua"}
                }]
            }
        }]}]
    });
    let body = serde_json::to_vec(&payload).unwrap();
    let (status, _) = post_meta(sign(b"app-secret-2", &body), body).await;
    assert_eq!(status, 200);
    let (_, chats2) = api(&server, "GET", "/api/v1/accounts/official2/chats", None).await;
    assert_eq!(chats2.as_array().unwrap().len(), 1);
    assert_eq!(chats2[0]["last_body"], "untuk akun dua");
    // User-initiated inbound records implicit opt-in automatically.
    let (_, consents2) = api(&server, "GET", "/api/v1/accounts/official2/consents", None).await;
    assert_eq!(consents2[0]["status"], "opted_in");
    assert_eq!(consents2[0]["source"], "inbound_message");

    // STOP keyword opts out immediately; further templates are blocked.
    let payload = serde_json::json!({
        "object": "whatsapp_business_account",
        "entry": [{"id": "444555666", "changes": [{
            "field": "messages",
            "value": {
                "metadata": {"phone_number_id": "111222333"},
                "messages": [{
                    "from": "6281234567890", "id": "wamid.stop1",
                    "timestamp": now.to_string(), "type": "text",
                    "text": {"body": "BERHENTI"}
                }]
            }
        }]}]
    });
    let body = serde_json::to_vec(&payload).unwrap();
    let (status, _) = post_meta(sign(b"app-secret-xyz", &body), body).await;
    assert_eq!(status, 200);
    let (_, consents) = api(&server, "GET", "/api/v1/accounts/official/consents", None).await;
    assert_eq!(consents[0]["status"], "opted_out");
    assert_eq!(consents[0]["source"], "inbound_keyword");
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/messages/template",
        Some(serde_json::json!({
            "to": "6281234567890", "name": "hello_world", "language": "en_US"
        })),
    )
    .await;
    assert_eq!(status, 409, "{err}");
    assert_eq!(err["error"]["code"], "opt_in_required");

    // A later ordinary inbound does NOT silently reverse an explicit opt-out.
    let payload = serde_json::json!({
        "object": "whatsapp_business_account",
        "entry": [{"id": "444555666", "changes": [{
            "field": "messages",
            "value": {
                "metadata": {"phone_number_id": "111222333"},
                "messages": [{
                    "from": "6281234567890", "id": "wamid.afterstop",
                    "timestamp": now.to_string(), "type": "text",
                    "text": {"body": "halo lagi"}
                }]
            }
        }]}]
    });
    let body = serde_json::to_vec(&payload).unwrap();
    let (status, _) = post_meta(sign(b"app-secret-xyz", &body), body).await;
    assert_eq!(status, 200);
    let (_, consents) = api(&server, "GET", "/api/v1/accounts/official/consents", None).await;
    assert_eq!(consents[0]["status"], "opted_out");

    // Embedded Signup completion against the mock Graph API: code exchange,
    // webhook subscription and number registration, config stored masked.
    let (status, cfg) = api(&server, "GET", "/api/v1/embedded-signup/config", None).await;
    assert_eq!(status, 200);
    assert_eq!(cfg["enabled"], true);
    assert_eq!(cfg["app_id"], "1234567890");
    assert!(!cfg.to_string().contains("meta-app-secret"));
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts",
        Some(serde_json::json!({"id": "embedded", "name": "Embedded", "engine": "cloud"})),
    )
    .await;
    assert_eq!(status, 201);
    let (status, done) = api(
        &server,
        "POST",
        "/api/v1/embedded-signup/complete",
        Some(serde_json::json!({
            "account_id": "embedded", "code": "auth-code-1",
            "waba_id": "555666777", "phone_number_id": "222333444",
            "pin": "123456"
        })),
    )
    .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["subscribed"], true);
    assert_eq!(done["registered"], true);
    assert!(done["verify_token"]
        .as_str()
        .unwrap()
        .starts_with("wa-verify-"));
    assert!(!done.to_string().contains("BISU-TOKEN"));
    {
        let calls = embedded_calls.lock().unwrap();
        assert!(
            calls.iter().any(|c| c.contains("oauth/access_token")),
            "{calls:?}"
        );
        assert!(
            calls
                .iter()
                .any(|c| c.contains("555666777/subscribed_apps")),
            "{calls:?}"
        );
        assert!(
            calls.iter().any(|c| c.contains("222333444/register")),
            "{calls:?}"
        );
    }
    let (status, view) = api(&server, "GET", "/api/v1/accounts/embedded/cloud", None).await;
    assert_eq!(status, 200);
    assert_eq!(view["phone_number_id"], "222333444");
    assert!(!view.to_string().contains("BISU-TOKEN"));

    // Audit log never contains the access token.
    let (_, audit) = api(&server, "GET", "/api/v1/audit?limit=100", None).await;
    assert!(!audit.to_string().contains("SECRETTOKEN"));
    assert!(!audit.to_string().contains("app-secret"));
}

fn wrong_code(code: &str) -> String {
    let mut chars: Vec<char> = code.chars().collect();
    chars[0] = if chars[0] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

#[tokio::test]
async fn otp_mock_website_flow() {
    let server = start_server(&[
        ("WA_OTP_COOLDOWN_SECONDS", "0"),
        ("WA_OTP_PEPPER", "test-pepper"),
    ])
    .await;
    connected_account(&server, "sales").await;

    // Cloud account without an Authentication template configured: clear 422.
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts",
        Some(serde_json::json!({"id": "official", "name": "Official", "engine": "cloud"})),
    )
    .await;
    assert_eq!(status, 201);
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/otp",
        Some(serde_json::json!({"to": "+6281234567890", "purpose": "login"})),
    )
    .await;
    assert_eq!(status, 422, "{err}");
    assert_eq!(err["error"]["code"], "otp_template_not_configured");

    // Create -> demo_code (mock only) -> wrong 401 -> correct 200 -> reuse 401.
    let (status, created) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp",
        Some(serde_json::json!({"to": "+62 812-3456-7890", "purpose": "login"})),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let challenge_id = created["challenge_id"].as_str().unwrap().to_string();
    let code = created["demo_code"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
    assert_eq!(created["ttl_seconds"], 300);
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp/verify",
        Some(serde_json::json!({"challenge_id": challenge_id, "code": wrong_code(&code)})),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(err["error"]["code"], "otp_invalid");
    let (status, verified) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp/verify",
        Some(serde_json::json!({"challenge_id": challenge_id, "code": code})),
    )
    .await;
    assert_eq!(status, 200, "{verified}");
    assert_eq!(verified["verified"], true);
    assert_eq!(verified["phone"], "+6281234567890");
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp/verify",
        Some(serde_json::json!({"challenge_id": challenge_id, "code": code})),
    )
    .await;
    assert_eq!(status, 401, "single use");

    // A new challenge invalidates the older open one for phone+purpose.
    let (_, first) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp",
        Some(serde_json::json!({"to": "+6281234567890", "purpose": "login"})),
    )
    .await;
    let (_, second) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp",
        Some(serde_json::json!({"to": "+6281234567890", "purpose": "login"})),
    )
    .await;
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp/verify",
        Some(serde_json::json!({
            "challenge_id": first["challenge_id"], "code": first["demo_code"]
        })),
    )
    .await;
    assert_eq!(status, 401, "superseded challenge must not verify");
    // Verify by phone+purpose resolves the newest challenge.
    let (status, verified) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp/verify",
        Some(serde_json::json!({
            "to": "+6281234567890", "purpose": "login", "code": second["demo_code"]
        })),
    )
    .await;
    assert_eq!(status, 200, "{verified}");

    // Attempt budget: 4x 401, 5th locks with 429, correct code then refused.
    let (_, created) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp",
        Some(serde_json::json!({"to": "+6281234567890", "purpose": "reset"})),
    )
    .await;
    let reset_code = created["demo_code"].as_str().unwrap().to_string();
    for attempt in 1..=5 {
        let (status, err) = api(
            &server,
            "POST",
            "/api/v1/accounts/sales/otp/verify",
            Some(serde_json::json!({
                "challenge_id": created["challenge_id"], "code": wrong_code(&reset_code)
            })),
        )
        .await;
        if attempt < 5 {
            assert_eq!(status, 401, "attempt {attempt}: {err}");
        } else {
            assert_eq!(status, 429, "attempt {attempt}: {err}");
            assert_eq!(err["error"]["code"], "otp_locked");
        }
    }
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp/verify",
        Some(serde_json::json!({
            "challenge_id": created["challenge_id"], "code": reset_code
        })),
    )
    .await;
    assert_eq!(status, 429, "locked challenge refuses even the right code");

    // Expiry: force expires_at into the past, verify -> 410 otp_expired.
    let (_, created) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp",
        Some(serde_json::json!({"to": "+6281234567890", "purpose": "register"})),
    )
    .await;
    {
        let db = rusqlite::Connection::open(server.data_dir.join("wa-rust-api.db")).unwrap();
        db.execute(
            "UPDATE otp_challenges SET expires_at=0 WHERE id=?1",
            rusqlite::params![created["challenge_id"].as_str().unwrap()],
        )
        .unwrap();
        // Stored value is a hash, never the plaintext code.
        let stored: String = db
            .query_row(
                "SELECT code_hash FROM otp_challenges WHERE id=?1",
                rusqlite::params![created["challenge_id"].as_str().unwrap()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored.len(), 64);
        assert_ne!(stored, created["demo_code"].as_str().unwrap());
    }
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp/verify",
        Some(serde_json::json!({
            "challenge_id": created["challenge_id"], "code": created["demo_code"]
        })),
    )
    .await;
    assert_eq!(status, 410, "{err}");
    assert_eq!(err["error"]["code"], "otp_expired");

    // Opted-out contact: refused even though OTP is user-requested.
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/consents",
        Some(serde_json::json!({
            "to": "+6289999999999", "status": "opted_out", "source": "inbound_keyword"
        })),
    )
    .await;
    assert_eq!(status, 201);
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp",
        Some(serde_json::json!({"to": "+6289999999999", "purpose": "login"})),
    )
    .await;
    assert_eq!(status, 409, "{err}");
    assert_eq!(err["error"]["code"], "opted_out");

    // Invalid purpose rejected.
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/sales/otp",
        Some(serde_json::json!({"to": "+6281234567890", "purpose": "Login!"})),
    )
    .await;
    assert_eq!(status, 400);

    // Audit log carries challenge ids, never codes.
    let (_, audit) = api(&server, "GET", "/api/v1/audit?limit=100", None).await;
    for entry in audit.as_array().unwrap() {
        let detail = entry["detail"].as_str().unwrap_or("");
        assert!(!detail.contains(&code), "audit leaked code: {entry}");
    }
    assert!(audit.to_string().contains("otp.sent"));
    assert!(audit.to_string().contains("otp.verified"));
}

#[tokio::test]
async fn otp_cloud_authentication_template_and_cooldown() {
    let graph_calls: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let gc = graph_calls.clone();
    let app = axum::Router::new().route(
        "/v27.0/{phone_number_id}/messages",
        axum::routing::post(move |body: axum::body::Bytes| {
            let gc = gc.clone();
            async move {
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                gc.lock().unwrap().push(json);
                axum::Json(serde_json::json!({
                    "messaging_product": "whatsapp",
                    "messages": [{"id": "wamid.otp1"}]
                }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let graph_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let server = start_server(&[
        (
            "WA_ENCRYPTION_KEY",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ),
        (
            "WA_CLOUD_GRAPH_BASE",
            &format!("http://127.0.0.1:{graph_port}"),
        ),
        ("WA_CLOUD_ALLOW_CUSTOM_BASE", "true"),
        ("WA_OTP_TEMPLATE_NAME", "otp_login"),
        ("WA_OTP_TEMPLATE_LANGUAGE", "id"),
        ("WA_OTP_PEPPER", "test-pepper"),
    ])
    .await;
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts",
        Some(serde_json::json!({"id": "official", "name": "Official", "engine": "cloud"})),
    )
    .await;
    assert_eq!(status, 201);
    let (status, _) = api(
        &server,
        "PUT",
        "/api/v1/accounts/official/cloud",
        Some(serde_json::json!({
            "phone_number_id": "111222333", "waba_id": "444555666",
            "access_token": "SECRETTOKEN1234", "app_secret": "app-secret-xyz",
            "verify_token": "verify-me-123"
        })),
    )
    .await;
    assert_eq!(status, 200);

    // No consent record at all: user-requested OTP is not blocked by the
    // marketing opt-in guard. Response contains no code.
    let (status, created) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/otp",
        Some(serde_json::json!({"to": "+6281234567890", "purpose": "login"})),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    assert!(created.get("demo_code").is_none(), "{created}");
    assert!(created.get("code").is_none(), "{created}");

    // Exact Authentication template payload reached Graph.
    let code = {
        let calls = graph_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        let payload = &calls[0];
        assert_eq!(payload["type"], "template");
        assert_eq!(payload["to"], "+6281234567890");
        assert_eq!(payload["template"]["name"], "otp_login");
        assert_eq!(payload["template"]["language"]["code"], "id");
        let components = payload["template"]["components"].as_array().unwrap();
        assert_eq!(components.len(), 2);
        assert_eq!(components[0]["type"], "body");
        let body_code = components[0]["parameters"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(body_code.len(), 6);
        assert_eq!(components[1]["type"], "button");
        assert_eq!(components[1]["sub_type"], "url");
        assert_eq!(components[1]["index"], "0");
        assert_eq!(components[1]["parameters"][0]["text"], body_code);
        body_code
    };
    assert!(!created.to_string().contains(&code));

    // Immediate resend: 429 otp_cooldown, Graph not called again.
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/otp",
        Some(serde_json::json!({"to": "+6281234567890", "purpose": "login"})),
    )
    .await;
    assert_eq!(status, 429, "{err}");
    assert_eq!(err["error"]["code"], "otp_cooldown");
    assert!(err["error"]["retry_after"].as_i64().unwrap() > 0);
    assert_eq!(graph_calls.lock().unwrap().len(), 1);

    // Verify with the code Meta received; single use.
    let (status, verified) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/otp/verify",
        Some(serde_json::json!({"challenge_id": created["challenge_id"], "code": code})),
    )
    .await;
    assert_eq!(status, 200, "{verified}");
    assert_eq!(verified["verified"], true);
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/otp/verify",
        Some(serde_json::json!({"challenge_id": created["challenge_id"], "code": code})),
    )
    .await;
    assert_eq!(status, 401);

    // Opted-out contact refused before Graph.
    let (status, _) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/consents",
        Some(serde_json::json!({
            "to": "+6289999999999", "status": "opted_out", "source": "inbound_keyword"
        })),
    )
    .await;
    assert_eq!(status, 201);
    let (status, err) = api(
        &server,
        "POST",
        "/api/v1/accounts/official/otp",
        Some(serde_json::json!({"to": "+6289999999999", "purpose": "login"})),
    )
    .await;
    assert_eq!(status, 409, "{err}");
    assert_eq!(err["error"]["code"], "opted_out");
    assert_eq!(graph_calls.lock().unwrap().len(), 1);

    // Code appears nowhere in audit details or stored message bodies.
    let (_, audit) = api(&server, "GET", "/api/v1/audit?limit=100", None).await;
    for entry in audit.as_array().unwrap() {
        assert!(
            !entry["detail"].as_str().unwrap_or("").contains(&code),
            "audit leaked code: {entry}"
        );
    }
    let (_, messages) = api(
        &server,
        "GET",
        "/api/v1/accounts/official/chats/6281234567890%40s.whatsapp.net/messages",
        None,
    )
    .await;
    assert!(!messages.to_string().contains(&code), "{messages}");
    assert!(messages.to_string().contains("authentication"));
}
