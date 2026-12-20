//! HTTP layer: REST API, embedded UI, auth, rate limiting, security headers.

use crate::db::{Account, ApiKeyRow, ChatwootConfigRow, CloudConfigRow, Webhook};
use crate::state::AppState;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq)]
pub enum Scope {
    Read,
    Write,
    Admin,
}

#[derive(Clone, Debug)]
pub struct AuthInfo {
    pub actor: String,
    pub scopes: Vec<Scope>,
    pub via_cookie: bool,
}

impl AuthInfo {
    fn has(&self, need: &Scope) -> bool {
        self.scopes.iter().any(|s| {
            matches!(
                (s, need),
                (Scope::Admin, _)
                    | (Scope::Write, Scope::Write | Scope::Read)
                    | (Scope::Read, Scope::Read)
            )
        })
    }
}

#[derive(Clone)]
pub struct RequestId(pub String);

pub struct Ctx {
    pub auth: AuthInfo,
    pub req_id: String,
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for Ctx {
    type Rejection = ApiError;
    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        let req_id = parts
            .extensions
            .get::<RequestId>()
            .map(|r| r.0.clone())
            .unwrap_or_else(|| crate::util::random_hex(8));
        let auth = parts.extensions.get::<AuthInfo>().cloned().ok_or_else(|| {
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "authentication required",
                &req_id,
            )
        })?;
        Ok(Ctx { auth, req_id })
    }
}

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    req_id: String,
    retry_after: Option<i64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: &str, req_id: &str) -> Self {
        ApiError {
            status,
            code,
            message: message.to_string(),
            req_id: req_id.to_string(),
            retry_after: None,
        }
    }
    fn bad(msg: &str, req_id: &str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "bad_request", msg, req_id)
    }
    fn not_found(what: &str, req_id: &str) -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", what, req_id)
    }
    fn forbidden(req_id: &str) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "forbidden",
            "insufficient scope for this operation",
            req_id,
        )
    }
    /// Map engine error strings to precise HTTP semantics: a closed 24h
    /// window is a 409 the caller can act on (send a template instead).
    fn engine(msg: String, req_id: &str) -> Self {
        if let Some(rest) = msg.strip_prefix("window_closed:") {
            Self::new(StatusCode::CONFLICT, "window_closed", rest.trim(), req_id)
        } else if let Some(rest) = msg.strip_prefix("opt_in_required:") {
            Self::new(StatusCode::CONFLICT, "opt_in_required", rest.trim(), req_id)
        } else {
            Self::unprocessable(msg, req_id)
        }
    }
    fn unprocessable(msg: String, req_id: &str) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "engine_error",
            &msg,
            req_id,
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = serde_json::json!({
            "error": {"code": self.code, "message": self.message, "request_id": self.req_id}
        });
        if let Some(retry) = self.retry_after {
            body["error"]["retry_after"] = serde_json::json!(retry);
        }
        let mut resp = (self.status, Json(body)).into_response();
        if let Some(retry) = self.retry_after {
            if let Ok(v) = HeaderValue::from_str(&retry.to_string()) {
                resp.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        resp
    }
}

fn require(ctx: &Ctx, scope: Scope) -> Result<(), ApiError> {
    if ctx.auth.has(&scope) {
        Ok(())
    } else {
        Err(ApiError::forbidden(&ctx.req_id))
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ---------- middleware ----------

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' https://connect.facebook.net; \
             style-src 'self'; img-src 'self' data:; \
             connect-src 'self' https://graph.facebook.com https://www.facebook.com; \
             frame-src https://www.facebook.com https://web.facebook.com; \
             frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
        ),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(self), geolocation=()"),
    );
    resp
}

async fn request_id_and_metrics(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    state
        .metrics
        .http_requests
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() <= 64 && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
        .map(|v| v.to_string())
        .unwrap_or_else(|| crate::util::random_hex(8));
    req.extensions_mut().insert(RequestId(id.clone()));
    let mut resp = next.run(req).await;
    if let Ok(v) = HeaderValue::from_str(&id) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

/// Authenticate /api/v1 requests (API key or UI session cookie), enforce
/// CSRF for cookie mutations and per-key/IP rate limits.
async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let public = path == "/api/v1/openapi.json";
    if public {
        return next.run(req).await;
    }
    let req_id = req
        .extensions()
        .get::<RequestId>()
        .map(|r| r.0.clone())
        .unwrap_or_default();
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into());

    let headers = req.headers().clone();
    let api_key = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|v| v.trim().to_string())
        .or_else(|| {
            headers
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .map(|v| v.trim().to_string())
        });

    let auth: Option<AuthInfo> = if let Some(key) = api_key {
        authenticate_api_key(&state, &key)
    } else if let Some(token) = cookie_value(&headers, "wa_session") {
        let hash = crate::util::sha256_hex(&token);
        state.db.get_session_csrf(&hash).and_then(|csrf| {
            // CSRF: cookie-authenticated mutations must echo the token.
            let method_ok = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
            let csrf_ok = headers
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .map(|v| crate::util::ct_eq(v, &csrf))
                .unwrap_or(false);
            if method_ok || csrf_ok {
                Some(AuthInfo {
                    actor: "ui-admin".into(),
                    scopes: vec![Scope::Admin],
                    via_cookie: true,
                })
            } else {
                None
            }
        })
    } else {
        None
    };

    let Some(auth) = auth else {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "valid API key or UI session required",
            &req_id,
        )
        .into_response();
    };

    let bucket = if auth.via_cookie {
        format!("ip:{ip}")
    } else {
        format!("key:{}", auth.actor)
    };
    if let Err(retry) = state.rate_limiter.check(&bucket) {
        let mut resp = ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "rate limit exceeded",
            &req_id,
        )
        .into_response();
        resp.headers_mut().insert(
            header::RETRY_AFTER,
            HeaderValue::from_str(&retry.to_string()).unwrap(),
        );
        return resp;
    }

    req.extensions_mut().insert(auth);
    next.run(req).await
}

fn authenticate_api_key(state: &AppState, key: &str) -> Option<AuthInfo> {
    // Key format: wa_<prefix>_<secret>. Lookup by prefix, compare hashes
    // in constant time. High-entropy keys need no slow KDF.
    let rest = key.strip_prefix("wa_")?;
    let (prefix, _secret) = rest.split_once('_')?;
    let row = state.db.find_api_key_by_prefix(prefix)?;
    if row.revoked {
        return None;
    }
    if let Some(exp) = row.expires_at {
        if exp < crate::util::now_unix() {
            return None;
        }
    }
    if !crate::util::ct_eq(&crate::util::sha256_hex(key), &row.hash) {
        return None;
    }
    state.db.touch_api_key(&row.id);
    let scopes = row
        .scopes
        .iter()
        .filter_map(|s| match s.as_str() {
            "read" => Some(Scope::Read),
            "write" => Some(Scope::Write),
            "admin" => Some(Scope::Admin),
            _ => None,
        })
        .collect();
    Some(AuthInfo {
        actor: format!("api-key:{}", row.id),
        scopes,
        via_cookie: false,
    })
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        if let Some(v) = part.trim().strip_prefix(&format!("{name}=")) {
            return Some(v.to_string());
        }
    }
    None
}

// ---------- router ----------

pub fn router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/openapi.json", get(openapi))
        .route("/accounts", get(list_accounts).post(create_account))
        .route("/accounts/{id}", get(get_account).delete(delete_account))
        .route("/accounts/{id}/connect", post(connect_account))
        .route("/accounts/{id}/disconnect", post(disconnect_account))
        .route("/accounts/{id}/mock/connect", post(mock_connect))
        .route(
            "/accounts/{id}/consents",
            get(list_consents).post(record_consent),
        )
        .route("/embedded-signup/config", get(embedded_signup_config))
        .route("/embedded-signup/complete", post(embedded_signup_complete))
        .route("/accounts/{id}/mock/incoming", post(mock_incoming))
        .route("/accounts/{id}/messages", post(send_message))
        .route("/accounts/{id}/messages/template", post(send_template))
        .route("/accounts/{id}/otp", post(create_otp))
        .route("/accounts/{id}/otp/verify", post(verify_otp))
        .route(
            "/accounts/{id}/cloud",
            get(get_cloud_config)
                .put(put_cloud_config)
                .delete(delete_cloud_config),
        )
        .route("/accounts/{id}/chats", get(list_chats))
        .route("/accounts/{id}/chats/{jid}/messages", get(list_messages))
        .route("/accounts/{id}/presence", post(presence))
        .route("/accounts/{id}/read", post(mark_read))
        .route("/accounts/{id}/calls", get(list_calls).post(start_call))
        .route("/calls/{call_id}/end", post(call_end))
        .route("/calls/{call_id}/reject", post(call_reject))
        .route("/calls/{call_id}/accept", post(call_accept))
        .route("/webhooks", get(list_webhooks).post(create_webhook))
        .route("/webhooks/{id}", delete(delete_webhook))
        .route("/webhooks/{id}/deliveries", get(webhook_deliveries))
        .route("/api-keys", get(list_api_keys).post(create_api_key))
        .route("/api-keys/{id}", delete(revoke_api_key))
        .route("/chatwoot/status", get(chatwoot_status))
        .route("/accounts/{id}/chatwoot", put(put_chatwoot_config))
        .route("/audit", get(list_audit))
        .route("/events", get(sse_events))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    Router::new()
        .route("/", get(ui_index))
        .route("/ui", get(ui_index))
        .route("/ui/style.css", get(ui_css))
        .route("/ui/app.js", get(ui_js))
        .route("/ui/login", post(ui_login))
        .route("/ui/logout", post(ui_logout))
        .route("/ui/session", get(ui_session))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/chatwoot/webhook", post(chatwoot_webhook))
        .route(
            "/webhooks/meta",
            get(meta_webhook_get).post(meta_webhook_post),
        )
        .nest("/api/v1", api)
        .layer(axum::extract::DefaultBodyLimit::max(5 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_id_and_metrics,
        ))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

// ---------- UI / health / metrics ----------

async fn ui_index() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        include_str!("ui/index.html"),
    )
        .into_response()
}

async fn ui_css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("ui/style.css"),
    )
        .into_response()
}

async fn ui_js() -> Response {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("ui/app.js"),
    )
        .into_response()
}

async fn healthz() -> Json<serde_json::Value> {
    Json(serde_json::json!({"status": "ok", "version": env!("CARGO_PKG_VERSION")}))
}

async fn readyz(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let accounts = state.db.list_accounts();
    Json(serde_json::json!({
        "status": "ready",
        "engine": state.engine_kind_str(),
        "accounts": accounts.len(),
        "accounts_connected": accounts.iter().filter(|a| a.status == "connected").count(),
    }))
}

async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    use std::sync::atomic::Ordering::Relaxed;
    let m = &state.metrics;
    let accounts = state.db.list_accounts();
    let connected = accounts.iter().filter(|a| a.status == "connected").count();
    let body = format!(
        "# TYPE wa_http_requests_total counter\nwa_http_requests_total {}\n\
         # TYPE wa_messages_sent_total counter\nwa_messages_sent_total {}\n\
         # TYPE wa_messages_received_total counter\nwa_messages_received_total {}\n\
         # TYPE wa_webhook_delivered_total counter\nwa_webhook_delivered_total {}\n\
         # TYPE wa_webhook_failed_total counter\nwa_webhook_failed_total {}\n\
         # TYPE wa_webhook_dropped_total counter\nwa_webhook_dropped_total {}\n\
         # TYPE wa_calls_started_total counter\nwa_calls_started_total {}\n\
         # TYPE wa_accounts gauge\nwa_accounts {}\n\
         # TYPE wa_accounts_connected gauge\nwa_accounts_connected {}\n",
        m.http_requests.load(Relaxed),
        m.messages_sent.load(Relaxed),
        m.messages_received.load(Relaxed),
        m.webhook_delivered.load(Relaxed),
        m.webhook_failed.load(Relaxed),
        m.webhook_dropped.load(Relaxed),
        m.calls_started.load(Relaxed),
        accounts.len(),
        connected,
    );
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

#[derive(Deserialize)]
struct LoginBody {
    password: String,
}

async fn ui_login(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(body): Json<LoginBody>,
) -> Response {
    if state
        .login_limiter
        .check(&format!("login:{}", addr.ip()))
        .is_err()
    {
        return ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many login attempts",
            "",
        )
        .into_response();
    }
    let ok = if let Some(hash) = &state.cfg.admin_password_hash {
        use argon2::password_hash::{PasswordHash, PasswordVerifier};
        PasswordHash::new(hash)
            .map(|h| {
                argon2::Argon2::default()
                    .verify_password(body.password.as_bytes(), &h)
                    .is_ok()
            })
            .unwrap_or(false)
    } else if let Some(token) = &state.cfg.admin_token {
        crate::util::ct_eq(&body.password, token)
    } else if let Some(token) = &state.generated_admin_token {
        crate::util::ct_eq(&body.password, token)
    } else {
        false
    };
    if !ok {
        state
            .db
            .audit("ui", "login.failed", Some(&addr.ip().to_string()));
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid credentials",
            "",
        )
        .into_response();
    }
    let token = crate::util::random_hex(32);
    let csrf = crate::util::random_hex(16);
    state.db.create_session(
        &crate::util::sha256_hex(&token),
        &csrf,
        crate::util::now_unix() + 12 * 3600,
    );
    state.db.audit("ui-admin", "login.ok", None);
    let cookie = format!(
        "wa_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        12 * 3600
    );
    (
        [(header::SET_COOKIE, cookie)],
        Json(serde_json::json!({"ok": true, "csrf_token": csrf})),
    )
        .into_response()
}

async fn ui_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie_value(&headers, "wa_session") {
        state.db.delete_session(&crate::util::sha256_hex(&token));
    }
    (
        [(
            header::SET_COOKIE,
            "wa_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string(),
        )],
        Json(serde_json::json!({"ok": true})),
    )
        .into_response()
}

async fn ui_session(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie_value(&headers, "wa_session") {
        if let Some(csrf) = state.db.get_session_csrf(&crate::util::sha256_hex(&token)) {
            return Json(serde_json::json!({"authenticated": true, "csrf_token": csrf}))
                .into_response();
        }
    }
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "unauthorized",
        "not logged in",
        "",
    )
    .into_response()
}

async fn sse_events(
    State(state): State<Arc<AppState>>,
    _ctx: Ctx,
) -> Sse<impl futures::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.sse_tx.subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(msg) => return Some((Ok(Event::default().data(msg)), rx)),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

// ---------- accounts ----------

async fn list_accounts(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Read)?;
    Ok(Json(
        serde_json::to_value(state.db.list_accounts()).unwrap(),
    ))
}

#[derive(Deserialize)]
struct CreateAccount {
    id: Option<String>,
    name: String,
    phone: Option<String>,
    /// cloud (official, default) | mock (demo, never talks to WhatsApp).
    /// Per-account, so demo and official accounts can coexist.
    engine: Option<String>,
}

async fn create_account(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Json(body): Json<CreateAccount>,
) -> ApiResult<Response> {
    require(&ctx, Scope::Write)?;
    if body.name.trim().is_empty() || body.name.len() > 100 {
        return Err(ApiError::bad(
            "name is required (max 100 chars)",
            &ctx.req_id,
        ));
    }
    let id = body
        .id
        .unwrap_or_else(|| format!("acc-{}", crate::util::random_hex(4)));
    if !crate::util::valid_account_id(&id) {
        return Err(ApiError::bad(
            "id must be a lowercase slug [a-z0-9-_], max 64 chars",
            &ctx.req_id,
        ));
    }
    if state.db.get_account(&id).is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "conflict",
            "account id already exists",
            &ctx.req_id,
        ));
    }
    let engine = match body.engine.as_deref() {
        None => state.engine_kind_str().to_string(),
        Some(e @ ("mock" | "cloud")) => e.to_string(),
        Some(_) => {
            return Err(ApiError::bad(
                "engine must be cloud|mock (official-only; no linked-device engine)",
                &ctx.req_id,
            ))
        }
    };
    let now = crate::util::now_unix();
    let account = Account {
        id: id.clone(),
        name: body.name,
        phone: body.phone,
        status: "disconnected".into(),
        engine,
        created_at: now,
        updated_at: now,
    };
    state
        .db
        .create_account(&account)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    state.db.audit(&ctx.auth.actor, "account.create", Some(&id));
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(account).unwrap()),
    )
        .into_response())
}

async fn get_account(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Read)?;
    let account = state
        .db
        .get_account(&id)
        .ok_or_else(|| ApiError::not_found("account not found", &ctx.req_id))?;
    let official = account.engine == "cloud";
    let mut out = serde_json::to_value(account).unwrap();
    out["official"] = serde_json::json!(official);
    if official {
        out["cloud_config"] = match state.db.get_cloud_config(&id) {
            Some(row) => crate::cloud::cloud_config_view(&state.cfg, &row),
            None => serde_json::Value::Null,
        };
    }
    if let Some(engine) = state
        .engines
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .get(&id)
    {
        out["engine_kind"] = serde_json::json!(engine.kind());
        out["engine_connected"] = serde_json::json!(engine.is_connected());
    }
    Ok(Json(out))
}

async fn delete_account(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    if let Ok(engine) = state.get_or_create_engine(&id) {
        let _ = engine.disconnect().await;
    }
    state.drop_engine(&id);
    if !state.db.delete_account(&id) {
        return Err(ApiError::not_found("account not found", &ctx.req_id));
    }
    state.db.audit(&ctx.auth.actor, "account.delete", Some(&id));
    Ok(Json(serde_json::json!({"ok": true})))
}

fn must_account(state: &AppState, ctx: &Ctx, id: &str) -> ApiResult<Account> {
    state
        .db
        .get_account(id)
        .ok_or_else(|| ApiError::not_found("account not found", &ctx.req_id))
}

async fn connect_account(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    let engine = state
        .get_or_create_engine(&id)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    engine
        .connect()
        .await
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    state
        .db
        .audit(&ctx.auth.actor, "account.connect", Some(&id));
    // Give the engine a moment to emit its status before responding.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let account = must_account(&state, &ctx, &id)?;
    Ok(Json(serde_json::to_value(account).unwrap()))
}

async fn disconnect_account(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    let engine = state
        .get_or_create_engine(&id)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    engine
        .disconnect()
        .await
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let account = must_account(&state, &ctx, &id)?;
    Ok(Json(serde_json::to_value(account).unwrap()))
}

/// Demo endpoints: only for mock accounts; creates the demo engine on
/// first use so "Simulate connect" works without a prior Connect click.
fn demo_engine(
    state: &Arc<AppState>,
    ctx: &Ctx,
    id: &str,
) -> Result<Arc<crate::engine::MockEngine>, ApiError> {
    let account = must_account(state, ctx, id)?;
    if account.engine != "mock" {
        return Err(ApiError::bad(
            "demo endpoints are only available for mock (demo) accounts",
            &ctx.req_id,
        ));
    }
    state
        .get_or_create_engine(id)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    state
        .mocks
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .get(id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("demo engine unavailable", &ctx.req_id))
}

async fn mock_connect(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Write)?;
    let mock = demo_engine(&state, &ctx, &id)?;
    mock.simulate_connect().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let account = must_account(&state, &ctx, &id)?;
    Ok(Json(serde_json::to_value(account).unwrap()))
}

#[derive(Deserialize)]
struct MockIncoming {
    from: String,
    text: String,
}

async fn mock_incoming(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<MockIncoming>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    let from = crate::util::normalize_jid(&body.from)
        .ok_or_else(|| ApiError::bad("invalid from number/JID", &ctx.req_id))?;
    let mock = demo_engine(&state, &ctx, &id)?;
    mock.simulate_incoming(&from, &body.text).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    Ok(Json(serde_json::json!({"ok": true})))
}

// ---------- messaging ----------

#[derive(Deserialize)]
struct SendMessage {
    to: String,
    text: Option<String>,
    media_url: Option<String>,
    kind: Option<String>,
    caption: Option<String>,
}

async fn send_message(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SendMessage>,
) -> ApiResult<Response> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    let to = crate::util::normalize_jid(&body.to)
        .ok_or_else(|| ApiError::bad("invalid recipient number/JID", &ctx.req_id))?;
    if let Some(t) = &body.text {
        if t.is_empty() || t.len() > 65_536 {
            return Err(ApiError::bad("text must be 1..=65536 chars", &ctx.req_id));
        }
    }
    let media = match (&body.media_url, &body.kind) {
        (Some(url), Some(kind)) => {
            if !matches!(kind.as_str(), "image" | "video" | "audio" | "document") {
                return Err(ApiError::bad(
                    "kind must be image|video|audio|document",
                    &ctx.req_id,
                ));
            }
            crate::http_client::validate_outbound_url(url, state.cfg.allow_private_webhooks)
                .map_err(|e| ApiError::bad(&e, &ctx.req_id))?;
            Some((kind.as_str(), url.as_str(), body.caption.as_deref()))
        }
        (Some(_), None) => {
            return Err(ApiError::bad(
                "kind is required with media_url",
                &ctx.req_id,
            ))
        }
        _ => None,
    };
    if body.text.is_none() && media.is_none() {
        return Err(ApiError::bad("text or media_url is required", &ctx.req_id));
    }
    // Optional client idempotency: a retried request with the same
    // Idempotency-Key returns the original message instead of sending
    // (and, on the official engine, paying) twice.
    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .map(|v| format!("{id}:{v}"));
    if let Some(key) = &idem_key {
        if let Some(existing) = state.db.idempotency_lookup(key) {
            return Ok((
                StatusCode::OK,
                Json(serde_json::to_value(existing).unwrap()),
            )
                .into_response());
        }
    }
    let msg = state
        .send_message(&id, &to, body.text.as_deref(), media, "api")
        .await
        .map_err(|e| ApiError::engine(e, &ctx.req_id))?;
    if let Some(key) = &idem_key {
        state.db.idempotency_store(key, &id, msg.id);
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(msg).unwrap()),
    )
        .into_response())
}

// ---------- official cloud config + template + Meta webhook ----------

async fn get_cloud_config(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    must_account(&state, &ctx, &id)?;
    match state.db.get_cloud_config(&id) {
        Some(row) => Ok(Json(crate::cloud::cloud_config_view(&state.cfg, &row))),
        None => Err(ApiError::not_found(
            "cloud config not set for this account",
            &ctx.req_id,
        )),
    }
}

#[derive(Deserialize)]
struct PutCloudConfig {
    phone_number_id: String,
    waba_id: Option<String>,
    /// Omit to keep the stored secret (rotation is explicit).
    access_token: Option<String>,
    app_secret: Option<String>,
    verify_token: Option<String>,
}

async fn put_cloud_config(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<PutCloudConfig>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    let account = must_account(&state, &ctx, &id)?;
    let phone_number_id = body.phone_number_id.trim().to_string();
    if phone_number_id.is_empty()
        || phone_number_id.len() > 32
        || !phone_number_id.chars().all(|c| c.is_ascii_digit())
    {
        return Err(ApiError::bad(
            "phone_number_id must be the numeric Meta phone number ID",
            &ctx.req_id,
        ));
    }
    if let Some(other) = state.db.cloud_config_by_phone_number_id(&phone_number_id) {
        if other.account_id != id {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "conflict",
                "phone_number_id is already configured on another account",
                &ctx.req_id,
            ));
        }
    }
    let existing = state.db.get_cloud_config(&id);
    let encrypt =
        |plain: &Option<String>, old: Option<String>| -> Result<Option<String>, ApiError> {
            match plain {
                Some(p) if !p.trim().is_empty() => {
                    crate::config::encrypt_secret_strict(&state.cfg, p.trim())
                        .map(Some)
                        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))
                }
                _ => Ok(old),
            }
        };
    let access_token_stored = encrypt(
        &body.access_token,
        existing.as_ref().map(|r| r.access_token_stored.clone()),
    )?
    .ok_or_else(|| {
        ApiError::bad(
            "access_token is required when configuring cloud for the first time",
            &ctx.req_id,
        )
    })?;
    let now = crate::util::now_unix();
    let row = CloudConfigRow {
        account_id: id.clone(),
        phone_number_id,
        waba_id: body
            .waba_id
            .map(|w| w.trim().to_string())
            .filter(|w| !w.is_empty())
            .or_else(|| existing.as_ref().and_then(|r| r.waba_id.clone())),
        access_token_stored,
        app_secret_stored: encrypt(
            &body.app_secret,
            existing.as_ref().and_then(|r| r.app_secret_stored.clone()),
        )?,
        verify_token_stored: encrypt(
            &body.verify_token,
            existing
                .as_ref()
                .and_then(|r| r.verify_token_stored.clone()),
        )?,
        created_at: existing.as_ref().map(|r| r.created_at).unwrap_or(now),
        updated_at: now,
    };
    state
        .db
        .upsert_cloud_config(&row)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    if account.engine != "cloud" {
        state.db.set_account_engine(&id, "cloud");
        state.drop_engine(&id);
    }
    state.db.set_account_status(&id, "connected");
    state.db.audit(&ctx.auth.actor, "cloud.config", Some(&id));
    Ok(Json(crate::cloud::cloud_config_view(&state.cfg, &row)))
}

async fn delete_cloud_config(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    must_account(&state, &ctx, &id)?;
    if !state.db.delete_cloud_config(&id) {
        return Err(ApiError::not_found(
            "cloud config not set for this account",
            &ctx.req_id,
        ));
    }
    state.db.set_account_status(&id, "disconnected");
    state
        .db
        .audit(&ctx.auth.actor, "cloud.config.delete", Some(&id));
    Ok(Json(serde_json::json!({"ok": true})))
}

#[derive(Deserialize)]
struct SendTemplate {
    to: String,
    name: String,
    language: String,
    components: Option<serde_json::Value>,
}

async fn send_template(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<SendTemplate>,
) -> ApiResult<Response> {
    require(&ctx, Scope::Write)?;
    let account = must_account(&state, &ctx, &id)?;
    if account.engine != "cloud" {
        return Err(ApiError::bad(
            "template messages require an official cloud account",
            &ctx.req_id,
        ));
    }
    let to = crate::util::normalize_jid(&body.to)
        .ok_or_else(|| ApiError::bad("invalid recipient number/JID", &ctx.req_id))?;
    let name_ok = !body.name.is_empty()
        && body.name.len() <= 512
        && body
            .name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !name_ok {
        return Err(ApiError::bad(
            "template name must be lowercase [a-z0-9_]",
            &ctx.req_id,
        ));
    }
    let lang_ok = (2..=16).contains(&body.language.len())
        && body
            .language
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !lang_ok {
        return Err(ApiError::bad(
            "language must be a code like en_US or id",
            &ctx.req_id,
        ));
    }
    if let Some(c) = &body.components {
        if !c.is_array() {
            return Err(ApiError::bad(
                "components must be an array (Meta template components)",
                &ctx.req_id,
            ));
        }
    }
    let idem_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.len() <= 128)
        .map(|v| format!("{id}:template:{v}"));
    if let Some(key) = &idem_key {
        if let Some(existing) = state.db.idempotency_lookup(key) {
            return Ok((
                StatusCode::OK,
                Json(serde_json::to_value(existing).unwrap()),
            )
                .into_response());
        }
    }
    let msg = state
        .send_template(&id, &to, &body.name, &body.language, body.components, "api")
        .await
        .map_err(|e| ApiError::engine(e, &ctx.req_id))?;
    if let Some(key) = &idem_key {
        state.db.idempotency_store(key, &id, msg.id);
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(msg).unwrap()),
    )
        .into_response())
}

// ---------- website OTP (WhatsApp Authentication template) ----------

#[derive(Deserialize)]
struct CreateOtpBody {
    to: String,
    purpose: Option<String>,
    template_name: Option<String>,
    language: Option<String>,
    ttl_seconds: Option<i64>,
    label: Option<String>,
}

fn otp_error(e: crate::otp::OtpError, req_id: &str) -> ApiError {
    let mut err = ApiError::new(
        StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST),
        e.code,
        &e.message,
        req_id,
    );
    err.retry_after = e.retry_after;
    err
}

async fn create_otp(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<CreateOtpBody>,
) -> ApiResult<Response> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    let out = crate::otp::create_otp(
        &state,
        &ctx.auth.actor,
        &id,
        crate::otp::CreateOtp {
            to: body.to,
            purpose: body.purpose,
            template_name: body.template_name,
            language: body.language,
            ttl_seconds: body.ttl_seconds,
            label: body.label,
        },
    )
    .await
    .map_err(|e| otp_error(e, &ctx.req_id))?;
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

#[derive(Deserialize)]
struct VerifyOtpBody {
    challenge_id: Option<String>,
    to: Option<String>,
    purpose: Option<String>,
    code: String,
}

async fn verify_otp(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<VerifyOtpBody>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    let out = crate::otp::verify_otp(
        &state,
        &ctx.auth.actor,
        &id,
        crate::otp::VerifyOtp {
            challenge_id: body.challenge_id,
            to: body.to,
            purpose: body.purpose,
            code: body.code,
        },
    )
    .map_err(|e| otp_error(e, &ctx.req_id))?;
    Ok(Json(out))
}

#[derive(Deserialize)]
struct MetaVerifyQuery {
    #[serde(rename = "hub.mode")]
    mode: Option<String>,
    #[serde(rename = "hub.verify_token")]
    verify_token: Option<String>,
    #[serde(rename = "hub.challenge")]
    challenge: Option<String>,
}

async fn meta_webhook_get(
    State(state): State<Arc<AppState>>,
    Query(q): Query<MetaVerifyQuery>,
) -> Response {
    let (status, body) = crate::cloud::meta_webhook_verify(
        &state,
        q.mode.as_deref(),
        q.verify_token.as_deref(),
        q.challenge.as_deref(),
    );
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        body,
    )
        .into_response()
}

async fn meta_webhook_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let sig = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok());
    let (status, json) = crate::cloud::meta_webhook_post(&state, sig, &body);
    (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        Json(json),
    )
        .into_response()
}

// ---------- consents (opt-in / opt-out) + Embedded Signup ----------

async fn list_consents(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Read)?;
    must_account(&state, &ctx, &id)?;
    Ok(Json(
        serde_json::to_value(state.db.list_consents(&id)).unwrap(),
    ))
}

#[derive(Deserialize)]
struct RecordConsent {
    to: String,
    /// opted_in | opted_out
    status: String,
    source: Option<String>,
    note: Option<String>,
}

async fn record_consent(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<RecordConsent>,
) -> ApiResult<Response> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    if !matches!(body.status.as_str(), "opted_in" | "opted_out") {
        return Err(ApiError::bad(
            "status must be opted_in|opted_out",
            &ctx.req_id,
        ));
    }
    let to = crate::util::normalize_jid(&body.to)
        .ok_or_else(|| ApiError::bad("invalid recipient number/JID", &ctx.req_id))?;
    let source = body
        .source
        .filter(|s| !s.trim().is_empty() && s.len() <= 64)
        .unwrap_or_else(|| "manual".into());
    if body.note.as_ref().map(|n| n.len()).unwrap_or(0) > 500 {
        return Err(ApiError::bad("note max 500 chars", &ctx.req_id));
    }
    let consent = state
        .db
        .upsert_consent(&id, &to, &body.status, &source, body.note.as_deref());
    state.db.audit(
        &ctx.auth.actor,
        if body.status == "opted_in" {
            "contact.opt_in"
        } else {
            "contact.opt_out"
        },
        Some(&id),
    );
    state.dispatch_event(
        if body.status == "opted_in" {
            "contact.opt_in"
        } else {
            "contact.opt_out"
        },
        Some(&id),
        serde_json::to_value(&consent).unwrap_or_default(),
    );
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(consent).unwrap()),
    )
        .into_response())
}

async fn embedded_signup_config(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Read)?;
    let enabled = state.cfg.meta_app_id.is_some()
        && state.cfg.meta_config_id.is_some()
        && state.cfg.meta_app_secret.is_some();
    Ok(Json(serde_json::json!({
        "enabled": enabled,
        "app_id": state.cfg.meta_app_id,
        "config_id": state.cfg.meta_config_id,
        "graph_version": state.cfg.cloud_graph_version,
        "note": if enabled {
            "Embedded Signup is configured. Serving other businesses also requires Meta Tech Provider status (business verification + App Review)."
        } else {
            "Set WA_META_APP_ID, WA_META_CONFIG_ID and WA_META_APP_SECRET to enable Embedded Signup."
        },
    })))
}

#[derive(Deserialize)]
struct EmbeddedSignupComplete {
    account_id: String,
    code: String,
    waba_id: String,
    phone_number_id: String,
    pin: Option<String>,
    verify_token: Option<String>,
}

async fn embedded_signup_complete(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Json(body): Json<EmbeddedSignupComplete>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    must_account(&state, &ctx, &body.account_id)?;
    for (label, value) in [
        ("waba_id", &body.waba_id),
        ("phone_number_id", &body.phone_number_id),
    ] {
        if value.is_empty() || value.len() > 32 || !value.chars().all(|c| c.is_ascii_digit()) {
            return Err(ApiError::bad(
                &format!("{label} must be the numeric Meta ID"),
                &ctx.req_id,
            ));
        }
    }
    if body.code.trim().is_empty() || body.code.len() > 1024 {
        return Err(ApiError::bad("code is required", &ctx.req_id));
    }
    if let Some(pin) = &body.pin {
        if pin.len() != 6 || !pin.chars().all(|c| c.is_ascii_digit()) {
            return Err(ApiError::bad("pin must be 6 digits", &ctx.req_id));
        }
    }
    let out = crate::cloud::embedded_signup_complete(
        &state,
        crate::cloud::EmbeddedSignupInput {
            account_id: body.account_id,
            code: body.code,
            waba_id: body.waba_id,
            phone_number_id: body.phone_number_id,
            pin: body.pin,
            verify_token: body.verify_token,
        },
    )
    .await
    .map_err(|e| ApiError::engine(e, &ctx.req_id))?;
    Ok(Json(out))
}

async fn list_chats(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Read)?;
    must_account(&state, &ctx, &id)?;
    Ok(Json(serde_json::json!(state.db.list_chats(&id))))
}

#[derive(Deserialize)]
struct LimitQuery {
    limit: Option<i64>,
}

async fn list_messages(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path((id, jid)): Path<(String, String)>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Read)?;
    must_account(&state, &ctx, &id)?;
    let jid = crate::util::normalize_jid(&jid)
        .ok_or_else(|| ApiError::bad("invalid chat JID", &ctx.req_id))?;
    Ok(Json(
        serde_json::to_value(state.db.list_messages(&id, &jid, q.limit.unwrap_or(100))).unwrap(),
    ))
}

#[derive(Deserialize)]
struct PresenceBody {
    to: String,
    state: String,
}

async fn presence(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<PresenceBody>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    if !matches!(
        body.state.as_str(),
        "composing" | "paused" | "available" | "unavailable"
    ) {
        return Err(ApiError::bad(
            "state must be composing|paused|available|unavailable",
            &ctx.req_id,
        ));
    }
    let to = crate::util::normalize_jid(&body.to)
        .ok_or_else(|| ApiError::bad("invalid recipient", &ctx.req_id))?;
    let engine = state
        .get_or_create_engine(&id)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    engine
        .presence(&to, &body.state)
        .await
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    Ok(Json(serde_json::json!({"ok": true})))
}

#[derive(Deserialize)]
struct ReadBody {
    chat_jid: String,
    message_id: Option<String>,
}

async fn mark_read(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<ReadBody>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    let chat = crate::util::normalize_jid(&body.chat_jid)
        .ok_or_else(|| ApiError::bad("invalid chat_jid", &ctx.req_id))?;
    let engine = state
        .get_or_create_engine(&id)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    engine
        .mark_read(&chat, body.message_id.as_deref())
        .await
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    Ok(Json(serde_json::json!({"ok": true})))
}

// ---------- calls ----------

#[derive(Deserialize)]
struct StartCall {
    to: String,
}

async fn start_call(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<StartCall>,
) -> ApiResult<Response> {
    require(&ctx, Scope::Write)?;
    must_account(&state, &ctx, &id)?;
    let to = crate::util::normalize_jid(&body.to)
        .ok_or_else(|| ApiError::bad("invalid recipient number/JID", &ctx.req_id))?;
    let call = state
        .start_call(&id, &to)
        .await
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    state
        .db
        .audit(&ctx.auth.actor, "call.start", Some(&call.id));
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(call).unwrap()),
    )
        .into_response())
}

async fn list_calls(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Read)?;
    must_account(&state, &ctx, &id)?;
    Ok(Json(
        serde_json::to_value(state.db.list_calls(&id)).unwrap(),
    ))
}

async fn call_transition(
    state: Arc<AppState>,
    ctx: Ctx,
    call_id: String,
    action: &str,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Write)?;
    if state.db.get_call(&call_id).is_none() {
        return Err(ApiError::not_found("call not found", &ctx.req_id));
    }
    let call = state
        .transition_call(&call_id, action)
        .await
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    Ok(Json(serde_json::to_value(call).unwrap()))
}

async fn call_end(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(call_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    call_transition(state, ctx, call_id, "end").await
}

async fn call_reject(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(call_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    call_transition(state, ctx, call_id, "reject").await
}

async fn call_accept(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(call_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    call_transition(state, ctx, call_id, "accept").await
}

// ---------- webhooks ----------

const WEBHOOK_EVENTS: &[&str] = &[
    "message.received",
    "message.sent",
    "message.status",
    "contact.opt_in",
    "contact.opt_out",
    "otp.sent",
    "otp.verified",
    "otp.failed",
    "account.status",
    "call.ringing",
    "call.connected",
    "call.ended",
    "call.rejected",
    "*",
];

async fn list_webhooks(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    Ok(Json(
        serde_json::to_value(state.db.list_webhooks()).unwrap(),
    ))
}

#[derive(Deserialize)]
struct CreateWebhook {
    url: String,
    events: Vec<String>,
    secret: Option<String>,
}

async fn create_webhook(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Json(body): Json<CreateWebhook>,
) -> ApiResult<Response> {
    require(&ctx, Scope::Admin)?;
    crate::http_client::validate_outbound_url(&body.url, state.cfg.allow_private_webhooks)
        .map_err(|e| ApiError::bad(&e, &ctx.req_id))?;
    if body.events.is_empty()
        || !body
            .events
            .iter()
            .all(|e| WEBHOOK_EVENTS.contains(&e.as_str()))
    {
        return Err(ApiError::bad(
            "events must be a non-empty subset of the documented event types",
            &ctx.req_id,
        ));
    }
    let generated = body.secret.is_none();
    let secret = body
        .secret
        .unwrap_or_else(|| format!("whsec_{}", crate::util::random_hex(24)));
    if secret.len() < 16 {
        return Err(ApiError::bad(
            "secret must be at least 16 chars",
            &ctx.req_id,
        ));
    }
    let webhook = Webhook {
        id: format!("wh_{}", crate::util::random_hex(8)),
        url: body.url,
        events: body.events,
        enabled: true,
        created_at: crate::util::now_unix(),
        secret_stored: crate::config::encrypt_secret(&state.cfg, &secret),
    };
    state
        .db
        .insert_webhook(&webhook)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    state
        .db
        .audit(&ctx.auth.actor, "webhook.create", Some(&webhook.id));
    let mut out = serde_json::to_value(&webhook).unwrap();
    if generated {
        // Shown exactly once, like an API key.
        out["secret"] = serde_json::json!(secret);
    }
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    if !state.db.delete_webhook(&id) {
        return Err(ApiError::not_found("webhook not found", &ctx.req_id));
    }
    state.db.audit(&ctx.auth.actor, "webhook.delete", Some(&id));
    Ok(Json(serde_json::json!({"ok": true})))
}

async fn webhook_deliveries(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    Ok(Json(serde_json::json!(state.db.list_deliveries(&id))))
}

// ---------- api keys ----------

async fn list_api_keys(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    Ok(Json(
        serde_json::to_value(state.db.list_api_keys()).unwrap(),
    ))
}

#[derive(Deserialize)]
struct CreateApiKey {
    name: String,
    scopes: Vec<String>,
    expires_in_days: Option<i64>,
}

async fn create_api_key(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Json(body): Json<CreateApiKey>,
) -> ApiResult<Response> {
    require(&ctx, Scope::Admin)?;
    if body.name.trim().is_empty()
        || body.scopes.is_empty()
        || !body
            .scopes
            .iter()
            .all(|s| matches!(s.as_str(), "read" | "write" | "admin"))
    {
        return Err(ApiError::bad(
            "name and scopes (subset of read|write|admin) are required",
            &ctx.req_id,
        ));
    }
    let prefix = crate::util::random_hex(4);
    let key = format!("wa_{}_{}", prefix, crate::util::random_hex(24));
    let row = ApiKeyRow {
        id: format!("key_{}", crate::util::random_hex(8)),
        name: body.name,
        prefix,
        scopes: body.scopes,
        expires_at: body
            .expires_in_days
            .map(|d| crate::util::now_unix() + d.max(1) * 86_400),
        revoked: false,
        created_at: crate::util::now_unix(),
        last_used_at: None,
        hash: crate::util::sha256_hex(&key),
    };
    state
        .db
        .insert_api_key(&row)
        .map_err(|e| ApiError::unprocessable(e, &ctx.req_id))?;
    state
        .db
        .audit(&ctx.auth.actor, "api_key.create", Some(&row.id));
    let mut out = serde_json::to_value(&row).unwrap();
    out["key"] = serde_json::json!(key); // shown once
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

async fn revoke_api_key(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    if !state.db.revoke_api_key(&id) {
        return Err(ApiError::not_found("api key not found", &ctx.req_id));
    }
    state.db.audit(&ctx.auth.actor, "api_key.revoke", Some(&id));
    Ok(Json(serde_json::json!({"ok": true})))
}

// ---------- chatwoot ----------

async fn chatwoot_status(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Read)?;
    let per_account: Vec<serde_json::Value> = state
        .db
        .list_chatwoot_configs()
        .iter()
        .map(|c| {
            serde_json::json!({
                "account_id": c.account_id,
                "base_url": c.base_url,
                "chatwoot_account_id": c.chatwoot_account_id,
                "inbox_id": c.inbox_id,
                "webhook_secret_set": c.webhook_secret_stored.is_some(),
            })
        })
        .collect();
    Ok(Json(serde_json::json!({
        "global_configured": state.cfg.chatwoot.is_some(),
        "per_account": per_account,
    })))
}

#[derive(Deserialize)]
struct PutChatwoot {
    base_url: String,
    chatwoot_account_id: serde_json::Value,
    inbox_id: serde_json::Value,
    api_token: String,
    webhook_secret: Option<String>,
}

async fn put_chatwoot_config(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Path(id): Path<String>,
    Json(body): Json<PutChatwoot>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    must_account(&state, &ctx, &id)?;
    crate::http_client::validate_outbound_url(&body.base_url, state.cfg.chatwoot_allow_private)
        .map_err(|e| ApiError::bad(&e, &ctx.req_id))?;
    state.db.upsert_chatwoot_config(&ChatwootConfigRow {
        account_id: id.clone(),
        base_url: body.base_url.trim_end_matches('/').to_string(),
        chatwoot_account_id: value_to_id(&body.chatwoot_account_id),
        inbox_id: value_to_id(&body.inbox_id),
        api_token_stored: crate::config::encrypt_secret(&state.cfg, &body.api_token),
        webhook_secret_stored: body
            .webhook_secret
            .as_deref()
            .map(|s| crate::config::encrypt_secret(&state.cfg, s)),
    });
    state
        .db
        .audit(&ctx.auth.actor, "chatwoot.config", Some(&id));
    Ok(Json(serde_json::json!({"ok": true, "account_id": id})))
}

/// Inbound Chatwoot webhook (agent replies). Public route, HMAC-verified
/// when a secret is configured; without a secret it fails closed always.
/// Configure WA_CHATWOOT_WEBHOOK_SECRET or a per-account secret.
async fn chatwoot_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let Some(secret) = crate::chatwoot::any_webhook_secret(&state) else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "chatwoot_not_configured",
            "no Chatwoot webhook secret configured; refusing unverified webhook",
            "",
        )
        .into_response();
    };
    let ts = headers
        .get("x-chatwoot-timestamp")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get("x-chatwoot-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !crate::util::verify_chatwoot_signature(&secret, ts, sig, &body, 300) {
        state.db.audit("chatwoot", "webhook.bad_signature", None);
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "bad_signature",
            "Chatwoot webhook signature verification failed",
            "",
        )
        .into_response();
    }
    let payload: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return ApiError::bad("invalid JSON", "").into_response();
        }
    };
    // Only agent outgoing, non-private messages on message_created.
    let event = payload.get("event").and_then(|v| v.as_str()).unwrap_or("");
    if event != "message_created" {
        return Json(serde_json::json!({"ok": true, "ignored": event})).into_response();
    }
    let is_private = payload
        .get("private")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let message_type = payload.get("message_type").cloned().unwrap_or_default();
    let is_outgoing = message_type.as_i64() == Some(1) || message_type.as_str() == Some("outgoing");
    let sender_type = payload
        .get("sender")
        .and_then(|s| s.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if is_private || !is_outgoing || sender_type.eq_ignore_ascii_case("contact") {
        return Json(serde_json::json!({"ok": true, "ignored": "not an agent reply"}))
            .into_response();
    }
    let conversation_id = payload
        .get("conversation")
        .and_then(|c| c.get("id"))
        .map(|v| match v {
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::String(s) => s.clone(),
            _ => String::new(),
        })
        .unwrap_or_default();
    let content = payload
        .get("content")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if conversation_id.is_empty() || content.is_empty() {
        return Json(serde_json::json!({"ok": true, "ignored": "empty"})).into_response();
    }
    let Some((account_id, chat_jid)) = state.db.find_chatwoot_by_conversation(&conversation_id)
    else {
        return Json(serde_json::json!({"ok": true, "ignored": "unknown conversation"}))
            .into_response();
    };
    match state
        .send_message(&account_id, &chat_jid, Some(&content), None, "chatwoot")
        .await
    {
        Ok(msg) => {
            Json(serde_json::json!({"ok": true, "message_id": msg.message_id})).into_response()
        }
        Err(e) => ApiError::unprocessable(e, "").into_response(),
    }
}

async fn list_audit(
    State(state): State<Arc<AppState>>,
    ctx: Ctx,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    require(&ctx, Scope::Admin)?;
    Ok(Json(serde_json::json!(state
        .db
        .list_audit(q.limit.unwrap_or(50)))))
}

async fn openapi() -> Json<serde_json::Value> {
    Json(crate::openapi::spec())
}

fn value_to_id(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.clone(),
        _ => String::new(),
    }
}
