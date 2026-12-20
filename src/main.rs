//! wa-rust-api — memory-efficient WhatsApp REST API in full Rust.
//! Subcommands: `serve` (default), `mcp`, `hash-password`, `version`.

mod api;
mod chatwoot;
mod cloud;
mod config;
mod db;
mod engine;
mod http_client;
mod mcp;
mod openapi;
mod state;
mod util;
#[cfg(feature = "whatsapp")]
mod wa;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use config::{Config, EngineKind};
use state::AppState;
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("serve");
    match cmd {
        "version" | "--version" | "-V" => {
            println!("wa-rust-api {}", env!("CARGO_PKG_VERSION"));
        }
        "hash-password" => hash_password(),
        "serve" | "mcp" => {
            // Two worker threads are plenty for this workload and keep the
            // idle footprint small; raise via TOKIO_WORKER_THREADS if needed.
            let workers = std::env::var("TOKIO_WORKER_THREADS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(2usize);
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .enable_all()
                .build()
                .expect("tokio runtime");
            let result = rt.block_on(async {
                if cmd == "mcp" {
                    run_mcp().await
                } else {
                    serve().await
                }
            });
            if let Err(e) = result {
                eprintln!("fatal: {e}");
                std::process::exit(1);
            }
        }
        other => {
            eprintln!(
                "unknown subcommand: {other}\nusage: wa-rust-api [serve|mcp|hash-password|version]"
            );
            std::process::exit(2);
        }
    }
}

fn hash_password() {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    eprint!("Password (read from stdin, one line): ");
    let mut input = String::new();
    let _ = std::io::stdin().read_line(&mut input);
    let password = input.trim_end_matches(['\n', '\r']);
    if password.len() < 8 {
        eprintln!("password must be at least 8 characters");
        std::process::exit(2);
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = argon2::Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("argon2 hash");
    println!("WA_ADMIN_PASSWORD_HASH={hash}");
}

type BuiltState = (
    Arc<AppState>,
    tokio::sync::mpsc::Receiver<engine::EngineEvent>,
    tokio::sync::mpsc::Receiver<state::WebhookJob>,
);

fn build_state() -> Result<BuiltState, String> {
    let cfg = Config::from_env();
    if cfg.engine == EngineKind::WhatsApp && !cfg!(feature = "whatsapp") {
        return Err(
            "WA_ENGINE=whatsapp but this binary was built without --features whatsapp".into(),
        );
    }
    let db = db::Db::open(&cfg.db_path())?;
    // Bootstrap API key from env (created once, only its hash is stored).
    if let Some(key) = &cfg.bootstrap_api_key {
        if let Some(rest) = key.strip_prefix("wa_") {
            if let Some((prefix, _)) = rest.split_once('_') {
                if db.find_api_key_by_prefix(prefix).is_none() {
                    let _ = db.insert_api_key(&db::ApiKeyRow {
                        id: format!("key_{}", util::random_hex(8)),
                        name: "bootstrap".into(),
                        prefix: prefix.to_string(),
                        scopes: vec!["admin".into()],
                        expires_at: None,
                        revoked: false,
                        created_at: util::now_unix(),
                        last_used_at: None,
                        hash: util::sha256_hex(key),
                    });
                }
            }
        }
    }
    Ok(AppState::new(cfg, db))
}

async fn serve() -> Result<(), String> {
    let (state, event_rx, webhook_rx) = build_state()?;
    state.start_background(event_rx, webhook_rx);

    if let Some(token) = &state.generated_admin_token {
        eprintln!(
            "wa-rust-api: no WA_ADMIN_PASSWORD_HASH / WA_ADMIN_TOKEN set.\n\
             One-time admin login token for this run: {token}\n\
             Set WA_ADMIN_PASSWORD_HASH (see `wa-rust-api hash-password`) for production."
        );
    }
    if state.cfg.encryption_key.is_none() {
        eprintln!(
            "wa-rust-api: WA_ENCRYPTION_KEY not set; webhook/Chatwoot secrets are stored \
             unencrypted in the (0600) SQLite file. Set a 32-byte hex key in production."
        );
    }
    if state.cfg.engine == EngineKind::Mock {
        eprintln!("wa-rust-api: MOCK engine mode (no real WhatsApp). Build with --features whatsapp and WA_ENGINE=whatsapp for real accounts, or create cloud accounts for the official Cloud API.");
    }
    if state.cfg.engine == EngineKind::Cloud {
        if let Err(e) = cloud::validate_graph_base(&state.cfg) {
            eprintln!("wa-rust-api: WARNING cloud Graph base invalid: {e}");
        }
        if state.cfg.encryption_key.is_none() {
            eprintln!("wa-rust-api: WARNING WA_ENCRYPTION_KEY not set; cloud credentials cannot be stored until it is set.");
        }
    }

    let app = api::router(state.clone());
    let listener = tokio::net::TcpListener::bind(&state.cfg.bind)
        .await
        .map_err(|e| format!("bind {}: {e}", state.cfg.bind))?;
    eprintln!(
        "wa-rust-api {} listening on http://{} (engine={})",
        env!("CARGO_PKG_VERSION"),
        state.cfg.bind,
        state.engine_kind_str()
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
        eprintln!("shutting down");
    })
    .await
    .map_err(|e| e.to_string())
}

async fn run_mcp() -> Result<(), String> {
    let (state, event_rx, webhook_rx) = build_state()?;
    state.start_background(event_rx, webhook_rx);
    eprintln!(
        "wa-rust-api mcp: stdio server ready (allow_send={}, proxy={})",
        state.cfg.mcp_allow_send,
        state.cfg.mcp_api_url.is_some()
    );
    mcp::run(state).await
}
