# wa-rust-api

A self-hosted WhatsApp REST API and admin dashboard written in Rust. One static
binary serves the JSON API, the embedded web UI, signed webhooks, a Chatwoot
bridge, Prometheus-style metrics, and an MCP (Model Context Protocol) stdio
server for AI tooling.

> **Unofficial client — read this first.**
> wa-rust-api is **not** affiliated with, endorsed by, or connected to WhatsApp
> or Meta. It talks to WhatsApp through an unofficial client library, which is
> against WhatsApp's Terms of Service. **Accounts used with it can be
> restricted or permanently banned**, especially for bulk, automated, or
> spam-like traffic. Use a number you can afford to lose, respect recipients'
> consent, and prefer the official WhatsApp Business Platform for production
> customer messaging. You use this software entirely at your own risk.

For the official Meta routes (Cloud API, Tech Provider, Solution
Partner/BSP) and why partner status does not legalize the unofficial
engine, see [docs/OFFICIAL-META.md](docs/OFFICIAL-META.md).

## Status and honesty notes

This project is explicit about what is and is not proven:

- **Mock engine (`WA_ENGINE=mock`, the default)** is a full demo: pairing,
  QR/pair-code simulation, sending, simulated incoming messages, chats, calls,
  webhooks, API keys, Chatwoot configuration, and audit logging all work
  without a real WhatsApp account. This is the mode to evaluate the API and UI.
- **WhatsApp engine (`WA_ENGINE=whatsapp`, `--features whatsapp`)** uses the
  [`whatsapp-rust`](https://crates.io/crates/whatsapp-rust) 0.9 adapter.
  QR pairing, pair-code pairing, sending text, and receiving text are
  implemented in the adapter, but **they have not been proven against a real
  WhatsApp account in the session that produced this code**. Treat the real
  engine as experimental until you have verified it with your own test number.
- **Official Cloud API engine (`engine: "cloud"`, per account)** is
  implemented: send text/template/media-by-link, mark-read, typing
  indicator, 24-hour window enforcement, Meta webhook ingestion
  (verification handshake, `X-Hub-Signature-256`, dedupe by wamid, status
  updates, inbound call events), and credentials encrypted at rest. It is
  proven against a **local mock Graph API** in the test suite; it has
  **not yet been proven against real Meta credentials** — verify with your
  own Meta test number first (see docs/OFFICIAL-META.md). Official voice
  media (Calling API WebRTC/SIP) is **not** implemented; inbound call
  webhooks drive the call state machine only.
- **Media sending and presence/read receipts** work in mock mode and on the
  cloud engine; in the unofficial WhatsApp adapter they are **not yet
  implemented**.
- **Voice calls** are signaling only: starting, ringing, accepting, rejecting,
  and ending a call drive a state machine and fire webhooks. **There is no
  audio/media plane yet** — no WebRTC bridge to the browser, so you cannot
  hear or speak on a call through this service today.
- Measured on Linux x86_64 (release, fat LTO, stripped): the mock build is
  a **6.2 MiB** binary (6,477,432 bytes) with **~7.6 MiB idle RSS**
  (7,768 KiB, one account created, after a few requests). The
  `--features whatsapp` binary is larger; its size/RSS were not measured in
  the session that produced this code.

## Features

- **REST API** under `/api/v1` with a machine-readable OpenAPI document at
  `GET /api/v1/openapi.json`.
- **Embedded dashboard** at `/ui` (dark, responsive, works on phones): login,
  status cards, accounts with QR/pair-code pairing, chats, calls, webhooks,
  API keys, Chatwoot configuration, and audit log. Live updates over
  Server-Sent Events. No CDN, no external assets, strict CSP
  (`script-src 'self'`).
- **Multiple accounts**, each with its own engine (`mock`, unofficial
  `whatsapp`, or official `cloud`), session/credentials, chats, and calls —
  official and unofficial accounts can coexist.
- **Messages**: send text or media (image/video/audio/document by URL, with
  caption), list chats, read conversation history, presence (typing) and
  read receipts.
- **Calls**: start/end/reject/accept with a call state machine and webhooks
  (signaling only — see honesty notes above).
- **Signed webhooks** with HMAC-SHA256 signatures, per-webhook secrets,
  event filters, and a delivery log.
- **Scoped API keys** (`read` / `write` / `admin`) with optional expiry;
  keys are shown once and stored hashed.
- **Chatwoot bridge**: forward incoming WhatsApp messages into a Chatwoot
  inbox and send agent replies back to WhatsApp, per account.
- **MCP server** (`wa-rust-api mcp`) exposing tools over stdio JSON-RPC for
  AI assistants, with sending/calling disabled unless explicitly enabled.
- **Security basics**: Argon2id admin password, HttpOnly session cookie,
  CSRF protection for cookie-authenticated mutations, rate limiting,
  SSRF guards on webhook/Chatwoot URLs (private targets blocked by default),
  optional encryption of stored webhook/Chatwoot secrets at rest, audit log,
  and structured JSON errors with request IDs.
- **Operability**: `/healthz`, `/readyz`, `/metrics`, environment-only
  configuration, Docker image (distroless, non-root), and a single binary
  with no runtime dependencies in mock mode.

## Quick start (mock mode, no WhatsApp account needed)

Requirements: a Rust toolchain (stable) — or use Docker below.

```bash
git clone <your-fork-or-mirror> wa-rust-api
cd wa-rust-api

# 1. Create an admin password hash (prompts for the password).
cargo run --release -- hash-password
# Copy the printed Argon2id hash into WA_ADMIN_PASSWORD_HASH below.

# 2. Configure and run.
export WA_ADMIN_PASSWORD_HASH='$argon2id$...'   # the hash from step 1
export WA_ENGINE=mock                            # default; demo engine
cargo run --release -- serve
```

Then open <http://127.0.0.1:8080/ui>, sign in, create an account, click
**Connect**, then **Pair / QR** and **Simulate QR scan (mock)**. You can now
send messages from the Chats page and inject fake incoming messages from the
pairing panel.

For API access without the UI, either create an API key in the dashboard
(**API keys** page) or bootstrap one with `WA_BOOTSTRAP_API_KEY`:

```bash
export WA_BOOTSTRAP_API_KEY='change-me-to-a-long-random-secret'
# Restart the server, then:
curl -H "Authorization: Bearer $WA_BOOTSTRAP_API_KEY" \
  http://127.0.0.1:8080/api/v1/accounts
```

> The bootstrap key and `WA_ADMIN_TOKEN` are conveniences for first setup.
> Prefer scoped, expiring API keys for real clients, and remove bootstrap
> secrets once you no longer need them. See [SECURITY.md](SECURITY.md).

## Quick start (Docker)

```bash
cp .env.example .env
# Edit .env: set WA_ADMIN_PASSWORD_HASH (see below) and review every value.
docker compose up --build
```

The compose file binds the port to `127.0.0.1:8080` on the host, stores data
in a named volume, drops all Linux capabilities, and runs read-only. Put a
TLS-terminating reverse proxy in front of it before exposing it anywhere.

Generate the password hash with the image itself:

```bash
docker compose run --rm wa-rust-api hash-password
```

To build the real WhatsApp adapter into the image:

```bash
FEATURES=whatsapp docker compose up --build
# and set WA_ENGINE=whatsapp in .env
```

## Building from source

```bash
# Mock engine only (default features):
cargo build --release

# Real WhatsApp adapter (whatsapp-rust 0.9):
cargo build --release --features whatsapp

# WhatsApp adapter with VoIP passthrough feature:
cargo build --release --features whatsapp-voip
```

The binary is `target/release/wa-rust-api`.

## Commands

| Command | Description |
| --- | --- |
| `wa-rust-api serve` | Run the HTTP API + dashboard (default when no command is given). |
| `wa-rust-api mcp` | Run the MCP stdio JSON-RPC server (see [MCP](#mcp-server)). |
| `wa-rust-api hash-password` | Prompt for a password and print an Argon2id hash for `WA_ADMIN_PASSWORD_HASH`. |
| `wa-rust-api version` | Print the version and exit. |

## Configuration

All configuration is via environment variables. Copy
[`.env.example`](.env.example) to `.env` for Docker Compose, or export the
variables in your process manager. Never commit a real `.env`.

| Variable | Default | Description |
| --- | --- | --- |
| `WA_BIND` | `127.0.0.1:8080` | Address and port to listen on. In Docker this is `0.0.0.0:8080` inside the container; keep the host binding on loopback and proxy TLS. |
| `WA_DATA_DIR` | `./data` | Directory for account sessions and local state. Back this up; losing it means re-pairing accounts. |
| `WA_ENGINE` | `mock` | Default engine for new accounts: `mock`, `whatsapp` (unofficial, requires `--features whatsapp`), or `cloud` (official). Per-account `engine` at creation overrides it. |
| `WA_CLOUD_GRAPH_VERSION` | `v27.0` | Meta Graph API version for the cloud engine. |
| `WA_CLOUD_GRAPH_BASE` | `https://graph.facebook.com` | Graph base URL. Non-Meta bases are rejected unless the next flag is set. |
| `WA_CLOUD_ALLOW_CUSTOM_BASE` | `false` | Allow a custom Graph base (local mock/proxy). Tests only — SSRF risk. |
| `WA_CLOUD_ENFORCE_WINDOW` | `true` | Enforce the official 24-hour window for free-form messages (templates always allowed). |
| `WA_ADMIN_PASSWORD_HASH` | — | Argon2id hash of the dashboard admin password. Create it with `wa-rust-api hash-password`. |
| `WA_ADMIN_TOKEN` | — | Alternative bootstrap admin credential. Prefer the password hash; remove after setup if unused. |
| `WA_BOOTSTRAP_API_KEY` | — | API key accepted from first boot, for provisioning. Rotate into scoped keys and remove. |
| `WA_ENCRYPTION_KEY` | — | 32-byte hex key (64 hex chars) used to encrypt webhook and Chatwoot secrets at rest. Generate with `openssl rand -hex 32`. Losing it makes stored secrets unreadable. |
| `WA_ALLOW_PRIVATE_WEBHOOKS` | `false` | Allow webhook URLs that resolve to private/loopback addresses. SSRF risk — only for trusted local development. |
| `WA_RATE_LIMIT_PER_MIN` | `120` | Per-client request rate limit, requests per minute. |
| `WA_CHATWOOT_BASE_URL` | — | Default Chatwoot instance URL (per-account config overrides it). |
| `WA_CHATWOOT_ACCOUNT_ID` | — | Default Chatwoot account ID. |
| `WA_CHATWOOT_INBOX_ID` | — | Default Chatwoot inbox ID. |
| `WA_CHATWOOT_API_TOKEN` | — | Default Chatwoot API token. Secret — keep it out of git. |
| `WA_CHATWOOT_WEBHOOK_SECRET` | — | Secret used to verify `X-Chatwoot-Signature` on incoming Chatwoot webhooks. |
| `WA_CHATWOOT_ALLOW_PRIVATE` | `false` | Allow a Chatwoot base URL on a private/loopback address (e.g. self-hosted on your LAN). |
| `WA_MCP_ALLOW_SEND` | `false` | Allow the MCP `send_message`, `start_call`, and `end_call` tools to actually send. Read-only tools work regardless. |
| `WA_MCP_API_URL` | — | Base URL of the wa-rust-api HTTP API that the MCP server calls. |
| `WA_MCP_API_KEY` | — | API key the MCP server uses against that API. Use a scoped key. |

## Authentication

Two ways to authenticate:

1. **Dashboard session (cookie).** `POST /ui/login` with
   `{"password": "..."}` sets an HttpOnly `wa_session` cookie and returns
   `{"csrf_token": "..."}`. `GET /ui/session` returns
   `{"authenticated": true, "csrf_token": "..."}` or `401`.
   `POST /ui/logout` ends the session. Mutating requests made with the
   cookie **must** send the CSRF token as an `X-CSRF-Token` header.
2. **API key (bearer).** Send `Authorization: Bearer <api_key>` on any
   `/api/v1` request. Keys carry scopes: `read` (GET), `write` (send,
   connect, manage webhooks/calls), and `admin` (API keys, audit, account
   deletion, Chatwoot config). CSRF headers are not required for bearer
   requests.

Errors are JSON everywhere:

```json
{ "error": { "code": "not_found", "message": "account not found", "request_id": "..." } }
```

## API reference

Base URL below is `http://127.0.0.1:8080`. The full machine-readable contract
is at `GET /api/v1/openapi.json`. Timestamps are Unix seconds. JIDs look like
`6281234567890@s.whatsapp.net`; URL-encode them in paths. Recipients (`to`)
accept a phone number in international format or a full JID.

### Health and meta

| Method | Path | Description |
| --- | --- | --- |
| GET | `/healthz` | Liveness probe. |
| GET | `/readyz` | Readiness probe (engine and storage). |
| GET | `/metrics` | Prometheus-style metrics. Restrict access at your proxy if the port is exposed. |
| GET | `/api/v1/openapi.json` | OpenAPI description of the API. |

### Accounts

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/accounts` | List accounts. |
| POST | `/api/v1/accounts` | Create an account: `{"id"?, "name", "phone"?, "engine": "mock"\|"whatsapp"\|"cloud"}`. |
| GET/PUT/DELETE | `/api/v1/accounts/{id}/cloud` | Official Cloud API config (admin). PUT: `{"phone_number_id", "waba_id"?, "access_token", "app_secret"?, "verify_token"?}`; secrets are encrypted at rest and only ever returned masked (last 4). Requires `WA_ENCRYPTION_KEY`. |
| GET | `/api/v1/accounts/{id}` | Get one account. |
| DELETE | `/api/v1/accounts/{id}` | Delete an account and its session. |
| POST | `/api/v1/accounts/{id}/connect` | Start connecting / pairing. |
| POST | `/api/v1/accounts/{id}/disconnect` | Disconnect the account. |
| GET | `/api/v1/accounts/{id}/qr` | Pairing QR: `{"qr_payload", "qr_svg", "status", "demo"}`. |
| POST | `/api/v1/accounts/{id}/pair-code` | Request a pair code: `{"phone"}` → `{"pair_code"}`. |
| POST | `/api/v1/accounts/{id}/mock/scan` | Mock engine only: simulate scanning the QR code. |
| POST | `/api/v1/accounts/{id}/mock/incoming` | Mock engine only: inject an incoming message `{"from", "text"}`. |

Account object:

```json
{
  "id": "support-1",
  "name": "Support line",
  "phone": "+6281234567890",
  "status": "disconnected | pairing | connected | logged_out",
  "engine": "mock",
  "created_at": 1766200000,
  "updated_at": 1766200000
}
```

### Messages and chats

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/v1/accounts/{id}/messages` | Send text `{"to", "text"}` or media `{"to", "media_url", "kind": "image\|video\|audio\|document", "caption"?}`. Optional `Idempotency-Key` header. On cloud accounts outside the 24h window: `409 window_closed`. |
| POST | `/api/v1/accounts/{id}/messages/template` | Official cloud only: send approved template `{"to", "name", "language", "components"?}` (allowed outside the 24h window). |
| GET | `/api/v1/accounts/{id}/chats` | List chats incl. `last_inbound_at`, `window_open`, `window_expires_at`. |
| GET | `/api/v1/accounts/{id}/chats/{jid}/messages` | Message history for one chat (`{jid}` URL-encoded). |
| POST | `/api/v1/accounts/{id}/presence` | `{"to", "state": "composing\|paused\|available\|unavailable"}`. |
| POST | `/api/v1/accounts/{id}/read` | Mark read: `{"chat_jid", "message_id"?}`. |

Message object:

```json
{
  "id": "...",
  "account_id": "support-1",
  "chat_jid": "6281234567890@s.whatsapp.net",
  "message_id": "...",
  "direction": "outgoing",
  "kind": "text",
  "body": "Hello",
  "media_url": null,
  "status": "sent",
  "origin": "api",
  "created_at": 1766200000
}
```

```bash
curl -X POST http://127.0.0.1:8080/api/v1/accounts/support-1/messages \
  -H "Authorization: Bearer $WA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"to": "+6281234567890", "text": "Hello from wa-rust-api"}'
```

### Calls (signaling only)

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/v1/accounts/{id}/calls` | Start a call: `{"to"}`. |
| GET | `/api/v1/accounts/{id}/calls` | List calls for an account. |
| POST | `/api/v1/calls/{call_id}/accept` | Accept a ringing incoming call. |
| POST | `/api/v1/calls/{call_id}/reject` | Reject a ringing incoming call. |
| POST | `/api/v1/calls/{call_id}/end` | End a ringing or connected call. |

Call object: `{"id", "account_id", "peer_jid", "direction",
"state": "ringing|connected|ended|rejected|failed", "created_at",
"updated_at"}`. Remember: **no audio is carried** — this is call signaling
and state, suitable for ringing a phone, logging, and webhook automation.

### Webhooks

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/webhooks` | List webhooks. |
| POST | `/api/v1/webhooks` | Create: `{"url", "events": [...], "secret"?}`. If you omit `secret`, one is generated and returned **once** in the create response. |
| DELETE | `/api/v1/webhooks/{id}` | Delete a webhook. |
| GET | `/api/v1/webhooks/{id}/deliveries` | Recent delivery attempts and results. |

Event types: `message.received`, `message.sent`, `message.status`
(official delivery statuses), `account.status`, `call.ringing`,
`call.connected`, `call.ended`, `call.rejected`, and `*` (all events).

Meta's own webhook for cloud accounts is `GET|POST /webhooks/meta`
(verification handshake + `X-Hub-Signature-256`-signed events; subscribe
the `messages` and `calls` fields in your Meta app).

Each delivery is a `POST` with a JSON body and these headers:

- `X-Wa-Event`: the event type.
- `X-Wa-Delivery`: a unique delivery ID (deduplicate on this).
- `X-Wa-Signature: t=<unix>,v1=<hex>` where `v1` is
  `HMAC-SHA256(secret, "<t>.<raw request body>")` in hex.

Verify deliveries before trusting them — check the timestamp is fresh
(e.g. within 5 minutes) and compare signatures in constant time:

```python
import hashlib, hmac, time

def verify(secret: str, header: str, raw_body: bytes) -> bool:
    parts = dict(p.split("=", 1) for p in header.split(","))
    t, v1 = parts["t"], parts["v1"]
    if abs(time.time() - int(t)) > 300:
        return False
    expected = hmac.new(
        secret.encode(), f"{t}.".encode() + raw_body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, v1)
```

Webhook URLs that resolve to private or loopback addresses are rejected
unless `WA_ALLOW_PRIVATE_WEBHOOKS=true` (SSRF protection). Respond with a
2xx quickly; do slow work asynchronously.

### API keys

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/api-keys` | List keys (prefix and metadata only — never the secret). |
| POST | `/api/v1/api-keys` | Create: `{"name", "scopes": ["read"\|"write"\|"admin"], "expires_in_days"?}`. The response includes the full `key` **once**. |
| DELETE | `/api/v1/api-keys/{id}` | Revoke a key immediately. |

### Chatwoot

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/chatwoot/status` | Bridge configuration status. |
| PUT | `/api/v1/accounts/{id}/chatwoot` | Configure per account: `{"base_url", "chatwoot_account_id", "inbox_id", "api_token", "webhook_secret"?}`. |
| POST | `/chatwoot/webhook` | Public endpoint Chatwoot calls; verified with the `X-Chatwoot-Signature` HMAC header. |

Incoming WhatsApp messages are created in the configured Chatwoot inbox;
agent replies in Chatwoot are sent back to WhatsApp. Point Chatwoot's webhook
at `https://<your-host>/chatwoot/webhook` and set the same webhook secret on
both sides. If your Chatwoot runs on a private address, set
`WA_CHATWOOT_ALLOW_PRIVATE=true` deliberately — it relaxes the SSRF guard for
the Chatwoot base URL only.

### Audit and live events

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/audit?limit=50` | Recent audit entries: `[{"id", "actor", "action", "detail", "created_at"}]`. |
| GET | `/api/v1/events` | Server-Sent Events stream (cookie-authenticated, used by the dashboard). Each event's `data` is JSON: `{"type", "account_id", "data", "ts"}`. |

## Dashboard

Open `/ui` and sign in with the admin password. Sections: **Dashboard**
(status cards and recent live events), **Accounts** (create, connect,
QR/pair-code pairing, mock simulation buttons in demo mode), **Chats**
(conversation list, thread view, send text/media, typing presence, mark
read), **Calls** (start/end/reject/accept signaling), **Webhooks** (create,
inspect deliveries), **API keys** (create with scopes, revoke), **Chatwoot**
(status and per-account config), and **Audit log**. The UI is embedded in
the binary, uses no external assets, and updates live over SSE.

## MCP server

`wa-rust-api mcp` speaks MCP over stdio (JSON-RPC) and calls a running
wa-rust-api HTTP instance (`WA_MCP_API_URL` + `WA_MCP_API_KEY`). Tools:

| Tool | Description |
| --- | --- |
| `list_accounts` | List WhatsApp accounts and their status. |
| `list_chats` | List chats for an account. |
| `send_message` | Send a text message. **Requires `WA_MCP_ALLOW_SEND=true`.** |
| `send_template_message` | Send an approved template via a cloud account. **Requires `WA_MCP_ALLOW_SEND=true`.** |
| `start_call` | Start call signaling. **Requires `WA_MCP_ALLOW_SEND=true`.** |
| `end_call` | End a call. **Requires `WA_MCP_ALLOW_SEND=true`.** |
| `list_webhooks` | List configured webhooks. |

Sending and calling are opt-in because an AI agent with send access can
message real people. Keep `WA_MCP_ALLOW_SEND=false` unless you deliberately
want that, and give the MCP server a scoped, expiring API key.

## Deployment notes

- **Always terminate TLS** in front of the service (Caddy, nginx, Traefik,
  Cloudflare Tunnel, …) before exposing it beyond loopback. The dashboard
  password, session cookie, and API keys must never travel over plain HTTP
  on an untrusted network.
- **Back up `WA_DATA_DIR`** (or the Docker volume). It contains WhatsApp
  session material — treat backups as secrets.
- **Set `WA_ENCRYPTION_KEY`** so stored webhook/Chatwoot secrets are
  encrypted at rest, and keep the key in your secret manager, not in git.
- Restrict `/metrics` at the proxy if you do not want it public.
- One instance should own a given data directory; do not run two replicas
  against the same sessions.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit   # optional; CI runs it as non-blocking
```

CI (`.github/workflows/ci.yml`) runs formatting, Clippy with warnings
denied, the test suite, and `cargo audit` (continue-on-error).

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 mybooam.

WhatsApp is a trademark of Meta Platforms, Inc. This project is not
affiliated with or endorsed by WhatsApp or Meta.

---

## Ringkasan (Bahasa Indonesia)

**wa-rust-api** adalah REST API WhatsApp self-hosted berbahasa Rust dalam
satu binary: API JSON, dashboard web tertanam (dark, responsif HP, update
live via SSE), webhook bertanda tangan HMAC-SHA256, API key berscope
(`read`/`write`/`admin`), jembatan Chatwoot, metrik, dan server MCP untuk
tool AI.

**Peringatan jujur:** ini klien **tidak resmi** dan melanggar Ketentuan
Layanan WhatsApp — **akun bisa dibatasi atau diblokir permanen**. Gunakan
nomor yang siap Anda relakan, dan untuk layanan pelanggan produksi gunakan
platform resmi WhatsApp Business.

**Status fitur:** engine resmi `cloud` (Meta Cloud API, per akun) sudah
terimplementasi — kirim teks/template/media, jendela 24 jam, webhook Meta
bertanda tangan + dedupe wamid, kredensial terenkripsi — terbukti melawan
mock Graph API lokal di test suite, **belum terbukti dengan kredensial Meta
asli**; uji dulu dengan test number Meta Anda (docs/OFFICIAL-META.md). Mode
`mock` (bawaan) adalah demo penuh tanpa akun WhatsApp
asli — pairing QR/pair-code, kirim pesan, pesan masuk simulasi, chat,
panggilan, webhook, API key, Chatwoot, dan audit log semuanya jalan. Adapter
`whatsapp` (feature `whatsapp`, whatsapp-rust 0.9) sudah mengimplementasikan
QR/pair-code, kirim teks, dan terima teks, tetapi **belum terbukti dengan
akun nyata** pada sesi penulisan kode ini; kirim media serta presence/read
receipt di adapter nyata **belum** ada. Panggilan suara baru sebatas
signaling + state machine + webhook — **belum ada media plane/WebRTC**, jadi
belum bisa bicara lewat browser.

**Mulai cepat:** jalankan `wa-rust-api hash-password`, simpan hasilnya ke
`WA_ADMIN_PASSWORD_HASH`, lalu `cargo run --release -- serve` (atau
`docker compose up --build` setelah menyalin `.env.example` menjadi `.env`).
Buka `http://127.0.0.1:8080/ui`, masuk, buat akun, klik **Connect** lalu
**Simulate QR scan (mock)** untuk mencoba demo. Untuk akses API gunakan
header `Authorization: Bearer <api_key>`. Selalu pasang TLS (reverse proxy)
sebelum membuka layanan ke jaringan, cadangkan `WA_DATA_DIR`, dan atur
`WA_ENCRYPTION_KEY` agar secret webhook/Chatwoot terenkripsi saat disimpan.
Detail lengkap ada di bagian berbahasa Inggris di atas dan di
[SECURITY.md](SECURITY.md).
