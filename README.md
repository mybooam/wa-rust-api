# wa-rust-api

**Third-party platform for the official WhatsApp Business Platform (Cloud API) — in full Rust.**

[![CI](https://github.com/mybooam/wa-rust-api/actions/workflows/ci.yml/badge.svg)](https://github.com/mybooam/wa-rust-api/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)
[![Binary](https://img.shields.io/badge/binary-~6.4%20MiB-success.svg)](#why-rust-why-one-binary)
[![Idle RAM](https://img.shields.io/badge/idle%20RAM-~8%20MiB-success.svg)](#why-rust-why-one-binary)

A self-hosted REST API and admin dashboard, written in full Rust, for the
**official WhatsApp Business Platform (Cloud API)**. One static binary serves
the JSON API, the embedded web UI, signed webhooks, a Chatwoot bridge,
Prometheus-style metrics, and an MCP (Model Context Protocol) stdio server
for AI tooling. Multiple business numbers (accounts) are supported, each
with its own Cloud API credentials, chats, consent records, and calls.

```text
Your app / AI agent / Chatwoot agents
        │  REST + API keys · MCP (stdio) · signed webhooks
        ▼
┌──────────────────────────────────────────────────────────────┐
│ wa-rust-api — one Rust binary (~6.4 MiB, ~8 MiB idle RAM)    │
│ Axum + Tokio + SQLite · embedded dashboard · consent guard   │
│ 24-hour window tracking · audit log · rate limiting          │
└──────────────────────────────────────────────────────────────┘
        │  Graph API v27.0 · Meta webhooks (HMAC-verified)
        ▼
WhatsApp Business Platform (Cloud API) — official Meta API
        ▼
Your customers on WhatsApp
```

**Contents:** [Status](#status-and-honesty-notes) · [Features](#features) ·
[Quick start](#quick-start-demo-mode-no-whatsapp-account-needed) ·
[Docker](#quick-start-docker) · [Configuration](#configuration) ·
[API reference](#api-reference) · [Dashboard](#dashboard) ·
[MCP](#mcp-server) · [Compliance](docs/COMPLIANCE.md) · [Website OTP](docs/OTP.md) ·
[Going official](docs/OFFICIAL-META.md) · [Security](SECURITY.md) ·
[Roadmap](#roadmap) · [Ringkasan Bahasa Indonesia](#ringkasan-bahasa-indonesia)

> **Third-party software — not affiliated with Meta or WhatsApp.**
> wa-rust-api is an independent open-source project. It is **not affiliated
> with, endorsed by, or sponsored by Meta Platforms, Inc. or WhatsApp LLC**.
> It connects to WhatsApp **only** through the official WhatsApp Business
> Platform (Cloud API) using credentials you obtain from Meta. There is
> **no linked-device / QR-pairing engine** in this codebase: that path is
> not supported, because it violates WhatsApp's terms. A clearly-labelled
> `mock` demo engine exists for evaluation and CI; it never talks to
> WhatsApp.

Using the official platform means playing by Meta's rules: approved
message templates outside the 24-hour customer-service window, recorded
user opt-in before business-initiated messaging, the WhatsApp Business
Messaging Policy and Commerce Policy, and per-message pricing billed by
Meta. See [docs/COMPLIANCE.md](docs/COMPLIANCE.md) and
[docs/OFFICIAL-META.md](docs/OFFICIAL-META.md).

> **Git history note (honest):** commits before the official-only refactor
> still contain the removed linked-device engine in this repository's Git
> history. History has **not** been rewritten; the current tree does not
> build, ship, or support that engine. Do not use those old commits.

## Status and honesty notes

This project is explicit about what is and is not proven:

- **Official Cloud API engine (`engine: "cloud"`, the default)** is
  implemented: send text/template/media-by-link, mark-read, typing
  indicator, 24-hour window enforcement, recorded opt-in enforcement for
  business-initiated templates (`409 opt_in_required`), automatic opt-out
  on inbound STOP/BERHENTI, Meta webhook ingestion (verification
  handshake, `X-Hub-Signature-256`, dedupe by wamid, status updates,
  inbound call events), and credentials encrypted at rest. It is proven
  against a **local mock Graph API** in the test suite; it has **not yet
  been proven against real Meta credentials** — verify with your own Meta
  test number first (see docs/OFFICIAL-META.md). Official voice media
  (Calling API WebRTC/SIP) is **not** implemented; inbound call webhooks
  drive the call state machine only.
- **Website OTP**: send a 6-digit login code to a user's WhatsApp via
  an approved Meta **Authentication** template and verify it
  (`POST /accounts/{id}/otp` + `/otp/verify`). Codes are CSPRNG-generated
  and stored only as peppered HMAC hashes, single-use, with cooldown /
  hourly caps and attempt limits; the code is never returned, logged, or
  put in webhooks (mock demo returns a labelled `demo_code`). Tested
  against a local mock Graph API; **not yet proven against real Meta** —
  the Authentication template must be created and approved in WhatsApp
  Manager first. See [docs/OTP.md](docs/OTP.md). The OTP core is also published standalone as the [`wa-otp`](https://crates.io/crates/wa-otp) crate ([docs.rs](https://docs.rs/wa-otp), source in [`crates/wa-otp`](crates/wa-otp)) for embedding in your own Rust service.
- **Embedded Signup foundation**: when `WA_META_APP_ID`,
  `WA_META_CONFIG_ID`, and `WA_META_APP_SECRET` are set, the dashboard can
  launch Meta's Embedded Signup (Facebook JS SDK), exchange the returned
  code server-side, subscribe the WABA to webhooks, optionally register
  the number, and store the resulting credentials encrypted. Serving
  other businesses this way requires **Tech Provider** status (business
  verification + App Review). This flow is mock-Graph tested only; it is
  **not yet proven against real Meta**.
- **Mock engine (`engine: "mock"`)** is a demo/CI engine: simulated
  connect, sending, simulated incoming messages, chats, calls, webhooks,
  API keys, Chatwoot configuration, and audit logging all work without a
  WhatsApp account. It never sends anything to WhatsApp.
- **Voice calls** are signaling only: starting, ringing, accepting,
  rejecting, and ending a call drive a state machine and fire webhooks.
  **There is no audio/media plane yet** — no WebRTC/SIP bridge, so you
  cannot hear or speak on a call through this service today.
- **Chatwoot bridge** is proven two-way against a local mock Chatwoot
  server in tests, not yet against a real Chatwoot instance.
- Binary size and idle RSS are measured per release; see the release
  notes/commit history for current numbers (the binary is a few MiB).

## Features

- **REST API** under `/api/v1` with a machine-readable OpenAPI document at
  `GET /api/v1/openapi.json`.
- **Embedded dashboard** at `/ui` (dark, responsive, works on phones): login,
  status cards, official/demo accounts, consent records, Embedded Signup,
  chats, calls, webhooks,
  API keys, Chatwoot configuration, and audit log. Live updates over
  Server-Sent Events. No CDN, no external assets, strict CSP
  (`script-src 'self'`).
- **Multiple accounts**, each official `cloud` (default) or `mock` demo,
  with its own credentials, chats, consent records, and calls. Legacy
  accounts created with a removed engine are rejected with a clear error,
  never run silently.
- **Website OTP login codes**: Authentication-template send + verify
  API for website login/register/reset flows, hash-only storage,
  anti-abuse rate limits, `otp.sent`/`otp.verified`/`otp.failed`
  webhooks, dashboard test card, MCP `send_otp` (no verify via MCP).
  See [docs/OTP.md](docs/OTP.md).
- **Consent compliance**: per-contact opt-in/opt-out records (source,
  timestamp, evidence note), implicit opt-in from user-initiated inbound
  messages, automatic opt-out on STOP/BERHENTI, and a local
  `409 opt_in_required` guard on business-initiated templates.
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

## Quick start (demo mode, no WhatsApp account needed)

Requirements: a Rust toolchain (stable) — or use Docker below.

```bash
git clone https://github.com/mybooam/wa-rust-api.git
cd wa-rust-api

# 1. Create an admin password hash (prompts for the password).
cargo run --release -- hash-password
# Copy the printed Argon2id hash into WA_ADMIN_PASSWORD_HASH below.

# 2. Configure and run.
export WA_ADMIN_PASSWORD_HASH='$argon2id$...'   # the hash from step 1
export WA_ENGINE=mock                            # demo engine (default is cloud)
cargo run --release -- serve
```

Then open <http://127.0.0.1:8080/ui>, sign in, create a **mock (demo)**
account, click **Connect**, then **Demo tools → Simulate connect**. You can
now send messages from the Chats page and inject fake incoming messages
from the demo panel. For real messaging, create a **cloud (official)**
account and save its Cloud API config (or use Embedded Signup).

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

The image always contains the official Cloud API engine; set
`WA_ENGINE=cloud` in `.env` (the default) for real use.

## Building from source

```bash
cargo build --release
# Optional: --features mimalloc for the mimalloc global allocator.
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
| `WA_DATA_DIR` | `./data` | Directory for the SQLite database (encrypted credentials, history, consents). Back it up like a secret. |
| `WA_ENGINE` | `cloud` | Default engine for new accounts: `cloud` (official Cloud API) or `mock` (demo/CI, never talks to WhatsApp). Per-account `engine` at creation overrides it. |
| `WA_REQUIRE_OPT_IN` | `true` | Require recorded opt-in before business-initiated template sends (`409 opt_in_required`). Keep `true` in production. |
| `WA_OTP_TEMPLATE_NAME` | — | Approved Meta **Authentication** template name for website OTP sends (required for cloud OTP). See [docs/OTP.md](docs/OTP.md). |
| `WA_OTP_TEMPLATE_LANGUAGE` | `id` | Default OTP template language code. |
| `WA_OTP_PEPPER` | — | Secret keying the HMAC hash of stored OTP codes. Set a long random value in production; derived from `WA_ENCRYPTION_KEY` when unset. |
| `WA_OTP_COOLDOWN_SECONDS` | `60` | Minimum seconds between OTP sends per phone+purpose (`429 otp_cooldown`). |
| `WA_OTP_MAX_PER_HOUR` | `5` | Max OTP codes per phone+purpose per hour (`429 otp_rate_limited`). |
| `WA_OTP_TTL_SECONDS` | `300` | Default OTP code lifetime. |
| `WA_OTP_MAX_ATTEMPTS` | `5` | Wrong-code attempts before a challenge locks (`429 otp_locked`). |
| `WA_META_APP_ID` / `WA_META_CONFIG_ID` / `WA_META_APP_SECRET` | — | Embedded Signup: Meta app ID, signup configuration ID, and app secret. UI loads the Facebook JS SDK only when all three are set. |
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
| POST | `/api/v1/accounts` | Create an account: `{"id"?, "name", "phone"?, "engine": "cloud"\|"mock"}`. |
| GET/PUT/DELETE | `/api/v1/accounts/{id}/cloud` | Official Cloud API config (admin). PUT: `{"phone_number_id", "waba_id"?, "access_token", "app_secret"?, "verify_token"?}`; secrets are encrypted at rest and only ever returned masked (last 4). Requires `WA_ENCRYPTION_KEY`. |
| GET | `/api/v1/accounts/{id}` | Get one account. |
| DELETE | `/api/v1/accounts/{id}` | Delete an account, its stored credentials, history, and consent records. |
| POST | `/api/v1/accounts/{id}/connect` | Connect (cloud: verify config; mock: demo). |
| POST | `/api/v1/accounts/{id}/disconnect` | Disconnect the account. |
| POST | `/api/v1/accounts/{id}/mock/connect` | Mock demo only: simulate connecting. |
| POST | `/api/v1/accounts/{id}/mock/incoming` | Mock demo only: inject an incoming message `{"from", "text"}`. |
| GET/POST | `/api/v1/accounts/{id}/consents` | List / record contact opt-in & opt-out: `{"to", "status": "opted_in"\|"opted_out", "source"?, "note"?}`. |
| GET | `/api/v1/embedded-signup/config` | Embedded Signup availability + public app/config IDs. |
| POST | `/api/v1/embedded-signup/complete` | Complete Embedded Signup (admin): `{"account_id", "code", "waba_id", "phone_number_id", "pin"?}`. |

Account object:

```json
{
  "id": "support-1",
  "name": "Support line",
  "phone": "+6281234567890",
  "status": "disconnected | connected",
  "engine": "cloud",
  "official": true,
  "created_at": 1766200000,
  "updated_at": 1766200000
}
```

### Messages and chats

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/v1/accounts/{id}/messages` | Send text `{"to", "text"}` or media `{"to", "media_url", "kind": "image\|video\|audio\|document", "caption"?}`. Optional `Idempotency-Key` header. On cloud accounts outside the 24h window: `409 window_closed`. |
| POST | `/api/v1/accounts/{id}/messages/template` | Official cloud: send approved template `{"to", "name", "language", "components"?}` (allowed outside the 24h window; requires recorded opt-in, else `409 opt_in_required`). |
| POST | `/api/v1/accounts/{id}/otp` | Send website OTP login code `{"to", "purpose"?, "template_name"?, "language"?, "ttl_seconds"?, "label"?}` via Authentication template. Returns `{challenge_id, expires_at, ttl_seconds}` — never the code (mock demo: labelled `demo_code`). |
| POST | `/api/v1/accounts/{id}/otp/verify` | Verify code `{"challenge_id"\|"to", "purpose"?, "code"}` → `{verified: true}` once; `401 otp_invalid`, `410 otp_expired`, `429 otp_locked`. |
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
(official delivery statuses), `contact.opt_in`, `contact.opt_out`,
`otp.sent`, `otp.verified`, `otp.failed` (never contain the code),
`account.status`, `call.ringing`,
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
(status cards and recent live events), **Accounts** (official/demo
accounts, Cloud API config, consent records, website OTP test card, Embedded Signup, demo tools
for mock accounts), **Chats**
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
| `send_otp` | Send a website OTP login code (code never returned). **Requires `WA_MCP_ALLOW_SEND=true`.** No verify tool by design. |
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
- **Back up `WA_DATA_DIR`** (or the Docker volume). It contains encrypted
  Cloud API credentials and message history — treat backups as secrets.
- **Set `WA_ENCRYPTION_KEY`** so stored webhook/Chatwoot secrets are
  encrypted at rest, and keep the key in your secret manager, not in git.
- Restrict `/metrics` at the proxy if you do not want it public.
- One instance should own a given data directory; do not run two replicas
  against the same database.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo audit   # optional; CI runs it as non-blocking
```

CI (`.github/workflows/ci.yml`) runs formatting, Clippy with warnings
denied, the test suite, and `cargo audit` (continue-on-error).

## Why Rust, why one binary

Most WhatsApp gateways are a Node/Python service plus a database server
plus a frontend build. wa-rust-api is deliberately the opposite:

| | Typical gateway | wa-rust-api |
| --- | --- | --- |
| Runtime | Node/Python + dependencies | One static Rust binary |
| Dashboard | Separate frontend build | Embedded in the binary |
| Database | External server | SQLite (WAL), one file |
| Binary / image | Hundreds of MiB | ~6.4 MiB binary, distroless image |
| Idle RAM | 100+ MiB | ~8 MiB (measured) |
| WhatsApp route | Often unofficial QR session | Official Cloud API only |

That makes it cheap to run on a small VPS, easy to back up (one data
directory), and easy to audit (one codebase, no runtime supply chain
beyond the binary).

## Roadmap

- [x] Official Cloud API engine: text, templates, media by link, 24-hour
  window, consent guard, Meta webhooks
- [x] Embedded dashboard, multi-account, signed webhooks, API keys
- [x] Chatwoot bridge, MCP server, call signaling state machine
- [x] Embedded Signup foundation (mock-tested)
- [x] Website OTP login codes (Authentication template, hash-only, rate-limited; mock-tested)
- [ ] Proven end-to-end against a real Meta test number
- [ ] Proven against a real Chatwoot instance
- [ ] Calling API voice media (WebRTC/SIP) with user call permission
- [ ] Media download by media ID, template management CRUD
- [ ] Tech Provider onboarding flow (App Review assets, hosted signup)

## Contributing

Issues and pull requests are welcome. Please keep changes aligned with
the project's core rules: **official Cloud API only** (no linked-device
or QR-session engines), consent-first messaging, secrets encrypted at
rest and never logged, and honest status notes for anything not yet
proven against real Meta/Chatwoot. Run `cargo fmt`, `cargo clippy
--all-targets -- -D warnings`, and `cargo test` before opening a PR.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 mybooam.

WhatsApp is a trademark of Meta Platforms, Inc. This project is not
affiliated with or endorsed by WhatsApp or Meta.

---

## Ringkasan (Bahasa Indonesia)

**wa-rust-api** adalah platform pihak ketiga untuk **WhatsApp Business
Platform (Cloud API) resmi**, ditulis full Rust dalam satu binary: API
JSON, dashboard web tertanam (dark, responsif HP, update live via SSE),
webhook bertanda tangan HMAC-SHA256, API key berscope
(`read`/`write`/`admin`), jembatan Chatwoot, metrik, dan server MCP untuk
tool AI. **Tidak berafiliasi dengan Meta atau WhatsApp.** Tidak ada engine
linked-device/QR — jalur itu tidak didukung karena melanggar ketentuan
WhatsApp. Engine `mock` hanya demo/CI dan tidak pernah bicara ke WhatsApp.

**OTP website:** kode login 6 digit ke WhatsApp pengguna lewat template
Authentication resmi Meta (`POST /accounts/{id}/otp` + `/otp/verify`),
tersimpan hanya sebagai hash HMAC ber-pepper, sekali pakai, ada cooldown
dan batas per jam; kode tidak pernah dikembalikan/dilog (mock demo
menampilkan `demo_code` berlabel). Template Authentication harus dibuat
dan disetujui Meta dulu. Detail: [docs/OTP.md](docs/OTP.md).

**Kepatuhan:** template bisnis di luar jendela 24 jam wajib template
disetujui Meta dan kontak dengan opt-in tercatat (tanpa opt-in ditolak
lokal `409 opt_in_required`); pesan masuk dari pengguna mencatat opt-in
implisit; kata STOP/BERHENTI otomatis opt-out. Detail:
[docs/COMPLIANCE.md](docs/COMPLIANCE.md).

**Status jujur:** engine resmi `cloud` terimplementasi dan terbukti
melawan mock Graph API lokal di test suite, **belum terbukti dengan
kredensial Meta asli** — uji dulu dengan test number Meta Anda
(docs/OFFICIAL-META.md). Embedded Signup baru fondasi mock-tested;
melayani bisnis lain wajib status Tech Provider. Panggilan suara baru
signaling + state machine + webhook, belum ada media WebRTC/SIP. Riwayat
git lama masih memuat engine QR yang sudah dihapus (history tidak
di-rewrite); jangan gunakan commit lama.

**Mulai cepat:** jalankan `wa-rust-api hash-password`, simpan hasilnya ke
`WA_ADMIN_PASSWORD_HASH`, lalu `cargo run --release -- serve` (atau
`docker compose up --build` setelah menyalin `.env.example` menjadi
`.env`). Buka `http://127.0.0.1:8080/ui`, masuk, buat akun **cloud
(official)** lalu simpan konfigurasi Cloud API-nya — atau akun **mock
(demo)** untuk mencoba tanpa WhatsApp. Selalu pasang TLS (reverse proxy)
sebelum membuka layanan ke jaringan, cadangkan `WA_DATA_DIR`, dan atur
`WA_ENCRYPTION_KEY` agar kredensial terenkripsi saat disimpan.
