# Security Policy

## Reporting a vulnerability

Please report security issues privately to the repository owner (mybooam)
through the hosting platform's private vulnerability reporting feature if
available, or by opening a minimal issue that says you have a security report
**without** including exploit details, secrets, or personal data. Do not
publish working exploits against other people's deployments.

Include, where possible: the affected version or commit, the configuration
(engine, relevant environment variables with values redacted), and steps
to reproduce against your own mock-demo instance. There is no bug
bounty; this is a small open-source project maintained on a best-effort
basis.

## Threat model and honest limits

wa-rust-api is **third-party software for the official WhatsApp Business
Platform (Cloud API)**; it is not affiliated with Meta or WhatsApp, and it
contains no linked-device client. Beyond ordinary web-service risks:

- **Cloud API credentials are the keys to a business number.** The data
  directory (`WA_DATA_DIR`) holds AES-256-GCM-encrypted access tokens and
  app secrets plus message history and consent records. Anyone with the
  data directory **and** `WA_ENCRYPTION_KEY` can send as your business
  (and Meta will bill you). Protect both, separately, including backups.
- **Meta policy risk remains yours.** Opt-in enforcement, template rules,
  and the 24-hour window are built in, but message content, commerce
  policy, and quality-rating consequences are the operator's
  responsibility (docs/COMPLIANCE.md). Meta can restrict numbers that
  violate its policies.
- The cloud engine and Embedded Signup are proven against a local mock
  Graph API, **not yet against real Meta credentials**. The mock demo
  engine never talks to WhatsApp and is the safe evaluation mode.
- Voice calls are signaling only; there is no media plane to secure yet.

## Built-in protections

- **Admin login**: Argon2id password hash (`WA_ADMIN_PASSWORD_HASH`, created
  with `wa-rust-api hash-password`); HttpOnly `wa_session` cookie.
- **CSRF**: cookie-authenticated mutations require an `X-CSRF-Token` header
  matching the token issued at login / `GET /ui/session`.
- **API keys**: scoped (`read` / `write` / `admin`), optionally expiring,
  shown once at creation, stored hashed, revocable immediately.
- **Dashboard CSP**: the embedded UI uses no inline scripts or styles. The
  only external origin allowed is Meta's own `connect.facebook.net` (plus
  Facebook frame/connect origins) for the optional Embedded Signup SDK,
  which the UI loads **only** when an operator configures
  `WA_META_APP_ID`/`WA_META_CONFIG_ID` and clicks launch.
- **Webhook signatures**: deliveries carry
  `X-Wa-Signature: t=<unix>,v1=<HMAC-SHA256(secret, "<t>.<body>")>`.
  Receivers must verify the signature and timestamp freshness and
  deduplicate on `X-Wa-Delivery`.
- **Chatwoot webhook verification**: incoming Chatwoot events are checked
  against the `X-Chatwoot-Signature` HMAC before any message is sent.
- **SSRF guards**: webhook URLs and the Chatwoot base URL that resolve to
  private/loopback addresses are rejected by default
  (`WA_ALLOW_PRIVATE_WEBHOOKS=false`, `WA_CHATWOOT_ALLOW_PRIVATE=false`).
- **Secrets at rest**: with `WA_ENCRYPTION_KEY` set (32-byte hex), stored
  Cloud API, webhook, and Chatwoot secrets are AES-256-GCM encrypted.
  Saving Cloud API credentials is refused without the key.
- **Rate limiting**: `WA_RATE_LIMIT_PER_MIN` (default 120) per client.
- **Audit log**: administrative and API actions are recorded and viewable in
  the dashboard / `GET /api/v1/audit`.
- **Container**: the Docker image runs as a non-root user on a distroless
  static base; the compose file drops all capabilities and mounts the
  filesystem read-only apart from the data volume.

## Operator responsibilities

These are **not** handled for you:

1. **TLS.** Terminate HTTPS in a reverse proxy (Caddy, nginx, Traefik,
   Cloudflare Tunnel, …) before exposing the service beyond loopback. The
   admin password, session cookie, API keys, and message contents must not
   cross an untrusted network in plain HTTP. Keep the default
   `WA_BIND=127.0.0.1:8080` (or the compose loopback port binding) and let
   the proxy be the only public entry point.
2. **Strong admin password** and a real Argon2id hash. Never commit `.env`,
   `WA_ADMIN_TOKEN`, `WA_BOOTSTRAP_API_KEY`, `WA_ENCRYPTION_KEY`, Chatwoot
   tokens, or webhook secrets to git.
3. **Bootstrap secrets are temporary.** `WA_ADMIN_TOKEN` and
   `WA_BOOTSTRAP_API_KEY` exist for first setup. Replace them with scoped,
   expiring API keys and remove them from the environment afterwards.
4. **Least-privilege API keys.** Give integrations `read` or `write` as
   needed; reserve `admin` for provisioning. Set expiries and revoke keys
   you no longer recognise.
5. **Encryption key custody.** `WA_ENCRYPTION_KEY` decrypts stored secrets.
   Keep it in a secret manager separate from data-directory backups; losing
   it means re-entering Cloud API/webhook/Chatwoot secrets.
6. **SSRF switches stay off** unless you fully trust every user who can
   create webhooks or set Chatwoot config. `WA_ALLOW_PRIVATE_WEBHOOKS=true`
   lets webhook creators reach internal services from the server.
7. **Metrics exposure.** Restrict `/metrics` at your proxy if you do not
   want operational data public.
8. **MCP send access.** `WA_MCP_ALLOW_SEND` defaults to `false` so AI agents
   can read but not message real people. Only enable it deliberately, with a
   scoped API key (`WA_MCP_API_KEY`).
9. **Backups are secrets.** `WA_DATA_DIR` backups contain encrypted Cloud
   API credentials, message history, and consent records. Encrypt backups,
   restrict access, and keep `WA_ENCRYPTION_KEY` separate from them.
10. **Updates.** Rebuild regularly to pick up Rust dependency fixes; CI runs
    `cargo audit` (non-blocking) to surface known vulnerabilities.

## Supported versions

Only the latest release / `main` branch receives security fixes. There are
no long-term support branches.

## Official Cloud API credentials

Cloud account access tokens and app secrets are stored AES-256-GCM
encrypted; saving them is refused when `WA_ENCRYPTION_KEY` is unset, and
the API/UI only ever return the last 4 characters. Meta webhooks
(`/webhooks/meta`) fail closed: unknown `phone_number_id`, missing app
secret, or a bad `X-Hub-Signature-256` are rejected before any event is
processed. The Graph base URL is pinned to `https://graph.facebook.com`
unless `WA_CLOUD_ALLOW_CUSTOM_BASE=true` (tests/proxies only). Treat the
access token like a password: use a system-user token scoped to one WABA,
rotate it if leaked, and remember every template/conversation is billed by
Meta — the `Idempotency-Key` header and no-retry-on-4xx policy exist to
avoid double-paid sends.

- **Website OTP codes** are CSPRNG-generated and stored only as peppered HMAC-SHA256 hashes (`WA_OTP_PEPPER`), single-use, TTL- and attempt-bounded, with per-phone+purpose cooldown/hourly caps. Plaintext codes never appear in API responses (cloud), audit log, webhooks, or message history. Set `WA_OTP_PEPPER` in production and call OTP endpoints from your website backend only. See docs/OTP.md.
