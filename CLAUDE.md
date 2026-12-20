# CLAUDE.md — guidance for Claude Code in this repository

## Project

wa-rust-api is a third-party, self-hosted platform for the **official
WhatsApp Business Platform (Cloud API)**, written in full Rust as one
binary (Axum + Tokio + SQLite, embedded dashboard). It is not affiliated
with Meta or WhatsApp. The `crates/wa-otp` library (published on
crates.io) provides the OTP core.

## Non-negotiable rules

1. **Official Cloud API only.** Never add a linked-device / QR-pairing /
   unofficial WhatsApp engine or any workaround that violates WhatsApp
   terms. The only engines are `cloud` (official, default) and `mock`
   (demo/CI, never talks to WhatsApp).
2. **Consent first.** Business-initiated templates require recorded
   opt-in; explicit opt-out (STOP/BERHENTI) is always honored.
3. **Secrets** are encrypted at rest (AES-256-GCM), never logged, never
   returned by the API (masked last-4 only), never committed.
4. **Honest status.** Anything not proven against real Meta/Chatwoot
   must be labelled as such in README/docs. Do not claim live proof from
   mocks or probes.
5. **MCP safety.** MCP mutations (send/call/OTP send) stay behind
   `WA_MCP_ALLOW_SEND=true`. OTP *verification* must never be exposed
   via MCP. New MCP tools need the same guard + audit logging.

## MCP development focus

The MCP server is `wa-rust-api mcp` (stdio JSON-RPC, protocol
2024-11-05, hand-rolled — see README for why rmcp is not used). It
proxies to a running wa-rust-api HTTP instance via `WA_MCP_API_URL` +
`WA_MCP_API_KEY`. Current tools: `list_accounts`, `list_chats`,
`send_message`, `send_template_message`, `send_otp`, `start_call`,
`end_call`, `list_webhooks`.

When developing MCP features:
- Keep tool schemas strict (validate inputs, reject unknown fields
  where practical) and errors structured.
- Read-only tools work without `WA_MCP_ALLOW_SEND`; anything that
  messages real people requires it.
- Add/extend integration tests for every new tool (JSON-RPC echo
  against a mock-backed server), including the guard-off rejection.
- Update README's MCP table and OpenAPI/docs in the same change.

## Build & test gates (must pass before any PR is ready)

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
# crate:
cargo test -p wa-otp --all-features
```

Keep the binary small (~6.5 MiB) and idle RAM low (~9 MiB): avoid heavy
dependencies, prefer std/existing deps, justify any new dependency.

## Docs to read first

- `README.md` — features, API, honesty notes, roadmap
- `docs/COMPLIANCE.md` — opt-in, templates, Tech Provider rules
- `docs/OFFICIAL-META.md` — Cloud API setup
- `docs/OTP.md` — website OTP flow + Authentication template
- `SECURITY.md` — threat model
