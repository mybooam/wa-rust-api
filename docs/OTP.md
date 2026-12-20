# Website OTP via WhatsApp

Let users log in to your website with a 6-digit code sent to their
WhatsApp number, using the **official WhatsApp Business Platform
(Cloud API)** and a Meta **Authentication** category template.

```text
User enters phone number on your website
        │
Your website backend ──POST /api/v1/accounts/{id}/otp──▶ wa-rust-api
                                                              │ Authentication
                                                              │ template (Graph API)
                                                              ▼
                                                    User's WhatsApp: "123456"
User types the code on your website
        │
Your website backend ──POST /api/v1/accounts/{id}/otp/verify──▶ wa-rust-api
        │                                    { "verified": true }
        ▼
Your website creates its OWN session/token for the user
```

wa-rust-api sends and verifies codes only. It does **not** create your
website session, know your users, or replace your auth system — after
`verified: true`, your backend decides who this phone number is and
issues its own session.

## 1. Create the Authentication template in Meta (required, once)

OTP codes must go through an approved **Authentication** template —
free-form text is not the official route and is rejected outside the
24-hour window.

1. Open **WhatsApp Manager** → your WhatsApp Business Account →
   **Message templates** → **Create template**.
2. Category: **Authentication**. Name it e.g. `otp_login`
   (lowercase letters, digits, underscores). Language: e.g.
   **Indonesian (`id`)** — add more languages as separate translations
   of the same template if needed.
3. Authentication templates have a fixed body shape Meta controls:
   *"{{1}} is your verification code. For your security, do not share
   this code."* (wording varies by language). Optionally add the
   code-expiry line (e.g. "This code expires in 5 minutes") — keep it
   in sync with `WA_OTP_TTL_SECONDS`.
4. Button: **Copy code** (or **One-tap autofill** if your app supports
   it). wa-rust-api sends the code as body parameter `{{1}}` and as the
   button parameter (`sub_type: "url"`, `index: "0"`), which is the
   shape Meta documents for both button types.
5. Submit and wait for approval (usually minutes to a day). The
   template must be **Approved** for the exact name + language you
   configure, or Meta will reject sends.
6. Configure wa-rust-api:

   ```bash
   WA_OTP_TEMPLATE_NAME=otp_login
   WA_OTP_TEMPLATE_LANGUAGE=id
   WA_OTP_PEPPER=<long random secret, e.g. openssl rand -hex 32>
   ```

   `template_name` / `language` can also be passed per request (useful
   for multi-language sites: one template name, several languages).

> Status honesty: this flow is implemented and tested against a local
> mock Graph API (exact template payload asserted in tests). It has
> **not yet been proven against real Meta credentials** — test with
> your Meta test number and an approved template before production.

## 2. API

Both endpoints need an API key with `write` scope. Call them from your
website **backend only** — never expose the API key in browser code.

### Send a code

```bash
curl -X POST http://127.0.0.1:8080/api/v1/accounts/support-1/otp \
  -H "Authorization: Bearer $WA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"to": "+6281234567890", "purpose": "login"}'
```

```json
{
  "challenge_id": "otp_9f2c…",
  "purpose": "login",
  "channel": "whatsapp",
  "expires_at": 1766200300,
  "ttl_seconds": 300
}
```

The response **never contains the code** on official accounts. (On the
mock demo engine only, a clearly-labelled `demo_code` is included so
you can try the flow without WhatsApp.) Store `challenge_id` server-side
with the pending login, or verify by phone+purpose instead.

Optional fields: `purpose` (slug, default `login`; use distinct values
for `register`, `reset`, … so codes cannot be replayed across flows),
`template_name`, `language`, `ttl_seconds` (30–1800), `label`
(requester metadata, max 64 chars).

Errors: `409 opted_out` (contact opted out — always honored),
`422 otp_template_not_configured`, `429 otp_cooldown` /
`429 otp_rate_limited` (both with `Retry-After` header and
`error.retry_after` seconds).

### Verify a code

```bash
curl -X POST http://127.0.0.1:8080/api/v1/accounts/support-1/otp/verify \
  -H "Authorization: Bearer $WA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"challenge_id": "otp_9f2c…", "code": "123456"}'
# or: {"to": "+6281234567890", "purpose": "login", "code": "123456"}
```

```json
{ "verified": true, "challenge_id": "otp_9f2c…", "purpose": "login", "phone": "+6281234567890" }
```

Errors: `401 otp_invalid` (wrong, already used, or superseded code —
deliberately indistinguishable), `410 otp_expired`,
`429 otp_locked` (attempt budget exhausted; request a new code).

### Webhook events

`otp.sent`, `otp.verified`, `otp.failed` are delivered like other
signed webhooks, with `challenge_id` + `purpose` — **never the code**.

### MCP

The MCP server exposes `send_otp` (behind `WA_MCP_ALLOW_SEND=true`).
There is deliberately **no `verify_otp` MCP tool**: verification is a
security decision for your website backend, not for an AI agent.

## 3. Security model

- **Hash-only storage.** Codes are generated with a CSPRNG
  (bias-free rejection sampling) and stored only as
  `HMAC-SHA256(pepper, account|phone|purpose|challenge|code)`.
  Set `WA_OTP_PEPPER` to a long random secret in production; when
  unset it is derived from `WA_ENCRYPTION_KEY`, and with neither set
  an ephemeral per-process pepper is used (outstanding codes die on
  restart). Rotating the pepper invalidates outstanding codes.
- **Never logged.** The plaintext code does not appear in responses
  (cloud), audit log, webhook payloads, message history (only
  `template:<name>:<language>:authentication` is recorded), or errors.
  Keep it that way in your own website logs too.
- **Single use + short life.** Default TTL 300s, max 5 attempts,
  constant-time hash comparison, atomic consume/attempt counting.
  Requesting a new code invalidates every older open code for the
  same phone+purpose.
- **Anti-abuse limits** per phone+purpose: 60s resend cooldown,
  max 5 codes/hour (`WA_OTP_COOLDOWN_SECONDS`, `WA_OTP_MAX_PER_HOUR`,
  `WA_OTP_TTL_SECONDS`, `WA_OTP_MAX_ATTEMPTS`). This protects users
  from code-bombing and you from Authentication-template billing
  abuse. Your website should additionally rate-limit by IP/session
  and use a CAPTCHA where appropriate — wa-rust-api cannot see your
  visitors.
- **Consent.** OTP is user-requested, so the marketing opt-in guard
  does not apply; an explicit opt-out (STOP/BERHENTI) is always
  honored with `409 opted_out`. Only send codes the user just asked
  for, to the number they entered.
- **Your side:** bind the pending login to the browser session that
  requested it, verify server-side only, create your session only
  after `verified: true`, and do not reveal whether a phone number
  has an account based on OTP responses.
