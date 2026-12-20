# Official WhatsApp (Meta) vs. this project

This repository's real engine uses an **unofficial** WhatsApp client library
(QR / pair-code linking, like WhatsApp Web). That is against WhatsApp's Terms
of Service and accounts can be banned — see the warning in the README.
Becoming a Meta partner does **not** change that. This document explains the
official routes and the implemented official (`cloud`) engine.

## 1. Using the official Cloud API for your own business — no partner needed

If you only send messages for **your own** business, you do not need to be a
Meta partner, Tech Provider, or BSP. The direct route is:

1. Create a Meta app and a business portfolio (Business Manager).
2. Add a WhatsApp Business Account (WABA) and register a phone number.
3. Complete business verification to raise messaging limits.
4. Use the Cloud API with your own access token; you pay Meta directly for
   template/conversation usage.

## 2. Offering a platform to other businesses — Tech Provider

If other businesses onboard **their** numbers through your platform, you need
**Tech Provider** status:

- Business verification of your company.
- App Review with advanced access to `whatsapp_business_messaging` and
  `whatsapp_business_management`.
- **Embedded Signup** so each client connects their own WABA/number.
- Clients pay Meta directly; a Tech Provider has **no credit line** and does
  not resell messaging.

## 3. Solution Partner / BSP — the higher tier

A **Solution Partner** (formerly BSP) is a higher tier than Tech Provider:
it can extend a **credit line** and handle billing for clients, and is
subject to additional Meta requirements and review. Choose this only if you
intend to resell/bill messaging yourself.

## 4. Partner status does not legalize the unofficial engine

No partner tier makes QR-linked unofficial clients compliant. An official
offering must be a **separate Cloud API engine** with different rules:

- Message templates for starting conversations, the **24-hour customer
  service window**, and user **opt-in** requirements.
- Per-message / per-conversation **pricing** paid to Meta.
- Official **Calling API** for voice (WebRTC/SIP) with user permission and
  a messaging limit of at least 2,000 — unlike this project's current
  signaling-only mock calls.

## 5. Implemented: the `cloud` engine (dual-engine design)

The official adapter now exists as a third implementation of the same
`WaEngine` trait. Engine choice is **per account**, so official and
unofficial accounts coexist in one deployment:

| Engine | Transport | Pairing | Compliance |
|---|---|---|---|
| `mock` (default) | none | simulated QR | demo only |
| `whatsapp` (feature) | unofficial client | QR / pair code | ToS risk, ban risk |
| `cloud` | Meta Cloud API + webhooks | phone_number_id + token | official |

What the cloud engine does today:

- Send text, approved **templates** (`POST
  /api/v1/accounts/{id}/messages/template`, with `components`), and media
  by link (image/video/audio/document); mark-read; typing indicator.
- **24-hour window enforcement**: free-form sends outside the window fail
  locally with `409 window_closed` before any paid Graph call
  (`WA_CLOUD_ENFORCE_WINDOW`, default on). Templates always allowed.
- Meta webhook at **`/webhooks/meta`**: GET verification handshake
  (`hub.verify_token`/`hub.challenge`), POST verified with
  `X-Hub-Signature-256` (HMAC-SHA256 of the raw body with the app secret,
  constant-time, fail-closed), routed per account by `phone_number_id`,
  deduped by wamid, delivery statuses applied, inbound `calls` events
  drive the call state machine, everything forwarded to your webhooks,
  Chatwoot, and the dashboard SSE like other engines.
- Credentials per account (`phone_number_id`, WABA id, access token, app
  secret, verify token) via `PUT /api/v1/accounts/{id}/cloud` or the
  dashboard. Secrets are **AES-256-GCM encrypted at rest** and saving them
  is refused without `WA_ENCRYPTION_KEY`; the API/UI only ever show the
  last 4 characters.
- Graph errors are mapped (`meta_error http=... code=... subcode=...
  fbtrace_id=...`, token redacted); 5xx/network retry is bounded, 4xx is
  never retried, and an `Idempotency-Key` header prevents double-paid
  sends on client retries.
- Graph base is pinned to `https://graph.facebook.com`
  (`WA_CLOUD_GRAPH_VERSION`, default `v27.0`); a custom base needs
  `WA_CLOUD_ALLOW_CUSTOM_BASE=true` and exists for tests/proxies.

Honest limits: proven against a local mock Graph API in tests, **not yet
against real Meta credentials**. Official voice **media** (Calling API
WebRTC/SIP, user permission, messaging limit >= 2000) is not implemented —
inbound call webhooks update call state only, and starting a call on a
cloud account returns an explicit error. Media download by media-id,
template management CRUD, and Embedded Signup onboarding are future work.

## 6. Setup with a Meta test number (try it safely)

1. At developers.facebook.com create an app, add the **WhatsApp** use
   case, and open **API Setup**: Meta gives you a test phone number, its
   **phone number ID**, a temporary access token, and a test recipient
   allowlist. Add your own number as a test recipient.
2. Run wa-rust-api with `WA_ENCRYPTION_KEY` set (required for cloud
   credentials), create an account with `{"engine": "cloud"}`, then save
   the config in the dashboard (**Accounts → Official Cloud API**) or:
   `PUT /api/v1/accounts/{id}/cloud` with `phone_number_id`,
   `access_token`, your app's **app secret** (App settings → Basic), and a
   `verify_token` you invent.
3. Expose the service over public HTTPS (reverse proxy/tunnel). In the
   Meta app, WhatsApp → Configuration → Webhook: callback URL
   `https://<your-host>/webhooks/meta`, verify token = the one you saved;
   subscribe to the **`messages`** and **`calls`** fields.
4. Send the pre-approved `hello_world` template to your test recipient
   (dashboard Chats → template form, or the template endpoint). Reply
   from your phone — the inbound webhook opens the 24-hour window, after
   which free-form text works.
5. For production, replace the temporary token with a **system user
   permanent token** (Business Settings → System users, assign the WABA,
   generate token with `whatsapp_business_messaging` +
   `whatsapp_business_management`), register a real number, and complete
   business verification to raise limits. Offering this to other
   businesses additionally requires Tech Provider status + Embedded
   Signup (section 2) — the adapter alone does not grant that.

---

## Ringkasan (Indonesia)

- Bisnis sendiri: Cloud API resmi bisa langsung, **tidak perlu partner**
  (Meta app, business portfolio, WABA, nomor, verifikasi bisnis).
- Platform untuk bisnis lain (onboarding nomor mereka): perlu **Tech
  Provider** — verifikasi bisnis + App Review (`whatsapp_business_messaging`,
  `whatsapp_business_management`) + Embedded Signup; klien bayar Meta
  langsung, tanpa credit line.
- **Solution Partner/BSP**: tier lebih tinggi, ada credit line/billing.
- Status partner **tidak** melegalkan engine QR tidak resmi
  (`whatsapp-rust`). Versi resmi harus engine Cloud API terpisah: template,
  jendela 24 jam, opt-in, biaya per pesan/panggilan, Calling API resmi
  (WebRTC/SIP, izin user, messaging limit ≥ 2.000).
- Engine ketiga `cloud` (Meta Cloud API resmi) **sudah terimplementasi**
  per akun di trait `WaEngine` yang sama: kirim teks/template/media,
  jendela 24 jam (`409 window_closed`), webhook `/webhooks/meta`
  bertanda tangan + dedupe wamid + status + event calls, kredensial
  terenkripsi AES-256-GCM (wajib `WA_ENCRYPTION_KEY`, tampil masked).
  Terbukti melawan mock Graph API lokal, **belum terbukti kredensial Meta
  asli**; media suara Calling API (WebRTC/SIP) belum ada. Setup test
  number: Meta app → WhatsApp API Setup (phone number ID + token) →
  simpan config cloud → webhook Meta ke `/webhooks/meta` subscribe
  `messages`+`calls` → kirim template `hello_world` → balas dari HP untuk
  membuka jendela 24 jam. Produksi: system user token permanen + verifikasi
  bisnis; untuk platform pihak lain tetap perlu Tech Provider.
