# Compliance — using wa-rust-api within WhatsApp's rules

wa-rust-api is third-party software for the **official WhatsApp Business
Platform (Cloud API)**. It is **not affiliated with, endorsed by, or
sponsored by Meta Platforms, Inc. or WhatsApp LLC**. The software builds
in several guardrails, but **compliance is ultimately the operator's
responsibility**: Meta enforces its policies against your business number
and WABA, not against this code. Always check Meta's current
documentation — policies, pricing, and limits change.

## 1. Opt-in (consent) before business-initiated messaging

WhatsApp requires users to opt in before a business messages them,
especially for marketing. This project records consent per account and
contact:

- `POST /api/v1/accounts/{id}/consents` with
  `{"to", "status": "opted_in"|"opted_out", "source", "note"}` — record
  where consent came from (e.g. `website_form`, `checkout`, `in_store`)
  and evidence in `note`. The dashboard has the same form.
- A **user-initiated inbound message** records implicit opt-in
  (`source: inbound_message`) if no consent record exists yet.
- An explicit opt-out is **never silently reversed** by a later ordinary
  inbound message; re-opt-in must be recorded deliberately.
- Inbound **STOP / BERHENTI / UNSUBSCRIBE / OPT OUT** keywords record
  opt-out immediately and emit a `contact.opt_out` webhook event.
- With `WA_REQUIRE_OPT_IN=true` (the default; keep it on), sending a
  business-initiated template to a contact without recorded opt-in is
  rejected locally with `409 opt_in_required` **before** any paid Graph
  call. Free-form sends to opted-out contacts are rejected too.

Opt-in must be genuine: clear disclosure of what the user will receive,
no pre-ticked boxes, no purchased/scraped contact lists, and an easy
opt-out in every marketing conversation.

## 2. Templates and the 24-hour customer-service window

- Outside the 24-hour window that opens when a user messages you, only
  **Meta-approved message templates** may be sent. Free-form sends
  outside the window are rejected locally with `409 window_closed`
  (`WA_CLOUD_ENFORCE_WINDOW`, default on) so you do not pay for a Graph
  call Meta would refuse.
- Templates must be approved in your WABA, used for their approved
  category (marketing / utility / authentication), and must not be
  deceptive, threatening, or disguised marketing in a utility template.
- Respect messaging limits and quality ratings; a falling quality rating
  reduces your limit and can get the number restricted.

## 3. Messaging and commerce policy

- Follow the **WhatsApp Business Messaging Policy** and **Commerce
  Policy**: no prohibited goods/services, no deceptive or spammy content,
  no pressure tactics, accurate business identity and profile.
- **No bulk unsolicited messaging, no spam, no scraping** of phone
  numbers or profiles, no automated harvesting of contacts, and no
  sending to people who have not opted in. This software deliberately
  provides no bulk-blast, scraper, or number-checker features, and using
  it to build them violates this project's intended use.
- Honour opt-outs immediately and across campaigns; the built-in
  STOP/BERHENTI handling helps, but your other systems must respect it
  too (subscribe to `contact.opt_out`).

## 4. Privacy and data deletion

- You are the data controller for your customers' data. Publish a
  privacy policy, collect only what you need, and be able to delete a
  person's data on request: deleting an account removes its stored
  credentials, chats, messages, and consent records from this service;
  per-contact erasure in your other systems remains your job.
- Message history and consent records live in `WA_DATA_DIR` (SQLite);
  Cloud API credentials are AES-256-GCM encrypted at rest. Backups are
  secrets — encrypt them and restrict access (see SECURITY.md).
- If you serve other businesses, sign appropriate data-processing terms
  with them and provide a data-deletion path, as Meta's platform terms
  require.

## 5. Serving other businesses — Tech Provider

- **Your own business only:** no partner status needed. Create a Meta
  app, business portfolio, WABA, register your number, complete business
  verification, and pay Meta directly.
- **Other businesses onboard through you:** you need **Tech Provider**
  status — business verification, App Review with advanced access to
  `whatsapp_business_messaging` and `whatsapp_business_management`, and
  **Embedded Signup** so each client connects their own WABA and number.
  Clients keep their own WABA and payment method and are billed by Meta
  directly; a Tech Provider has **no credit line** and must not resell
  messaging as if it did.
- **Solution Partner / BSP** is the higher tier that can extend credit
  lines and bill clients, with additional Meta requirements.
- This repository includes an Embedded Signup foundation
  (`WA_META_APP_ID`, `WA_META_CONFIG_ID`, `WA_META_APP_SECRET`; dashboard
  launch + `POST /api/v1/embedded-signup/complete`). It is mock-Graph
  tested only and **not yet proven against real Meta**, and the software
  alone does not grant Tech Provider status.

## 6. Branding

- Do not use WhatsApp or Meta logos, names, or trade dress in a way that
  implies affiliation or endorsement. Describe your service factually
  (e.g. "messaging via the WhatsApp Business Platform") and include a
  non-affiliation notice like this project's.
- "WhatsApp" is a trademark of WhatsApp LLC; "Meta" is a trademark of
  Meta Platforms, Inc.

## 7. What this project will not do

No linked-device/QR client, no personal-account automation, no bulk
spam tooling, no contact scraping, no evasion of Meta's limits, quality
ratings, or review processes. Pull requests adding those will be
declined. Note honestly: Git commits predating the official-only
refactor still contain a removed linked-device engine in history;
history has not been rewritten, and those old commits must not be used.

---

## Ringkasan (Indonesia)

- wa-rust-api = platform pihak ketiga untuk Cloud API resmi; tidak
  berafiliasi dengan Meta/WhatsApp. Kepatuhan akhir tanggung jawab
  operator.
- **Opt-in wajib** sebelum pesan bisnis (terutama marketing): catat
  sumber + bukti; pesan masuk dari pengguna = opt-in implisit;
  STOP/BERHENTI = opt-out otomatis; tanpa opt-in template ditolak lokal
  `409 opt_in_required`.
- Di luar **jendela 24 jam** hanya template disetujui Meta; kirim bebas
  ditolak `409 window_closed`.
- Ikuti Messaging/Commerce Policy; **dilarang** bulk/spam/scraping dan
  daftar kontak beli; hormati opt-out segera.
- Privasi: Anda pengendali data; sediakan kebijakan privasi dan jalur
  penghapusan data; backup `WA_DATA_DIR` adalah rahasia.
- Melayani bisnis lain wajib **Tech Provider** (verifikasi bisnis + App
  Review + Embedded Signup; WABA & pembayaran milik klien, tanpa credit
  line). Bisnis sendiri tidak perlu partner.
- Branding: jangan memakai logo/nama WhatsApp/Meta seolah berafiliasi.

- **Authentication (OTP) templates** are for user-requested verification codes only: send a code only when the user just asked for it, to the number they entered, using an approved Authentication-category template. Never use OTP templates for marketing. Explicit opt-out is honored even for OTP. See docs/OTP.md.
