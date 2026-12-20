# Official WhatsApp (Meta) vs. this project

This repository's real engine uses an **unofficial** WhatsApp client library
(QR / pair-code linking, like WhatsApp Web). That is against WhatsApp's Terms
of Service and accounts can be banned — see the warning in the README.
Becoming a Meta partner does **not** change that. This document explains the
official routes and how an official engine would fit this codebase.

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

## 5. Roadmap: dual-engine design

The codebase already isolates WhatsApp access behind the `WaEngine` trait
(`src/engine.rs`), with a mock engine and the unofficial `whatsapp-rust`
adapter behind it. The planned official route is a third implementation of
the same trait:

| Engine | Transport | Pairing | Compliance |
|---|---|---|---|
| `mock` (default) | none | simulated QR | demo only |
| `whatsapp` (feature) | unofficial client | QR / pair code | ToS risk, ban risk |
| `cloud` (planned) | Meta Cloud API + webhooks | Embedded Signup / token | official |

The REST API, webhooks, Chatwoot bridge, MCP tools, and UI would stay the
same; only the engine and its account onboarding differ. **The Cloud API
adapter is not implemented yet** — this document is the roadmap, not a
claim of official support.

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
- Roadmap: trait `WaEngine` yang sudah ada menampung engine ketiga
  `cloud` (Meta Cloud API) di samping `mock` dan `whatsapp`. **Belum
  terimplementasi** — ini dokumentasi + roadmap saja.
