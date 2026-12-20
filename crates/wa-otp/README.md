# wa-otp

**Website OTP login codes over the official WhatsApp Business Platform (Cloud API), in Rust.**

[![crates.io](https://img.shields.io/crates/v/wa-otp.svg)](https://crates.io/crates/wa-otp)
[![docs.rs](https://docs.rs/wa-otp/badge.svg)](https://docs.rs/wa-otp)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A user types their WhatsApp number on your website, receives a one-time
code in WhatsApp, types it back, and your website logs them in. `wa-otp`
is the small, auditable core for that flow — extracted from
[wa-rust-api](https://github.com/mybooam/wa-rust-api), a full self-hosted
platform (REST API, dashboard, webhooks, Chatwoot, MCP) built on the same
code. Use this crate when you only need OTP inside your own Rust service.

> **Third-party software — not affiliated with Meta or WhatsApp.**
> Codes are sent only through the official Cloud API with credentials you
> obtain from Meta. There is no linked-device/QR route.

## Install

```toml
[dependencies]
wa-otp = "0.1"
# Optional async sender (reqwest + rustls):
# wa-otp = { version = "0.1", features = ["reqwest"] }
```

## Quick start

```rust
use wa_otp::{InMemoryStore, OtpConfig, OtpService};

let otp = OtpService::new(
    InMemoryStore::new(),          // implement OtpStore over your DB in prod
    OtpConfig::default(),          // 6 digits, 5 min TTL, 5 attempts,
                                   // 60 s cooldown, max 5/hour
    pepper_from_secret_manager,    // server secret, >= 32 random bytes
);

// 1. User entered their number on your website.
let issued = otp.request_code("+6281234567890", "login", now_unix)?;
// Send issued.code via the Cloud API Authentication template
// (payload builder below), then drop the plaintext. Never log it and
// never return it to the end user. If sending fails:
// otp.invalidate(&issued.challenge_id, now_unix);

// 2. User typed the code back into your website.
let verified = otp.verify(&issued.challenge_id, typed_code, now_unix)?;
// 3. Issue your own website session for verified.phone.
```

Run the full demo (mock sender, nothing leaves the machine):

```bash
cargo run --example website_login
```

## Sending through Meta (official route)

OTP codes must use a Meta **Authentication** category template with a
copy-code / one-tap button. You create and get that template approved in
WhatsApp Manager (e.g. name `otp_login`, language `id`) — this crate
cannot do that step for you. Then either build the payload and POST it
with your own HTTP client:

```rust
let payload = wa_otp::cloud_api::authentication_template_payload(
    &issued.phone, "otp_login", "id", &issued.code,
);
// POST https://graph.facebook.com/v27.0/{phone_number_id}/messages
// Authorization: Bearer <your access token>
```

…or enable the `reqwest` feature and use the ready-made sender:

```rust
let client = wa_otp::cloud_api::CloudApiClient::new(
    phone_number_id, access_token, "otp_login", "id",
);
let wamid = client.send_otp(&issued.phone, &issued.code).await?;
```

## Security model

- Codes from the OS CSPRNG, bias-free (rejection sampling).
- Only an HMAC-SHA256 hash is stored, keyed by your pepper and bound to
  challenge + phone + purpose; constant-time comparison.
- Single use, short TTL, bounded attempts, lockout.
- Per phone+purpose resend cooldown + hourly cap — every Authentication
  template message is billed by Meta, so bombing is also cost abuse.
- A new code invalidates older open ones for the same phone+purpose.
- Honor explicit opt-outs in your app before requesting a code.
- The crate never creates your website session; that stays yours.

## Features

| Feature | Default | What it adds |
| --- | --- | --- |
| `cloud-api` | ✅ | Pure Authentication-template payload builders (`serde_json`) + `MockSender` |
| `reqwest` | — | Async `CloudApiClient` to `graph.facebook.com` (rustls) |

The core (generate/hash/verify/store) has no HTTP dependency.

## License

MIT OR Apache-2.0. WhatsApp is a trademark of Meta Platforms, Inc.; this
project is not affiliated with or endorsed by WhatsApp or Meta.
