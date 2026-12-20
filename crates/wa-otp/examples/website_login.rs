//! Website login flow with wa-otp (mock sender — nothing leaves the machine).
//!
//! Run: `cargo run --example website_login`
//!
//! In production, replace `MockSender` with
//! `wa_otp::cloud_api::CloudApiClient` (feature `reqwest`) or POST
//! `authentication_template_payload(...)` with your own HTTP client, and
//! implement `OtpStore` over your database.

use wa_otp::cloud_api::MockSender;
use wa_otp::{InMemoryStore, OtpConfig, OtpService};

fn main() {
    let otp = OtpService::new(
        InMemoryStore::new(),
        OtpConfig::default(),
        // Server secret from your secret manager — never hard-code in prod.
        b"demo-pepper-replace-me-0123456789abcdef".to_vec(),
    );
    let sender = MockSender::new();
    let now = 1_766_200_000;

    // 1. User entered their WhatsApp number on your website.
    let issued = otp.request_code("+6281234567890", "login", now).unwrap();
    let wamid = sender.send_otp(&issued.phone, &issued.code);
    println!(
        "sent OTP to {} (message {wamid}), challenge {}",
        issued.phone, issued.challenge_id
    );
    println!(
        "(demo only — the code is {}; never print it in production)",
        issued.code
    );

    // 2. User typed the code back into your website.
    let typed = &sender.sent()[0].1;
    match otp.verify(&issued.challenge_id, typed, now + 20) {
        Ok(verified) => println!(
            "verified {} for purpose {} — now issue your website session",
            verified.phone, verified.purpose
        ),
        Err(e) => println!("verification failed: {e}"),
    }
}
