use wa_otp::cloud_api::{authentication_components, authentication_template_payload, MockSender};
use wa_otp::{
    generate_code, hash_code, normalize_phone, valid_purpose, verify_code_hash, InMemoryStore,
    OtpConfig, OtpError, OtpService,
};

fn service() -> OtpService<InMemoryStore> {
    OtpService::new(
        InMemoryStore::new(),
        OtpConfig::default(),
        b"test-pepper-0123456789abcdef0123456789".to_vec(),
    )
}

#[test]
fn generate_code_shape_and_variety() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..200 {
        let code = generate_code(6);
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
        seen.insert(code);
    }
    assert!(seen.len() > 150, "codes must not repeat suspiciously");
    assert_eq!(generate_code(4).len(), 4);
}

#[test]
fn phone_normalization() {
    assert_eq!(normalize_phone("+6281234567890").unwrap(), "+6281234567890");
    assert_eq!(
        normalize_phone("0062 812-3456-7890").unwrap(),
        "+6281234567890"
    );
    assert_eq!(
        normalize_phone("6281234567890@s.whatsapp.net").unwrap(),
        "+6281234567890"
    );
    assert!(normalize_phone("123@g.us").is_err());
    assert!(normalize_phone("+0123").is_err());
    assert!(normalize_phone("hello").is_err());
    assert!(valid_purpose("login"));
    assert!(!valid_purpose("Login!"));
}

#[test]
fn hash_depends_on_pepper_and_binding() {
    let a = hash_code(b"pepper-a", "otp_1", "+62812", "login", "123456");
    assert_eq!(a.len(), 64);
    assert_ne!(
        a,
        hash_code(b"pepper-b", "otp_1", "+62812", "login", "123456")
    );
    assert_ne!(
        a,
        hash_code(b"pepper-a", "otp_2", "+62812", "login", "123456")
    );
    assert_ne!(
        a,
        hash_code(b"pepper-a", "otp_1", "+62812", "reset", "123456")
    );
    assert!(verify_code_hash(
        b"pepper-a",
        "otp_1",
        "+62812",
        "login",
        "123456",
        &a
    ));
    assert!(!verify_code_hash(
        b"pepper-a",
        "otp_1",
        "+62812",
        "login",
        "654321",
        &a
    ));
}

#[test]
fn happy_path_single_use() {
    let svc = service();
    let issued = svc.request_code("+6281234567890", "login", 1_000).unwrap();
    let sender = MockSender::new();
    sender.send_otp(&issued.phone, &issued.code);
    assert_eq!(sender.sent()[0].1, issued.code);
    let v = svc
        .verify(&issued.challenge_id, &issued.code, 1_030)
        .unwrap();
    assert_eq!(v.phone, "+6281234567890");
    assert_eq!(
        svc.verify(&issued.challenge_id, &issued.code, 1_031),
        Err(OtpError::Invalid)
    );
}

#[test]
fn wrong_attempts_lock() {
    let svc = service();
    let issued = svc.request_code("+6281234567890", "login", 1_000).unwrap();
    let wrong = if issued.code == "000000" {
        "111111"
    } else {
        "000000"
    };
    for _ in 0..4 {
        assert_eq!(
            svc.verify(&issued.challenge_id, wrong, 1_010),
            Err(OtpError::Invalid)
        );
    }
    assert_eq!(
        svc.verify(&issued.challenge_id, wrong, 1_010),
        Err(OtpError::Locked)
    );
    // Even the right code is refused once locked.
    assert_eq!(
        svc.verify(&issued.challenge_id, &issued.code, 1_010),
        Err(OtpError::Locked)
    );
}

#[test]
fn expiry_and_supersede_and_cooldown() {
    let svc = service();
    let first = svc.request_code("+6281234567890", "login", 1_000).unwrap();
    // Cooldown: immediate resend refused.
    assert!(matches!(
        svc.request_code("+6281234567890", "login", 1_030),
        Err(OtpError::Cooldown { retry_after: 30 })
    ));
    // After cooldown a new code supersedes the old one.
    let second = svc.request_code("+6281234567890", "login", 1_061).unwrap();
    assert_eq!(
        svc.verify(&first.challenge_id, &first.code, 1_070),
        Err(OtpError::Invalid)
    );
    // Expiry.
    assert_eq!(
        svc.verify(&second.challenge_id, &second.code, 1_061 + 301),
        Err(OtpError::Expired)
    );
}

#[test]
fn hourly_cap() {
    let svc = OtpService::new(
        InMemoryStore::new(),
        OtpConfig {
            cooldown_seconds: 0,
            max_per_hour: 2,
            ..OtpConfig::default()
        },
        b"pepper".to_vec(),
    );
    svc.request_code("+6281234567890", "login", 1_000).unwrap();
    svc.request_code("+6281234567890", "login", 1_100).unwrap();
    assert!(matches!(
        svc.request_code("+6281234567890", "login", 1_200),
        Err(OtpError::RateLimited { .. })
    ));
}

#[test]
fn authentication_payload_exact() {
    let c = authentication_components("123456");
    assert_eq!(c[0]["type"], "body");
    assert_eq!(c[0]["parameters"][0]["text"], "123456");
    assert_eq!(c[1]["type"], "button");
    assert_eq!(c[1]["sub_type"], "url");
    assert_eq!(c[1]["index"], "0");
    let p = authentication_template_payload("+6281234567890", "otp_login", "id", "123456");
    assert_eq!(p["messaging_product"], "whatsapp");
    assert_eq!(p["to"], "6281234567890");
    assert_eq!(p["type"], "template");
    assert_eq!(p["template"]["language"]["code"], "id");
}
