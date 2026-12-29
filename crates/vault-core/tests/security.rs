use proptest::prelude::*;
use vault_core::{
    build_envelope_aad, constant_time_eq, decrypt_aead, derive_vault_key, encrypt_aead,
    generate_hotp, generate_recovery_key, generate_totp, open_envelope_with_password,
    parse_envelope_json, parse_recovery_key, seal_envelope_with_key, verify_hotp, verify_totp,
    wrap_recovery_key, CipherAlgorithm, KdfParams, OtpAlgorithm, VaultEnvelope,
};

fn sample_payload(vault_id: &str) -> String {
    serde_json::json!({
        "schema_version": 1,
        "vault_id": vault_id,
        "name": "Security Vault",
        "created_at": "2026-12-27T04:30:00.000Z",
        "updated_at": "2026-12-27T04:45:00.000Z",
        "folders": [],
        "items": [{
            "id": "11111111-2222-4333-8444-555555555555",
            "type": "login",
            "title": "GitHub",
            "created_at": "2026-12-27T04:30:00.000Z",
            "updated_at": "2026-12-27T04:45:00.000Z",
            "deleted_at": null,
            "version": 1,
            "login": { "username": "alice", "password": "s3cret" }
        }]
    })
    .to_string()
}

fn production_envelope() -> (VaultEnvelope, String, String) {
    let vault_id = "550e8400-e29b-41d4-a716-446655440000";
    let password = "Correct-Horse-Battery-Staple!";
    let kdf = KdfParams::generate_production().unwrap();
    let mk = vault_core::derive_master_key(password, &kdf, true).unwrap();
    let vk = derive_vault_key(&mk, vault_id).unwrap();
    let (rk, rk_text) = generate_recovery_key().unwrap();
    let slot = wrap_recovery_key(
        vault_id,
        "rc-2026-12-27",
        CipherAlgorithm::XChaCha20Poly1305,
        &vk,
        &rk,
    )
    .unwrap();
    let payload = sample_payload(vault_id);
    let env = seal_envelope_with_key(
        vault_id,
        1,
        "2026-12-27T04:45:00.000Z",
        kdf,
        CipherAlgorithm::XChaCha20Poly1305,
        &vk,
        &payload,
        Some(slot),
    )
    .unwrap();
    (env, password.to_string(), rk_text)
}

#[test]
fn rejects_tampered_ciphertext_wrong_aad_and_swapped_vault_id() {
    let (env, password, _) = production_envelope();
    let (opened, _) = open_envelope_with_password(&env, &password, true).unwrap();
    assert!(opened.contains("s3cret"));

    let mut bad_ct = env.clone();
    let mut chars: Vec<char> = bad_ct.ciphertext.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    bad_ct.ciphertext = chars.into_iter().collect();
    assert!(open_envelope_with_password(&bad_ct, &password, true).is_err());

    let mut bad_rev = env.clone();
    bad_rev.revision = 99;
    assert!(open_envelope_with_password(&bad_rev, &password, true).is_err());

    let mut bad_ts = env.clone();
    bad_ts.updated_at = "2026-12-27T04:45:01.000Z".to_string();
    assert!(open_envelope_with_password(&bad_ts, &password, true).is_err());

    let mut swapped = env.clone();
    swapped.vault_id = "660e8400-e29b-41d4-a716-446655440001".to_string();
    assert!(open_envelope_with_password(&swapped, &password, true).is_err());
}

#[test]
fn rejects_downgrade_truncated_malformed_and_unknown_fields() {
    let (env, password, _) = production_envelope();
    let json = serde_json::to_string(&env).unwrap();
    parse_envelope_json(&json).unwrap();

    let mut downgraded = env.clone();
    downgraded.version = 0;
    assert!(parse_envelope_json(&serde_json::to_string(&downgraded).unwrap()).is_err());

    let mut weak = env.clone();
    weak.kdf.memory_kib = 1024;
    assert!(open_envelope_with_password(&weak, &password, true).is_err());

    let mut truncated = env.clone();
    truncated.ciphertext = "AAAA".to_string();
    assert!(parse_envelope_json(&serde_json::to_string(&truncated).unwrap()).is_err());

    assert!(parse_envelope_json("{not-json").is_err());
    assert!(parse_envelope_json(&format!("{{\"extra\":true,{}}}", &json[1..])).is_err());

    let mut huge_kdf = env.clone();
    huge_kdf.kdf.memory_kib = 2_000_000;
    assert!(parse_envelope_json(&serde_json::to_string(&huge_kdf).unwrap()).is_err());
}

#[test]
fn rejects_wrong_aad_and_algorithm_confusion() {
    let key = [7u8; 32];
    let nonce = CipherAlgorithm::XChaCha20Poly1305.generate_nonce().unwrap();
    let aad = build_envelope_aad(
        "550e8400-e29b-41d4-a716-446655440000",
        1,
        "2026-12-27T04:45:00.000Z",
        "xchacha20-poly1305",
    );
    let ct = encrypt_aead(
        CipherAlgorithm::XChaCha20Poly1305,
        &key,
        &nonce,
        b"payload",
        aad.as_bytes(),
    )
    .unwrap();
    assert!(decrypt_aead(
        CipherAlgorithm::XChaCha20Poly1305,
        &key,
        &nonce,
        &ct,
        b"openpass.vault:v1:wrong"
    )
    .is_err());
    assert!(decrypt_aead(
        CipherAlgorithm::Aes256Gcm,
        &key,
        &nonce,
        &ct,
        aad.as_bytes()
    )
    .is_err());
}

#[test]
fn totp_hotp_verify_is_constant_time_and_windowed() {
    let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let code = generate_totp(secret, 59, 30, 8, OtpAlgorithm::Sha1).unwrap();
    assert_eq!(code.code, "94287082");
    assert!(verify_totp(secret, 59, 30, 8, OtpAlgorithm::Sha1, "94287082", 0).unwrap());
    assert!(!verify_totp(secret, 59, 30, 8, OtpAlgorithm::Sha1, "00000000", 0).unwrap());
    assert!(verify_totp(secret, 89, 30, 8, OtpAlgorithm::Sha1, "94287082", 1).unwrap());
    assert!(!verify_totp(secret, 89, 30, 8, OtpAlgorithm::Sha1, "94287082", 0).unwrap());

    let hotp = generate_hotp(secret, 0, 6, OtpAlgorithm::Sha1).unwrap();
    assert!(verify_hotp(secret, 0, 6, OtpAlgorithm::Sha1, &hotp).unwrap());
    assert!(!verify_hotp(secret, 0, 6, OtpAlgorithm::Sha1, "000000").unwrap());
    assert!(constant_time_eq(b"94287082", b"94287082"));
    assert!(!constant_time_eq(b"94287082", b"94287083"));
}

#[test]
fn recovery_key_roundtrip_and_rejects_truncated_keys() {
    let (_bytes, formatted) = generate_recovery_key().unwrap();
    assert!(formatted.starts_with("OPRK-"));
    parse_recovery_key(&formatted).unwrap();
    assert!(parse_recovery_key("OPRK-AAAA").is_err());
    assert!(parse_recovery_key("").is_err());
}

#[test]
fn consecutive_seals_never_reuse_nonce() {
    let vault_id = "550e8400-e29b-41d4-a716-446655440000";
    let kdf = KdfParams::generate_production().unwrap();
    let mk = vault_core::derive_master_key("nonce-reuse-check", &kdf, true).unwrap();
    let vk = derive_vault_key(&mk, vault_id).unwrap();
    let payload = sample_payload(vault_id);
    let a = seal_envelope_with_key(
        vault_id,
        1,
        "2026-12-27T04:45:00.000Z",
        kdf.clone(),
        CipherAlgorithm::XChaCha20Poly1305,
        &vk,
        &payload,
        None,
    )
    .unwrap();
    let b = seal_envelope_with_key(
        vault_id,
        2,
        "2026-12-27T04:46:00.000Z",
        kdf,
        CipherAlgorithm::XChaCha20Poly1305,
        &vk,
        &payload,
        None,
    )
    .unwrap();
    assert_ne!(a.cipher.nonce, b.cipher.nonce);
    assert_ne!(a.ciphertext, b.ciphertext);
}

proptest! {
    #[test]
    fn aead_roundtrip_and_bitflip_fails(msg in proptest::collection::vec(any::<u8>(), 0..256)) {
        let key = [9u8; 32];
        let nonce = CipherAlgorithm::XChaCha20Poly1305.generate_nonce().unwrap();
        let aad = b"openpass.vault:v1:prop";
        let ct = encrypt_aead(CipherAlgorithm::XChaCha20Poly1305, &key, &nonce, &msg, aad).unwrap();
        let pt = decrypt_aead(CipherAlgorithm::XChaCha20Poly1305, &key, &nonce, &ct, aad).unwrap();
        prop_assert_eq!(&*pt, &msg);
        if !ct.is_empty() {
            let mut flipped = ct.clone();
            flipped[0] ^= 0x01;
            prop_assert!(decrypt_aead(
                CipherAlgorithm::XChaCha20Poly1305,
                &key,
                &nonce,
                &flipped,
                aad
            )
            .is_err());
        }
    }
}
