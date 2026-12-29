use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use serde_json::Value;
use vault_core::{
    build_envelope_aad, build_recovery_aad, decrypt_aead, derive_argon2id, derive_recovery_kek,
    derive_vault_key, encrypt_aead, generate_hotp_raw, generate_recovery_key, generate_totp,
    generate_totp_raw, merge_vault_payloads, open_envelope_with_password,
    open_envelope_with_recovery_key, parse_otpauth_uri, parse_recovery_key, seal_envelope_with_key,
    sha256_hex, unwrap_recovery_key, wrap_recovery_key, CipherAlgorithm, KdfParams, OtpAlgorithm,
    VaultEnvelope,
};

fn vector_path(filename: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../specs/test-vectors")
        .join(filename)
}

fn read_json(filename: &str) -> Value {
    let raw = std::fs::read_to_string(vector_path(filename))
        .unwrap_or_else(|e| panic!("failed to read {filename}: {e}"));
    serde_json::from_str(&raw).expect("valid JSON test vector")
}

fn decode_hex(s: &str) -> Vec<u8> {
    HEXLOWER_PERMISSIVE.decode(s.as_bytes()).expect("valid hex")
}

#[test]
fn verify_all_argon2id_and_hkdf_golden_vectors() {
    let doc = read_json("argon2id.json");

    // 1. RFC 9106 §5.3 reference vector (with secret + associated_data)
    let rfc = &doc["rfc9106_reference"];
    let tag = derive_argon2id(
        &decode_hex(rfc["password_hex"].as_str().unwrap()),
        &decode_hex(rfc["salt_hex"].as_str().unwrap()),
        rfc["params"]["memory_kib"].as_u64().unwrap() as u32,
        rfc["params"]["iterations"].as_u64().unwrap() as u32,
        rfc["params"]["parallelism"].as_u64().unwrap() as u32,
        Some(&decode_hex(rfc["secret_hex"].as_str().unwrap())),
        Some(&decode_hex(rfc["associated_data_hex"].as_str().unwrap())),
    )
    .expect("RFC 9106 argon2id");
    assert_eq!(
        HEXLOWER.encode(&*tag),
        rfc["expected_tag_hex"].as_str().unwrap()
    );

    // 2. OpenPass KDF + HKDF-SHA256 vectors (fast ASCII, UTF-8 CJK/emoji, prod 64 MiB default)
    for vec in doc["openpass_kdf_vectors"].as_array().unwrap() {
        let id = vec["id"].as_str().unwrap();
        let salt = BASE64_STD
            .decode(vec["salt_base64"].as_str().unwrap().as_bytes())
            .unwrap();
        assert_eq!(HEXLOWER.encode(&salt), vec["salt_hex"].as_str().unwrap());

        let mk = derive_argon2id(
            vec["password_utf8"].as_str().unwrap().as_bytes(),
            &salt,
            vec["params"]["memory_kib"].as_u64().unwrap() as u32,
            vec["params"]["iterations"].as_u64().unwrap() as u32,
            vec["params"]["parallelism"].as_u64().unwrap() as u32,
            None,
            None,
        )
        .unwrap_or_else(|e| panic!("vector {id} failed: {e}"));
        assert_eq!(
            HEXLOWER.encode(&*mk),
            vec["expected_master_key_hex"].as_str().unwrap(),
            "master_key mismatch for {id}"
        );

        let vk = derive_vault_key(&mk, vec["vault_id"].as_str().unwrap()).unwrap();
        assert_eq!(
            HEXLOWER.encode(&*vk),
            vec["expected_vault_key_hex"].as_str().unwrap(),
            "vault_key mismatch for {id}"
        );
    }

    // 3. RecoveryKEK vector
    let rv = &doc["recovery_kek_vector"];
    let rk_bytes = BASE64_STD
        .decode(rv["recovery_key_base64"].as_str().unwrap().as_bytes())
        .unwrap();
    assert_eq!(
        HEXLOWER.encode(&rk_bytes),
        rv["recovery_key_hex"].as_str().unwrap()
    );
    let mut rk_arr = [0u8; 32];
    rk_arr.copy_from_slice(&rk_bytes);
    let rkek = derive_recovery_kek(&rk_arr, rv["vault_id"].as_str().unwrap()).unwrap();
    assert_eq!(
        HEXLOWER.encode(&*rkek),
        rv["expected_recovery_kek_hex"].as_str().unwrap()
    );
}

#[test]
fn verify_all_aead_and_vault_envelope_golden_vectors() {
    let doc = read_json("aead.json");

    // 1. IETF draft-irtf-cfrg-xchacha §A.3.1 reference
    let r = &doc["ietf_xchacha20_poly1305_reference"];
    let key_vec = decode_hex(r["key_hex"].as_str().unwrap());
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_vec);
    let nonce = decode_hex(r["nonce_hex"].as_str().unwrap());
    let aad = decode_hex(r["aad_hex"].as_str().unwrap());
    let pt = r["plaintext_utf8"].as_str().unwrap().as_bytes();

    let encrypted = encrypt_aead(CipherAlgorithm::XChaCha20Poly1305, &key, &nonce, pt, &aad)
        .expect("ietf xchacha encrypt");
    let mut expected_combined = decode_hex(r["expected_ciphertext_hex"].as_str().unwrap());
    expected_combined.extend_from_slice(&decode_hex(r["expected_tag_hex"].as_str().unwrap()));
    assert_eq!(encrypted, expected_combined);

    let decrypted = decrypt_aead(
        CipherAlgorithm::XChaCha20Poly1305,
        &key,
        &nonce,
        &encrypted,
        &aad,
    )
    .expect("ietf xchacha decrypt");
    assert_eq!(&*decrypted, pt);

    // 2. Full OpenPass v1 VaultEnvelope vectors (both XChaCha20-Poly1305 and AES-256-GCM)
    for ev in doc["vault_envelopes"].as_array().unwrap() {
        let id = ev["id"].as_str().unwrap();
        let envelope: VaultEnvelope =
            serde_json::from_value(ev["envelope"].clone()).expect("deserialize envelope");

        assert_eq!(
            envelope.envelope_aad(),
            ev["aads"]["envelope"].as_str().unwrap(),
            "envelope AAD mismatch for {id}"
        );
        assert_eq!(
            build_recovery_aad(
                &envelope.vault_id,
                &envelope.recovery.as_ref().unwrap().key_id
            ),
            ev["aads"]["recovery"].as_str().unwrap(),
            "recovery AAD mismatch for {id}"
        );
        assert_eq!(
            envelope.ciphertext_hash(),
            ev["ciphertext_str_sha256_hex"].as_str().unwrap(),
            "ciphertext sha256 mismatch for {id}"
        );

        // Unlock with master password (strict_kdf = false because test vectors use memory_kib=1024)
        let (pt_str, vk) =
            open_envelope_with_password(&envelope, ev["password_utf8"].as_str().unwrap(), false)
                .unwrap_or_else(|e| panic!("unlock with password failed for {id}: {e}"));
        assert_eq!(
            HEXLOWER.encode(&*vk),
            ev["expected_vault_key_hex"].as_str().unwrap()
        );
        assert_eq!(&*pt_str, ev["plaintext_utf8"].as_str().unwrap());

        // Strict production mode MUST reject memory_kib=1024 test vectors
        assert!(
            open_envelope_with_password(&envelope, ev["password_utf8"].as_str().unwrap(), true)
                .is_err(),
            "strict_kdf should reject weak KDF params for {id}"
        );

        // Unlock with recovery key (hex)
        let rk = parse_recovery_key(ev["recovery_key_hex"].as_str().unwrap()).unwrap();
        let unwrapped_vk = unwrap_recovery_key(&envelope, &rk).unwrap();
        assert_eq!(
            HEXLOWER.encode(&*unwrapped_vk),
            ev["expected_vault_key_hex"].as_str().unwrap()
        );
        let (pt_rc, _) = open_envelope_with_recovery_key(&envelope, &rk, false).unwrap();
        assert_eq!(&*pt_rc, ev["plaintext_utf8"].as_str().unwrap());

        // Negative cases MUST all fail
        for neg in ev["negative_cases"].as_array().unwrap() {
            if let Some(tampered_ct) = neg.get("tampered_ciphertext").and_then(|v| v.as_str()) {
                let mut bad = envelope.clone();
                bad.ciphertext = tampered_ct.to_string();
                assert!(
                    open_envelope_with_password(&bad, ev["password_utf8"].as_str().unwrap(), false)
                        .is_err(),
                    "tampered ciphertext must fail for {id}"
                );
            }
            if let Some(tampered_rev) = neg.get("tampered_revision").and_then(|v| v.as_u64()) {
                let mut bad = envelope.clone();
                bad.revision = tampered_rev;
                assert!(
                    open_envelope_with_password(&bad, ev["password_utf8"].as_str().unwrap(), false)
                        .is_err(),
                    "tampered revision must fail for {id}"
                );
            }
            if let Some(wrong_pw) = neg.get("wrong_password_utf8").and_then(|v| v.as_str()) {
                assert!(
                    open_envelope_with_password(&envelope, wrong_pw, false).is_err(),
                    "wrong password must fail for {id}"
                );
            }
        }
    }
}

#[test]
fn verify_all_totp_hotp_and_otpauth_golden_vectors() {
    let doc = read_json("totp.json");

    // 1. RFC 6238 TOTP (18 vectors across SHA1, SHA256, SHA512)
    for v in doc["rfc6238_totp"].as_array().unwrap() {
        let alg = OtpAlgorithm::parse(v["algorithm"].as_str().unwrap()).unwrap();
        let secret_ascii = v["secret_ascii"].as_str().unwrap().as_bytes();
        let secret_b32 = v["secret_base32"].as_str().unwrap();
        let period = v["period"].as_u64().unwrap();
        let unix_time = v["unix_time"].as_u64().unwrap();

        let code8_raw = generate_totp_raw(secret_ascii, unix_time, period, 8, alg).unwrap();
        assert_eq!(code8_raw.code, v["expected_8_digits"].as_str().unwrap());
        assert_eq!(code8_raw.time_step, v["time_step"].as_u64().unwrap());

        let code8_b32 = generate_totp(secret_b32, unix_time, period, 8, alg).unwrap();
        assert_eq!(code8_b32.code, v["expected_8_digits"].as_str().unwrap());

        let code6_b32 = generate_totp(secret_b32, unix_time, period, 6, alg).unwrap();
        assert_eq!(code6_b32.code, v["expected_6_digits"].as_str().unwrap());
    }

    // 2. RFC 4226 HOTP (counters 0..9)
    for v in doc["rfc4226_hotp"].as_array().unwrap() {
        let alg = OtpAlgorithm::parse(v["algorithm"].as_str().unwrap()).unwrap();
        let secret_ascii = v["secret_ascii"].as_str().unwrap().as_bytes();
        let counter = v["counter"].as_u64().unwrap();
        let digits = v["digits"].as_u64().unwrap() as u32;
        let code = generate_hotp_raw(secret_ascii, counter, digits, alg).unwrap();
        assert_eq!(code, v["expected_code"].as_str().unwrap());
    }

    // 3. otpauth:// URI positive cases
    for c in doc["otpauth_uri_cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let cfg = parse_otpauth_uri(c["uri"].as_str().unwrap())
            .unwrap_or_else(|e| panic!("otpauth case {id} failed: {e}"));
        let exp = &c["expected"];
        assert_eq!(cfg.otp_type, exp["type"].as_str().unwrap(), "{id}");
        assert_eq!(cfg.secret, exp["secret"].as_str().unwrap(), "{id}");
        assert_eq!(cfg.issuer.as_deref(), exp["issuer"].as_str(), "{id}");
        assert_eq!(cfg.account.as_deref(), exp["account"].as_str(), "{id}");
        assert_eq!(
            cfg.algorithm,
            OtpAlgorithm::parse(exp["algorithm"].as_str().unwrap()).unwrap(),
            "{id}"
        );
        assert_eq!(cfg.digits, exp["digits"].as_u64().unwrap() as u32, "{id}");

        if cfg.otp_type == "totp" {
            let period = exp["period"].as_u64().unwrap();
            assert_eq!(cfg.period, Some(period), "{id}");
            let unix_time = c["unix_time"].as_u64().unwrap();
            let got =
                generate_totp(&cfg.secret, unix_time, period, cfg.digits, cfg.algorithm).unwrap();
            assert_eq!(got.code, c["expected_code"].as_str().unwrap(), "{id}");
        } else {
            let counter = exp["counter"].as_u64().unwrap();
            assert_eq!(cfg.counter, Some(counter), "{id}");
            let got =
                vault_core::generate_hotp(&cfg.secret, counter, cfg.digits, cfg.algorithm).unwrap();
            assert_eq!(got, c["expected_code"].as_str().unwrap(), "{id}");
        }
    }

    // 4. otpauth:// URI negative cases MUST fail
    for c in doc["otpauth_negative_cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        assert!(
            parse_otpauth_uri(c["uri"].as_str().unwrap()).is_err(),
            "negative otpauth case {id} should have failed"
        );
    }
}

#[test]
fn roundtrip_production_envelope_recovery_and_merge() {
    let vault_id = "550e8400-e29b-41d4-a716-446655440000";
    let payload_local = serde_json::json!({
        "schema_version": 1,
        "vault_id": vault_id,
        "name": "Personal",
        "created_at": "2026-12-27T04:30:00.000Z",
        "updated_at": "2026-12-27T05:00:00.000Z",
        "folders": [],
        "items": [
            {
                "id": "11111111-2222-4333-8444-555555555555",
                "type": "login",
                "title": "GitHub",
                "tags": ["dev"],
                "favorite": true,
                "created_at": "2026-12-27T04:30:00.000Z",
                "updated_at": "2026-12-27T05:00:00.000Z",
                "deleted_at": null,
                "version": 2,
                "login": { "username": "alice", "password": "local-new-password" }
            }
        ]
    });
    let payload_remote = serde_json::json!({
        "schema_version": 1,
        "vault_id": vault_id,
        "name": "Personal",
        "created_at": "2026-12-27T04:30:00.000Z",
        "updated_at": "2026-12-27T04:55:00.000Z",
        "folders": [],
        "items": [
            {
                "id": "11111111-2222-4333-8444-555555555555",
                "type": "login",
                "title": "GitHub",
                "tags": ["dev"],
                "favorite": true,
                "created_at": "2026-12-27T04:30:00.000Z",
                "updated_at": "2026-12-27T04:55:00.000Z",
                "deleted_at": null,
                "version": 2,
                "login": { "username": "alice", "password": "remote-edited-password" }
            }
        ]
    });

    // Zero-data-loss conflict merge
    let merged_str = merge_vault_payloads(
        &payload_local.to_string(),
        &payload_remote.to_string(),
        "2026-12-27 13:00",
    )
    .expect("merge succeeds");
    let merged: Value = serde_json::from_str(&merged_str).unwrap();
    let items = merged["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "concurrent edit must preserve both items");
    assert_eq!(items[0]["version"].as_u64(), Some(3));
    assert_eq!(
        items[0]["login"]["password"].as_str(),
        Some("local-new-password")
    );
    assert!(items[1]["title"]
        .as_str()
        .unwrap()
        .contains("(冲突副本 2026-12-27 13:00)"));
    assert_eq!(
        items[1]["login"]["password"].as_str(),
        Some("remote-edited-password")
    );

    // Production Argon2id (64 MiB, 3 iterations, p=1) + OPRK recovery key round-trip
    let kdf = KdfParams::generate_production().unwrap();
    let mk = vault_core::derive_master_key("My-Str0ng!Master#Pass", &kdf, true).unwrap();
    let vk = derive_vault_key(&mk, vault_id).unwrap();
    let (rk_bytes, rk_formatted) = generate_recovery_key().unwrap();
    assert!(rk_formatted.starts_with("OPRK-"));
    let parsed_rk = parse_recovery_key(&rk_formatted).unwrap();
    assert_eq!(&*parsed_rk, &*rk_bytes);

    let slot = wrap_recovery_key(
        vault_id,
        "rc-2026-12-27",
        CipherAlgorithm::XChaCha20Poly1305,
        &vk,
        &rk_bytes,
    )
    .unwrap();
    let env = seal_envelope_with_key(
        vault_id,
        1,
        "2026-12-27T05:00:00.000Z",
        kdf,
        CipherAlgorithm::XChaCha20Poly1305,
        &vk,
        &merged_str,
        Some(slot),
    )
    .unwrap();

    assert_eq!(
        env.envelope_aad(),
        build_envelope_aad(
            vault_id,
            1,
            "2026-12-27T05:00:00.000Z",
            "xchacha20-poly1305"
        )
    );
    assert_eq!(env.ciphertext_hash(), sha256_hex(env.ciphertext.as_bytes()));

    let (opened_pw, _) = open_envelope_with_password(&env, "My-Str0ng!Master#Pass", true).unwrap();
    assert_eq!(&*opened_pw, &merged_str);

    let (opened_rc, _) = open_envelope_with_recovery_key(&env, &parsed_rk, true).unwrap();
    assert_eq!(&*opened_rc, &merged_str);
}
