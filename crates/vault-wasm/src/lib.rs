//! OpenPass `vault-wasm`: `wasm-bindgen` exports for Web/PWA and MV3 extension.
//! Exposes real Argon2id + HKDF-SHA256 + XChaCha20-Poly1305 / AES-256-GCM vault sealing,
//! recovery key wrapping/unwrapping, RFC 6238 TOTP / RFC 4226 HOTP, `otpauth://` parsing,
//! and deterministic item-level conflict merging.

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::Serialize;
use vault_core::{
    derive_master_key, derive_vault_key, generate_hotp as core_generate_hotp,
    generate_recovery_key, generate_totp as core_generate_totp,
    merge_vault_payloads as core_merge_vault_payloads, open_envelope_with_password,
    open_envelope_with_recovery_key, parse_envelope_json,
    parse_otpauth_uri as core_parse_otpauth_uri, parse_recovery_key, seal_envelope_with_key,
    sha256_hex, verify_hotp as core_verify_hotp, verify_totp as core_verify_totp,
    wrap_recovery_key, CipherAlgorithm, KdfParams, OtpAlgorithm, VaultEnvelope, VaultError,
    DEFAULT_TOTP_WINDOW, KEY_LEN, MAX_ENVELOPE_JSON_BYTES, MAX_PLAINTEXT_BYTES,
};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

fn to_js_err(err: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&err.to_string())
}

fn reject_oversize(label: &str, value: &str, max: usize) -> Result<(), JsValue> {
    if value.len() > max {
        return Err(to_js_err(format!("{label} exceeds maximum allowed size")));
    }
    Ok(())
}

fn decode_vault_key_b64(vault_key_base64: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let mut bytes = BASE64_STD
        .decode(vault_key_base64.trim().as_bytes())
        .map_err(|_| VaultError::DecryptionError)?;
    if bytes.len() != KEY_LEN {
        bytes.zeroize();
        return Err(VaultError::DecryptionError);
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(key)
}

#[derive(Serialize)]
struct CreateVaultOutput {
    envelope: VaultEnvelope,
    vault_key_base64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_key: Option<String>,
}

#[derive(Serialize)]
struct UnlockVaultOutput {
    plaintext_json: String,
    vault_key_base64: String,
}

#[wasm_bindgen]
pub fn core_version() -> String {
    vault_core::core_version().to_string()
}

/// Create a brand-new production Argon2id (64 MiB, 3 iter, p=1) `.opvault` envelope.
/// Returns JSON: `{ envelope, vault_key_base64, recovery_key? }`.
#[wasm_bindgen]
pub fn create_vault_envelope(
    vault_id: &str,
    plaintext_json: &str,
    master_password: &str,
    updated_at: &str,
    cipher_algorithm: &str,
    create_recovery_key: bool,
) -> Result<String, JsValue> {
    reject_oversize("plaintext_json", plaintext_json, MAX_PLAINTEXT_BYTES)?;
    reject_oversize("master_password", master_password, 1024)?;
    let alg = CipherAlgorithm::parse(cipher_algorithm).map_err(to_js_err)?;
    let kdf = KdfParams::generate_production().map_err(to_js_err)?;
    let mk = derive_master_key(master_password, &kdf, true).map_err(to_js_err)?;
    let vk = derive_vault_key(&mk, vault_id).map_err(to_js_err)?;

    let (recovery_slot, recovery_key) = if create_recovery_key {
        let (rk_bytes, rk_text) = generate_recovery_key().map_err(to_js_err)?;
        let key_id = format!("rc-{}", updated_at.get(..10).unwrap_or("v1"));
        let slot = wrap_recovery_key(vault_id, &key_id, alg, &vk, &rk_bytes).map_err(to_js_err)?;
        (Some(slot), Some(rk_text))
    } else {
        (None, None)
    };

    let envelope = seal_envelope_with_key(
        vault_id,
        1,
        updated_at,
        kdf,
        alg,
        &vk,
        plaintext_json,
        recovery_slot,
    )
    .map_err(to_js_err)?;

    let out = CreateVaultOutput {
        envelope,
        vault_key_base64: BASE64_STD.encode(*vk),
        recovery_key,
    };
    serde_json::to_string(&out).map_err(to_js_err)
}

/// Unlock an existing `.opvault` envelope JSON with master password.
/// Set `strict_kdf = true` in production to reject weak KDF parameters.
/// Returns JSON: `{ plaintext_json, vault_key_base64 }`.
#[wasm_bindgen]
pub fn unlock_vault_with_password(
    envelope_json: &str,
    master_password: &str,
    strict_kdf: bool,
) -> Result<String, JsValue> {
    reject_oversize("envelope_json", envelope_json, MAX_ENVELOPE_JSON_BYTES)?;
    reject_oversize("master_password", master_password, 1024)?;
    let envelope = parse_envelope_json(envelope_json).map_err(to_js_err)?;
    let (pt, vk) =
        open_envelope_with_password(&envelope, master_password, strict_kdf).map_err(to_js_err)?;
    let out = UnlockVaultOutput {
        plaintext_json: pt.to_string(),
        vault_key_base64: BASE64_STD.encode(*vk),
    };
    serde_json::to_string(&out).map_err(to_js_err)
}

/// Unlock an existing `.opvault` envelope JSON with a recovery key (`OPRK-...`, hex, or Base64).
/// Returns JSON: `{ plaintext_json, vault_key_base64 }`.
#[wasm_bindgen]
pub fn unlock_vault_with_recovery_key(
    envelope_json: &str,
    recovery_key: &str,
    strict_kdf: bool,
) -> Result<String, JsValue> {
    reject_oversize("envelope_json", envelope_json, MAX_ENVELOPE_JSON_BYTES)?;
    reject_oversize("recovery_key", recovery_key, 256)?;
    let envelope = parse_envelope_json(envelope_json).map_err(to_js_err)?;
    let rk = parse_recovery_key(recovery_key).map_err(to_js_err)?;
    let (pt, vk) =
        open_envelope_with_recovery_key(&envelope, &rk, strict_kdf).map_err(to_js_err)?;
    let out = UnlockVaultOutput {
        plaintext_json: pt.to_string(),
        vault_key_base64: BASE64_STD.encode(*vk),
    };
    serde_json::to_string(&out).map_err(to_js_err)
}

/// Seal updated `VaultPayload` JSON using the in-memory `vault_key_base64`.
/// Automatically increments `revision` by 1 and generates a fresh CSPRNG nonce.
/// Returns the updated `VaultEnvelope` JSON string.
#[wasm_bindgen]
pub fn seal_vault_with_key(
    current_envelope_json: &str,
    next_plaintext_json: &str,
    vault_key_base64: &str,
    updated_at: &str,
) -> Result<String, JsValue> {
    reject_oversize(
        "current_envelope_json",
        current_envelope_json,
        MAX_ENVELOPE_JSON_BYTES,
    )?;
    reject_oversize(
        "next_plaintext_json",
        next_plaintext_json,
        MAX_PLAINTEXT_BYTES,
    )?;
    let current = parse_envelope_json(current_envelope_json).map_err(to_js_err)?;
    let alg = CipherAlgorithm::parse(&current.cipher.algorithm).map_err(to_js_err)?;
    let vk = decode_vault_key_b64(vault_key_base64).map_err(to_js_err)?;
    let next_envelope = seal_envelope_with_key(
        &current.vault_id,
        current.revision.saturating_add(1),
        updated_at,
        current.kdf,
        alg,
        &vk,
        next_plaintext_json,
        current.recovery,
    )
    .map_err(to_js_err)?;
    serde_json::to_string(&next_envelope).map_err(to_js_err)
}

/// Rotate master password: generates a fresh Argon2id salt, derives a new VaultKey,
/// increments revision, optionally rotates the recovery key, and returns
/// `{ envelope, vault_key_base64, recovery_key? }`.
#[wasm_bindgen]
pub fn rekey_vault_password(
    current_envelope_json: &str,
    plaintext_json: &str,
    new_master_password: &str,
    updated_at: &str,
    create_recovery_key: bool,
) -> Result<String, JsValue> {
    reject_oversize(
        "current_envelope_json",
        current_envelope_json,
        MAX_ENVELOPE_JSON_BYTES,
    )?;
    reject_oversize("plaintext_json", plaintext_json, MAX_PLAINTEXT_BYTES)?;
    reject_oversize("new_master_password", new_master_password, 1024)?;
    let current = parse_envelope_json(current_envelope_json).map_err(to_js_err)?;
    let alg = CipherAlgorithm::parse(&current.cipher.algorithm).map_err(to_js_err)?;
    let kdf = KdfParams::generate_production().map_err(to_js_err)?;
    let mk = derive_master_key(new_master_password, &kdf, true).map_err(to_js_err)?;
    let vk = derive_vault_key(&mk, &current.vault_id).map_err(to_js_err)?;

    let (recovery_slot, recovery_key) = if create_recovery_key {
        let (rk_bytes, rk_text) = generate_recovery_key().map_err(to_js_err)?;
        let key_id = format!("rc-{}", updated_at.get(..10).unwrap_or("v1"));
        let slot = wrap_recovery_key(&current.vault_id, &key_id, alg, &vk, &rk_bytes)
            .map_err(to_js_err)?;
        (Some(slot), Some(rk_text))
    } else {
        (None, None)
    };

    let envelope = seal_envelope_with_key(
        &current.vault_id,
        current.revision.saturating_add(1),
        updated_at,
        kdf,
        alg,
        &vk,
        plaintext_json,
        recovery_slot,
    )
    .map_err(to_js_err)?;

    let out = CreateVaultOutput {
        envelope,
        vault_key_base64: BASE64_STD.encode(*vk),
        recovery_key,
    };
    serde_json::to_string(&out).map_err(to_js_err)
}

/// Generate an RFC 6238 TOTP code. Returns JSON `{ code, remaining_seconds, period, time_step }`.
#[wasm_bindgen]
pub fn generate_totp(
    secret_base32: &str,
    unix_time_sec: f64,
    period: u32,
    digits: u32,
    algorithm: &str,
) -> Result<String, JsValue> {
    if !unix_time_sec.is_finite() || unix_time_sec < 0.0 {
        return Err(to_js_err(
            "unix_time_sec must be a non-negative finite number",
        ));
    }
    let alg = OtpAlgorithm::parse(algorithm).map_err(to_js_err)?;
    let res = core_generate_totp(
        secret_base32,
        unix_time_sec as u64,
        period as u64,
        digits,
        alg,
    )
    .map_err(to_js_err)?;
    serde_json::to_string(&res).map_err(to_js_err)
}

/// Verify an RFC 6238 TOTP code with a ±window (default 1) and constant-time compare.
#[wasm_bindgen]
pub fn verify_totp(
    secret_base32: &str,
    unix_time_sec: f64,
    period: u32,
    digits: u32,
    algorithm: &str,
    candidate: &str,
    window: Option<u32>,
) -> Result<bool, JsValue> {
    if !unix_time_sec.is_finite() || unix_time_sec < 0.0 {
        return Err(to_js_err(
            "unix_time_sec must be a non-negative finite number",
        ));
    }
    let alg = OtpAlgorithm::parse(algorithm).map_err(to_js_err)?;
    core_verify_totp(
        secret_base32,
        unix_time_sec as u64,
        period as u64,
        digits,
        alg,
        candidate,
        window.unwrap_or(DEFAULT_TOTP_WINDOW as u32) as u64,
    )
    .map_err(to_js_err)
}

/// Verify an RFC 4226 HOTP code with constant-time comparison.
#[wasm_bindgen]
pub fn verify_hotp(
    secret_base32: &str,
    counter: f64,
    digits: u32,
    algorithm: &str,
    candidate: &str,
) -> Result<bool, JsValue> {
    if !counter.is_finite() || counter < 0.0 {
        return Err(to_js_err("counter must be a non-negative finite number"));
    }
    let alg = OtpAlgorithm::parse(algorithm).map_err(to_js_err)?;
    core_verify_hotp(secret_base32, counter as u64, digits, alg, candidate).map_err(to_js_err)
}

/// Generate an RFC 4226 HOTP code.
#[wasm_bindgen]
pub fn generate_hotp(
    secret_base32: &str,
    counter: f64,
    digits: u32,
    algorithm: &str,
) -> Result<String, JsValue> {
    if !counter.is_finite() || counter < 0.0 {
        return Err(to_js_err("counter must be a non-negative finite number"));
    }
    let alg = OtpAlgorithm::parse(algorithm).map_err(to_js_err)?;
    core_generate_hotp(secret_base32, counter as u64, digits, alg).map_err(to_js_err)
}

/// Parse an `otpauth://totp/...` or `otpauth://hotp/...` URI into JSON `OtpConfig`.
#[wasm_bindgen]
pub fn parse_otpauth_uri(uri: &str) -> Result<String, JsValue> {
    let cfg = core_parse_otpauth_uri(uri).map_err(to_js_err)?;
    serde_json::to_string(&cfg).map_err(to_js_err)
}

/// Compute lowercase SHA-256 hex of `envelope.ciphertext` string (per VAULT-FORMAT.md §5.1).
#[wasm_bindgen]
pub fn ciphertext_sha256_hex(ciphertext_str: &str) -> String {
    sha256_hex(ciphertext_str.as_bytes())
}

/// Deterministic item-level & folder-level merge of two `VaultPayload` JSON strings.
#[wasm_bindgen]
pub fn merge_vault_payloads(
    local_payload_json: &str,
    remote_payload_json: &str,
    conflict_timestamp_label: &str,
) -> Result<String, JsValue> {
    reject_oversize(
        "local_payload_json",
        local_payload_json,
        MAX_PLAINTEXT_BYTES,
    )?;
    reject_oversize(
        "remote_payload_json",
        remote_payload_json,
        MAX_PLAINTEXT_BYTES,
    )?;
    core_merge_vault_payloads(
        local_payload_json,
        remote_payload_json,
        conflict_timestamp_label,
    )
    .map_err(to_js_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_wrapper_exposes_core_version() {
        assert_eq!(core_version(), env!("CARGO_PKG_VERSION"));
    }
}
