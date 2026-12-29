use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::aead::{
    build_envelope_aad, build_recovery_aad, decrypt_aead, encrypt_aead, sha256_hex,
    CipherAlgorithm, CipherParams, AUTH_TAG_LEN, MAX_PLAINTEXT_BYTES,
};
use crate::error::{VaultError, VaultResult};
use crate::kdf::{derive_master_key, derive_recovery_kek, derive_vault_key, KdfParams, KEY_LEN};

pub const VAULT_FORMAT_ID: &str = "openpass.vault";
pub const VAULT_FORMAT_VERSION: u32 = 1;
pub const MAX_SUPPORTED_SCHEMA_VERSION: u32 = 1;
pub const MAX_ENVELOPE_JSON_BYTES: usize = 32 * 1024 * 1024;
const MAX_VAULT_ITEMS: usize = 50_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecoverySlot {
    pub key_id: String,
    pub nonce: String,
    pub wrapped_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VaultEnvelope {
    pub format: String,
    pub version: u32,
    pub vault_id: String,
    pub revision: u64,
    pub updated_at: String,
    pub kdf: KdfParams,
    pub cipher: CipherParams,
    pub ciphertext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoverySlot>,
}

impl VaultEnvelope {
    pub fn validate_header(&self, strict_kdf: bool) -> VaultResult<CipherAlgorithm> {
        if self.format != VAULT_FORMAT_ID {
            return Err(VaultError::InvalidFormat(format!(
                "expected format '{}', got '{}'",
                VAULT_FORMAT_ID, self.format
            )));
        }
        if self.version != VAULT_FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(self.version));
        }
        if !is_uuid(&self.vault_id) {
            return Err(VaultError::InvalidFormat(
                "vault_id must be a UUID".to_string(),
            ));
        }
        if !is_utc_timestamp(&self.updated_at) {
            return Err(VaultError::InvalidFormat(
                "updated_at must be a UTC ISO-8601 timestamp ending in Z".to_string(),
            ));
        }
        self.kdf.validate(strict_kdf)?;
        let algorithm = CipherAlgorithm::parse(&self.cipher.algorithm)?;
        let nonce = decode_b64(&self.cipher.nonce)?;
        if nonce.len() != algorithm.nonce_len() {
            return Err(VaultError::InvalidFormat(format!(
                "cipher nonce must be {} bytes for {}",
                algorithm.nonce_len(),
                algorithm.as_str()
            )));
        }
        let ciphertext = decode_b64(&self.ciphertext)?;
        if ciphertext.len() < AUTH_TAG_LEN {
            return Err(VaultError::InvalidFormat(
                "ciphertext is truncated (missing authentication tag)".to_string(),
            ));
        }
        if ciphertext.len() > MAX_PLAINTEXT_BYTES + AUTH_TAG_LEN {
            return Err(VaultError::PayloadTooLarge);
        }
        if let Some(recovery) = &self.recovery {
            validate_recovery_slot(recovery, algorithm)?;
        }
        Ok(algorithm)
    }

    pub fn envelope_aad(&self) -> String {
        build_envelope_aad(
            &self.vault_id,
            self.revision,
            &self.updated_at,
            &self.cipher.algorithm,
        )
    }

    pub fn ciphertext_hash(&self) -> String {
        sha256_hex(self.ciphertext.as_bytes())
    }
}

pub fn wrap_recovery_key(
    vault_id: &str,
    key_id: &str,
    algorithm: CipherAlgorithm,
    vault_key: &[u8; KEY_LEN],
    recovery_key: &[u8; KEY_LEN],
) -> VaultResult<RecoverySlot> {
    let rc_kek = derive_recovery_kek(recovery_key, vault_id)?;
    let nonce = algorithm.generate_nonce()?;
    let aad = build_recovery_aad(vault_id, key_id);
    let wrapped = encrypt_aead(algorithm, &rc_kek, &nonce, vault_key, aad.as_bytes())?;
    Ok(RecoverySlot {
        key_id: key_id.to_string(),
        nonce: BASE64_STD.encode(nonce),
        wrapped_key: BASE64_STD.encode(wrapped),
    })
}

pub fn unwrap_recovery_key(
    envelope: &VaultEnvelope,
    recovery_key: &[u8; KEY_LEN],
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let algorithm = CipherAlgorithm::parse(&envelope.cipher.algorithm)?;
    let slot = envelope
        .recovery
        .as_ref()
        .ok_or(VaultError::MissingRecoverySlot)?;
    let rc_kek = derive_recovery_kek(recovery_key, &envelope.vault_id)?;
    let nonce = BASE64_STD
        .decode(slot.nonce.as_bytes())
        .map_err(|_| VaultError::DecryptionError)?;
    let wrapped = BASE64_STD
        .decode(slot.wrapped_key.as_bytes())
        .map_err(|_| VaultError::DecryptionError)?;
    let aad = build_recovery_aad(&envelope.vault_id, &slot.key_id);
    let unwrapped = decrypt_aead(algorithm, &rc_kek, &nonce, &wrapped, aad.as_bytes())?;
    if unwrapped.len() != KEY_LEN {
        return Err(VaultError::DecryptionError);
    }
    let mut vk = Zeroizing::new([0u8; KEY_LEN]);
    vk.copy_from_slice(&unwrapped);
    Ok(vk)
}

pub fn parse_envelope_json(raw: &str) -> VaultResult<VaultEnvelope> {
    if raw.len() > MAX_ENVELOPE_JSON_BYTES {
        return Err(VaultError::PayloadTooLarge);
    }
    let envelope: VaultEnvelope = serde_json::from_str(raw)?;
    let _ = envelope.validate_header(false)?;
    Ok(envelope)
}

#[allow(clippy::too_many_arguments)]
pub fn seal_envelope_with_key(
    vault_id: &str,
    revision: u64,
    updated_at: &str,
    kdf: KdfParams,
    algorithm: CipherAlgorithm,
    vault_key: &[u8; KEY_LEN],
    plaintext_json: &str,
    recovery: Option<RecoverySlot>,
) -> VaultResult<VaultEnvelope> {
    if !is_uuid(vault_id) {
        return Err(VaultError::InvalidFormat(
            "vault_id must be a UUID".to_string(),
        ));
    }
    if !is_utc_timestamp(updated_at) {
        return Err(VaultError::InvalidFormat(
            "updated_at must be a UTC ISO-8601 timestamp ending in Z".to_string(),
        ));
    }
    kdf.validate(false)?;
    if plaintext_json.len() > MAX_PLAINTEXT_BYTES {
        return Err(VaultError::PayloadTooLarge);
    }
    validate_plaintext_payload(plaintext_json, vault_id)?;
    let nonce = algorithm.generate_nonce()?;
    let aad = build_envelope_aad(vault_id, revision, updated_at, algorithm.as_str());
    let ct = encrypt_aead(
        algorithm,
        vault_key,
        &nonce,
        plaintext_json.as_bytes(),
        aad.as_bytes(),
    )?;
    Ok(VaultEnvelope {
        format: VAULT_FORMAT_ID.to_string(),
        version: VAULT_FORMAT_VERSION,
        vault_id: vault_id.to_string(),
        revision,
        updated_at: updated_at.to_string(),
        kdf,
        cipher: CipherParams {
            algorithm: algorithm.as_str().to_string(),
            nonce: BASE64_STD.encode(nonce),
        },
        ciphertext: BASE64_STD.encode(ct),
        recovery,
    })
}

pub fn open_envelope_with_key(
    envelope: &VaultEnvelope,
    vault_key: &[u8; KEY_LEN],
    strict_kdf: bool,
) -> VaultResult<Zeroizing<String>> {
    let algorithm = envelope.validate_header(strict_kdf)?;
    let nonce = BASE64_STD
        .decode(envelope.cipher.nonce.as_bytes())
        .map_err(|_| VaultError::DecryptionError)?;
    let ct = BASE64_STD
        .decode(envelope.ciphertext.as_bytes())
        .map_err(|_| VaultError::DecryptionError)?;
    if nonce.len() != algorithm.nonce_len() {
        return Err(VaultError::DecryptionError);
    }
    let aad = envelope.envelope_aad();
    let pt_bytes = decrypt_aead(algorithm, vault_key, &nonce, &ct, aad.as_bytes())?;
    let pt_zeroized = utf8_plaintext(pt_bytes)?;
    validate_plaintext_payload(&pt_zeroized, &envelope.vault_id)?;
    Ok(pt_zeroized)
}

pub fn open_envelope_with_password(
    envelope: &VaultEnvelope,
    master_password: &str,
    strict_kdf: bool,
) -> VaultResult<(Zeroizing<String>, Zeroizing<[u8; KEY_LEN]>)> {
    let _ = envelope.validate_header(strict_kdf)?;
    let mk = derive_master_key(master_password, &envelope.kdf, strict_kdf)?;
    let vk = derive_vault_key(&mk, &envelope.vault_id)?;
    let pt = open_envelope_with_key(envelope, &vk, strict_kdf)?;
    Ok((pt, vk))
}

pub fn open_envelope_with_recovery_key(
    envelope: &VaultEnvelope,
    recovery_key: &[u8; KEY_LEN],
    strict_kdf: bool,
) -> VaultResult<(Zeroizing<String>, Zeroizing<[u8; KEY_LEN]>)> {
    let _ = envelope.validate_header(strict_kdf)?;
    let vk = unwrap_recovery_key(envelope, recovery_key)?;
    let pt = open_envelope_with_key(envelope, &vk, strict_kdf)?;
    Ok((pt, vk))
}

fn utf8_plaintext(pt_bytes: Zeroizing<Vec<u8>>) -> VaultResult<Zeroizing<String>> {
    match String::from_utf8(pt_bytes.to_vec()) {
        Ok(pt_str) => Ok(Zeroizing::new(pt_str)),
        Err(err) => {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            Err(VaultError::DecryptionError)
        }
    }
}

fn validate_plaintext_payload(plaintext_json: &str, expected_vault_id: &str) -> VaultResult<()> {
    if plaintext_json.len() > MAX_PLAINTEXT_BYTES {
        return Err(VaultError::PayloadTooLarge);
    }
    let parsed: Value = serde_json::from_str(plaintext_json)?;
    let payload_vault_id = parsed
        .get("vault_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VaultError::InvalidFormat("payload missing vault_id".to_string()))?;
    if payload_vault_id != expected_vault_id {
        return Err(VaultError::VaultIdMismatch);
    }
    match parsed.get("schema_version").and_then(|v| v.as_u64()) {
        Some(1) => {}
        Some(schema_ver) if schema_ver as u32 > MAX_SUPPORTED_SCHEMA_VERSION => {
            return Err(VaultError::UnsupportedSchemaVersion(schema_ver as u32));
        }
        Some(schema_ver) => {
            return Err(VaultError::UnsupportedSchemaVersion(schema_ver as u32));
        }
        None => {
            return Err(VaultError::InvalidFormat(
                "payload missing schema_version".to_string(),
            ));
        }
    }
    let items = parsed
        .get("items")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VaultError::InvalidFormat("payload missing items array".to_string()))?;
    if items.len() > MAX_VAULT_ITEMS {
        return Err(VaultError::PayloadTooLarge);
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    for item in items {
        let id = item
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::InvalidFormat("item missing id".to_string()))?;
        if !seen_ids.insert(id.to_string()) {
            return Err(VaultError::InvalidFormat(
                "duplicate item id in vault payload".to_string(),
            ));
        }
    }
    if let Some(folders) = parsed.get("folders") {
        if !folders.is_null() && !folders.is_array() {
            return Err(VaultError::InvalidFormat(
                "payload folders must be an array".to_string(),
            ));
        }
    }
    Ok(())
}

fn validate_recovery_slot(slot: &RecoverySlot, algorithm: CipherAlgorithm) -> VaultResult<()> {
    if slot.key_id.is_empty() || slot.key_id.len() > 128 {
        return Err(VaultError::InvalidFormat(
            "recovery key_id must be 1..=128 characters".to_string(),
        ));
    }
    let nonce = decode_b64(&slot.nonce)?;
    if nonce.len() != algorithm.nonce_len() {
        return Err(VaultError::InvalidFormat(
            "recovery nonce length mismatch".to_string(),
        ));
    }
    let wrapped = decode_b64(&slot.wrapped_key)?;
    if wrapped.len() != KEY_LEN + AUTH_TAG_LEN {
        return Err(VaultError::InvalidFormat(
            "recovery wrapped_key length mismatch".to_string(),
        ));
    }
    Ok(())
}

fn decode_b64(input: &str) -> VaultResult<Vec<u8>> {
    BASE64_STD
        .decode(input.as_bytes())
        .map_err(|_| VaultError::InvalidFormat("invalid standard Base64 field".to_string()))
}

fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, b) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if *b != b'-' {
                    return false;
                }
            }
            _ => {
                if !b.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    let version = bytes[14];
    let variant = bytes[19].to_ascii_lowercase();
    (b'1'..=b'8').contains(&version) && matches!(variant, b'8' | b'9' | b'a' | b'b')
}

fn is_utc_timestamp(value: &str) -> bool {
    // YYYY-MM-DDTHH:MM:SS(.fraction)?Z
    let bytes = value.as_bytes();
    if bytes.len() < 20 || *bytes.last().unwrap_or(&0) != b'Z' {
        return false;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return false;
    }
    let digit = |i: usize| bytes.get(i).map(|b| b.is_ascii_digit()).unwrap_or(false);
    if !(digit(0)
        && digit(1)
        && digit(2)
        && digit(3)
        && digit(5)
        && digit(6)
        && digit(8)
        && digit(9)
        && digit(11)
        && digit(12)
        && digit(14)
        && digit(15)
        && digit(17)
        && digit(18))
    {
        return false;
    }
    if bytes.len() == 20 {
        return true;
    }
    if bytes[19] != b'.' || bytes.len() < 22 || bytes.len() > 30 {
        return false;
    }
    bytes[20..bytes.len() - 1]
        .iter()
        .all(|b| b.is_ascii_digit())
}
