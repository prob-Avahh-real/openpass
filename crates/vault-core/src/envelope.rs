use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::aead::{
    build_envelope_aad, build_recovery_aad, decrypt_aead, encrypt_aead, sha256_hex,
    CipherAlgorithm, CipherParams,
};
use crate::error::{VaultError, VaultResult};
use crate::kdf::{
    derive_master_key, derive_recovery_kek, derive_vault_key, KdfParams, KEY_LEN,
};

pub const VAULT_FORMAT_ID: &str = "openpass.vault";
pub const VAULT_FORMAT_VERSION: u32 = 1;
pub const MAX_SUPPORTED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecoverySlot {
    pub key_id: String,
    pub nonce: String,
    pub wrapped_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
        if self.vault_id.trim().is_empty() {
            return Err(VaultError::InvalidFormat("empty vault_id".to_string()));
        }
        self.kdf.validate(strict_kdf)?;
        CipherAlgorithm::parse(&self.cipher.algorithm)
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
    let aad = envelope.envelope_aad();
    let pt_bytes = decrypt_aead(algorithm, vault_key, &nonce, &ct, aad.as_bytes())?;
    let pt_str = String::from_utf8(pt_bytes.to_vec()).map_err(|_| VaultError::DecryptionError)?;
    let pt_zeroized = Zeroizing::new(pt_str);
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

fn validate_plaintext_payload(plaintext_json: &str, expected_vault_id: &str) -> VaultResult<()> {
    let parsed: Value = serde_json::from_str(plaintext_json)?;
    let payload_vault_id = parsed
        .get("vault_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| VaultError::InvalidFormat("payload missing vault_id".to_string()))?;
    if payload_vault_id != expected_vault_id {
        return Err(VaultError::VaultIdMismatch);
    }
    if let Some(schema_ver) = parsed.get("schema_version").and_then(|v| v.as_u64()) {
        if schema_ver as u32 > MAX_SUPPORTED_SCHEMA_VERSION {
            return Err(VaultError::UnsupportedSchemaVersion(schema_ver as u32));
        }
    }
    Ok(())
}
