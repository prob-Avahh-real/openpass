use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use data_encoding::HEXLOWER;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{VaultError, VaultResult};

pub const XCHACHA20_NONCE_LEN: usize = 24;
pub const AES_GCM_NONCE_LEN: usize = 12;
pub const AUTH_TAG_LEN: usize = 16;
/// Maximum UTF-8 vault plaintext accepted by AEAD seal/open (16 MiB).
pub const MAX_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherAlgorithm {
    XChaCha20Poly1305,
    Aes256Gcm,
}

impl CipherAlgorithm {
    pub fn as_str(&self) -> &'static str {
        match self {
            CipherAlgorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
            CipherAlgorithm::Aes256Gcm => "aes-256-gcm",
        }
    }

    pub fn parse(s: &str) -> VaultResult<Self> {
        match s {
            "xchacha20-poly1305" => Ok(CipherAlgorithm::XChaCha20Poly1305),
            "aes-256-gcm" => Ok(CipherAlgorithm::Aes256Gcm),
            other => Err(VaultError::UnsupportedCipher(other.to_string())),
        }
    }

    pub fn nonce_len(&self) -> usize {
        match self {
            CipherAlgorithm::XChaCha20Poly1305 => XCHACHA20_NONCE_LEN,
            CipherAlgorithm::Aes256Gcm => AES_GCM_NONCE_LEN,
        }
    }

    pub fn generate_nonce(&self) -> VaultResult<Vec<u8>> {
        let mut nonce = vec![0u8; self.nonce_len()];
        getrandom::getrandom(&mut nonce).map_err(|e| VaultError::RngError(e.to_string()))?;
        Ok(nonce)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CipherParams {
    pub algorithm: String,
    pub nonce: String,
}

pub fn build_envelope_aad(
    vault_id: &str,
    revision: u64,
    updated_at: &str,
    cipher_algorithm: &str,
) -> String {
    format!("openpass.vault:v1:{vault_id}:{revision}:{updated_at}:{cipher_algorithm}")
}

pub fn build_recovery_aad(vault_id: &str, key_id: &str) -> String {
    format!("openpass.vault:v1:recovery:{vault_id}:{key_id}")
}

pub fn encrypt_aead(
    algorithm: CipherAlgorithm,
    key: &[u8; 32],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> VaultResult<Vec<u8>> {
    if nonce.len() != algorithm.nonce_len() {
        return Err(VaultError::EncryptionError(format!(
            "invalid nonce length for {}: expected {}, got {}",
            algorithm.as_str(),
            algorithm.nonce_len(),
            nonce.len()
        )));
    }
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(VaultError::PayloadTooLarge);
    }
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match algorithm {
        CipherAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key.into());
            let xnonce = XNonce::from_slice(nonce);
            cipher
                .encrypt(xnonce, payload)
                .map_err(|e| VaultError::EncryptionError(e.to_string()))
        }
        CipherAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            let aes_nonce = AesNonce::from_slice(nonce);
            cipher
                .encrypt(aes_nonce, payload)
                .map_err(|e| VaultError::EncryptionError(e.to_string()))
        }
    }
}

pub fn decrypt_aead(
    algorithm: CipherAlgorithm,
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> VaultResult<Zeroizing<Vec<u8>>> {
    if nonce.len() != algorithm.nonce_len() || ciphertext_and_tag.len() < AUTH_TAG_LEN {
        return Err(VaultError::DecryptionError);
    }
    if ciphertext_and_tag.len() > MAX_PLAINTEXT_BYTES + AUTH_TAG_LEN {
        return Err(VaultError::DecryptionError);
    }
    let payload = Payload {
        msg: ciphertext_and_tag,
        aad,
    };
    let pt = match algorithm {
        CipherAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new(key.into());
            let xnonce = XNonce::from_slice(nonce);
            cipher
                .decrypt(xnonce, payload)
                .map_err(|_| VaultError::DecryptionError)?
        }
        CipherAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new(key.into());
            let aes_nonce = AesNonce::from_slice(nonce);
            cipher
                .decrypt(aes_nonce, payload)
                .map_err(|_| VaultError::DecryptionError)?
        }
    };
    Ok(Zeroizing::new(pt))
}

/// Constant-time equality for secret/MAC/OTP material.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    bool::from(subtle::ConstantTimeEq::ct_eq(left, right))
}

/// Best-effort wipe of a UTF-8 secret that will not be reused.
pub fn zeroize_string(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    bytes.zeroize();
}

pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    HEXLOWER.encode(&digest)
}
