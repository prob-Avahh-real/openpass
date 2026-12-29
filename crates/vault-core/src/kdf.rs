use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use data_encoding::{BASE32_NOPAD, HEXLOWER_PERMISSIVE};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{VaultError, VaultResult};

pub const PROD_MEMORY_KIB: u32 = 65_536;
pub const PROD_ITERATIONS: u32 = 3;
pub const PROD_PARALLELISM: u32 = 1;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;
/// Hard ceiling to prevent Argon2id memory-cost DoS from a malicious envelope.
pub const MAX_MEMORY_KIB: u32 = 1_048_576;
pub const MAX_ITERATIONS: u32 = 100;
pub const MAX_PARALLELISM: u32 = 16;

pub const HKDF_INFO_VAULT_KEY: &[u8] = b"openpass-v1-vault-key";
pub const HKDF_INFO_RECOVERY_KEK: &[u8] = b"openpass-v1-recovery-kek";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub algorithm: String,
    pub version: u32,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

impl KdfParams {
    pub fn generate_production() -> VaultResult<Self> {
        let mut salt = [0u8; SALT_LEN];
        getrandom::getrandom(&mut salt).map_err(|e| VaultError::RngError(e.to_string()))?;
        Ok(Self {
            algorithm: "argon2id".to_string(),
            version: 19,
            memory_kib: PROD_MEMORY_KIB,
            iterations: PROD_ITERATIONS,
            parallelism: PROD_PARALLELISM,
            salt: BASE64_STD.encode(salt),
        })
    }

    pub fn decode_salt(&self) -> VaultResult<Vec<u8>> {
        let salt = BASE64_STD
            .decode(self.salt.as_bytes())
            .map_err(|e| VaultError::InvalidKdfParams(format!("invalid base64 salt: {e}")))?;
        if salt.len() != SALT_LEN {
            return Err(VaultError::InvalidKdfParams(format!(
                "salt must be exactly {SALT_LEN} bytes, got {}",
                salt.len()
            )));
        }
        Ok(salt)
    }

    pub fn validate(&self, strict_production: bool) -> VaultResult<()> {
        if self.algorithm != "argon2id" {
            return Err(VaultError::InvalidKdfParams(format!(
                "unsupported KDF algorithm: {}",
                self.algorithm
            )));
        }
        if self.version != 19 {
            return Err(VaultError::InvalidKdfParams(format!(
                "unsupported Argon2 version: {}",
                self.version
            )));
        }
        if self.memory_kib < 8 || self.iterations < 1 || self.parallelism < 1 {
            return Err(VaultError::InvalidKdfParams(
                "Argon2id parameters below algorithmic minimum".to_string(),
            ));
        }
        if self.memory_kib > MAX_MEMORY_KIB
            || self.iterations > MAX_ITERATIONS
            || self.parallelism > MAX_PARALLELISM
        {
            return Err(VaultError::InvalidKdfParams(format!(
                "Argon2id parameters exceed safety ceiling (memory_kib<={}, iterations<={}, parallelism<={})",
                MAX_MEMORY_KIB, MAX_ITERATIONS, MAX_PARALLELISM
            )));
        }
        if strict_production
            && (self.memory_kib < PROD_MEMORY_KIB
                || self.iterations < PROD_ITERATIONS
                || self.parallelism < PROD_PARALLELISM)
        {
            return Err(VaultError::InvalidKdfParams(format!(
                "KDF parameters below production floor (memory_kib={}, iterations={}, parallelism={})",
                self.memory_kib, self.iterations, self.parallelism
            )));
        }
        let _ = self.decode_salt()?;
        Ok(())
    }
}

/// Derive a 32-byte key with Argon2id (v0x13 / 19).
/// Supports optional secret & associated data for RFC 9106 reference test vector verification.
pub fn derive_argon2id(
    password: &[u8],
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    secret: Option<&[u8]>,
    associated_data: Option<&[u8]>,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let mut builder = ParamsBuilder::new();
    builder.m_cost(memory_kib);
    builder.t_cost(iterations);
    builder.p_cost(parallelism);
    builder.output_len(KEY_LEN);
    if let Some(ad) = associated_data {
        let ad_obj = AssociatedData::new(ad).map_err(|e| VaultError::KdfError(e.to_string()))?;
        builder.data(ad_obj);
    }
    let params = builder
        .build()
        .map_err(|e| VaultError::KdfError(e.to_string()))?;

    let argon2 = match secret {
        Some(sec) => Argon2::new_with_secret(sec, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|e| VaultError::KdfError(e.to_string()))?,
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
    };

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(password, salt, &mut *out)
        .map_err(|e| VaultError::KdfError(e.to_string()))?;

    Ok(out)
}

pub fn derive_master_key(
    password_utf8: &str,
    kdf: &KdfParams,
    strict_production: bool,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    kdf.validate(strict_production)?;
    let mut salt = kdf.decode_salt()?;
    let derived = derive_argon2id(
        password_utf8.as_bytes(),
        &salt,
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        None,
        None,
    );
    salt.zeroize();
    derived
}

pub fn hkdf_sha256_32(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, &mut *okm)
        .map_err(|e| VaultError::KdfError(format!("HKDF-SHA256 expand failed: {e}")))?;
    Ok(okm)
}

pub fn derive_vault_key(
    master_key: &[u8; KEY_LEN],
    vault_id: &str,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    hkdf_sha256_32(master_key, vault_id.as_bytes(), HKDF_INFO_VAULT_KEY)
}

pub fn derive_recovery_kek(
    recovery_key: &[u8; KEY_LEN],
    vault_id: &str,
) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    hkdf_sha256_32(recovery_key, vault_id.as_bytes(), HKDF_INFO_RECOVERY_KEK)
}

/// Generate a fresh 32-byte recovery key and format it as `OPRK-XXXX-XXXX-...` (Base32 no-pad).
pub fn generate_recovery_key() -> VaultResult<(Zeroizing<[u8; KEY_LEN]>, String)> {
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::getrandom(&mut *bytes).map_err(|e| VaultError::RngError(e.to_string()))?;
    let formatted = format_recovery_key(&bytes);
    Ok((bytes, formatted))
}

pub fn format_recovery_key(bytes: &[u8; KEY_LEN]) -> String {
    let encoded = BASE32_NOPAD.encode(bytes);
    let mut parts = Vec::with_capacity(14);
    parts.push("OPRK");
    let mut i = 0;
    while i < encoded.len() {
        let end = (i + 4).min(encoded.len());
        parts.push(&encoded[i..end]);
        i = end;
    }
    parts.join("-")
}

/// Parse a 32-byte recovery key from `OPRK-...` (Base32), 64-char hex, or standard Base64.
pub fn parse_recovery_key(input: &str) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidRecoveryKey(
            "recovery key is empty".to_string(),
        ));
    }

    // 1. OPRK-XXXX-... Base32 format
    let upper = trimmed.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("OPRK-") {
        let compact: String = rest
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .collect();
        let decoded = BASE32_NOPAD
            .decode(compact.as_bytes())
            .map_err(|e| VaultError::InvalidRecoveryKey(format!("invalid OPRK Base32: {e}")))?;
        return slice_to_key(&decoded);
    }

    // 2. 64-char hex
    let compact_hex: String = trimmed
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if compact_hex.len() == 64 && compact_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        let decoded = HEXLOWER_PERMISSIVE
            .decode(compact_hex.as_bytes())
            .map_err(|e| VaultError::InvalidRecoveryKey(format!("invalid hex key: {e}")))?;
        return slice_to_key(&decoded);
    }

    // 3. Standard Base64 (32 bytes -> 44 chars)
    if let Ok(decoded) = BASE64_STD.decode(trimmed.as_bytes()) {
        if decoded.len() == KEY_LEN {
            return slice_to_key(&decoded);
        }
    }

    Err(VaultError::InvalidRecoveryKey(
        "expected OPRK-... Base32, 64-char hex, or 32-byte Base64 recovery key".to_string(),
    ))
}

fn slice_to_key(slice: &[u8]) -> VaultResult<Zeroizing<[u8; KEY_LEN]>> {
    if slice.len() != KEY_LEN {
        return Err(VaultError::InvalidRecoveryKey(format!(
            "expected {} bytes, got {}",
            KEY_LEN,
            slice.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(slice);
    Ok(key)
}
