use thiserror::Error;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("invalid vault format: {0}")]
    InvalidFormat(String),

    #[error("unsupported vault version: {0}")]
    UnsupportedVersion(u32),

    #[error("unsupported cipher algorithm: {0}")]
    UnsupportedCipher(String),

    #[error("weak or invalid KDF parameters: {0}")]
    InvalidKdfParams(String),

    #[error("key derivation failed: {0}")]
    KdfError(String),

    #[error("encryption failed: {0}")]
    EncryptionError(String),

    #[error("decryption failed: invalid master password, recovery key, or corrupted vault")]
    DecryptionError,

    #[error("vault_id mismatch between envelope and decrypted payload")]
    VaultIdMismatch,

    #[error("unsupported payload schema_version: {0}")]
    UnsupportedSchemaVersion(u32),

    #[error("missing recovery slot in vault envelope")]
    MissingRecoverySlot,

    #[error("invalid recovery key: {0}")]
    InvalidRecoveryKey(String),

    #[error("invalid TOTP/HOTP parameters: {0}")]
    InvalidOtp(String),

    #[error("random number generation failed: {0}")]
    RngError(String),

    #[error("payload exceeds maximum allowed size")]
    PayloadTooLarge,

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub type VaultResult<T> = Result<T, VaultError>;
