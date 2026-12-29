//! OpenPass `vault-core`: zero-knowledge vault cryptography (Argon2id + HKDF-SHA256 +
//! XChaCha20-Poly1305 / AES-256-GCM), RFC 6238 TOTP / RFC 4226 HOTP engine,
//! and deterministic item-level vault merge primitives.

pub mod aead;
pub mod envelope;
pub mod error;
pub mod kdf;
pub mod merge;
pub mod totp;

pub use aead::{
    build_envelope_aad, build_recovery_aad, constant_time_eq, decrypt_aead, encrypt_aead,
    sha256_hex, zeroize_string, CipherAlgorithm, CipherParams, MAX_PLAINTEXT_BYTES,
};
pub use envelope::{
    open_envelope_with_key, open_envelope_with_password, open_envelope_with_recovery_key,
    parse_envelope_json, seal_envelope_with_key, unwrap_recovery_key, wrap_recovery_key,
    RecoverySlot, VaultEnvelope, MAX_ENVELOPE_JSON_BYTES, VAULT_FORMAT_ID, VAULT_FORMAT_VERSION,
};
pub use error::{VaultError, VaultResult};
pub use kdf::{
    derive_argon2id, derive_master_key, derive_recovery_kek, derive_vault_key, format_recovery_key,
    generate_recovery_key, parse_recovery_key, KdfParams, KEY_LEN, PROD_ITERATIONS,
    PROD_MEMORY_KIB, PROD_PARALLELISM,
};
pub use merge::merge_vault_payloads;
pub use totp::{
    decode_base32_secret, generate_hotp, generate_hotp_raw, generate_totp, generate_totp_raw,
    parse_otpauth_uri, verify_hotp, verify_totp, OtpAlgorithm, OtpConfig, TotpCode,
    DEFAULT_TOTP_WINDOW,
};

pub fn core_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
