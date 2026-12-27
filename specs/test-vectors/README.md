# OpenPass v1 Golden Test Vectors

Strictly aligned with finalized `docs/VAULT-FORMAT.md` (v1) and `specs/vault.schema.json`:
- Envelope format: `"openpass.vault"`, standard Base64 (RFC 4648 §4)
- Key hierarchy:
  - `MasterKey = Argon2id(password_utf8, salt, memory_kib, iterations, parallelism, 32)`
  - `VaultKey = HKDF-SHA256(ikm = MasterKey, salt = vault_id_utf8, info = "openpass-v1-vault-key", len = 32)`
  - `RecoveryKEK = HKDF-SHA256(ikm = RecoveryKeyBytes, salt = vault_id_utf8, info = "openpass-v1-recovery-kek", len = 32)`
- AAD:
  - `EnvelopeAAD = "openpass.vault:v1:<vault_id>:<revision>:<updated_at>:<cipher.algorithm>"`
  - `RecoveryAAD = "openpass.vault:v1:recovery:<vault_id>:<recovery.key_id>"`

## Files
- `argon2id.json` — RFC 9106 §5.3 reference vector + OpenPass KDF / HKDF-SHA256 vectors (`memory_kib=1024` fast CI, UTF-8 CJK/emoji/whitespace fidelity, `memory_kib=65536` prod default, and RecoveryKEK).
- `aead.json` — IETF `draft-irtf-cfrg-xchacha` §A.3.1 reference + full OpenPass v1 `VaultEnvelope` vectors for both `xchacha20-poly1305` and `aes-256-gcm` (with `recovery` key wrapping, `EnvelopeAAD` / `RecoveryAAD`, `ciphertext_str_sha256_hex`, and 8 negative tamper/wrong-password cases).
- `totp.json` — Full RFC 6238 Appendix B TOTP (18 vectors across SHA1/SHA256/SHA512), RFC 4226 Appendix D HOTP (counters 0–9), and `otpauth://` URI parsing/negative cases.
- `verify-vectors.mjs` — Zero-dependency Node.js (>=24) self-check script.

## Run Self-Check
```bash
node specs/test-vectors/verify-vectors.mjs
```
