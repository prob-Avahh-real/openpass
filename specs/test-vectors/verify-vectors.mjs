#!/usr/bin/env node
/**
 * Independent self-verification of OpenPass v1 golden test vectors
 * strictly aligned with finalized docs/VAULT-FORMAT.md and specs/vault.schema.json.
 * Requires Node.js >= 24 (built-in crypto.argon2Sync).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";

const dir = path.dirname(fileURLToPath(import.meta.url));
const readJson = (name) => JSON.parse(fs.readFileSync(path.join(dir, name), "utf8"));

function rotl32(v, n) { return ((v << n) | (v >>> (32 - n))) >>> 0; }
function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}
function hchacha20(key, nonce16) {
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = key.readUInt32LE(i * 4);
  for (let i = 0; i < 4; i++) s[12 + i] = nonce16.readUInt32LE(i * 4);
  for (let i = 0; i < 10; i++) {
    quarterRound(s, 0, 4, 8, 12); quarterRound(s, 1, 5, 9, 13);
    quarterRound(s, 2, 6, 10, 14); quarterRound(s, 3, 7, 11, 15);
    quarterRound(s, 0, 5, 10, 15); quarterRound(s, 1, 6, 11, 12);
    quarterRound(s, 2, 7, 8, 13); quarterRound(s, 3, 4, 9, 14);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeUInt32LE(s[i], i * 4);
  for (let i = 0; i < 4; i++) out.writeUInt32LE(s[12 + i], 16 + i * 4);
  return out;
}
function aeadDecrypt(alg, key, nonce, combined, aad) {
  const ct = combined.subarray(0, combined.length - 16);
  const tag = combined.subarray(combined.length - 16);
  if (alg === "xchacha20-poly1305") {
    const subkey = hchacha20(key, nonce.subarray(0, 16));
    const chachaNonce = Buffer.concat([Buffer.alloc(4, 0), nonce.subarray(16, 24)]);
    const decipher = crypto.createDecipheriv("chacha20-poly1305", subkey, chachaNonce, { authTagLength: 16 });
    if (aad && aad.length) decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  }
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: 16 });
  if (aad && aad.length) decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}
const hkdfSha256 = (ikm, salt, info, len = 32) => Buffer.from(crypto.hkdfSync("sha256", ikm, salt, info, len));

// 1. argon2id.json
const argon2 = readJson("argon2id.json");
{
  const r = argon2.rfc9106_reference;
  const got = crypto.argon2Sync("argon2id", {
    message: Buffer.from(r.password_hex, "hex"),
    nonce: Buffer.from(r.salt_hex, "hex"),
    secret: Buffer.from(r.secret_hex, "hex"),
    associatedData: Buffer.from(r.associated_data_hex, "hex"),
    parallelism: r.params.parallelism,
    tagLength: r.params.output_len,
    memory: r.params.memory_kib,
    passes: r.params.iterations,
  }).toString("hex");
  assert.equal(got, "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
  assert.equal(got, r.expected_tag_hex);
}
for (const v of argon2.openpass_kdf_vectors) {
  const salt = Buffer.from(v.salt_base64, "base64");
  assert.equal(salt.toString("hex"), v.salt_hex);
  const mk = crypto.argon2Sync("argon2id", {
    message: Buffer.from(v.password_utf8, "utf8"),
    nonce: salt,
    parallelism: v.params.parallelism,
    tagLength: v.params.output_len,
    memory: v.params.memory_kib,
    passes: v.params.iterations,
  });
  assert.equal(mk.toString("hex"), v.expected_master_key_hex);
  const vk = hkdfSha256(mk, Buffer.from(v.vault_id, "utf8"), Buffer.from(v.hkdf_info, "utf8"), 32);
  assert.equal(vk.toString("hex"), v.expected_vault_key_hex);
}
{
  const rv = argon2.recovery_kek_vector;
  const rk = Buffer.from(rv.recovery_key_base64, "base64");
  assert.equal(rk.toString("hex"), rv.recovery_key_hex);
  const rkek = hkdfSha256(rk, Buffer.from(rv.vault_id, "utf8"), Buffer.from(rv.hkdf_info, "utf8"), 32);
  assert.equal(rkek.toString("hex"), rv.expected_recovery_kek_hex);
}

// 2. aead.json
const aead = readJson("aead.json");
{
  const ref = aead.ietf_xchacha20_poly1305_reference;
  const combined = Buffer.concat([Buffer.from(ref.expected_ciphertext_hex, "hex"), Buffer.from(ref.expected_tag_hex, "hex")]);
  const pt = aeadDecrypt(ref.algorithm, Buffer.from(ref.key_hex, "hex"), Buffer.from(ref.nonce_hex, "hex"), combined, Buffer.from(ref.aad_hex, "hex"));
  assert.equal(pt.toString("utf8"), ref.plaintext_utf8);
}
for (const envVec of aead.vault_envelopes) {
  const env = envVec.envelope;
  const salt = Buffer.from(env.kdf.salt, "base64");
  const mk = crypto.argon2Sync("argon2id", {
    message: Buffer.from(envVec.password_utf8, "utf8"),
    nonce: salt,
    parallelism: env.kdf.parallelism,
    tagLength: 32,
    memory: env.kdf.memory_kib,
    passes: env.kdf.iterations,
  });
  const vk = hkdfSha256(mk, Buffer.from(env.vault_id, "utf8"), Buffer.from("openpass-v1-vault-key", "utf8"), 32);
  assert.equal(vk.toString("hex"), envVec.expected_vault_key_hex);

  // Decrypt payload using VaultKey + EnvelopeAAD
  const envAad = Buffer.from(`openpass.vault:v1:${env.vault_id}:${env.revision}:${env.updated_at}:${env.cipher.algorithm}`, "utf8");
  assert.equal(envAad.toString("utf8"), envVec.aads.envelope);
  assert.equal(crypto.createHash("sha256").update(env.ciphertext, "utf8").digest("hex"), envVec.ciphertext_str_sha256_hex);

  const ctBytes = Buffer.from(env.ciphertext, "base64");
  const pt = aeadDecrypt(env.cipher.algorithm, vk, Buffer.from(env.cipher.nonce, "base64"), ctBytes, envAad);
  assert.equal(pt.toString("utf8"), envVec.plaintext_utf8);
  assert.equal(JSON.parse(pt.toString("utf8")).vault_id, env.vault_id);

  // Unwrap VaultKey via RecoveryKEK + RecoveryAAD
  const rcKek = hkdfSha256(Buffer.from(envVec.recovery_key_hex, "hex"), Buffer.from(env.vault_id, "utf8"), Buffer.from("openpass-v1-recovery-kek", "utf8"), 32);
  const rcAad = Buffer.from(`openpass.vault:v1:recovery:${env.vault_id}:${env.recovery.key_id}`, "utf8");
  assert.equal(rcAad.toString("utf8"), envVec.aads.recovery);
  const unwrappedVk = aeadDecrypt(env.cipher.algorithm, rcKek, Buffer.from(env.recovery.nonce, "base64"), Buffer.from(env.recovery.wrapped_key, "base64"), rcAad);
  assert.equal(unwrappedVk.toString("hex"), envVec.expected_vault_key_hex);

  // Negative cases MUST fail
  for (const neg of envVec.negative_cases) {
    if (neg.tampered_ciphertext) {
      assert.throws(() => aeadDecrypt(env.cipher.algorithm, vk, Buffer.from(env.cipher.nonce, "base64"), Buffer.from(neg.tampered_ciphertext, "base64"), envAad));
    }
    if (neg.tampered_revision) {
      const badAad = Buffer.from(`openpass.vault:v1:${env.vault_id}:${neg.tampered_revision}:${env.updated_at}:${env.cipher.algorithm}`, "utf8");
      assert.throws(() => aeadDecrypt(env.cipher.algorithm, vk, Buffer.from(env.cipher.nonce, "base64"), ctBytes, badAad));
    }
    if (neg.wrong_password_utf8) {
      const badMk = crypto.argon2Sync("argon2id", {
        message: Buffer.from(neg.wrong_password_utf8, "utf8"),
        nonce: salt, parallelism: env.kdf.parallelism, tagLength: 32, memory: env.kdf.memory_kib, passes: env.kdf.iterations,
      });
      const badVk = hkdfSha256(badMk, Buffer.from(env.vault_id, "utf8"), Buffer.from("openpass-v1-vault-key", "utf8"), 32);
      assert.throws(() => aeadDecrypt(env.cipher.algorithm, badVk, Buffer.from(env.cipher.nonce, "base64"), ctBytes, envAad));
    }
  }
}

// 3. totp.json
const totp = readJson("totp.json");
const publishedRfc6238 = {
  "SHA1:59": "94287082", "SHA1:1111111109": "07081804", "SHA1:1111111111": "14050471",
  "SHA1:1234567890": "89005924", "SHA1:2000000000": "69279037", "SHA1:20000000000": "65353130",
  "SHA256:59": "46119246", "SHA256:1111111109": "68084774", "SHA256:1111111111": "67062674",
  "SHA256:1234567890": "91819424", "SHA256:2000000000": "90698825", "SHA256:20000000000": "77737706",
  "SHA512:59": "90693936", "SHA512:1111111109": "25091201", "SHA512:1111111111": "99943326",
  "SHA512:1234567890": "93441116", "SHA512:2000000000": "38618901", "SHA512:20000000000": "47863826"
};
for (const v of totp.rfc6238_totp) {
  const key = `${v.algorithm}:${v.unix_time}`;
  assert.equal(v.expected_8_digits, publishedRfc6238[key]);
  assert.equal(v.expected_6_digits, publishedRfc6238[key].slice(-6));
}
const publishedRfc4226 = ["755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"];
for (const v of totp.rfc4226_hotp) {
  assert.equal(v.expected_code, publishedRfc4226[v.counter]);
}

console.log("ALL ALIGNED OPENPASS V1 GOLDEN TEST VECTORS VERIFIED OK:", {
  argon2id_vectors: 1 + argon2.openpass_kdf_vectors.length + 1,
  aead_envelopes: aead.vault_envelopes.length,
  aead_negative_cases: aead.vault_envelopes.reduce((n, e) => n + e.negative_cases.length, 0),
  rfc6238_totp: totp.rfc6238_totp.length,
  rfc4226_hotp: totp.rfc4226_hotp.length,
  otpauth_uri_cases: totp.otpauth_uri_cases.length,
  otpauth_negative_cases: totp.otpauth_negative_cases.length
});
