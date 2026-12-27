import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  initSync,
  core_version,
  create_vault_envelope,
  unlock_vault_with_password,
  unlock_vault_with_recovery_key,
  seal_vault_with_key,
  rekey_vault_password,
  generate_totp,
  generate_hotp,
  parse_otpauth_uri,
  ciphertext_sha256_hex,
  merge_vault_payloads,
} from "./pkg/vault_wasm.js";

const dir = path.dirname(fileURLToPath(import.meta.url));
const wasmBytes = fs.readFileSync(path.join(dir, "pkg", "vault_wasm_bg.wasm"));
initSync({ module: wasmBytes });

assert.equal(core_version(), "0.1.0");

// 1. Verify golden AEAD envelopes from JS -> WASM
const aeadDoc = JSON.parse(
  fs.readFileSync(path.join(dir, "../../specs/test-vectors/aead.json"), "utf8")
);
for (const ev of aeadDoc.vault_envelopes) {
  const envJson = JSON.stringify(ev.envelope);
  assert.equal(ciphertext_sha256_hex(ev.envelope.ciphertext), ev.ciphertext_str_sha256_hex);

  const unlocked = JSON.parse(unlock_vault_with_password(envJson, ev.password_utf8, false));
  assert.equal(unlocked.plaintext_json, ev.plaintext_utf8);
  assert.equal(
    Buffer.from(unlocked.vault_key_base64, "base64").toString("hex"),
    ev.expected_vault_key_hex
  );

  // Strict KDF must reject memory_kib=1024 test vector
  assert.throws(() => unlock_vault_with_password(envJson, ev.password_utf8, true));

  // Recovery key unlock
  const rcUnlocked = JSON.parse(
    unlock_vault_with_recovery_key(envJson, ev.recovery_key_hex, false)
  );
  assert.equal(rcUnlocked.plaintext_json, ev.plaintext_utf8);
}

// 2. Verify golden TOTP / HOTP / otpauth:// from JS -> WASM
const totpDoc = JSON.parse(
  fs.readFileSync(path.join(dir, "../../specs/test-vectors/totp.json"), "utf8")
);
for (const v of totpDoc.rfc6238_totp) {
  const res = JSON.parse(
    generate_totp(v.secret_base32, v.unix_time, v.period, 8, v.algorithm)
  );
  assert.equal(res.code, v.expected_8_digits);
}
for (const v of totpDoc.rfc4226_hotp) {
  const code = generate_hotp(v.secret_base32, v.counter, v.digits, v.algorithm);
  assert.equal(code, v.expected_code);
}
for (const c of totpDoc.otpauth_uri_cases) {
  const cfg = JSON.parse(parse_otpauth_uri(c.uri));
  assert.equal(cfg.secret, c.expected.secret);
  assert.equal(cfg.type, c.expected.type);
}

// 3. Production 64 MiB Argon2id create -> seal -> unlock -> recovery -> rekey round-trip
const vaultId = "550e8400-e29b-41d4-a716-446655440000";
const initialPayload = JSON.stringify({
  schema_version: 1,
  vault_id: vaultId,
  name: "WASM Prod Vault",
  created_at: "2026-12-27T05:30:00.000Z",
  updated_at: "2026-12-27T05:30:00.000Z",
  folders: [],
  items: [],
});

const created = JSON.parse(
  create_vault_envelope(
    vaultId,
    initialPayload,
    "Prod-Argon2id!Pass#2026",
    "2026-12-27T05:30:00.000Z",
    "xchacha20-poly1305",
    true
  )
);
assert.equal(created.envelope.kdf.memory_kib, 65536);
assert.equal(created.envelope.kdf.iterations, 3);
assert.equal(created.envelope.kdf.parallelism, 1);
assert.ok(created.recovery_key.startsWith("OPRK-"));

const sealedJson = seal_vault_with_key(
  JSON.stringify(created.envelope),
  initialPayload,
  created.vault_key_base64,
  "2026-12-27T05:31:00.000Z"
);
const sealed = JSON.parse(sealedJson);
assert.equal(sealed.revision, 2);
assert.notEqual(sealed.cipher.nonce, created.envelope.cipher.nonce);

const unlockedProd = JSON.parse(
  unlock_vault_with_password(sealedJson, "Prod-Argon2id!Pass#2026", true)
);
assert.equal(unlockedProd.plaintext_json, initialPayload);

const unlockedByRecovery = JSON.parse(
  unlock_vault_with_recovery_key(sealedJson, created.recovery_key, true)
);
assert.equal(unlockedByRecovery.plaintext_json, initialPayload);

const rekeyed = JSON.parse(
  rekey_vault_password(
    sealedJson,
    initialPayload,
    "New-Master!Pass#2027",
    "2026-12-27T05:32:00.000Z",
    true
  )
);
assert.equal(rekeyed.envelope.revision, 3);
assert.notEqual(rekeyed.envelope.kdf.salt, sealed.kdf.salt);
assert.throws(() =>
  unlock_vault_with_password(JSON.stringify(rekeyed.envelope), "Prod-Argon2id!Pass#2026", true)
);
const unlockedNew = JSON.parse(
  unlock_vault_with_password(JSON.stringify(rekeyed.envelope), "New-Master!Pass#2027", true)
);
assert.equal(unlockedNew.plaintext_json, initialPayload);

// 4. Merge sanity check
const merged = JSON.parse(
  merge_vault_payloads(initialPayload, initialPayload, "2026-12-27 13:30")
);
assert.equal(merged.vault_id, vaultId);

console.log("WASM END-TO-END VERIFICATION PASSED (Argon2id 64MiB, XChaCha20/AES-GCM, Recovery, TOTP/HOTP, Merge)");
