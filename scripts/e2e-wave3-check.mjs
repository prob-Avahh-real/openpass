/**
 * OpenPass Wave 3 Cross-Package E2E Integration Verification
 * Exercises:
 *   @openpass/importers -> crates/vault-wasm (real Argon2id 64MiB + XChaCha20-Poly1305 + TOTP)
 *   -> @openpass/sync-adapters (two-device divergence, conflict backup, zero-data-loss merge)
 *   -> Emergency Recovery Key anti-lockout unlock + tamper detection + fresh nonce check
 */
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

// 1. Load real WASM module
const wasmModule = await import(path.join(ROOT, 'crates/vault-wasm/pkg/vault_wasm.js'));
const wasmBytes = await fs.readFile(path.join(ROOT, 'crates/vault-wasm/pkg/vault_wasm_bg.wasm'));
wasmModule.initSync({ module: wasmBytes });

// 2. Load built importers & sync-adapters
const importers = await import(path.join(ROOT, 'packages/importers/dist/index.js'));
const sync = await import(path.join(ROOT, 'packages/sync-adapters/dist/index.js'));

// Helper: in-memory DirectoryHandleLike for LocalFileSyncAdapter
function createMemoryDirectory() {
  const files = new Map();
  return {
    files,
    async getFileHandle(name, opts = {}) {
      if (!files.has(name)) {
        if (!opts.create) {
          const err = new Error(`Not found: ${name}`);
          err.name = 'NotFoundError';
          throw err;
        }
        files.set(name, '');
      }
      return {
        async getFile() {
          const text = files.get(name);
          return {
            text: async () => text,
            lastModified: Date.now(),
            size: Buffer.byteLength(text, 'utf8'),
          };
        },
        async createWritable() {
          let buf = '';
          return {
            async write(data) {
              buf += data;
            },
            async close() {
              files.set(name, buf);
            },
          };
        },
      };
    },
  };
}

// Step A: Import from 1Password CSV + otpauth:// URI list
const csvInput = [
  'Title,Url,Username,Password,OTPAuth,Notes',
  'GitHub,https://github.com/login,alice@example.com,Gh#Sup3rSecret!99,otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub,Main dev account',
].join('\n');

const otpInput = 'otpauth://totp/AWS:prod-admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=AWS&digits=6&period=30&algorithm=SHA1';

const resCsv = await importers.importAuto(csvInput);
const resOtp = await importers.importAuto(otpInput);
assert.equal(resCsv.errors.length, 0, 'CSV import should have no errors');
assert.equal(resOtp.errors.length, 0, 'otpauth import should have no errors');
assert.equal(resCsv.items.length, 1);
assert.equal(resOtp.items.length, 1);

const vaultId = '11111111-2222-4333-8444-555555555555';
const createdAt = '2026-12-27T05:00:00Z';
const initialPayload = {
  schema_version: 1,
  vault_id: vaultId,
  name: 'Brynn Personal Vault',
  created_at: createdAt,
  updated_at: createdAt,
  folders: [],
  items: [...resCsv.items, ...resOtp.items],
};

// Step B: Create production Argon2id (64MiB) + XChaCha20-Poly1305 vault with Recovery Key
const masterPassword = 'correct-horse-battery-staple-2026!';
const created = JSON.parse(
  wasmModule.create_vault_envelope(
    vaultId,
    JSON.stringify(initialPayload),
    masterPassword,
    createdAt,
    'xchacha20-poly1305',
    true
  )
);
assert.equal(created.envelope.kdf.algorithm, 'argon2id');
assert.equal(created.envelope.kdf.memory_kib, 65536);
assert.ok(created.recovery_key && created.recovery_key.startsWith('OPRK-'), 'Recovery key must start with OPRK-');

// Verify zero plaintext leakage in encrypted envelope JSON
const envelopeRaw = JSON.stringify(created.envelope);
assert.ok(!envelopeRaw.includes('Gh#Sup3rSecret!99'), 'Password plaintext must never appear in envelope');
assert.ok(!envelopeRaw.includes('JBSWY3DPEHPK3PXP'), 'TOTP secret must never appear in envelope');
assert.ok(!envelopeRaw.includes('alice@example.com'), 'Username must never appear in envelope');

// Step C: Verify live RFC 6238 TOTP generation from imported item
const awsTotp = resOtp.items[0].totp;
const totpRes = JSON.parse(
  wasmModule.generate_totp(awsTotp.secret, 59, awsTotp.period ?? 30, awsTotp.digits ?? 6, awsTotp.algorithm ?? 'SHA1')
);
// RFC 6238 SHA1 6-digit at t=59 is 287082 (8-digit is 94287082)
assert.equal(totpRes.code, '287082', 'TOTP must match RFC 6238 test vector');

// Step D: Verify fresh random nonce on every seal & tamper rejection
const sealed1 = JSON.parse(
  wasmModule.seal_vault_with_key(
    JSON.stringify(created.envelope),
    JSON.stringify(initialPayload),
    created.vault_key_base64,
    '2026-12-27T05:01:00Z'
  )
);
const sealed2 = JSON.parse(
  wasmModule.seal_vault_with_key(
    JSON.stringify(created.envelope),
    JSON.stringify(initialPayload),
    created.vault_key_base64,
    '2026-12-27T05:01:00Z'
  )
);
assert.notEqual(sealed1.cipher.nonce, sealed2.cipher.nonce, 'Every save must generate a fresh nonce');
assert.notEqual(sealed1.ciphertext, sealed2.ciphertext, 'Fresh nonce must yield distinct ciphertext');

// Tamper 1 byte in ciphertext -> must fail to unlock
const tampered = structuredClone(sealed1);
const ctBytes = Buffer.from(tampered.ciphertext, 'base64');
ctBytes[0] ^= 0xff;
tampered.ciphertext = ctBytes.toString('base64');
assert.throws(
  () => wasmModule.unlock_vault_with_password(JSON.stringify(tampered), masterPassword, true),
  'Tampered ciphertext must fail AEAD authentication'
);

// Step E: Anti-lockout test — unlock with Recovery Key on a brand new device
const recovered = JSON.parse(
  wasmModule.unlock_vault_with_recovery_key(JSON.stringify(sealed1), created.recovery_key, true)
);
const recoveredPayload = JSON.parse(recovered.plaintext_json);
assert.equal(recoveredPayload.items.length, 2, 'Recovery key unlock must restore all items');

// Step F: Two-device zero-knowledge sync & concurrent divergence merge via LocalFileSyncAdapter
const sharedDir = createMemoryDirectory();
const adapterA = new sync.LocalFileSyncAdapter({ directory: sharedDir });
const adapterB = new sync.LocalFileSyncAdapter({ directory: sharedDir });

function makeBridge(vaultKeyBase64, currentEnvelopeRef) {
  return {
    async decrypt(envelope) {
      const out = JSON.parse(
        wasmModule.unlock_vault_with_password(JSON.stringify(envelope), masterPassword, true)
      );
      return JSON.parse(out.plaintext_json);
    },
    async encrypt(payload, meta) {
      const base = { ...currentEnvelopeRef.current, revision: meta.revision - 1 };
      const next = JSON.parse(
        wasmModule.seal_vault_with_key(
          JSON.stringify(base),
          JSON.stringify(payload),
          vaultKeyBase64,
          meta.updatedAt
        )
      );
      currentEnvelopeRef.current = next;
      return next;
    },
  };
}

const envRefA = { current: created.envelope };
const bridgeA = makeBridge(created.vault_key_base64, envRefA);

// Device A initial push
const push1 = await sync.syncVault({
  adapter: adapterA,
  localEnvelope: created.envelope,
  lastSyncedHash: null,
  crypto: bridgeA,
});
assert.equal(push1.action, 'pushed-initial');

// Device B clones from remote, both devices now diverge offline
const envRefB = { current: push1.envelope };
const bridgeB = makeBridge(created.vault_key_base64, envRefB);

const payloadA = structuredClone(initialPayload);
payloadA.updated_at = '2026-12-27T05:10:00Z';
payloadA.items.push({
  id: 'item-device-a',
  type: 'note',
  title: 'Device A Secret Note',
  created_at: '2026-12-27T05:10:00Z',
  updated_at: '2026-12-27T05:10:00Z',
  version: 1,
  note: { content: 'Written offline on laptop' },
});
const envA2 = JSON.parse(
  wasmModule.seal_vault_with_key(
    JSON.stringify(push1.envelope),
    JSON.stringify(payloadA),
    created.vault_key_base64,
    '2026-12-27T05:10:00Z'
  )
);
envRefA.current = envA2;

const pushA2 = await sync.syncVault({
  adapter: adapterA,
  localEnvelope: envA2,
  lastSyncedHash: push1.lastSyncedHash,
  crypto: bridgeA,
});
assert.equal(pushA2.action, 'pushed');

// Device B adds a different item offline against old push1 hash, then syncs -> must merge with 0 data loss!
const payloadB = structuredClone(initialPayload);
payloadB.updated_at = '2026-12-27T05:11:00Z';
payloadB.items.push({
  id: 'item-device-b',
  type: 'note',
  title: 'Device B Mobile Note',
  created_at: '2026-12-27T05:11:00Z',
  updated_at: '2026-12-27T05:11:00Z',
  version: 1,
  note: { content: 'Written offline on phone' },
});
const envB2 = JSON.parse(
  wasmModule.seal_vault_with_key(
    JSON.stringify(push1.envelope),
    JSON.stringify(payloadB),
    created.vault_key_base64,
    '2026-12-27T05:11:00Z'
  )
);
envRefB.current = envB2;

const mergeB = await sync.syncVault({
  adapter: adapterB,
  localEnvelope: envB2,
  lastSyncedHash: push1.lastSyncedHash,
  crypto: bridgeB,
});
assert.equal(mergeB.action, 'merged', 'Diverged sync must perform deterministic merge');
assert.ok(mergeB.backupPath && mergeB.backupPath.includes('.conflict.'), 'Conflict backup file must be written');
assert.equal(mergeB.payload.items.length, 4, 'All 4 items (2 imported + Device A + Device B) must be preserved');

console.log('WAVE 3 E2E CROSS-PACKAGE INTEGRATION PASSED:', {
  importedItems: initialPayload.items.length,
  totpVerified: totpRes.code,
  recoveryKeyUnlocked: true,
  tamperRejected: true,
  syncAction: mergeB.action,
  conflictBackup: mergeB.backupPath,
  finalItemCount: mergeB.payload.items.length,
});
