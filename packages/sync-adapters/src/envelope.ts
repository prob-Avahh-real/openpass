import { InvalidEnvelopeError, type VaultEnvelope } from './types.js';

const UUID_RE =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/;
const UTC_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_ENVELOPE_JSON_CHARS = 32 * 1024 * 1024;
const MAX_KDF_MEMORY_KIB = 1_048_576;
const MAX_KDF_ITERATIONS = 100;
const MAX_KDF_PARALLELISM = 16;

const ENVELOPE_KEYS = new Set([
  'format',
  'version',
  'vault_id',
  'revision',
  'updated_at',
  'kdf',
  'cipher',
  'ciphertext',
  'recovery',
]);
const KDF_KEYS = new Set([
  'algorithm',
  'version',
  'memory_kib',
  'iterations',
  'parallelism',
  'salt',
]);
const CIPHER_KEYS = new Set(['algorithm', 'nonce']);
const RECOVERY_KEYS = new Set(['key_id', 'nonce', 'wrapped_key']);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function rejectUnknownKeys(value: Record<string, unknown>, allowed: Set<string>, label: string): void {
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      throw new InvalidEnvelopeError(`${label} contains unknown field: ${key}`);
    }
  }
}

function decodedBase64Length(value: string): number {
  const clean = value.replace(/=+$/, '');
  return Math.floor((clean.length * 3) / 4);
}

/**
 * Runtime structural & anti-downgrade validation of a VaultEnvelope
 * strictly matching specs/vault.schema.json#/$defs/VaultEnvelope.
 */
export function validateEnvelope(input: unknown): VaultEnvelope {
  if (!isRecord(input)) {
    throw new InvalidEnvelopeError('Envelope must be a JSON object');
  }
  rejectUnknownKeys(input, ENVELOPE_KEYS, 'Envelope');
  if (input['format'] !== 'openpass.vault') {
    throw new InvalidEnvelopeError(`Unsupported vault format: ${String(input['format'])}`);
  }
  if (input['version'] !== 1) {
    throw new InvalidEnvelopeError(`Unsupported vault version: ${String(input['version'])}`);
  }
  const vaultId = input['vault_id'];
  if (typeof vaultId !== 'string' || !UUID_RE.test(vaultId)) {
    throw new InvalidEnvelopeError('Invalid or missing vault_id UUID');
  }
  const revision = input['revision'];
  if (typeof revision !== 'number' || !Number.isInteger(revision) || revision < 0) {
    throw new InvalidEnvelopeError('Invalid revision (must be integer >= 0)');
  }
  const updatedAt = input['updated_at'];
  if (typeof updatedAt !== 'string' || !UTC_TS_RE.test(updatedAt)) {
    throw new InvalidEnvelopeError('Invalid updated_at UTC timestamp');
  }

  const kdf = input['kdf'];
  if (!isRecord(kdf)) {
    throw new InvalidEnvelopeError('Missing kdf object');
  }
  rejectUnknownKeys(kdf, KDF_KEYS, 'kdf');
  if (kdf['algorithm'] !== 'argon2id' || kdf['version'] !== 19) {
    throw new InvalidEnvelopeError('Unsupported KDF algorithm or version');
  }
  if (
    typeof kdf['memory_kib'] !== 'number' ||
    !Number.isInteger(kdf['memory_kib']) ||
    kdf['memory_kib'] < 32 ||
    kdf['memory_kib'] > MAX_KDF_MEMORY_KIB ||
    typeof kdf['iterations'] !== 'number' ||
    !Number.isInteger(kdf['iterations']) ||
    kdf['iterations'] < 1 ||
    kdf['iterations'] > MAX_KDF_ITERATIONS ||
    typeof kdf['parallelism'] !== 'number' ||
    !Number.isInteger(kdf['parallelism']) ||
    kdf['parallelism'] < 1 ||
    kdf['parallelism'] > MAX_KDF_PARALLELISM ||
    typeof kdf['salt'] !== 'string' ||
    !BASE64_RE.test(kdf['salt']) ||
    decodedBase64Length(kdf['salt']) !== 16
  ) {
    throw new InvalidEnvelopeError('Invalid KDF parameters');
  }

  const cipher = input['cipher'];
  if (!isRecord(cipher)) {
    throw new InvalidEnvelopeError('Missing cipher object');
  }
  rejectUnknownKeys(cipher, CIPHER_KEYS, 'cipher');
  if (cipher['algorithm'] !== 'xchacha20-poly1305' && cipher['algorithm'] !== 'aes-256-gcm') {
    throw new InvalidEnvelopeError(`Unsupported cipher algorithm: ${String(cipher['algorithm'])}`);
  }
  const expectedNonceLen = cipher['algorithm'] === 'aes-256-gcm' ? 12 : 24;
  if (
    typeof cipher['nonce'] !== 'string' ||
    !BASE64_RE.test(cipher['nonce']) ||
    decodedBase64Length(cipher['nonce']) !== expectedNonceLen
  ) {
    throw new InvalidEnvelopeError('Invalid cipher nonce');
  }

  const ciphertext = input['ciphertext'];
  if (
    typeof ciphertext !== 'string' ||
    ciphertext.length > MAX_ENVELOPE_JSON_CHARS ||
    !BASE64_RE.test(ciphertext) ||
    decodedBase64Length(ciphertext) < 16
  ) {
    throw new InvalidEnvelopeError('Invalid ciphertext');
  }

  if (input['recovery'] !== undefined) {
    const rec = input['recovery'];
    if (!isRecord(rec)) {
      throw new InvalidEnvelopeError('Invalid recovery metadata');
    }
    rejectUnknownKeys(rec, RECOVERY_KEYS, 'recovery');
    if (
      typeof rec['key_id'] !== 'string' ||
      rec['key_id'].length === 0 ||
      rec['key_id'].length > 128 ||
      typeof rec['nonce'] !== 'string' ||
      !BASE64_RE.test(rec['nonce']) ||
      decodedBase64Length(rec['nonce']) !== expectedNonceLen ||
      typeof rec['wrapped_key'] !== 'string' ||
      !BASE64_RE.test(rec['wrapped_key']) ||
      decodedBase64Length(rec['wrapped_key']) !== 48
    ) {
      throw new InvalidEnvelopeError('Invalid recovery metadata');
    }
  }

  return input as unknown as VaultEnvelope;
}

export function serializeEnvelope(envelope: VaultEnvelope): string {
  validateEnvelope(envelope);
  return JSON.stringify(envelope, null, 2) + '\n';
}

export function parseEnvelope(raw: string): VaultEnvelope {
  if (raw.length > MAX_ENVELOPE_JSON_CHARS) {
    throw new InvalidEnvelopeError('Vault envelope exceeds maximum allowed size');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new InvalidEnvelopeError(
      `Malformed vault JSON: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  return validateEnvelope(parsed);
}

/**
 * Computes lowercase hex SHA-256 of envelope.ciphertext using Web Crypto API
 * (works identically in Browser, MV3 Service Worker, and Node 20+).
 */
export async function computeCiphertextHash(ciphertext: string): Promise<string> {
  const bytes = new TextEncoder().encode(ciphertext);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i++) {
    const byte = view[i];
    if (byte !== undefined) {
      hex += byte.toString(16).padStart(2, '0');
    }
  }
  return hex;
}

/**
 * Generates a deterministic, collision-resistant conflict backup filename:
 * vault.conflict.<YYYYMMDDTHHMMSSZ>.r<revision>.opvault
 */
export function formatConflictBackupFilename(
  envelope: VaultEnvelope,
  now: Date = new Date()
): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  const stamp =
    `${now.getUTCFullYear()}` +
    `${pad(now.getUTCMonth() + 1)}` +
    `${pad(now.getUTCDate())}T` +
    `${pad(now.getUTCHours())}` +
    `${pad(now.getUTCMinutes())}` +
    `${pad(now.getUTCSeconds())}Z`;
  return `vault.conflict.${stamp}.r${envelope.revision}.opvault`;
}

/**
 * Builds the canonical EnvelopeAAD defined in docs/VAULT-FORMAT.md §2.4:
 * openpass.vault:v1:<vault_id>:<revision>:<updated_at>:<cipher.algorithm>
 */
export function buildEnvelopeAad(envelope: Pick<VaultEnvelope, 'vault_id' | 'revision' | 'updated_at' | 'cipher'>): string {
  return `openpass.vault:v1:${envelope.vault_id}:${envelope.revision}:${envelope.updated_at}:${envelope.cipher.algorithm}`;
}
