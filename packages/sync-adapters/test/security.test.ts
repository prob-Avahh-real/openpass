import { describe, expect, it } from 'vitest';
import {
  GitSyncAdapter,
  InvalidEnvelopeError,
  LocalFileSyncAdapter,
  MemoryDirectoryHandle,
  parseEnvelope,
  validateEnvelope,
  WebDavSyncAdapter,
} from '../src/index.js';

const VAULT_ID = '550e8400-e29b-41d4-a716-446655440000';

function validEnvelope() {
  return {
    format: 'openpass.vault' as const,
    version: 1 as const,
    vault_id: VAULT_ID,
    revision: 1,
    updated_at: '2026-12-27T01:00:00.000Z',
    kdf: {
      algorithm: 'argon2id' as const,
      version: 19 as const,
      memory_kib: 65536,
      iterations: 3,
      parallelism: 1,
      salt: 'AAAAAAAAAAAAAAAAAAAAAA==',
    },
    cipher: {
      algorithm: 'xchacha20-poly1305' as const,
      nonce: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
    },
    ciphertext: Buffer.from('0123456789abcdef-ciphertext-tag').toString('base64'),
  };
}

describe('sync security gates', () => {
  it('rejects downgraded, truncated, unknown-field, and oversized KDF envelopes', () => {
    const valid = validEnvelope();
    expect(validateEnvelope(valid).vault_id).toBe(VAULT_ID);
    expect(() => validateEnvelope({ ...valid, version: 0 })).toThrow(InvalidEnvelopeError);
    expect(() => validateEnvelope({ ...valid, extra: true })).toThrow(InvalidEnvelopeError);
    expect(() =>
      validateEnvelope({ ...valid, kdf: { ...valid.kdf, memory_kib: 2_000_000 } })
    ).toThrow(InvalidEnvelopeError);
    expect(() => validateEnvelope({ ...valid, ciphertext: 'AAAA' })).toThrow(InvalidEnvelopeError);
    expect(() => parseEnvelope('{')).toThrow(InvalidEnvelopeError);
  });

  it('rejects path traversal filenames and unsafe remote URLs', () => {
    const dir = new MemoryDirectoryHandle();
    expect(() => new LocalFileSyncAdapter({ directory: dir, filename: '../vault.opvault' })).toThrow();
    expect(() => new LocalFileSyncAdapter({ directory: dir, filename: 'vault/../../etc' })).toThrow();

    expect(
      () =>
        new WebDavSyncAdapter({
          baseUrl: 'http://dav.example.com/openpass/',
        })
    ).toThrow();
    expect(
      () =>
        new WebDavSyncAdapter({
          baseUrl: 'https://169.254.169.254/latest/meta-data/',
        })
    ).toThrow();
    expect(
      () =>
        new WebDavSyncAdapter({
          baseUrl: 'https://user:pass@dav.example.com/openpass/',
        })
    ).toThrow();
    expect(
      () =>
        new WebDavSyncAdapter({
          baseUrl: 'https://dav.example.com/openpass/',
          filename: '../secret.opvault',
        })
    ).toThrow();

    expect(
      () =>
        new GitSyncAdapter({
          repo: 'brynn/openpass-vault',
          token: 't',
          filePath: '../vault.opvault',
        })
    ).toThrow();
    expect(
      () =>
        new GitSyncAdapter({
          repo: 'brynn/openpass-vault/../../admin',
          token: 't',
        })
    ).toThrow();
    expect(
      () =>
        new GitSyncAdapter({
          repo: 'brynn/openpass-vault',
          token: 't',
          apiBaseUrl: 'http://evil.example/api',
        })
    ).toThrow();
  });
});
