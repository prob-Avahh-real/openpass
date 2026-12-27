import { describe, expect, it } from 'vitest';
import {
  buildEnvelopeAad,
  computeCiphertextHash,
  GitSyncAdapter,
  InvalidEnvelopeError,
  LocalFileSyncAdapter,
  MemoryDirectoryHandle,
  mergeVaultPayloads,
  parseEnvelope,
  serializeEnvelope,
  SyncAuthError,
  SyncConflictError,
  syncVault,
  validateEnvelope,
  VaultMismatchError,
  WebDavSyncAdapter,
  type SyncCryptoBridge,
  type VaultEnvelope,
  type VaultItem,
  type VaultPayload,
} from '../src/index.js';

const VAULT_ID = '550e8400-e29b-41d4-a716-446655440000';
const OTHER_VAULT_ID = '660e8400-e29b-41d4-a716-446655440001';

function makeItem(overrides: Partial<VaultItem> & { id: string; title: string }): VaultItem {
  return {
    type: 'login',
    created_at: '2026-12-27T01:00:00.000Z',
    updated_at: '2026-12-27T01:00:00.000Z',
    version: 1,
    deleted_at: null,
    login: {
      username: 'alice@example.com',
      password: 'initial-password',
      urls: [{ uri: 'https://example.com', match: 'domain' }],
    },
    ...overrides,
  };
}

function makePayload(items: VaultItem[], overrides: Partial<VaultPayload> = {}): VaultPayload {
  return {
    schema_version: 1,
    vault_id: VAULT_ID,
    name: 'Personal Vault',
    created_at: '2026-12-27T00:00:00.000Z',
    updated_at: '2026-12-27T01:00:00.000Z',
    folders: [],
    items,
    ...overrides,
  };
}

function encodeTestCiphertext(payload: VaultPayload): string {
  const json = JSON.stringify(payload);
  return Buffer.from(json, 'utf8').toString('base64');
}

function decodeTestCiphertext(ciphertext: string): VaultPayload {
  const json = Buffer.from(ciphertext, 'base64').toString('utf8');
  return JSON.parse(json) as VaultPayload;
}

function makeEnvelope(payload: VaultPayload, revision = 1, updatedAt = '2026-12-27T01:00:00.000Z'): VaultEnvelope {
  return {
    format: 'openpass.vault',
    version: 1,
    vault_id: payload.vault_id,
    revision,
    updated_at: updatedAt,
    kdf: {
      algorithm: 'argon2id',
      version: 19,
      memory_kib: 65536,
      iterations: 3,
      parallelism: 1,
      salt: 'AAAAAAAAAAAAAAAAAAAAAA==',
    },
    cipher: {
      algorithm: 'xchacha20-poly1305',
      nonce: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB',
    },
    ciphertext: encodeTestCiphertext(payload),
  };
}

const testCryptoBridge: SyncCryptoBridge = {
  async decrypt(envelope) {
    return decodeTestCiphertext(envelope.ciphertext);
  },
  async encrypt(payload, meta) {
    return makeEnvelope(payload, meta.revision, meta.updatedAt);
  },
};

describe('envelope validation & AAD', () => {
  it('validates a well-formed envelope and builds canonical AAD', async () => {
    const env = makeEnvelope(makePayload([]), 5, '2026-12-27T04:45:00.000Z');
    expect(validateEnvelope(env)).toEqual(env);
    expect(parseEnvelope(serializeEnvelope(env))).toEqual(env);
    expect(buildEnvelopeAad(env)).toBe(
      `openpass.vault:v1:${VAULT_ID}:5:2026-12-27T04:45:00.000Z:xchacha20-poly1305`
    );
    const hash = await computeCiphertextHash(env.ciphertext);
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('rejects tampered format, downgraded version, or unsupported cipher', () => {
    const valid = makeEnvelope(makePayload([]));
    expect(() => validateEnvelope({ ...valid, format: 'wrong' })).toThrow(InvalidEnvelopeError);
    expect(() => validateEnvelope({ ...valid, version: 2 })).toThrow(InvalidEnvelopeError);
    expect(() =>
      validateEnvelope({ ...valid, cipher: { ...valid.cipher, algorithm: 'rc4' } })
    ).toThrow(InvalidEnvelopeError);
    expect(() => parseEnvelope('{not-json')).toThrow(InvalidEnvelopeError);
  });
});

describe('mergeVaultPayloads (zero-data-loss deterministic merge)', () => {
  it('merges disjoint items, keeps higher version on identical items, and merges folders', () => {
    const shared = makeItem({ id: '11111111-1111-4111-8111-111111111111', title: 'GitHub', version: 2 });
    const localOnly = makeItem({ id: '22222222-2222-4222-8222-222222222222', title: 'Local Only' });
    const remoteOnly = makeItem({ id: '33333333-3333-4333-8333-333333333333', title: 'Remote Only' });

    const local = makePayload([shared, localOnly], {
      folders: [{ id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', name: 'Work', updated_at: '2026-12-27T01:00:00.000Z' }],
    });
    const remote = makePayload([{ ...shared, version: 3 }, remoteOnly], {
      folders: [{ id: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', name: 'Finance', updated_at: '2026-12-27T02:00:00.000Z' }],
    });

    const { merged, report } = mergeVaultPayloads(local, remote, {
      now: new Date('2026-12-27T05:00:00.000Z'),
    });

    expect(merged.items).toHaveLength(3);
    expect(merged.folders).toHaveLength(2);
    expect(merged.items.find((i) => i.id === shared.id)?.version).toBe(3);
    expect(report).toMatchObject({
      addedFromRemote: 1,
      keptLocal: 1,
      mergedIdentical: 1,
      conflictCopiesCreated: 0,
      foldersMerged: 1,
    });
  });

  it('applies clean soft-delete tombstone and preserves live item on concurrent edit vs delete', () => {
    const cleanDeleteId = '11111111-1111-4111-8111-111111111111';
    const raceId = '22222222-2222-4222-8222-222222222222';

    const local = makePayload([
      makeItem({ id: cleanDeleteId, title: 'Old Account', version: 1 }),
      makeItem({
        id: raceId,
        title: 'Bank',
        version: 2,
        updated_at: '2026-12-27T03:00:00.000Z',
        login: { username: 'alice', password: 'new-strong-password' },
      }),
    ]);

    const remote = makePayload([
      makeItem({
        id: cleanDeleteId,
        title: 'Old Account',
        version: 2,
        deleted_at: '2026-12-27T02:00:00.000Z',
        updated_at: '2026-12-27T02:00:00.000Z',
      }),
      makeItem({
        id: raceId,
        title: 'Bank',
        version: 2,
        deleted_at: '2026-12-27T02:30:00.000Z',
        updated_at: '2026-12-27T02:30:00.000Z',
      }),
    ]);

    const { merged, report } = mergeVaultPayloads(local, remote, {
      now: new Date('2026-12-27T05:00:00.000Z'),
    });

    const deletedOut = merged.items.find((i) => i.id === cleanDeleteId);
    expect(deletedOut?.deleted_at).toBe('2026-12-27T02:00:00.000Z');

    const preservedOut = merged.items.find((i) => i.id === raceId);
    expect(preservedOut?.deleted_at).toBeNull();
    expect(preservedOut?.login?.password).toBe('new-strong-password');
    expect(preservedOut?.tags).toContain('sync-conflict');
    expect(report.tombstonesApplied).toBe(1);
    expect(report.deleteVsEditPreserved).toBe(1);
  });

  it('creates a conflict copy on concurrent edits so neither password nor TOTP secret is lost', () => {
    const id = '44444444-4444-4444-8444-444444444444';
    const local = makePayload([
      makeItem({
        id,
        title: 'AWS Root',
        version: 2,
        updated_at: '2026-12-27T04:00:00.000Z',
        login: { username: 'root', password: 'local-new-password' },
      }),
    ]);
    const remote = makePayload([
      makeItem({
        id,
        title: 'AWS Root',
        version: 2,
        updated_at: '2026-12-27T04:10:00.000Z',
        login: { username: 'root', password: 'remote-newer-password' },
      }),
    ]);

    const { merged, report } = mergeVaultPayloads(local, remote, {
      now: new Date('2026-12-27T05:30:00.000Z'),
      generateId: () => '99999999-9999-4999-8999-999999999999',
    });

    expect(merged.items).toHaveLength(2);
    expect(report.conflictCopiesCreated).toBe(1);

    const primary = merged.items.find((i) => i.id === id);
    expect(primary?.login?.password).toBe('remote-newer-password');
    expect(primary?.version).toBe(3);

    const copy = merged.items.find((i) => i.id === '99999999-9999-4999-8999-999999999999');
    expect(copy?.login?.password).toBe('local-new-password');
    expect(copy?.title).toBe('AWS Root (冲突副本 2026-12-27 05:30)');
    expect(copy?.tags).toContain('sync-conflict');
  });

  it('refuses to merge payloads with different vault_id', () => {
    const a = makePayload([], { vault_id: VAULT_ID });
    const b = makePayload([], { vault_id: OTHER_VAULT_ID });
    expect(() => mergeVaultPayloads(a, b)).toThrow(VaultMismatchError);
  });
});

describe('LocalFileSyncAdapter (iCloud Drive / Local folder)', () => {
  it('supports initial read (null), write, CAS conflict detection, and conflict backups', async () => {
    const dir = new MemoryDirectoryHandle();
    const adapter = new LocalFileSyncAdapter({
      directory: dir,
      now: () => new Date('2026-12-27T06:00:00.000Z'),
    });

    expect(await adapter.readRemote()).toBeNull();

    const env1 = makeEnvelope(makePayload([makeItem({ id: '11111111-1111-4111-8111-111111111111', title: 'A' })]), 1);
    const w1 = await adapter.writeRemote(env1);
    const read1 = await adapter.readRemote();
    expect(read1?.envelope.revision).toBe(1);
    expect(read1?.remoteToken).toBe(w1.remoteToken);

    const env2 = makeEnvelope(makePayload([makeItem({ id: '11111111-1111-4111-8111-111111111111', title: 'B' })]), 2);
    await expect(adapter.writeRemote(env2, 'stale-token')).rejects.toThrow(SyncConflictError);

    const w2 = await adapter.writeRemote(env2, read1?.remoteToken);
    expect(w2.ciphertextHash).not.toBe(w1.ciphertextHash);

    const backup = await adapter.writeConflictBackup(env1, 'test');
    expect(backup.path).toBe('vault.conflict.20261227T060000Z.r1.opvault');
    expect(dir.listFiles()).toContain(backup.path);
  });
});

describe('WebDavSyncAdapter', () => {
  it('handles 404, GET with ETag, PUT with If-Match, 412 conflict, 401 auth, and MKCOL', async () => {
    const store = new Map<string, { body: string; etag: string }>();
    let etagCounter = 1;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);

      if (headers.get('Authorization') !== `Basic ${Buffer.from('alice:secret').toString('base64')}`) {
        return new Response('Unauthorized', { status: 401 });
      }

      if (method === 'MKCOL') {
        return new Response('', { status: 201 });
      }

      if (method === 'GET') {
        const entry = store.get(url);
        if (!entry) return new Response('Not Found', { status: 404 });
        return new Response(entry.body, { status: 200, headers: { ETag: entry.etag } });
      }

      if (method === 'PUT') {
        const ifMatch = headers.get('If-Match');
        const existing = store.get(url);
        if (ifMatch && existing && existing.etag !== ifMatch) {
          return new Response('Precondition Failed', { status: 412 });
        }
        const nextEtag = `"etag-${etagCounter++}"`;
        store.set(url, { body: String(init?.body ?? ''), etag: nextEtag });
        return new Response('', { status: 201, headers: { ETag: nextEtag } });
      }

      return new Response('Method Not Allowed', { status: 405 });
    };

    const adapter = new WebDavSyncAdapter({
      baseUrl: 'https://dav.example.com/openpass/',
      auth: { type: 'basic', username: 'alice', password: 'secret' },
      fetchImpl: mockFetch,
      now: () => new Date('2026-12-27T07:00:00.000Z'),
    });

    await adapter.ensureCollection();
    expect(await adapter.readRemote()).toBeNull();

    const env1 = makeEnvelope(makePayload([]), 1);
    const w1 = await adapter.writeRemote(env1);
    expect(w1.remoteToken).toBe('"etag-1"');

    const env2 = makeEnvelope(makePayload([makeItem({ id: '11111111-1111-4111-8111-111111111111', title: 'X' })]), 2);
    await expect(adapter.writeRemote(env2, '"wrong-etag"')).rejects.toThrow(SyncConflictError);

    const w2 = await adapter.writeRemote(env2, '"etag-1"');
    expect(w2.remoteToken).toBe('"etag-2"');

    const backup = await adapter.writeConflictBackup(env1, 'diverged');
    expect(backup.path).toBe('vault.conflict.20261227T070000Z.r1.opvault');

    const badAuth = new WebDavSyncAdapter({
      baseUrl: 'https://dav.example.com/openpass/',
      auth: { type: 'basic', username: 'alice', password: 'wrong' },
      fetchImpl: mockFetch,
    });
    await expect(badAuth.readRemote()).rejects.toThrow(SyncAuthError);
  });
});

describe('GitSyncAdapter', () => {
  it('syncs encrypted snapshots over GitHub/Gitea Contents API with SHA CAS and conflict backups', async () => {
    const repoFiles = new Map<string, { contentB64: string; sha: string }>();
    let shaSeq = 1;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = new URL(String(input));
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers);
      if (headers.get('Authorization') !== 'Bearer ghp_test_token') {
        return new Response('Unauthorized', { status: 401 });
      }
      const key = url.pathname;

      if (method === 'GET') {
        const file = repoFiles.get(key);
        if (!file) return new Response('Not Found', { status: 404 });
        return new Response(JSON.stringify({ content: file.contentB64, sha: file.sha }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      if (method === 'PUT') {
        const body = JSON.parse(String(init?.body ?? '{}')) as { content: string; sha?: string };
        const existing = repoFiles.get(key);
        if (existing && body.sha !== existing.sha) {
          return new Response('Conflict', { status: 409 });
        }
        const newSha = `sha-${shaSeq++}`;
        repoFiles.set(key, { contentB64: body.content, sha: newSha });
        return new Response(JSON.stringify({ content: { sha: newSha } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }

      return new Response('Not Found', { status: 404 });
    };

    const adapter = new GitSyncAdapter({
      provider: 'github',
      repo: 'brynn/openpass-vault',
      branch: 'main',
      filePath: 'vault/vault.opvault',
      token: 'ghp_test_token',
      fetchImpl: mockFetch,
      now: () => new Date('2026-12-27T08:00:00.000Z'),
    });

    expect(await adapter.readRemote()).toBeNull();
    const env1 = makeEnvelope(makePayload([makeItem({ id: '11111111-1111-4111-8111-111111111111', title: '中文条目' })]), 1);
    const w1 = await adapter.writeRemote(env1);
    expect(w1.remoteToken).toBe('sha-1');

    const r1 = await adapter.readRemote();
    expect(r1?.envelope.revision).toBe(1);
    expect(r1?.remoteToken).toBe('sha-1');

    const env2 = makeEnvelope(makePayload([]), 2);
    await expect(adapter.writeRemote(env2, 'sha-stale')).rejects.toThrow(SyncConflictError);

    const w2 = await adapter.writeRemote(env2, 'sha-1');
    expect(w2.remoteToken).toBe('sha-2');

    const backup = await adapter.writeConflictBackup(env1, 'pre-merge');
    expect(backup.path).toBe('vault/vault.conflict.20261227T080000Z.r1.opvault');
  });
});

describe('syncVault state machine', () => {
  it('runs pushed-initial -> noop -> pushed -> pulled -> merged with zero data loss', async () => {
    const dir = new MemoryDirectoryHandle();
    const adapter = new LocalFileSyncAdapter({
      directory: dir,
      now: () => new Date('2026-12-27T09:00:00.000Z'),
    });

    const baseItem = makeItem({
      id: '11111111-1111-4111-8111-111111111111',
      title: 'GitHub',
      updated_at: '2026-12-27T01:00:00.000Z',
    });
    const env1 = makeEnvelope(makePayload([baseItem]), 1);

    // 1. Initial push
    const s1 = await syncVault({
      adapter,
      localEnvelope: env1,
      lastSyncedHash: null,
      crypto: testCryptoBridge,
    });
    expect(s1.action).toBe('pushed-initial');

    // 2. No-op when nothing changed
    const s2 = await syncVault({
      adapter,
      localEnvelope: env1,
      lastSyncedHash: s1.lastSyncedHash,
      crypto: testCryptoBridge,
    });
    expect(s2.action).toBe('noop');

    // 3. Local edit only -> pushed
    const env2 = makeEnvelope(
      makePayload([
        baseItem,
        makeItem({ id: '22222222-2222-4222-8222-222222222222', title: 'Cloudflare' }),
      ]),
      2
    );
    const s3 = await syncVault({
      adapter,
      localEnvelope: env2,
      lastSyncedHash: s1.lastSyncedHash,
      crypto: testCryptoBridge,
    });
    expect(s3.action).toBe('pushed');

    // 4. Another device updates remote -> local pulls
    const remoteEnv3 = makeEnvelope(
      makePayload([
        baseItem,
        makeItem({ id: '22222222-2222-4222-8222-222222222222', title: 'Cloudflare' }),
        makeItem({ id: '33333333-3333-4333-8333-333333333333', title: 'Stripe' }),
      ]),
      3
    );
    await adapter.writeRemote(remoteEnv3, s3.remoteToken);

    const s4 = await syncVault({
      adapter,
      localEnvelope: env2,
      lastSyncedHash: s3.lastSyncedHash,
      crypto: testCryptoBridge,
    });
    expect(s4.action).toBe('pulled');
    expect(s4.payload?.items).toHaveLength(3);

    // 5. Diverged: both local and remote edit the same item concurrently -> backup + merge + conflict copy
    const localDiverged = makeEnvelope(
      makePayload([
        makeItem({
          id: baseItem.id,
          title: 'GitHub',
          version: 2,
          updated_at: '2026-12-27T08:00:00.000Z',
          login: { username: 'alice', password: 'local-password-v2' },
        }),
      ]),
      4
    );
    const remoteDiverged = makeEnvelope(
      makePayload([
        makeItem({
          id: baseItem.id,
          title: 'GitHub',
          version: 2,
          updated_at: '2026-12-27T08:05:00.000Z',
          login: { username: 'alice', password: 'remote-password-v2' },
        }),
      ]),
      4
    );
    await adapter.writeRemote(remoteDiverged, s4.remoteToken);

    const s5 = await syncVault({
      adapter,
      localEnvelope: localDiverged,
      lastSyncedHash: s4.lastSyncedHash,
      crypto: testCryptoBridge,
      now: () => new Date('2026-12-27T09:00:00.000Z'),
      generateId: () => '88888888-8888-4888-8888-888888888888',
    });

    expect(s5.action).toBe('merged');
    expect(s5.envelope.revision).toBe(5);
    expect(s5.mergeReport?.conflictCopiesCreated).toBe(1);
    expect(s5.payload?.items).toHaveLength(2);
    expect(s5.backupPath).toBe('vault.conflict.20261227T090000Z.r4.opvault');
    expect(dir.listFiles()).toContain(s5.backupPath);
  });

  it('rejects sync when remote vault_id differs from local vault_id', async () => {
    const dir = new MemoryDirectoryHandle();
    const adapter = new LocalFileSyncAdapter({ directory: dir });

    await adapter.writeRemote(makeEnvelope(makePayload([], { vault_id: OTHER_VAULT_ID }), 1));
    await expect(
      syncVault({
        adapter,
        localEnvelope: makeEnvelope(makePayload([], { vault_id: VAULT_ID }), 1),
        lastSyncedHash: null,
        crypto: testCryptoBridge,
      })
    ).rejects.toThrow(VaultMismatchError);
  });
});
