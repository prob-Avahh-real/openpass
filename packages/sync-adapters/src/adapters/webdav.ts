import {
  computeCiphertextHash,
  formatConflictBackupFilename,
  parseEnvelope,
  serializeEnvelope,
} from '../envelope.js';
import {
  SyncAuthError,
  SyncConflictError,
  SyncError,
  type ConflictBackupResult,
  type RemoteSnapshot,
  type SyncAdapter,
  type VaultEnvelope,
  type WriteResult,
} from '../types.js';
import {
  assertSafeRemoteUrl,
  readResponseTextLimited,
  sanitizeVaultFilename,
  secureFetchInit,
} from '../url-guard.js';

export type WebDavAuth =
  | { type: 'basic'; username: string; password: string }
  | { type: 'bearer'; token: string };

export interface WebDavSyncOptions {
  /** Base WebDAV directory URL, e.g. https://dav.example.com/openpass/ */
  baseUrl: string;
  /** Vault filename inside baseUrl, defaults to "vault.opvault" */
  filename?: string;
  auth?: WebDavAuth;
  fetchImpl?: typeof fetch;
  now?: () => Date;
}

function utf8ToBase64(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b !== undefined) {
      binary += String.fromCharCode(b);
    }
  }
  return globalThis.btoa(binary);
}

function joinUrl(base: string, path: string): string {
  const cleanBase = base.endsWith('/') ? base : `${base}/`;
  const cleanPath = path.replace(/^\/+/, '');
  return `${cleanBase}${cleanPath}`;
}

/**
 * Standard WebDAV sync adapter (Nextcloud, Jianguoyun, Synology NAS, Nginx/Caddy WebDAV).
 * Uses ETag + If-Match for optimistic concurrency control (CAS).
 */
export class WebDavSyncAdapter implements SyncAdapter {
  public readonly kind = 'webdav' as const;
  private readonly baseUrl: string;
  private readonly filename: string;
  private readonly auth?: WebDavAuth;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => Date;

  constructor(options: WebDavSyncOptions) {
    const parsed = assertSafeRemoteUrl(options.baseUrl, 'WebDAV baseUrl');
    this.baseUrl = parsed.toString();
    this.filename = sanitizeVaultFilename(options.filename ?? 'vault.opvault');
    this.auth = options.auth;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.now = options.now ?? (() => new Date());
  }

  private buildHeaders(extra: Record<string, string> = {}): Record<string, string> {
    const headers: Record<string, string> = { ...extra };
    if (this.auth?.type === 'basic') {
      headers['Authorization'] = `Basic ${utf8ToBase64(`${this.auth.username}:${this.auth.password}`)}`;
    } else if (this.auth?.type === 'bearer') {
      headers['Authorization'] = `Bearer ${this.auth.token}`;
    }
    return headers;
  }

  private checkAuthStatus(status: number, context: string): void {
    if (status === 401 || status === 403) {
      throw new SyncAuthError(`WebDAV ${context} unauthorized (HTTP ${status})`);
    }
  }

  /**
   * Optionally ensures the target WebDAV collection exists via MKCOL.
   * Accepts 201 (Created), 405 (Method Not Allowed / already exists), 301/200.
   */
  async ensureCollection(): Promise<void> {
    const res = await this.fetchImpl(
      this.baseUrl,
      secureFetchInit({
        method: 'MKCOL',
        headers: this.buildHeaders(),
      })
    );
    this.checkAuthStatus(res.status, 'MKCOL');
    if (![200, 201, 204, 301, 405].includes(res.status)) {
      throw new SyncError(`WebDAV MKCOL failed with HTTP ${res.status}`, 'WEBDAV_ERROR');
    }
  }

  async readRemote(): Promise<RemoteSnapshot | null> {
    const url = joinUrl(this.baseUrl, this.filename);
    const res = await this.fetchImpl(
      url,
      secureFetchInit({
        method: 'GET',
        headers: this.buildHeaders({ Accept: 'application/json' }),
      })
    );
    if (res.status === 404) {
      return null;
    }
    this.checkAuthStatus(res.status, 'GET');
    if (!res.ok) {
      throw new SyncError(`WebDAV GET failed with HTTP ${res.status}`, 'WEBDAV_ERROR');
    }

    const raw = await readResponseTextLimited(res);
    const envelope = parseEnvelope(raw);
    const ciphertextHash = await computeCiphertextHash(envelope.ciphertext);
    const etag = res.headers.get('etag') ?? undefined;
    return {
      envelope,
      ciphertextHash,
      remoteToken: etag ?? ciphertextHash,
    };
  }

  async writeRemote(envelope: VaultEnvelope, expectedToken?: string): Promise<WriteResult> {
    const url = joinUrl(this.baseUrl, this.filename);
    const serialized = serializeEnvelope(envelope);
    const extraHeaders: Record<string, string> = {
      'Content-Type': 'application/json; charset=utf-8',
    };
    if (expectedToken !== undefined) {
      extraHeaders['If-Match'] = expectedToken;
    }

    const res = await this.fetchImpl(
      url,
      secureFetchInit({
        method: 'PUT',
        headers: this.buildHeaders(extraHeaders),
        body: serialized,
      })
    );
    this.checkAuthStatus(res.status, 'PUT');
    if (res.status === 412) {
      throw new SyncConflictError('WebDAV precondition failed (HTTP 412 If-Match mismatch)');
    }
    if (!res.ok) {
      throw new SyncError(`WebDAV PUT failed with HTTP ${res.status}`, 'WEBDAV_ERROR');
    }

    const ciphertextHash = await computeCiphertextHash(envelope.ciphertext);
    const newEtag = res.headers.get('etag') ?? undefined;
    return {
      remoteToken: newEtag ?? ciphertextHash,
      ciphertextHash,
    };
  }

  async writeConflictBackup(
    envelope: VaultEnvelope,
    _reason: string
  ): Promise<ConflictBackupResult> {
    const backupName = sanitizeVaultFilename(formatConflictBackupFilename(envelope, this.now()));
    const url = joinUrl(this.baseUrl, backupName);
    const serialized = serializeEnvelope(envelope);
    const res = await this.fetchImpl(
      url,
      secureFetchInit({
        method: 'PUT',
        headers: this.buildHeaders({ 'Content-Type': 'application/json; charset=utf-8' }),
        body: serialized,
      })
    );
    this.checkAuthStatus(res.status, 'PUT backup');
    if (!res.ok) {
      throw new SyncError(`WebDAV backup PUT failed with HTTP ${res.status}`, 'WEBDAV_ERROR');
    }
    return { path: backupName };
  }
}
