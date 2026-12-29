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
  sanitizeGitFilePath,
  sanitizeGitRepo,
  sanitizeVaultFilename,
  secureFetchInit,
} from '../url-guard.js';

export type GitProvider = 'github' | 'gitlab';

export interface GitSyncOptions {
  /** 'github' also works with Gitea / Forgejo Contents API */
  provider?: GitProvider;
  /** API base URL, defaults to https://api.github.com (or https://gitlab.com/api/v4 for gitlab) */
  apiBaseUrl?: string;
  /** GitHub/Gitea "owner/repo", or GitLab project ID / URL-encoded path */
  repo: string;
  branch?: string;
  filePath?: string;
  token: string;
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

function base64ToUtf8(b64: string): string {
  const clean = b64.replace(/\s+/g, '');
  const binary = globalThis.atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

function dirname(filePath: string): string {
  const idx = filePath.lastIndexOf('/');
  return idx === -1 ? '' : filePath.slice(0, idx + 1);
}

/**
 * Git encrypted snapshot sync adapter via GitHub / Gitea / GitLab HTTP Contents API.
 * Zero native git dependency: works directly inside Browser PWA, MV3 Extensions, and Node.
 */
export class GitSyncAdapter implements SyncAdapter {
  public readonly kind = 'git' as const;
  private readonly provider: GitProvider;
  private readonly apiBaseUrl: string;
  private readonly repo: string;
  private readonly branch: string;
  private readonly filePath: string;
  private readonly token: string;
  private readonly fetchImpl: typeof fetch;
  private readonly now: () => Date;

  constructor(options: GitSyncOptions) {
    this.provider = options.provider ?? 'github';
    const apiBaseUrl = (
      options.apiBaseUrl ??
      (this.provider === 'gitlab' ? 'https://gitlab.com/api/v4' : 'https://api.github.com')
    ).replace(/\/+$/, '');
    this.apiBaseUrl = assertSafeRemoteUrl(apiBaseUrl, 'Git apiBaseUrl').toString().replace(/\/+$/, '');
    this.repo = sanitizeGitRepo(this.provider, options.repo);
    this.branch = options.branch ?? 'main';
    if (!this.branch || this.branch.includes('..') || this.branch.includes('\\')) {
      throw new SyncError('Git branch name is invalid', 'UNSAFE_PATH');
    }
    this.filePath = sanitizeGitFilePath(options.filePath ?? 'vault.opvault');
    this.token = options.token;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.now = options.now ?? (() => new Date());
  }

  private headers(): Record<string, string> {
    if (this.provider === 'gitlab') {
      return {
        'PRIVATE-TOKEN': this.token,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      };
    }
    return {
      Authorization: `Bearer ${this.token}`,
      'Content-Type': 'application/json',
      Accept: 'application/vnd.github+json',
    };
  }

  private checkAuth(status: number, op: string): void {
    if (status === 401 || status === 403) {
      throw new SyncAuthError(`Git ${op} unauthorized (HTTP ${status})`);
    }
  }

  private buildUrl(targetPath: string, withRef: boolean): string {
    if (this.provider === 'gitlab') {
      const encodedRepo = encodeURIComponent(this.repo);
      const encodedPath = encodeURIComponent(targetPath);
      const base = `${this.apiBaseUrl}/projects/${encodedRepo}/repository/files/${encodedPath}`;
      return withRef ? `${base}?ref=${encodeURIComponent(this.branch)}` : base;
    }
    const encodedPath = targetPath
      .split('/')
      .map((seg) => encodeURIComponent(seg))
      .join('/');
    const base = `${this.apiBaseUrl}/repos/${this.repo}/contents/${encodedPath}`;
    return withRef ? `${base}?ref=${encodeURIComponent(this.branch)}` : base;
  }

  async readRemote(): Promise<RemoteSnapshot | null> {
    const res = await this.fetchImpl(
      this.buildUrl(this.filePath, true),
      secureFetchInit({
        method: 'GET',
        headers: this.headers(),
      })
    );
    if (res.status === 404) {
      return null;
    }
    this.checkAuth(res.status, 'GET');
    if (!res.ok) {
      throw new SyncError(`Git GET failed with HTTP ${res.status}`, 'GIT_ERROR');
    }

    const rawBody = await readResponseTextLimited(res);
    const body = JSON.parse(rawBody) as {
      content?: string;
      sha?: string;
      last_commit_id?: string;
    };
    if (typeof body.content !== 'string') {
      throw new SyncError('Git API response missing base64 content field', 'GIT_ERROR');
    }
    const raw = base64ToUtf8(body.content);
    const envelope = parseEnvelope(raw);
    const ciphertextHash = await computeCiphertextHash(envelope.ciphertext);
    const remoteToken = this.provider === 'gitlab' ? body.last_commit_id : body.sha;
    return {
      envelope,
      ciphertextHash,
      remoteToken: remoteToken ?? ciphertextHash,
    };
  }

  async writeRemote(envelope: VaultEnvelope, expectedToken?: string): Promise<WriteResult> {
    return this.commitFile(
      this.filePath,
      envelope,
      `chore(openpass): sync vault r${envelope.revision}`,
      expectedToken
    );
  }

  async writeConflictBackup(
    envelope: VaultEnvelope,
    reason: string
  ): Promise<ConflictBackupResult> {
    const backupName = `${dirname(this.filePath)}${sanitizeVaultFilename(formatConflictBackupFilename(envelope, this.now()))}`;
    await this.commitFile(
      backupName,
      envelope,
      `chore(openpass): conflict backup r${envelope.revision} (${reason})`,
      undefined
    );
    return { path: backupName };
  }

  private async commitFile(
    targetPath: string,
    envelope: VaultEnvelope,
    message: string,
    expectedToken?: string
  ): Promise<WriteResult> {
    const serialized = serializeEnvelope(envelope);
    const contentB64 = utf8ToBase64(serialized);

    if (this.provider === 'gitlab') {
      const method = expectedToken ? 'PUT' : 'POST';
      const payload: Record<string, string> = {
        branch: this.branch,
        content: contentB64,
        encoding: 'base64',
        commit_message: message,
      };
      if (expectedToken) {
        payload['last_commit_id'] = expectedToken;
      }
      const res = await this.fetchImpl(
        this.buildUrl(targetPath, false),
        secureFetchInit({
          method,
          headers: this.headers(),
          body: JSON.stringify(payload),
        })
      );
      this.checkAuth(res.status, method);
      if (res.status === 409 || res.status === 400) {
        throw new SyncConflictError(`GitLab ${method} conflict (HTTP ${res.status})`);
      }
      if (!res.ok) {
        throw new SyncError(`GitLab ${method} failed with HTTP ${res.status}`, 'GIT_ERROR');
      }
      const data = JSON.parse(await readResponseTextLimited(res)) as { commit_id?: string };
      const ciphertextHash = await computeCiphertextHash(envelope.ciphertext);
      return { remoteToken: data.commit_id ?? ciphertextHash, ciphertextHash };
    }

    const payload: Record<string, string> = {
      message,
      content: contentB64,
      branch: this.branch,
    };
    if (expectedToken) {
      payload['sha'] = expectedToken;
    }

    const res = await this.fetchImpl(
      this.buildUrl(targetPath, false),
      secureFetchInit({
        method: 'PUT',
        headers: this.headers(),
        body: JSON.stringify(payload),
      })
    );
    this.checkAuth(res.status, 'PUT');
    if (res.status === 409 || res.status === 422) {
      throw new SyncConflictError(`Git PUT conflict (HTTP ${res.status} SHA mismatch)`);
    }
    if (!res.ok) {
      throw new SyncError(`Git PUT failed with HTTP ${res.status}`, 'GIT_ERROR');
    }

    const data = JSON.parse(await readResponseTextLimited(res)) as { content?: { sha?: string } };
    const ciphertextHash = await computeCiphertextHash(envelope.ciphertext);
    return {
      remoteToken: data.content?.sha ?? ciphertextHash,
      ciphertextHash,
    };
  }
}
