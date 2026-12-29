import { SyncError } from './types.js';

const SAFE_FILENAME_RE = /^[A-Za-z0-9._-]+$/;
const SAFE_GIT_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const GITLAB_REPO_RE = /^[A-Za-z0-9_.:\/-]+$/;

export const MAX_SYNC_RESPONSE_BYTES = 32 * 1024 * 1024;

function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

function isMetadataHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return host === '169.254.169.254' || host === 'metadata.google.internal' || host.endsWith('.internal');
}

function isPrivateLanHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!ipv4) {
    return false;
  }
  const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
  if (a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

/**
 * Validate a remote sync URL.
 * Production requires HTTPS. Cleartext HTTP is allowed only for loopback or RFC1918 LAN
 * (self-hosted NAS / Gitea). Userinfo, non-HTTP(S) schemes, and cloud metadata hosts are rejected.
 */
export function assertSafeRemoteUrl(raw: string, label: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new SyncError(`${label} is not a valid URL`, 'UNSAFE_URL');
  }
  if (parsed.username || parsed.password) {
    throw new SyncError(`${label} must not embed credentials`, 'UNSAFE_URL');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new SyncError(`${label} must use https:`, 'UNSAFE_URL');
  }
  if (isMetadataHost(parsed.hostname)) {
    throw new SyncError(`${label} must not target cloud metadata hosts`, 'UNSAFE_URL');
  }
  const cleartextAllowed = isLoopbackHost(parsed.hostname) || isPrivateLanHost(parsed.hostname);
  if (parsed.protocol === 'http:' && !cleartextAllowed) {
    throw new SyncError(`${label} must use HTTPS except on loopback or private LAN`, 'UNSAFE_URL');
  }
  return parsed;
}

export function sanitizeVaultFilename(name: string, label = 'filename'): string {
  if (!SAFE_FILENAME_RE.test(name) || name.includes('..') || name.startsWith('.')) {
    throw new SyncError(`${label} contains illegal path characters`, 'UNSAFE_PATH');
  }
  return name;
}

export function sanitizeGitFilePath(filePath: string): string {
  const trimmed = filePath.replace(/^\/+/, '');
  if (!trimmed || trimmed.includes('\\') || trimmed.includes('\0')) {
    throw new SyncError('Git file path is invalid', 'UNSAFE_PATH');
  }
  const segments = trimmed.split('/');
  if (segments.some((seg) => !seg || seg === '.' || seg === '..' || !SAFE_GIT_SEGMENT_RE.test(seg))) {
    throw new SyncError('Git file path contains illegal segments', 'UNSAFE_PATH');
  }
  return segments.join('/');
}

export function sanitizeGitRepo(provider: 'github' | 'gitlab', repo: string): string {
  const value = repo.trim();
  if (provider === 'github') {
    if (!GITHUB_REPO_RE.test(value)) {
      throw new SyncError('GitHub repo must be owner/name', 'UNSAFE_PATH');
    }
    return value;
  }
  if (!GITLAB_REPO_RE.test(value) || value.includes('..')) {
    throw new SyncError('GitLab project path is invalid', 'UNSAFE_PATH');
  }
  return value;
}

export async function readResponseTextLimited(
  res: Response,
  maxBytes = MAX_SYNC_RESPONSE_BYTES
): Promise<string> {
  const lengthHeader = res.headers.get('content-length');
  if (lengthHeader) {
    const declared = Number(lengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new SyncError('Remote vault response exceeds size limit', 'PAYLOAD_TOO_LARGE');
    }
  }
  const buf = new Uint8Array(await res.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new SyncError('Remote vault response exceeds size limit', 'PAYLOAD_TOO_LARGE');
  }
  return new TextDecoder('utf-8').decode(buf);
}

export function secureFetchInit(init: RequestInit = {}): RequestInit {
  return {
    ...init,
    redirect: 'error',
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
  };
}
