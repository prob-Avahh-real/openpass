import {
  computeCiphertextHash,
  formatConflictBackupFilename,
  parseEnvelope,
  serializeEnvelope,
} from '../envelope.js';
import {
  SyncConflictError,
  type ConflictBackupResult,
  type RemoteSnapshot,
  type SyncAdapter,
  type VaultEnvelope,
  type WriteResult,
} from '../types.js';
import { sanitizeVaultFilename } from '../url-guard.js';

/**
 * Minimal structural subset of the Web File System Access API
 * (FileSystemDirectoryHandle / FileSystemFileHandle) so this adapter works
 * natively in Browser PWA (including iCloud Drive folders) and Node/tests.
 */
export interface WritableStreamLike {
  write(data: string): Promise<void>;
  close(): Promise<void>;
}

export interface FileHandleLike {
  getFile(): Promise<{ text(): Promise<string>; lastModified: number; size: number }>;
  createWritable(): Promise<WritableStreamLike>;
}

export interface DirectoryHandleLike {
  getFileHandle(name: string, options?: { create?: boolean }): Promise<FileHandleLike>;
}

export interface LocalFileSyncOptions {
  directory: DirectoryHandleLike;
  filename?: string;
  now?: () => Date;
}

function isNotFoundError(err: unknown): boolean {
  if (err && typeof err === 'object') {
    const name = (err as { name?: string }).name;
    const code = (err as { code?: string }).code;
    return name === 'NotFoundError' || code === 'ENOENT';
  }
  return false;
}

/**
 * Local file / iCloud Drive folder sync adapter.
 * Uses ciphertextHash as optimistic concurrency token so background iCloud Drive
 * sync updates are detected before overwriting.
 */
export class LocalFileSyncAdapter implements SyncAdapter {
  public readonly kind = 'local-file' as const;
  private readonly directory: DirectoryHandleLike;
  private readonly filename: string;
  private readonly now: () => Date;

  constructor(options: LocalFileSyncOptions) {
    this.directory = options.directory;
    this.filename = sanitizeVaultFilename(options.filename ?? 'vault.opvault');
    this.now = options.now ?? (() => new Date());
  }

  async readRemote(): Promise<RemoteSnapshot | null> {
    let handle: FileHandleLike;
    try {
      handle = await this.directory.getFileHandle(this.filename, { create: false });
    } catch (err) {
      if (isNotFoundError(err)) {
        return null;
      }
      throw err;
    }

    const file = await handle.getFile();
    const raw = await file.text();
    const envelope = parseEnvelope(raw);
    const ciphertextHash = await computeCiphertextHash(envelope.ciphertext);
    return {
      envelope,
      ciphertextHash,
      remoteToken: ciphertextHash,
    };
  }

  async writeRemote(envelope: VaultEnvelope, expectedToken?: string): Promise<WriteResult> {
    const serialized = serializeEnvelope(envelope);

    // Pre-write CAS verification against concurrent iCloud/local edits
    if (expectedToken !== undefined) {
      const current = await this.readRemote();
      if (!current || current.remoteToken !== expectedToken) {
        throw new SyncConflictError(
          `Local file ${this.filename} changed concurrently (expected token ${expectedToken}, got ${current?.remoteToken ?? 'missing'})`
        );
      }
    }

    const handle = await this.directory.getFileHandle(this.filename, { create: true });
    const writable = await handle.createWritable();
    await writable.write(serialized);
    await writable.close();

    const ciphertextHash = await computeCiphertextHash(envelope.ciphertext);
    return {
      remoteToken: ciphertextHash,
      ciphertextHash,
    };
  }

  async writeConflictBackup(
    envelope: VaultEnvelope,
    _reason: string
  ): Promise<ConflictBackupResult> {
    const backupName = sanitizeVaultFilename(formatConflictBackupFilename(envelope, this.now()));
    const serialized = serializeEnvelope(envelope);
    const handle = await this.directory.getFileHandle(backupName, { create: true });
    const writable = await handle.createWritable();
    await writable.write(serialized);
    await writable.close();
    return { path: backupName };
  }
}

/**
 * In-memory implementation of DirectoryHandleLike for unit tests and ephemeral sandboxes.
 */
export class MemoryDirectoryHandle implements DirectoryHandleLike {
  private readonly files = new Map<string, { content: string; lastModified: number }>();

  async getFileHandle(name: string, options?: { create?: boolean }): Promise<FileHandleLike> {
    if (!this.files.has(name)) {
      if (!options?.create) {
        const err = new Error(`File not found: ${name}`);
        err.name = 'NotFoundError';
        throw err;
      }
      this.files.set(name, { content: '', lastModified: Date.now() });
    }

    return {
      getFile: async () => {
        const entry = this.files.get(name);
        if (!entry) {
          const err = new Error(`File not found: ${name}`);
          err.name = 'NotFoundError';
          throw err;
        }
        return {
          text: async () => entry.content,
          lastModified: entry.lastModified,
          size: entry.content.length,
        };
      },
      createWritable: async () => {
        let buffer = '';
        return {
          write: async (data: string) => {
            buffer += data;
          },
          close: async () => {
            this.files.set(name, { content: buffer, lastModified: Date.now() });
          },
        };
      },
    };
  }

  listFiles(): string[] {
    return Array.from(this.files.keys()).sort();
  }

  readRaw(name: string): string | undefined {
    return this.files.get(name)?.content;
  }

  writeRaw(name: string, content: string): void {
    this.files.set(name, { content, lastModified: Date.now() });
  }
}
