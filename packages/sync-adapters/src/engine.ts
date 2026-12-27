import { computeCiphertextHash, validateEnvelope } from './envelope.js';
import { mergeVaultPayloads } from './merge.js';
import {
  SyncConflictError,
  VaultMismatchError,
  type SyncAdapter,
  type SyncCryptoBridge,
  type SyncOutcome,
  type VaultEnvelope,
} from './types.js';

export interface SyncVaultOptions {
  adapter: SyncAdapter;
  localEnvelope: VaultEnvelope;
  /** SHA-256 hex of envelope.ciphertext from the last completed sync, or null if never synced */
  lastSyncedHash: string | null;
  crypto: SyncCryptoBridge;
  maxRetries?: number;
  now?: () => Date;
  generateId?: () => string;
}

/**
 * Deterministic multi-device zero-knowledge sync state machine (docs/VAULT-FORMAT.md §5.3).
 *
 * 1. Remote missing -> push local (pushed-initial)
 * 2. Remote unchanged -> noop if local unchanged, else CAS push (pushed)
 * 3. Only remote changed -> pull & decrypt remote (pulled)
 * 4. Both changed (diverged) -> validate vault_id, write conflict backup,
 *    decrypt both, deterministic item-level merge, re-encrypt with revision+1,
 *    and CAS push with retry (merged)
 */
export async function syncVault(options: SyncVaultOptions): Promise<SyncOutcome> {
  const {
    adapter,
    localEnvelope,
    lastSyncedHash,
    crypto,
    maxRetries = 3,
    now = () => new Date(),
    generateId,
  } = options;

  validateEnvelope(localEnvelope);
  const localHash = await computeCiphertextHash(localEnvelope.ciphertext);

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const remote = await adapter.readRemote();

    // Case 1: Remote is empty -> initial push
    if (!remote) {
      try {
        const res = await adapter.writeRemote(localEnvelope, undefined);
        return {
          action: 'pushed-initial',
          envelope: localEnvelope,
          lastSyncedHash: res.ciphertextHash,
          remoteToken: res.remoteToken,
        };
      } catch (err) {
        if (err instanceof SyncConflictError && attempt < maxRetries) {
          continue;
        }
        throw err;
      }
    }

    // Never merge or overwrite across two different vaults
    if (remote.envelope.vault_id !== localEnvelope.vault_id) {
      throw new VaultMismatchError(localEnvelope.vault_id, remote.envelope.vault_id);
    }

    // Case 2: Remote unchanged since last sync
    if (lastSyncedHash !== null && remote.ciphertextHash === lastSyncedHash) {
      if (localHash === lastSyncedHash) {
        return {
          action: 'noop',
          envelope: localEnvelope,
          lastSyncedHash,
          remoteToken: remote.remoteToken,
        };
      }
      try {
        const res = await adapter.writeRemote(localEnvelope, remote.remoteToken);
        return {
          action: 'pushed',
          envelope: localEnvelope,
          lastSyncedHash: res.ciphertextHash,
          remoteToken: res.remoteToken,
        };
      } catch (err) {
        if (err instanceof SyncConflictError && attempt < maxRetries) {
          continue;
        }
        throw err;
      }
    }

    // Case 3: Local unchanged, only remote updated -> fast-forward pull
    if (lastSyncedHash !== null && localHash === lastSyncedHash) {
      const remotePayload = await crypto.decrypt(remote.envelope);
      if (remotePayload.vault_id !== remote.envelope.vault_id) {
        throw new VaultMismatchError(remote.envelope.vault_id, remotePayload.vault_id);
      }
      return {
        action: 'pulled',
        envelope: remote.envelope,
        payload: remotePayload,
        lastSyncedHash: remote.ciphertextHash,
        remoteToken: remote.remoteToken,
      };
    }

    // Exact same ciphertext on both sides even without prior lastSyncedHash
    if (remote.ciphertextHash === localHash) {
      return {
        action: 'noop',
        envelope: localEnvelope,
        lastSyncedHash: localHash,
        remoteToken: remote.remoteToken,
      };
    }

    // Case 4: Diverged -> backup remote, decrypt both, item-level merge, re-encrypt, CAS push
    const backup = await adapter.writeConflictBackup(remote.envelope, 'diverged-pre-merge');
    const [localPayload, remotePayload] = await Promise.all([
      crypto.decrypt(localEnvelope),
      crypto.decrypt(remote.envelope),
    ]);

    if (localPayload.vault_id !== localEnvelope.vault_id) {
      throw new VaultMismatchError(localEnvelope.vault_id, localPayload.vault_id);
    }
    if (remotePayload.vault_id !== remote.envelope.vault_id) {
      throw new VaultMismatchError(remote.envelope.vault_id, remotePayload.vault_id);
    }

    const mergeNow = now();
    const { merged, report } = mergeVaultPayloads(localPayload, remotePayload, {
      now: mergeNow,
      generateId,
    });

    const nextRevision = Math.max(localEnvelope.revision, remote.envelope.revision) + 1;
    const mergedEnvelope = await crypto.encrypt(merged, {
      revision: nextRevision,
      updatedAt: mergeNow.toISOString(),
    });

    try {
      const res = await adapter.writeRemote(mergedEnvelope, remote.remoteToken);
      return {
        action: 'merged',
        envelope: mergedEnvelope,
        payload: merged,
        lastSyncedHash: res.ciphertextHash,
        remoteToken: res.remoteToken,
        mergeReport: report,
        backupPath: backup.path,
      };
    } catch (err) {
      if (err instanceof SyncConflictError && attempt < maxRetries) {
        continue;
      }
      throw err;
    }
  }

  throw new SyncConflictError(`Sync failed after ${maxRetries} concurrent conflict retries`);
}
