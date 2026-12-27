import {
  VaultMismatchError,
  type Folder,
  type MergeReport,
  type VaultItem,
  type VaultPayload,
} from './types.js';

export interface MergeOptions {
  now?: Date;
  generateId?: () => string;
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => stableStringify(item)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',') + '}';
}

function itemContentSignature(item: VaultItem): string {
  const { updated_at: _u, version: _v, ...rest } = item;
  return stableStringify(rest);
}

function itemLogicalContentWithoutDeletion(item: VaultItem): string {
  const { updated_at: _u, version: _v, deleted_at: _d, ...rest } = item;
  return stableStringify(rest);
}

function addTag(tags: string[] | undefined, tag: string): string[] {
  const existing = tags ? [...tags] : [];
  if (!existing.includes(tag)) {
    existing.push(tag);
  }
  return existing;
}

function formatConflictLabel(now: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${now.getUTCFullYear()}-${pad(now.getUTCMonth() + 1)}-${pad(now.getUTCDate())} ` +
    `${pad(now.getUTCHours())}:${pad(now.getUTCMinutes())}`
  );
}

function mergeFolders(localFolders: Folder[], remoteFolders: Folder[]): {
  folders: Folder[];
  mergedCount: number;
} {
  const map = new Map<string, Folder>();
  for (const f of localFolders) {
    map.set(f.id, { ...f });
  }
  let mergedCount = 0;
  for (const rf of remoteFolders) {
    const lf = map.get(rf.id);
    if (!lf) {
      map.set(rf.id, { ...rf });
      mergedCount++;
      continue;
    }
    if (rf.updated_at > lf.updated_at) {
      map.set(rf.id, { ...rf });
      mergedCount++;
    } else if (rf.updated_at === lf.updated_at && lf.deleted_at && !rf.deleted_at) {
      // Tie-break in favor of non-deleted folder
      map.set(rf.id, { ...rf });
      mergedCount++;
    }
  }
  const folders = Array.from(map.values()).sort((a, b) => a.id.localeCompare(b.id));
  return { folders, mergedCount };
}

/**
 * Deterministic, zero-data-loss item-level merge implementing docs/VAULT-FORMAT.md §5.4.
 */
export function mergeVaultPayloads(
  local: VaultPayload,
  remote: VaultPayload,
  options: MergeOptions = {}
): { merged: VaultPayload; report: MergeReport } {
  if (local.vault_id !== remote.vault_id) {
    throw new VaultMismatchError(local.vault_id, remote.vault_id);
  }

  const now = options.now ?? new Date();
  const generateId = options.generateId ?? (() => globalThis.crypto.randomUUID());

  const report: MergeReport = {
    addedFromRemote: 0,
    keptLocal: 0,
    mergedIdentical: 0,
    tombstonesApplied: 0,
    deleteVsEditPreserved: 0,
    conflictCopiesCreated: 0,
    foldersMerged: 0,
  };

  const folderMerge = mergeFolders(local.folders ?? [], remote.folders ?? []);
  report.foldersMerged = folderMerge.mergedCount;

  const localMap = new Map<string, VaultItem>();
  for (const item of local.items) {
    localMap.set(item.id, item);
  }
  const remoteMap = new Map<string, VaultItem>();
  for (const item of remote.items) {
    remoteMap.set(item.id, item);
  }

  const allIds = Array.from(new Set([...localMap.keys(), ...remoteMap.keys()])).sort();
  const mergedItems: VaultItem[] = [];
  const conflictCopies: VaultItem[] = [];

  for (const id of allIds) {
    const l = localMap.get(id);
    const r = remoteMap.get(id);

    if (l && !r) {
      mergedItems.push(structuredClone(l));
      report.keptLocal++;
      continue;
    }
    if (!l && r) {
      mergedItems.push(structuredClone(r));
      report.addedFromRemote++;
      continue;
    }
    if (!l || !r) {
      continue;
    }

    const lSig = itemContentSignature(l);
    const rSig = itemContentSignature(r);

    // 1. Identical content (ignoring updated_at & version)
    if (lSig === rSig) {
      const winner = l.version >= r.version ? l : r;
      mergedItems.push(structuredClone(winner));
      report.mergedIdentical++;
      continue;
    }

    const lDeleted = l.deleted_at != null;
    const rDeleted = r.deleted_at != null;

    // 2. Delete vs Live handling (Tombstone rule)
    if (lDeleted !== rDeleted) {
      const deletedItem = lDeleted ? l : r;
      const liveItem = lDeleted ? r : l;
      const sameUnderlyingContent =
        itemLogicalContentWithoutDeletion(deletedItem) ===
        itemLogicalContentWithoutDeletion(liveItem);

      if (deletedItem.version > liveItem.version && sameUnderlyingContent) {
        // Clean delete on newer version with no concurrent field edit
        mergedItems.push(structuredClone(deletedItem));
        report.tombstonesApplied++;
      } else {
        // Concurrent edit vs delete -> preserve live item with sync-conflict tag
        const preserved = structuredClone(liveItem);
        preserved.version = Math.max(l.version, r.version) + 1;
        preserved.updated_at = now.toISOString();
        preserved.tags = addTag(preserved.tags, 'sync-conflict');
        mergedItems.push(preserved);
        report.deleteVsEditPreserved++;
      }
      continue;
    }

    // 3. Both deleted (different timestamps/content) -> keep newer tombstone
    if (lDeleted && rDeleted) {
      const winner = l.updated_at >= r.updated_at ? l : r;
      const out = structuredClone(winner);
      out.version = Math.max(l.version, r.version) + 1;
      mergedItems.push(out);
      report.tombstonesApplied++;
      continue;
    }

    // 4. Both live and concurrently modified -> deterministic winner + conflict copy (zero data loss)
    let winner: VaultItem;
    let loser: VaultItem;
    if (l.updated_at > r.updated_at) {
      winner = l;
      loser = r;
    } else if (r.updated_at > l.updated_at) {
      winner = r;
      loser = l;
    } else {
      // Exact timestamp tie-break by canonical content signature
      if (lSig >= rSig) {
        winner = l;
        loser = r;
      } else {
        winner = r;
        loser = l;
      }
    }

    const mergedPrimary = structuredClone(winner);
    mergedPrimary.version = Math.max(l.version, r.version) + 1;
    mergedItems.push(mergedPrimary);

    const conflictCopy = structuredClone(loser);
    conflictCopy.id = generateId();
    conflictCopy.title = `${loser.title} (冲突副本 ${formatConflictLabel(now)})`;
    conflictCopy.tags = addTag(loser.tags, 'sync-conflict');
    conflictCopy.version = 1;
    conflictCopy.updated_at = now.toISOString();
    conflictCopies.push(conflictCopy);
    report.conflictCopiesCreated++;
  }

  const merged: VaultPayload = {
    schema_version: 1,
    vault_id: local.vault_id,
    name: local.updated_at >= remote.updated_at ? local.name : remote.name,
    created_at: local.created_at <= remote.created_at ? local.created_at : remote.created_at,
    updated_at: now.toISOString(),
    folders: folderMerge.folders,
    items: [...mergedItems, ...conflictCopies],
  };

  return { merged, report };
}
