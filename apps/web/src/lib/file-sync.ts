import type { VaultItem, VaultPayload } from "@openpass/importers";
import type { VaultEnvelope } from "./vault-engine";
import { isDesktopApp, pickAndSaveDesktopExport, pickAndSaveDesktopVault } from "./desktop";

/**
 * Trigger browser download for an encrypted `.opvault` file or Emergency Kit text.
 * On the native desktop shell, use a user-scoped save dialog instead of WKWebView downloads.
 */
export function downloadTextFile(filename: string, content: string, mime = "application/json"): void {
  if (isDesktopApp()) {
    void exportTextFile(filename, content);
    return;
  }
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function exportTextFile(filename: string, content: string): Promise<void> {
  if (isDesktopApp()) {
    if (filename.toLowerCase().endsWith(".opvault")) {
      await pickAndSaveDesktopVault(content, filename);
      return;
    }
    await pickAndSaveDesktopExport(content, filename);
    return;
  }
  downloadTextFile(filename, content);
}

export function buildEmergencyKitText(params: {
  vaultName: string;
  vaultId: string;
  recoveryKey: string;
  createdAt: string;
}): string {
  return [
    "================================================================",
    "                 OpenPass Emergency Kit (紧急恢复包)              ",
    "================================================================",
    "",
    `Vault Name : ${params.vaultName}`,
    `Vault ID   : ${params.vaultId}`,
    `Created At : ${params.createdAt}`,
    "",
    "RECOVERY KEY (请离线打印或妥善保存，切勿上传至公开网盘或聊天记录):",
    "",
    `    ${params.recoveryKey}`,
    "",
    "如何使用：",
    "1. 保留任意一份最新的加密备份文件 (*.opvault)。",
    "2. 在空白设备打开 OpenPass -> 选择「使用紧急恢复码解锁」。",
    "3. 导入 *.opvault 并输入上方 Recovery Key，即可无损还原所有密码与 2FA。",
    "================================================================",
  ].join("\n");
}

function itemContentSignature(item: VaultItem): string {
  const { updated_at: _u, version: _v, ...rest } = item;
  return JSON.stringify(rest);
}

/**
 * Item-level conflict-safe merge per docs/VAULT-FORMAT.md §5.4.
 * Guarantees zero silent data loss on concurrent edits.
 */
export function mergeVaultPayloads(
  local: VaultPayload,
  remote: VaultPayload,
  nowIso: string = new Date().toISOString()
): { merged: VaultPayload; conflicts: number } {
  if (local.vault_id !== remote.vault_id) {
    throw new Error("拒绝合并不同 vault_id 的密码库");
  }
  const localMap = new Map(local.items.map((item) => [item.id, item]));
  const remoteMap = new Map(remote.items.map((item) => [item.id, item]));
  const allIds = new Set([...localMap.keys(), ...remoteMap.keys()]);

  const mergedItems: VaultItem[] = [];
  let conflicts = 0;

  for (const id of allIds) {
    const l = localMap.get(id);
    const r = remoteMap.get(id);
    if (l && !r) {
      mergedItems.push(l);
      continue;
    }
    if (!l && r) {
      mergedItems.push(r);
      continue;
    }
    if (!l || !r) continue;

    if (itemContentSignature(l) === itemContentSignature(r)) {
      mergedItems.push(l.version >= r.version ? l : r);
      continue;
    }

    // One side soft-deleted while the other modified -> preserve live item with conflict tag.
    if (Boolean(l.deleted_at) !== Boolean(r.deleted_at)) {
      const alive = l.deleted_at ? r : l;
      const dead = l.deleted_at ? l : r;
      if (dead.version > alive.version && itemContentSignature({ ...dead, deleted_at: null }) === itemContentSignature({ ...alive, deleted_at: null })) {
        mergedItems.push(dead);
      } else {
        const tags = Array.from(new Set([...(alive.tags ?? []), "sync-conflict"]));
        mergedItems.push({ ...alive, tags, version: Math.max(l.version, r.version) + 1 });
        conflicts++;
      }
      continue;
    }

    // True concurrent edit -> newer wins primary id, older preserved as conflict copy.
    const [winner, loser] = l.updated_at >= r.updated_at ? [l, r] : [r, l];
    mergedItems.push({
      ...winner,
      version: Math.max(l.version, r.version) + 1,
    });
    const stamp = nowIso.slice(0, 16).replace("T", " ");
    mergedItems.push({
      ...loser,
      id: crypto.randomUUID(),
      title: `${loser.title} (冲突副本 ${stamp})`,
      tags: Array.from(new Set([...(loser.tags ?? []), "sync-conflict"])),
      version: 1,
    });
    conflicts++;
  }

  return {
    merged: {
      ...local,
      updated_at: nowIso,
      items: mergedItems,
    },
    conflicts,
  };
}

export function serializeEnvelopeForSync(envelope: VaultEnvelope): string {
  return JSON.stringify(envelope, null, 2);
}
