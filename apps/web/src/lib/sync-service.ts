import {
  GitSyncAdapter,
  LocalFileSyncAdapter,
  WebDavSyncAdapter,
  syncVault,
  type GitSyncOptions,
  type LocalFileSyncOptions,
  type SyncAdapter,
  type SyncCryptoBridge,
  type SyncOutcome,
  type VaultEnvelope as AdapterEnvelope,
  type VaultPayload as AdapterPayload,
  type WebDavSyncOptions,
} from "@openpass/sync-adapters";
import type { VaultPayload } from "@openpass/importers";
import { defaultVaultEngine, type UnlockedVaultSession, type VaultEnvelope } from "./vault-engine";

export type SyncBackendConfig =
  | { kind: "webdav"; options: WebDavSyncOptions }
  | { kind: "git"; options: GitSyncOptions }
  | { kind: "local-file"; options: LocalFileSyncOptions };

export function createSyncAdapter(config: SyncBackendConfig): SyncAdapter {
  switch (config.kind) {
    case "webdav":
      return new WebDavSyncAdapter(config.options);
    case "git":
      return new GitSyncAdapter(config.options);
    case "local-file":
      return new LocalFileSyncAdapter(config.options);
  }
}

/**
 * Runs zero-knowledge BYOS sync (Local/iCloud, WebDAV, or Git) using the Rust WASM crypto kernel.
 * Sync adapters never receive plaintext or master passwords.
 */
export async function runZeroKnowledgeSync(params: {
  adapter: SyncAdapter;
  session: UnlockedVaultSession;
  masterPassword: string;
  lastSyncedHash?: string;
}): Promise<{ outcome: SyncOutcome; nextSession: UnlockedVaultSession }> {
  let latestSession = params.session;

  const cryptoBridge: SyncCryptoBridge = {
    async decrypt(remoteEnv: AdapterEnvelope): Promise<AdapterPayload> {
      const unlocked = await defaultVaultEngine.unlockVault(
        remoteEnv as unknown as VaultEnvelope,
        params.masterPassword,
        { strictKdf: true }
      );
      const payload = unlocked.payload;
      unlocked.vaultKeyBytes.fill(0);
      return payload as unknown as AdapterPayload;
    },
    async encrypt(payload: AdapterPayload, meta: { revision: number; updatedAt: string }): Promise<AdapterEnvelope> {
      const baseSession: UnlockedVaultSession = {
        ...latestSession,
        envelope: {
          ...latestSession.envelope,
          revision: Math.max(meta.revision - 1, 1),
          updated_at: meta.updatedAt,
        },
      };
      const saved = await defaultVaultEngine.saveVault(
        baseSession,
        payload as unknown as VaultPayload
      );
      latestSession = saved;
      return saved.envelope as unknown as AdapterEnvelope;
    },
  };

  const outcome = await syncVault({
    adapter: params.adapter,
    localEnvelope: params.session.envelope as unknown as AdapterEnvelope,
    lastSyncedHash: params.lastSyncedHash ?? null,
    crypto: cryptoBridge,
  });

  if (outcome.action === "pulled") {
    const unlocked = await defaultVaultEngine.unlockVault(
      outcome.envelope as unknown as VaultEnvelope,
      params.masterPassword,
      { strictKdf: true }
    );
    latestSession = unlocked;
  } else if (outcome.action === "merged" && outcome.payload) {
    latestSession = {
      ...latestSession,
      envelope: outcome.envelope as unknown as VaultEnvelope,
      payload: outcome.payload as unknown as VaultPayload,
    };
  }

  return { outcome, nextSession: latestSession };
}
