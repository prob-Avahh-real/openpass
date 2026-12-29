import type { DirectoryHandleLike } from "@openpass/sync-adapters";
import { describe, expect, it } from "vitest";
import type { VaultItem } from "@openpass/importers";
import { LocalFileSyncAdapter } from "@openpass/sync-adapters";
import { validateEnvelopeStructure, WasmVaultEngine } from "../src/lib/vault-engine";
import { generateHotp, generateTotp } from "../src/lib/totp";
import { mergeVaultPayloads } from "../src/lib/file-sync";
import { runZeroKnowledgeSync } from "../src/lib/sync-service";

describe("OpenPass Web/PWA Rust WASM Argon2id + XChaCha20-Poly1305 VaultEngine", () => {
  it("creates, saves with fresh nonce, rejects tampered ciphertext/AAD, unlocks with OPRK, rekeys, and zeroes key on lock", async () => {
    const engine = new WasmVaultEngine();
    expect(engine.kind).toBe("wasm-argon2id");

    const { session, recoveryKey } = await engine.createVault("Production Vault", "MasterPass#2026!", {
      createRecoveryKey: true,
    });

    expect(recoveryKey).toBeTruthy();
    expect(recoveryKey!.startsWith("OPRK-")).toBe(true);
    expect(session.envelope.format).toBe("openpass.vault");
    expect(session.envelope.kdf.algorithm).toBe("argon2id");
    expect(session.envelope.kdf.memory_kib).toBe(65536);
    expect(session.envelope.kdf.iterations).toBe(3);
    expect(session.envelope.kdf.parallelism).toBe(1);
    expect(session.envelope.cipher.algorithm).toBe("xchacha20-poly1305");
    expect(session.envelope.revision).toBe(1);

    const item: VaultItem = {
      id: crypto.randomUUID(),
      type: "login",
      title: "GitHub",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      version: 1,
      login: {
        username: "octocat",
        password: "SuperSecretPassword!99",
        urls: [{ uri: "https://github.com/login", match: "domain" }],
      },
      totp: {
        type: "totp",
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        algorithm: "SHA1",
        digits: 6,
        period: 30,
      },
    };

    const saved1 = await engine.saveVault(session, { ...session.payload, items: [item] });
    const saved2 = await engine.saveVault(saved1, { ...saved1.payload, items: [item] });
    expect(saved1.envelope.revision).toBe(2);
    expect(saved2.envelope.revision).toBe(3);
    expect(saved2.envelope.cipher.nonce).not.toBe(saved1.envelope.cipher.nonce);
    expect(saved2.envelope.ciphertext).not.toBe(saved1.envelope.ciphertext);

    // Tampered AAD (revision) MUST fail AEAD verification
    await expect(
      engine.unlockVault({ ...saved2.envelope, revision: 99 }, "MasterPass#2026!")
    ).rejects.toThrow();

    // Tampered ciphertext byte MUST fail AEAD verification
    const flippedCiphertext =
      (saved2.envelope.ciphertext[0] === "A" ? "B" : "A") + saved2.envelope.ciphertext.slice(1);
    await expect(
      engine.unlockVault({ ...saved2.envelope, ciphertext: flippedCiphertext }, "MasterPass#2026!")
    ).rejects.toThrow();

    // Wrong password MUST fail
    await expect(engine.unlockVault(saved2.envelope, "WrongPass#2026!")).rejects.toThrow();

    // Anti-lockout: unlock on a blank device with Emergency Kit OPRK recovery key
    const recovered = await engine.unlockWithRecoveryKey(saved2.envelope, recoveryKey!);
    expect(recovered.payload.items).toHaveLength(1);
    expect(recovered.payload.items[0]?.login?.password).toBe("SuperSecretPassword!99");
    expect(recovered.payload.items[0]?.totp?.secret).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");

    // Rekey master password rotates salt and invalidates old password
    const { session: rekeyed } = await engine.changeMasterPassword(recovered, "BrandNewPass#2027!");
    expect(rekeyed.envelope.kdf.salt).not.toBe(saved2.envelope.kdf.salt);
    await expect(engine.unlockVault(rekeyed.envelope, "MasterPass#2026!")).rejects.toThrow();
    const reopened = await engine.unlockVault(rekeyed.envelope, "BrandNewPass#2027!");
    expect(reopened.payload.items[0]?.title).toBe("GitHub");

    // Lock zeroes volatile vault key bytes and drops plaintext items
    const keyRef = reopened.vaultKeyBytes;
    engine.lockSession(reopened);
    expect(Array.from(keyRef).every((b) => b === 0)).toBe(true);
    expect(reopened.payload.items).toHaveLength(0);
  });

  it("matches RFC 6238 TOTP & RFC 4226 HOTP golden vectors via Rust WASM", async () => {
    const sha1Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const t59 = await generateTotp(
      { secret: sha1Secret, algorithm: "SHA1", digits: 8, period: 30 },
      59
    );
    expect(t59.code).toBe("94287082");

    const t1111 = await generateTotp(
      { secret: sha1Secret, algorithm: "SHA1", digits: 8, period: 30 },
      1111111109
    );
    expect(t1111.code).toBe("07081804");

    const hotp0 = await generateHotp(sha1Secret, 0, 6, "SHA1");
    expect(hotp0).toBe("755224");
  });

  it("merges concurrent offline edits via @openpass/sync-adapters LocalFileSyncAdapter with zero silent data loss", async () => {
    const engine = new WasmVaultEngine();
    const files = new Map<string, { content: string; lastModified: number }>();
    const directory: DirectoryHandleLike = {
      async getFileHandle(name: string, options?: { create?: boolean }) {
        if (!files.has(name)) {
          if (!options?.create) {
            const err = new Error("Not found") as Error & { name: string };
            err.name = "NotFoundError";
            throw err;
          }
          files.set(name, { content: "", lastModified: Date.now() });
        }
        return {
          async getFile() {
            const entry = files.get(name)!;
            return {
              text: async () => entry.content,
              lastModified: entry.lastModified,
              size: entry.content.length,
            };
          },
          async createWritable() {
            let next = "";
            return {
              async write(data: string) {
                next = data;
              },
              async close() {
                files.set(name, { content: next, lastModified: Date.now() });
              },
            };
          },
        };
      },
    };
    try {
      const adapter = new LocalFileSyncAdapter({ directory, filename: "vault.opvault" });

      // Device A creates vault and pushes initial snapshot
      const { session: devA } = await engine.createVault("Synced Vault", "SyncPass#2026!");
      const itemA: VaultItem = {
        id: "11111111-1111-4111-8111-111111111111",
        type: "login",
        title: "Device A Entry",
        created_at: "2026-12-27T05:00:00.000Z",
        updated_at: "2026-12-27T05:01:00.000Z",
        version: 1,
        login: { username: "alice", password: "pwA" },
      };
      const savedA = await engine.saveVault(devA, { ...devA.payload, items: [itemA] });
      const pushRes = await runZeroKnowledgeSync({
        adapter,
        session: savedA,
        masterPassword: "SyncPass#2026!",
      });
      expect(pushRes.outcome.action).toBe("pushed-initial");

      // Device B clones the same initial envelope, then edits offline while Device A also edits offline
      const devB = await engine.unlockVault(pushRes.nextSession.envelope, "SyncPass#2026!");
      const itemB: VaultItem = {
        id: "22222222-2222-4222-8222-222222222222",
        type: "login",
        title: "Device B Entry",
        created_at: "2026-12-27T05:02:00.000Z",
        updated_at: "2026-12-27T05:02:00.000Z",
        version: 1,
        login: { username: "bob", password: "pwB" },
      };
      const savedB = await engine.saveVault(devB, {
        ...devB.payload,
        items: [...devB.payload.items, itemB],
      });

      const itemA2: VaultItem = {
        id: "33333333-3333-4333-8333-333333333333",
        type: "note",
        title: "Device A Offline Note",
        created_at: "2026-12-27T05:03:00.000Z",
        updated_at: "2026-12-27T05:03:00.000Z",
        version: 1,
        note: { content: "Never lost" },
      };
      const savedA2 = await engine.saveVault(pushRes.nextSession, {
        ...pushRes.nextSession.payload,
        items: [...pushRes.nextSession.payload.items, itemA2],
      });

      // Device A pushes first
      const pushA2 = await runZeroKnowledgeSync({
        adapter,
        session: savedA2,
        masterPassword: "SyncPass#2026!",
        lastSyncedHash: pushRes.outcome.lastSyncedHash,
      });
      expect(pushA2.outcome.action).toBe("pushed");

      // Device B syncs -> detects divergence, decrypts remote via WASM, merges without losing ANY item
      const mergeB = await runZeroKnowledgeSync({
        adapter,
        session: savedB,
        masterPassword: "SyncPass#2026!",
        lastSyncedHash: pushRes.outcome.lastSyncedHash,
      });
      expect(mergeB.outcome.action).toBe("merged");
      const titles = mergeB.nextSession.payload.items.map((i) => i.title).sort();
      expect(titles).toEqual(["Device A Entry", "Device A Offline Note", "Device B Entry"]);
    } finally {
      files.clear();
    }
  });

  it("preserves conflict copy on concurrent edits to the same item", () => {
    const baseItem: VaultItem = {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      type: "login",
      title: "Shared Login",
      created_at: "2026-12-27T05:00:00.000Z",
      updated_at: "2026-12-27T05:01:00.000Z",
      version: 1,
      login: { username: "u", password: "old" },
    };
    const local = {
      schema_version: 1 as const,
      vault_id: "550e8400-e29b-41d4-a716-446655440000",
      name: "V",
      created_at: "2026-12-27T05:00:00.000Z",
      updated_at: "2026-12-27T05:02:00.000Z",
      items: [{ ...baseItem, updated_at: "2026-12-27T05:02:00.000Z", login: { username: "u", password: "local-pw" } }],
    };
    const remote = {
      schema_version: 1 as const,
      vault_id: "550e8400-e29b-41d4-a716-446655440000",
      name: "V",
      created_at: "2026-12-27T05:00:00.000Z",
      updated_at: "2026-12-27T05:03:00.000Z",
      items: [{ ...baseItem, updated_at: "2026-12-27T05:03:00.000Z", login: { username: "u", password: "remote-pw" } }],
    };

    const { merged, conflicts } = mergeVaultPayloads(local, remote, "2026-12-27T05:04:00.000Z");
    expect(conflicts).toBe(1);
    expect(merged.items).toHaveLength(2);
    expect(merged.items.some((i) => i.login?.password === "local-pw")).toBe(true);
    expect(merged.items.some((i) => i.login?.password === "remote-pw")).toBe(true);
  });

  it("rejects downgraded envelopes, swapped vault ids, and merge across vaults", async () => {
    const engine = new WasmVaultEngine();
    const { session } = await engine.createVault("Sec", "MasterPass#2026!");
    expect(() => validateEnvelopeStructure({ ...session.envelope, version: 2 })).toThrow();
    await expect(
      engine.unlockVault({ ...session.envelope, vault_id: "660e8400-e29b-41d4-a716-446655440001" }, "MasterPass#2026!")
    ).rejects.toThrow();
    expect(() =>
      mergeVaultPayloads(
        { ...session.payload, vault_id: session.envelope.vault_id },
        { ...session.payload, vault_id: "660e8400-e29b-41d4-a716-446655440001" }
      )
    ).toThrow();
    engine.lockSession(session);
    expect(Array.from(session.vaultKeyBytes).every((b) => b === 0)).toBe(true);
  });
});
