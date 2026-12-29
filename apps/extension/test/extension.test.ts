import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { findMatchingItems, scoreUrlMatch, parseSafeUrl } from "../src/lib/domain-match";
import { ExtensionSessionGuard } from "../src/lib/session-guard";
import type { VaultItem, VaultPayload } from "@openpass/importers";
import {
  initSync,
  create_vault_envelope,
  unlock_vault_with_password,
  generate_totp,
} from "../../../crates/vault-wasm/pkg/vault_wasm.js";

const sampleItem: VaultItem = {
  id: "11111111-1111-4111-8111-111111111111",
  type: "login",
  title: "GitHub",
  created_at: "2026-12-27T05:00:00Z",
  updated_at: "2026-12-27T05:00:00Z",
  version: 1,
  login: {
    username: "octocat",
    password: "SecretPassword#1",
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

describe("MV3 extension domain matching & phishing protection", () => {
  it("matches exact host and legitimate subdomains, rejects phishing lookalikes & HTTP downgrade", () => {
    expect(findMatchingItems([sampleItem], "https://github.com/login")).toHaveLength(1);
    expect(findMatchingItems([sampleItem], "https://gist.github.com/")).toHaveLength(1);

    // Phishing domains must NEVER match
    expect(findMatchingItems([sampleItem], "https://evil-github.com/login")).toHaveLength(0);
    expect(findMatchingItems([sampleItem], "https://github.com.attacker.io/login")).toHaveLength(0);

    // HTTPS -> HTTP downgrade must NEVER match on public domains
    expect(findMatchingItems([sampleItem], "http://github.com/login")).toHaveLength(0);

    const pagesItem: VaultItem = {
      ...sampleItem,
      id: "44444444-4444-4444-8444-444444444444",
      login: {
        username: "alice",
        password: "SecretPassword#1",
        urls: [{ uri: "https://alice.github.io/app", match: "domain" }],
      },
    };
    expect(findMatchingItems([pagesItem], "https://alice.github.io/app")).toHaveLength(1);
    expect(findMatchingItems([pagesItem], "https://evil.github.io/app")).toHaveLength(0);
  });

  it("supports all 5 LoginUrl match modes (domain, host, exact, starts_with, never)", () => {
    const active = parseSafeUrl("https://app.example.com/auth/login")!;
    expect(scoreUrlMatch({ uri: "https://example.com", match: "domain" }, active)).toBeGreaterThan(0);
    expect(scoreUrlMatch({ uri: "https://app.example.com", match: "host" }, active)).toBeGreaterThan(0);
    expect(scoreUrlMatch({ uri: "https://other.example.com", match: "host" }, active)).toBe(0);
    expect(
      scoreUrlMatch({ uri: "https://app.example.com/auth/login", match: "exact" }, active)
    ).toBe(100);
    expect(
      scoreUrlMatch({ uri: "https://app.example.com/auth/", match: "starts_with" }, active)
    ).toBe(80);
    expect(
      scoreUrlMatch({ uri: "https://app.example.com/auth/login", match: "never" }, active)
    ).toBe(0);
  });
});

describe("MV3 session guard, WASM Argon2id unlock & minimal-permission manifest audit", () => {
  it("refuses all reads and fills while locked and clears key bytes on lock", () => {
    const guard = new ExtensionSessionGuard();
    expect(guard.getMatchesForUrl("https://github.com")).toEqual({ ok: false, error: "LOCKED" });
    expect(guard.getFillCredentialForUrl(sampleItem.id, "https://github.com")).toEqual({
      ok: false,
      error: "LOCKED",
    });

    const payload: VaultPayload = {
      schema_version: 1,
      vault_id: "22222222-2222-4222-8222-222222222222",
      name: "Test",
      created_at: "2026-12-27T05:00:00Z",
      updated_at: "2026-12-27T05:00:00Z",
      items: [sampleItem],
    };
    const key = new Uint8Array(32).fill(7);
    guard.unlock(payload, key);

    expect(guard.getFillCredentialForUrl(sampleItem.id, "https://github.com/login")).toEqual({
      ok: true,
      username: "octocat",
      password: "SecretPassword#1",
    });
    expect(guard.getFillCredentialForUrl(sampleItem.id, "https://evil-github.com")).toEqual({
      ok: false,
      error: "DOMAIN_MISMATCH",
    });
    const listed = guard.getMatchesForUrl("https://github.com/login");
    expect(listed.ok).toBe(true);
    if (listed.ok) {
      expect(listed.matches[0]?.item.login?.password).toBe("********");
      expect(listed.matches[0]?.item.totp?.secret).toBe("********");
    }
    expect(guard.getSecretForUrl(sampleItem.id, "https://evil-github.com", "password")).toEqual({
      ok: false,
      error: "DOMAIN_MISMATCH",
    });
    expect(guard.getSecretForUrl(sampleItem.id, "https://github.com/login", "password")).toEqual({
      ok: true,
      value: "SecretPassword#1",
    });

    guard.lock();
    expect(Array.from(key).every((b) => b === 0)).toBe(true);
    expect(guard.getMatchesForUrl("https://github.com")).toEqual({ ok: false, error: "LOCKED" });
  });

  it("unlocks real Argon2id + XChaCha20-Poly1305 vault and computes TOTP via vault-wasm", () => {
    const wasmBytes = readFileSync(
      resolve(import.meta.dirname, "../../../crates/vault-wasm/pkg/vault_wasm_bg.wasm")
    );
    initSync({ module: wasmBytes });

    const payload: VaultPayload = {
      schema_version: 1,
      vault_id: "33333333-3333-4333-8333-333333333333",
      name: "Ext Vault",
      created_at: "2026-12-27T05:00:00Z",
      updated_at: "2026-12-27T05:00:00Z",
      items: [sampleItem],
    };

    const created = JSON.parse(
      create_vault_envelope(
        payload.vault_id,
        JSON.stringify(payload),
        "ExtMasterPass#2026!",
        "2026-12-27T05:00:00Z",
        "xchacha20-poly1305",
        false
      )
    );
    const unlocked = JSON.parse(
      unlock_vault_with_password(JSON.stringify(created.envelope), "ExtMasterPass#2026!", true)
    );
    const decoded = JSON.parse(unlocked.plaintext_json) as VaultPayload;
    expect(decoded.items[0]?.login?.username).toBe("octocat");

    const totp = JSON.parse(
      generate_totp(sampleItem.totp!.secret, 59, 30, 8, "SHA1")
    ) as { code: string };
    expect(totp.code).toBe("94287082");
  });

  it("enforces minimal MV3 permissions and wasm-unsafe-eval CSP", () => {
    const manifest = JSON.parse(
      readFileSync(resolve(import.meta.dirname, "../public/manifest.json"), "utf8")
    ) as {
      manifest_version: number;
      permissions: string[];
      host_permissions?: unknown;
      content_scripts?: unknown;
      content_security_policy?: { extension_pages?: string };
    };

    expect(manifest.manifest_version).toBe(3);
    expect(manifest.host_permissions).toBeUndefined();
    expect(manifest.content_scripts).toBeUndefined();
    expect(manifest.permissions).toEqual(["storage", "activeTab", "alarms", "scripting"]);
    expect(manifest.permissions).not.toContain("<all_urls>");
    expect(manifest.permissions).not.toContain("tabs");
    expect(manifest.content_security_policy?.extension_pages).toContain("'wasm-unsafe-eval'");
  });
});
