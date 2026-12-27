import type { VaultPayload } from "@openpass/importers";
import { findMatchingItems, type MatchedVaultItem } from "./domain-match";

export interface LockedResponse {
  ok: false;
  error: "LOCKED";
}

export interface MatchesResponse {
  ok: true;
  matches: MatchedVaultItem[];
}

/**
 * In-memory vault session controller for the MV3 service worker.
 * Guarantees no plaintext is ever returned when locked and clears volatile references on lock.
 */
export class ExtensionSessionGuard {
  private payload: VaultPayload | null = null;
  private keyBytes: Uint8Array | null = null;

  isUnlocked(): boolean {
    return this.payload !== null;
  }

  unlock(payload: VaultPayload, keyBytes: Uint8Array): void {
    this.lock();
    this.payload = payload;
    this.keyBytes = keyBytes;
  }

  lock(): void {
    if (this.keyBytes) {
      this.keyBytes.fill(0);
    }
    this.keyBytes = null;
    this.payload = null;
  }

  getMatchesForUrl(url: string): MatchesResponse | LockedResponse {
    if (!this.payload) {
      return { ok: false, error: "LOCKED" };
    }
    return {
      ok: true,
      matches: findMatchingItems(this.payload.items, url),
    };
  }

  getFillCredentialForUrl(
    itemId: string,
    url: string
  ):
    | { ok: true; username: string; password: string }
    | { ok: false; error: "LOCKED" | "DOMAIN_MISMATCH" | "NOT_FOUND" } {
    if (!this.payload) {
      return { ok: false, error: "LOCKED" };
    }
    const matches = findMatchingItems(this.payload.items, url);
    const matched = matches.find((m) => m.item.id === itemId);
    if (!matched) {
      const exists = this.payload.items.some((i) => i.id === itemId && !i.deleted_at);
      return { ok: false, error: exists ? "DOMAIN_MISMATCH" : "NOT_FOUND" };
    }
    return {
      ok: true,
      username: matched.item.login?.username ?? matched.item.login?.email ?? "",
      password: matched.item.login?.password ?? "",
    };
  }
}
