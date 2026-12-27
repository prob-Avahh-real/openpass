import type { VaultEnvelope } from "./vault-engine";
import { validateEnvelopeStructure } from "./vault-engine";

export interface UiPreferences {
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  theme: "dark" | "light";
}

export const DEFAULT_PREFS: UiPreferences = {
  autoLockMinutes: 5,
  clipboardClearSeconds: 30,
  theme: "dark",
};

const ENVELOPE_KEY = "openpass.v1.envelope";
const PREFS_KEY = "openpass.v1.prefs";

/**
 * Zero-plaintext storage contract:
 * ONLY stores encrypted VaultEnvelope JSON and non-sensitive UI preferences.
 * Never persists master password, VaultKey, decrypted items, or TOTP secrets.
 */
export function saveEncryptedEnvelope(
  envelope: VaultEnvelope,
  storage: Pick<Storage, "setItem"> = window.localStorage
): void {
  const validated = validateEnvelopeStructure(envelope);
  const serialized = JSON.stringify(validated);
  storage.setItem(ENVELOPE_KEY, serialized);
}

export function loadEncryptedEnvelope(
  storage: Pick<Storage, "getItem"> = window.localStorage
): VaultEnvelope | null {
  const raw = storage.getItem(ENVELOPE_KEY);
  if (!raw) return null;
  try {
    return validateEnvelopeStructure(JSON.parse(raw));
  } catch {
    return null;
  }
}

export function clearEncryptedEnvelope(
  storage: Pick<Storage, "removeItem"> = window.localStorage
): void {
  storage.removeItem(ENVELOPE_KEY);
}

export function saveUiPreferences(
  prefs: UiPreferences,
  storage: Pick<Storage, "setItem"> = window.localStorage
): void {
  storage.setItem(PREFS_KEY, JSON.stringify(prefs));
}

export function loadUiPreferences(
  storage: Pick<Storage, "getItem"> = window.localStorage
): UiPreferences {
  const raw = storage.getItem(PREFS_KEY);
  if (!raw) return { ...DEFAULT_PREFS };
  try {
    const parsed = JSON.parse(raw) as Partial<UiPreferences>;
    return {
      autoLockMinutes:
        typeof parsed.autoLockMinutes === "number" && parsed.autoLockMinutes >= 1
          ? parsed.autoLockMinutes
          : DEFAULT_PREFS.autoLockMinutes,
      clipboardClearSeconds:
        typeof parsed.clipboardClearSeconds === "number" && parsed.clipboardClearSeconds >= 5
          ? parsed.clipboardClearSeconds
          : DEFAULT_PREFS.clipboardClearSeconds,
      theme: parsed.theme === "light" ? "light" : "dark",
    };
  } catch {
    return { ...DEFAULT_PREFS };
  }
}
