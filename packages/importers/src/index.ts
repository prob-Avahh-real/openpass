export * from "./types.js";
export {
  parseOtpAuthUri,
  parseTotpField,
  formatOtpAuthUri,
  importOtpAuthList,
  importAuthyJson,
  type ParsedOtpAuth,
} from "./otpauth.js";
export {
  importOnePasswordCsv,
  importOnePassword1PuxJson,
  importOnePassword1Pux,
} from "./onepassword.js";
export { importBitwardenJson } from "./bitwarden.js";
export {
  exportOpenPassPlaintext,
  exportOtpAuthUris,
  exportBitwardenJson,
  exportOnePasswordCsv,
} from "./exporters.js";
export { normalizeBase32Secret, parseCsv, serializeCsv } from "./utils.js";
export {
  MAX_IMPORT_BYTES,
  MAX_IMPORT_ITEMS,
  MAX_IMPORT_TEXT_CHARS,
} from "./limits.js";

import type {
  ImportFormat,
  ImportOptions,
  ImportResult,
  VaultItem,
  VaultPayload,
} from "./types.js";
import { importBitwardenJson } from "./bitwarden.js";
import {
  importOnePassword1Pux,
  importOnePassword1PuxJson,
  importOnePasswordCsv,
} from "./onepassword.js";
import { importAuthyJson, importOtpAuthList } from "./otpauth.js";
import { assertImportByteSize, assertImportTextSize, assertItemCount, parseJsonSafe } from "./limits.js";

/**
 * Import an OpenPass VaultPayload JSON backup directly.
 */
export function importOpenPassPlaintext(jsonText: string): ImportResult {
  try {
    const parsed = parseJsonSafe(jsonText.replace(/^\uFEFF/, "")) as Partial<VaultPayload>;
    if (parsed.schema_version !== 1 || !Array.isArray(parsed.items)) {
      return {
        format: "openpass-json",
        items: [],
        warnings: [],
        errors: [
          {
            code: "INVALID_OPENPASS_JSON",
            message:
              "Expected OpenPass VaultPayload v1 with schema_version: 1 and items array",
          },
        ],
        stats: { total: 0, imported: 0, skipped: 0 },
      };
    }
    assertItemCount(parsed.items.length, "OpenPass JSON import");
    return {
      format: "openpass-json",
      items: parsed.items,
      warnings: [],
      errors: [],
      stats: {
        total: parsed.items.length,
        imported: parsed.items.length,
        skipped: 0,
      },
    };
  } catch (err) {
    return {
      format: "openpass-json",
      items: [],
      warnings: [],
      errors: [
        {
          code: "INVALID_JSON",
          message: err instanceof Error ? err.message : String(err),
        },
      ],
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }
}

/**
 * Detect the source format from raw file bytes or text.
 */
export function detectImportFormat(
  input: string | Uint8Array | ArrayBuffer
): ImportFormat | null {
  if (input instanceof Uint8Array || input instanceof ArrayBuffer) {
    const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
    assertImportByteSize(bytes);
    if (
      bytes.byteLength >= 4 &&
      bytes[0] === 0x50 &&
      bytes[1] === 0x4b &&
      bytes[2] === 0x03 &&
      bytes[3] === 0x04
    ) {
      return "onepassword-1pux";
    }
    return detectImportFormat(new TextDecoder("utf-8").decode(bytes));
  }

  assertImportTextSize(input);
  const trimmed = input.replace(/^\uFEFF/, "").trim();
  if (!trimmed) return null;

  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = parseJsonSafe(trimmed) as Record<string, unknown>;
      if (Array.isArray(parsed)) {
        return "authy-json";
      }
      if (parsed.schema_version === 1 && Array.isArray(parsed.items)) {
        return "openpass-json";
      }
      if (Array.isArray(parsed.accounts)) {
        return "onepassword-1pux-json";
      }
      if (
        Array.isArray(parsed.decrypted_authenticator_tokens) ||
        Array.isArray(parsed.authenticator_tokens) ||
        Array.isArray(parsed.tokens)
      ) {
        return "authy-json";
      }
      if (Array.isArray(parsed.items) || parsed.encrypted === true) {
        return "bitwarden-json";
      }
    } catch {
      return null;
    }
  }

  const firstNonComment = trimmed
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l && !l.startsWith("#"));

  if (firstNonComment?.toLowerCase().startsWith("otpauth://")) {
    return "otpauth-uri";
  }

  if (firstNonComment && firstNonComment.includes(",")) {
    return "onepassword-csv";
  }

  return null;
}

/**
 * Auto-detect format and import from text or binary (.1pux ZIP).
 */
export async function importAuto(
  input: string | Uint8Array | ArrayBuffer,
  options?: ImportOptions
): Promise<ImportResult> {
  let format: ImportFormat | null;
  try {
    format = detectImportFormat(input);
  } catch (err) {
    return {
      format: "openpass-json",
      items: [],
      warnings: [],
      errors: [
        {
          code: "IMPORT_REJECTED",
          message: err instanceof Error ? err.message : String(err),
        },
      ],
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }
  if (!format) {
    return {
      format: "openpass-json",
      items: [],
      warnings: [],
      errors: [
        {
          code: "UNRECOGNIZED_FORMAT",
          message:
            "Could not detect import format (supported: .1pux, 1Password CSV, Bitwarden JSON, Authy JSON, otpauth:// URI list, OpenPass JSON)",
        },
      ],
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }

  try {
    if (format === "onepassword-1pux") {
      return await importOnePassword1Pux(input as Uint8Array | ArrayBuffer, options);
    }

    const text =
      typeof input === "string"
        ? input
        : new TextDecoder("utf-8").decode(
            input instanceof Uint8Array ? input : new Uint8Array(input)
          );

    switch (format) {
      case "onepassword-1pux-json":
        return importOnePassword1PuxJson(text, options);
      case "onepassword-csv":
        return importOnePasswordCsv(text, options);
      case "bitwarden-json":
        return importBitwardenJson(text, options);
      case "authy-json":
        return importAuthyJson(text, options);
      case "otpauth-uri":
        return importOtpAuthList(text, options);
      case "openpass-json":
        return importOpenPassPlaintext(text);
    }
  } catch (err) {
    return {
      format,
      items: [],
      warnings: [],
      errors: [
        {
          code: "IMPORT_REJECTED",
          message: err instanceof Error ? err.message : String(err),
        },
      ],
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }
}

function itemFingerprint(item: VaultItem): string {
  switch (item.type) {
    case "login":
      return `login|${item.title.toLowerCase()}|${(item.login?.username ?? "").toLowerCase()}|${(item.login?.urls?.[0]?.uri ?? "").toLowerCase()}|${item.login?.password ?? ""}`;
    case "totp":
      return `totp|${item.totp?.secret ?? ""}|${(item.totp?.issuer ?? "").toLowerCase()}|${(item.totp?.account ?? "").toLowerCase()}`;
    case "card":
      return `card|${(item.card?.number ?? "").replace(/\s+/g, "")}|${item.card?.exp_month ?? ""}/${item.card?.exp_year ?? ""}`;
    case "note":
      return `note|${item.title.toLowerCase()}|${item.note?.content ?? ""}`;
    case "identity":
      return `identity|${(item.identity?.full_name ?? "").toLowerCase()}|${(item.identity?.email ?? "").toLowerCase()}`;
    case "ssh_key":
      return `ssh_key|${item.title.toLowerCase()}|${item.ssh_key?.fingerprint ?? item.ssh_key?.public_key ?? ""}`;
  }
}

/**
 * Filter out exact duplicates when merging imported items into an existing vault.
 */
export function deduplicateImportedItems(
  existing: VaultItem[],
  incoming: VaultItem[]
): { unique: VaultItem[]; duplicates: VaultItem[] } {
  const seen = new Set(existing.map(itemFingerprint));
  const unique: VaultItem[] = [];
  const duplicates: VaultItem[] = [];

  for (const item of incoming) {
    const fp = itemFingerprint(item);
    if (seen.has(fp)) {
      duplicates.push(item);
    } else {
      seen.add(fp);
      unique.push(item);
    }
  }

  return { unique, duplicates };
}
