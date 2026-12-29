import type {
  ImportIssue,
  ImportOptions,
  ImportResult,
  OtpAlgorithm,
  OtpType,
  TotpConfig,
  VaultItem,
} from "./types.js";
import {
  getNowIso,
  makeId,
  normalizeBase32Secret,
  sanitizeTitle,
  truncate,
} from "./utils.js";
import { assertImportTextSize, assertItemCount, MAX_OTPAUTH_URI_CHARS, parseJsonSafe } from "./limits.js";

export interface ParsedOtpAuth {
  type: OtpType;
  issuer: string;
  account: string;
  config: TotpConfig;
}

function normalizeAlgorithm(raw: string | null): OtpAlgorithm {
  if (!raw) return "SHA1";
  const norm = raw.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (norm === "SHA1") return "SHA1";
  if (norm === "SHA256") return "SHA256";
  if (norm === "SHA512") return "SHA512";
  throw new Error(`Unsupported OTP algorithm: ${raw}`);
}

/**
 * Parse an otpauth://totp/... or otpauth://hotp/... URI strictly per Key Uri Format
 * and OpenPass v1 specs/vault.schema.json + specs/test-vectors/totp.json.
 */
export function parseOtpAuthUri(rawUri: string): ParsedOtpAuth {
  const trimmed = rawUri.trim();
  if (trimmed.length > MAX_OTPAUTH_URI_CHARS) {
    throw new Error("otpauth:// URI exceeds maximum length");
  }
  if (!trimmed.toLowerCase().startsWith("otpauth://")) {
    throw new Error("URI must start with otpauth://");
  }

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error("Malformed otpauth:// URI");
  }

  if (url.protocol !== "otpauth:") {
    throw new Error(`Unsupported scheme: ${url.protocol}`);
  }

  const otpType = url.hostname.toLowerCase();
  if (otpType !== "totp" && otpType !== "hotp") {
    throw new Error(`Unsupported OTP type: ${otpType}`);
  }

  const rawSecret = url.searchParams.get("secret");
  if (!rawSecret || !rawSecret.trim()) {
    throw new Error("Missing required secret parameter");
  }
  const secret = normalizeBase32Secret(rawSecret);

  const algorithm = normalizeAlgorithm(url.searchParams.get("algorithm"));

  const digitsRaw = url.searchParams.get("digits");
  let digits: 6 | 7 | 8 = 6;
  if (digitsRaw !== null && digitsRaw !== "") {
    const parsed = Number(digitsRaw);
    if (!Number.isInteger(parsed) || (parsed !== 6 && parsed !== 7 && parsed !== 8)) {
      throw new Error(`Unsupported OTP digits: ${digitsRaw} (OpenPass v1 supports 6, 7, or 8)`);
    }
    digits = parsed;
  }

  let period: number | undefined;
  let counter: number | undefined;

  if (otpType === "totp") {
    const periodRaw = url.searchParams.get("period");
    if (periodRaw !== null && periodRaw !== "") {
      const parsed = Number(periodRaw);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 300) {
        throw new Error(`Invalid TOTP period: ${periodRaw} (must be integer 1..300)`);
      }
      period = parsed;
    } else {
      period = 30;
    }
  } else {
    const counterRaw = url.searchParams.get("counter");
    if (counterRaw === null || counterRaw === "") {
      throw new Error("HOTP URI missing required counter parameter");
    }
    const parsed = Number(counterRaw);
    if (!Number.isInteger(parsed) || parsed < 0) {
      throw new Error(`Invalid HOTP counter: ${counterRaw}`);
    }
    counter = parsed;
  }

  // Decode label: "/Issuer:Account" or "/Account"
  const rawLabel = url.pathname.replace(/^\/+/, "");
  let decodedLabel: string;
  try {
    decodedLabel = decodeURIComponent(rawLabel);
  } catch {
    decodedLabel = rawLabel;
  }

  let labelIssuer = "";
  let account = decodedLabel;
  const colonIdx = decodedLabel.indexOf(":");
  if (colonIdx !== -1) {
    labelIssuer = decodedLabel.slice(0, colonIdx).trim();
    account = decodedLabel.slice(colonIdx + 1).trim();
  }

  const queryIssuer = url.searchParams.get("issuer")?.trim() ?? "";
  const issuer = truncate(queryIssuer || labelIssuer, 256);
  const cleanAccount = truncate(account.trim(), 256);

  const config: TotpConfig = {
    type: otpType,
    secret,
    ...(issuer ? { issuer } : {}),
    ...(cleanAccount ? { account: cleanAccount } : {}),
    algorithm,
    digits,
    ...(otpType === "totp" ? { period } : { counter }),
  };

  return {
    type: otpType,
    issuer,
    account: cleanAccount,
    config,
  };
}

/**
 * Parse either an otpauth:// URI or a raw Base32 secret string into TotpConfig.
 */
export function parseTotpField(raw: string): TotpConfig {
  const trimmed = raw.trim();
  if (trimmed.toLowerCase().startsWith("otpauth://")) {
    return parseOtpAuthUri(trimmed).config;
  }
  const secret = normalizeBase32Secret(trimmed);
  return {
    type: "totp",
    secret,
    algorithm: "SHA1",
    digits: 6,
    period: 30,
  };
}

/**
 * Format a TotpConfig back into a canonical otpauth:// URI.
 */
export function formatOtpAuthUri(
  config: TotpConfig,
  fallbackIssuer = "",
  fallbackAccount = ""
): string {
  const type: OtpType = config.type ?? "totp";
  const secret = normalizeBase32Secret(config.secret);
  const cleanIssuer = (config.issuer ?? fallbackIssuer).trim();
  const cleanAccount = (config.account ?? fallbackAccount).trim() || "account";
  const label = cleanIssuer
    ? `${encodeURIComponent(cleanIssuer)}:${encodeURIComponent(cleanAccount)}`
    : encodeURIComponent(cleanAccount);

  const params = new URLSearchParams();
  params.set("secret", secret);
  if (cleanIssuer) {
    params.set("issuer", cleanIssuer);
  }
  if (config.algorithm && config.algorithm !== "SHA1") {
    params.set("algorithm", config.algorithm);
  }
  if (config.digits && config.digits !== 6) {
    params.set("digits", String(config.digits));
  }
  if (type === "totp") {
    if (config.period && config.period !== 30) {
      params.set("period", String(config.period));
    }
  } else {
    params.set("counter", String(config.counter ?? 0));
  }

  return `otpauth://${type}/${label}?${params.toString()}`;
}

/**
 * Import a newline-separated list of otpauth:// URIs (ignoring empty lines and # comments).
 */
export function importOtpAuthList(
  text: string,
  options?: ImportOptions
): ImportResult {
  const now = getNowIso(options);
  const items: VaultItem[] = [];
  const warnings: ImportIssue[] = [];
  const errors: ImportIssue[] = [];

  assertImportTextSize(text, "otpauth import");
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  let total = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (!line || line.startsWith("#")) continue;
    total++;
    assertItemCount(total, "otpauth import");

    try {
      const parsed = parseOtpAuthUri(line);
      const title = sanitizeTitle(
        parsed.issuer && parsed.account
          ? `${parsed.issuer} (${parsed.account})`
          : parsed.issuer || parsed.account,
        "2FA Token"
      );

      items.push({
        id: makeId(options),
        type: "totp",
        title,
        favorite: false,
        tags: ["2fa"],
        created_at: now,
        updated_at: now,
        version: 1,
        deleted_at: null,
        notes: "",
        custom_fields: [],
        totp: parsed.config,
      });
    } catch (err) {
      errors.push({
        code: "INVALID_OTPAUTH_URI",
        message: err instanceof Error ? err.message : String(err),
        sourceIndex: i + 1,
      });
    }
  }

  return {
    format: "otpauth-uri",
    items,
    warnings,
    errors,
    stats: {
      total,
      imported: items.length,
      skipped: total - items.length,
    },
  };
}

interface AuthyTokenRecord {
  name?: unknown;
  originalName?: unknown;
  issuer?: unknown;
  account_type?: unknown;
  decryptedSecret?: unknown;
  secret?: unknown;
  secret_seed?: unknown;
  uri?: unknown;
  otpauth?: unknown;
  digits?: unknown;
  period?: unknown;
  algorithm?: unknown;
  deleted?: unknown;
}

/**
 * Import Authy JSON exports (supports community/decrypted Authy JSON schemas:
 * { decrypted_authenticator_tokens: [...] }, { authenticator_tokens: [...] },
 * { tokens: [...] }, or a flat JSON array of token objects).
 * Supports 6, 7 (Authy proprietary), and 8 digit TOTP tokens per specs/vault.schema.json.
 */
export function importAuthyJson(
  jsonText: string,
  options?: ImportOptions
): ImportResult {
  const now = getNowIso(options);
  const items: VaultItem[] = [];
  const warnings: ImportIssue[] = [];
  const errors: ImportIssue[] = [];

  let parsed: unknown;
  try {
    parsed = parseJsonSafe(jsonText.replace(/^\uFEFF/, ""));
  } catch (err) {
    errors.push({
      code: "INVALID_JSON",
      message: `Failed to parse Authy JSON: ${err instanceof Error ? err.message : String(err)}`,
    });
    return {
      format: "authy-json",
      items,
      warnings,
      errors,
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }

  let rawTokens: unknown[] = [];
  if (Array.isArray(parsed)) {
    rawTokens = parsed;
  } else if (parsed && typeof parsed === "object") {
    const obj = parsed as Record<string, unknown>;
    if (Array.isArray(obj.decrypted_authenticator_tokens)) {
      rawTokens = obj.decrypted_authenticator_tokens;
    } else if (Array.isArray(obj.authenticator_tokens)) {
      rawTokens = obj.authenticator_tokens;
    } else if (Array.isArray(obj.tokens)) {
      rawTokens = obj.tokens;
    } else {
      errors.push({
        code: "UNRECOGNIZED_AUTHY_SCHEMA",
        message: "JSON does not contain an Authy token array (expected decrypted_authenticator_tokens, authenticator_tokens, tokens, or array)",
      });
      return {
        format: "authy-json",
        items,
        warnings,
        errors,
        stats: { total: 0, imported: 0, skipped: 0 },
      };
    }
  }

  const includeTrashed = options?.includeTrashed ?? true;
  assertItemCount(rawTokens.length, "Authy import");

  for (let i = 0; i < rawTokens.length; i++) {
    const entry = rawTokens[i];
    if (!entry || typeof entry !== "object") {
      errors.push({
        code: "INVALID_TOKEN_ENTRY",
        message: "Token entry is not an object",
        sourceIndex: i,
      });
      continue;
    }

    const tok = entry as AuthyTokenRecord;
    const rawName = String(tok.name ?? tok.originalName ?? "").trim();
    const rawIssuer = String(tok.issuer ?? tok.account_type ?? "").trim();

    if (tok.deleted === true && !includeTrashed) {
      continue;
    }

    const uriField = typeof tok.uri === "string" ? tok.uri : typeof tok.otpauth === "string" ? tok.otpauth : "";
    if (uriField.trim().toLowerCase().startsWith("otpauth://")) {
      try {
        const parsedUri = parseOtpAuthUri(uriField);
        const issuer = parsedUri.issuer || truncate(rawIssuer, 256);
        const account = parsedUri.account || truncate(rawName, 256);
        const title = sanitizeTitle(
          rawName || (issuer && account ? `${issuer} (${account})` : issuer || account),
          "Authy Token"
        );
        items.push({
          id: makeId(options),
          type: "totp",
          title,
          favorite: false,
          tags: ["authy", "2fa"],
          created_at: now,
          updated_at: now,
          version: 1,
          deleted_at: tok.deleted === true ? now : null,
          notes: "",
          custom_fields: [],
          totp: {
            ...parsedUri.config,
            ...(issuer ? { issuer } : {}),
            ...(account ? { account } : {}),
          },
        });
        continue;
      } catch (err) {
        errors.push({
          code: "INVALID_OTPAUTH_URI",
          message: err instanceof Error ? err.message : String(err),
          sourceIndex: i,
          itemTitle: rawName || rawIssuer || undefined,
        });
        continue;
      }
    }

    const rawSecret = String(
      tok.decryptedSecret ?? tok.secret ?? tok.secret_seed ?? ""
    ).trim();

    if (!rawSecret) {
      errors.push({
        code: "MISSING_SECRET",
        message: "Authy token is missing decryptedSecret/secret (if exported encrypted, decrypt first)",
        sourceIndex: i,
        itemTitle: rawName || rawIssuer || undefined,
      });
      continue;
    }

    let secret: string;
    try {
      secret = normalizeBase32Secret(rawSecret);
    } catch (err) {
      errors.push({
        code: "INVALID_SECRET",
        message: err instanceof Error ? err.message : String(err),
        sourceIndex: i,
        itemTitle: rawName || rawIssuer || undefined,
      });
      continue;
    }

    const digitsNum = tok.digits !== undefined ? Number(tok.digits) : 6;
    if (digitsNum !== 6 && digitsNum !== 7 && digitsNum !== 8) {
      errors.push({
        code: "UNSUPPORTED_AUTHY_DIGITS",
        message: `Unsupported ${digitsNum}-digit OTP token (OpenPass v1 supports 6, 7, or 8 digits)`,
        sourceIndex: i,
        itemTitle: rawName || rawIssuer || undefined,
      });
      continue;
    }

    const periodNum = tok.period !== undefined ? Number(tok.period) : 30;
    if (!Number.isInteger(periodNum) || periodNum < 1 || periodNum > 300) {
      errors.push({
        code: "INVALID_PERIOD",
        message: `Invalid period: ${String(tok.period)}`,
        sourceIndex: i,
        itemTitle: rawName || rawIssuer || undefined,
      });
      continue;
    }

    let algorithm: OtpAlgorithm = "SHA1";
    try {
      algorithm = normalizeAlgorithm(
        typeof tok.algorithm === "string" ? tok.algorithm : null
      );
    } catch (err) {
      warnings.push({
        code: "UNSUPPORTED_ALGORITHM",
        message: `${err instanceof Error ? err.message : String(err)}; defaulted to SHA1`,
        sourceIndex: i,
        itemTitle: rawName || rawIssuer || undefined,
      });
    }

    let issuer = rawIssuer;
    let account = rawName;
    if (!issuer && rawName.includes(":")) {
      const idx = rawName.indexOf(":");
      issuer = rawName.slice(0, idx).trim();
      account = rawName.slice(idx + 1).trim();
    }

    const title = sanitizeTitle(
      rawName || (issuer && account ? `${issuer} (${account})` : issuer || account),
      "Authy Token"
    );

    const cleanIssuer = truncate(issuer, 256);
    const cleanAccount = truncate(account, 256);

    items.push({
      id: makeId(options),
      type: "totp",
      title,
      favorite: false,
      tags: ["authy", "2fa"],
      created_at: now,
      updated_at: now,
      version: 1,
      deleted_at: tok.deleted === true ? now : null,
      notes: "",
      custom_fields: [],
      totp: {
        type: "totp",
        secret,
        ...(cleanIssuer ? { issuer: cleanIssuer } : {}),
        ...(cleanAccount ? { account: cleanAccount } : {}),
        algorithm,
        digits: digitsNum,
        period: periodNum,
      },
    });
  }

  return {
    format: "authy-json",
    items,
    warnings,
    errors,
    stats: {
      total: rawTokens.length,
      imported: items.length,
      skipped: rawTokens.length - items.length,
    },
  };
}
