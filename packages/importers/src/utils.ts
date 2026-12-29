import type { CustomField, CustomFieldKind, ImportOptions } from "./types.js";
import {
  MAX_CSV_COLS,
  MAX_CSV_ROWS,
  MAX_FIELD_CHARS,
  MAX_ZIP_ENTRIES,
  MAX_ZIP_UNCOMPRESSED_BYTES,
} from "./limits.js";

const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const BASE32_RE = /^[A-Z2-7]+$/;

export function isUuidV4(value: unknown): value is string {
  return typeof value === "string" && UUID_V4_RE.test(value);
}

export function generateUuidV4(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID().toLowerCase();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function getNowIso(options?: ImportOptions): string {
  if (options?.now && UTC_ISO_RE.test(options.now)) {
    return options.now;
  }
  return new Date().toISOString();
}

export function makeId(options?: ImportOptions, candidate?: unknown): string {
  if (typeof candidate === "string") {
    const lower = candidate.trim().toLowerCase();
    if (isUuidV4(lower)) {
      return lower;
    }
  }
  return options?.generateId ? options.generateId() : generateUuidV4();
}

export function toUtcIso8601(value: unknown, fallback: string): string {
  if (value === null || value === undefined || value === "") {
    return fallback;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    // Heuristic: < 1e12 is epoch seconds, otherwise epoch milliseconds
    const ms = Math.abs(value) < 1e12 ? value * 1000 : value;
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) {
      return d.toISOString();
    }
    return fallback;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (!trimmed) return fallback;
    if (UTC_ISO_RE.test(trimmed)) return trimmed;
    if (/^\d{9,13}$/.test(trimmed)) {
      return toUtcIso8601(Number(trimmed), fallback);
    }
    const d = new Date(trimmed);
    if (!Number.isNaN(d.getTime())) {
      return d.toISOString();
    }
  }
  return fallback;
}

export function truncate(str: string, maxLen: number): string {
  if (str.length <= maxLen) return str;
  return str.slice(0, maxLen);
}

export function sanitizeTitle(raw: unknown, fallback = "Untitled"): string {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!s) return fallback;
  return truncate(s, 256);
}

export function sanitizeTags(rawTags: Iterable<unknown>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const tag of rawTags) {
    if (typeof tag !== "string") continue;
    const cleaned = truncate(tag.trim(), 64);
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    out.push(cleaned);
  }
  return out;
}

export function pushCustomField(
  fields: CustomField[],
  labelRaw: unknown,
  valueRaw: unknown,
  kind: CustomFieldKind = "text"
): void {
  const label = typeof labelRaw === "string" ? truncate(labelRaw.trim(), 128) : "";
  const value =
    valueRaw === null || valueRaw === undefined
      ? ""
      : truncate(String(valueRaw), MAX_FIELD_CHARS);
  if (!label || !value) return;
  fields.push({ label, value, kind });
}

/**
 * Normalize and strictly validate a Base32 (RFC 4648) OTP secret.
 * Strips ASCII whitespace, hyphens, and trailing '=' padding.
 */
export function normalizeBase32Secret(raw: string): string {
  const cleaned = raw
    .replace(/[\s-]+/g, "")
    .toUpperCase()
    .replace(/=+$/, "");
  if (cleaned.length < 8) {
    throw new Error("Base32 secret must be at least 8 characters after normalization");
  }
  if (!BASE32_RE.test(cleaned)) {
    throw new Error("Secret contains invalid Base32 characters (allowed: A-Z, 2-7)");
  }
  return cleaned;
}

export function parseCardExpiry(
  rawMonth: unknown,
  rawYear: unknown
): { exp_month: number; exp_year: number } {
  let month = typeof rawMonth === "number" ? rawMonth : Number.parseInt(String(rawMonth ?? ""), 10);
  let year = typeof rawYear === "number" ? rawYear : Number.parseInt(String(rawYear ?? ""), 10);

  if (!Number.isInteger(month) || month < 1 || month > 12) {
    month = 1;
  }
  if (Number.isInteger(year) && year >= 0 && year < 100) {
    year += 2000;
  }
  if (!Number.isInteger(year) || year < 2000 || year > 2200) {
    year = 2000;
  }
  return { exp_month: month, exp_year: year };
}

/**
 * RFC 4180 compliant CSV parser. Handles UTF-8 BOM, CRLF/LF,
 * quoted fields with embedded commas/newlines, and escaped "" quotes.
 */
export function parseCsv(input: string): string[][] {
  if (input.length > 16 * 1024 * 1024) {
    throw new Error("CSV import exceeds maximum allowed size");
  }
  const text = input.startsWith("\uFEFF") ? input.slice(1) : input;
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else {
      if (ch === '"') {
        if (field.length === 0) {
          inQuotes = true;
        } else {
          field += ch;
        }
      } else if (ch === ",") {
        row.push(field);
        field = "";
      } else if (ch === "\r") {
        if (text[i + 1] === "\n") {
          i++;
        }
        row.push(field);
        if (row.length > MAX_CSV_COLS) {
          throw new Error("CSV import exceeds maximum column count");
        }
        rows.push(row);
        if (rows.length > MAX_CSV_ROWS) {
          throw new Error("CSV import exceeds maximum row count");
        }
        row = [];
        field = "";
      } else if (ch === "\n") {
        row.push(field);
        if (row.length > MAX_CSV_COLS) {
          throw new Error("CSV import exceeds maximum column count");
        }
        rows.push(row);
        if (rows.length > MAX_CSV_ROWS) {
          throw new Error("CSV import exceeds maximum row count");
        }
        row = [];
        field = "";
      } else {
        field += ch;
        if (field.length > MAX_FIELD_CHARS * 4) {
          throw new Error("CSV field exceeds maximum allowed size");
        }
      }
    }
  }

  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }

  return rows.filter((r) => !(r.length === 1 && r[0] === ""));
}

export function escapeCsvCell(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

export function serializeCsv(headers: string[], rows: string[][]): string {
  const lines = [headers.map(escapeCsvCell).join(",")];
  for (const row of rows) {
    lines.push(row.map((cell) => escapeCsvCell(cell ?? "")).join(","));
  }
  return lines.join("\n") + "\n";
}

/**
 * Minimal zero-dependency ZIP entry reader for 1Password .1pux archives.
 * Supports Stored (method 0) and Deflate (method 8 via Web DecompressionStream).
 */
export async function extractZipEntry(
  bytes: Uint8Array,
  targetName: string
): Promise<Uint8Array | null> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const decoder = new TextDecoder("utf-8");

  // Find End of Central Directory record (0x06054b50)
  let eocdOffset = -1;
  const minOffset = Math.max(0, bytes.byteLength - 65557);
  for (let i = bytes.byteLength - 22; i >= minOffset; i--) {
    if (view.getUint32(i, true) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset < 0) {
    throw new Error("Invalid ZIP archive: End of Central Directory record not found");
  }

  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);
  if (totalEntries > MAX_ZIP_ENTRIES) {
    throw new Error("ZIP archive exceeds maximum entry count");
  }
  if (cdOffset >= bytes.byteLength) {
    throw new Error("Invalid ZIP archive: Central Directory offset out of range");
  }

  let pos = cdOffset;
  for (let i = 0; i < totalEntries; i++) {
    if (pos + 46 > bytes.byteLength || view.getUint32(pos, true) !== 0x02014b50) {
      throw new Error("Invalid ZIP archive: malformed Central Directory header");
    }
    const compressionMethod = view.getUint16(pos + 10, true);
    const compressedSize = view.getUint32(pos + 20, true);
    const uncompressedSize = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const localHeaderOffset = view.getUint32(pos + 42, true);

    const entryName = decoder.decode(bytes.subarray(pos + 46, pos + 46 + nameLen));
    pos += 46 + nameLen + extraLen + commentLen;

    if (entryName !== targetName) continue;
    if (entryName.includes("..") || entryName.startsWith("/") || entryName.includes("\\")) {
      throw new Error("ZIP entry path is not allowed");
    }
    if (uncompressedSize > MAX_ZIP_UNCOMPRESSED_BYTES) {
      throw new Error("ZIP entry exceeds maximum uncompressed size");
    }

    if (
      localHeaderOffset + 30 > bytes.byteLength ||
      view.getUint32(localHeaderOffset, true) !== 0x04034b50
    ) {
      throw new Error(`Invalid ZIP archive: malformed local header for ${targetName}`);
    }
    const localNameLen = view.getUint16(localHeaderOffset + 26, true);
    const localExtraLen = view.getUint16(localHeaderOffset + 28, true);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    if (dataStart + compressedSize > bytes.byteLength) {
      throw new Error(`Invalid ZIP archive: truncated entry data for ${targetName}`);
    }
    const compressed = bytes.subarray(dataStart, dataStart + compressedSize);

    if (compressionMethod === 0) {
      if (compressed.byteLength > MAX_ZIP_UNCOMPRESSED_BYTES) {
        throw new Error("ZIP entry exceeds maximum uncompressed size");
      }
      return new Uint8Array(compressed);
    }
    if (compressionMethod === 8) {
      const ds = new DecompressionStream("deflate-raw");
      const writer = ds.writable.getWriter();
      writer.write(new Uint8Array(compressed));
      writer.close();
      const chunks: Uint8Array[] = [];
      const reader = ds.readable.getReader();
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        total += value.byteLength;
        if (total > MAX_ZIP_UNCOMPRESSED_BYTES) {
          throw new Error("ZIP entry exceeds maximum uncompressed size");
        }
      }
      const out = new Uint8Array(total);
      let offset = 0;
      for (const chunk of chunks) {
        out.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return out;
    }
    throw new Error(`Unsupported ZIP compression method: ${compressionMethod}`);
  }

  return null;
}
