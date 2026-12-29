export const MAX_IMPORT_TEXT_CHARS = 16 * 1024 * 1024;
export const MAX_IMPORT_BYTES = 32 * 1024 * 1024;
export const MAX_IMPORT_ITEMS = 50_000;
export const MAX_CSV_ROWS = 50_000;
export const MAX_CSV_COLS = 256;
export const MAX_ZIP_ENTRIES = 4_096;
export const MAX_ZIP_UNCOMPRESSED_BYTES = 32 * 1024 * 1024;
export const MAX_OTPAUTH_URI_CHARS = 2_048;
export const MAX_FIELD_CHARS = 16_384;

const FORBIDDEN_KEYS = new Set(["__proto__", "prototype", "constructor"]);

export function assertImportTextSize(text: string, label = "import"): void {
  if (text.length > MAX_IMPORT_TEXT_CHARS) {
    throw new Error(`${label} exceeds maximum allowed size`);
  }
}

export function assertImportByteSize(bytes: Uint8Array, label = "import"): void {
  if (bytes.byteLength > MAX_IMPORT_BYTES) {
    throw new Error(`${label} exceeds maximum allowed size`);
  }
}

export function assertItemCount(count: number, label = "import"): void {
  if (count > MAX_IMPORT_ITEMS) {
    throw new Error(`${label} exceeds maximum item count (${MAX_IMPORT_ITEMS})`);
  }
}

/**
 * JSON.parse that rejects prototype-pollution keys.
 */
export function parseJsonSafe(text: string): unknown {
  assertImportTextSize(text, "JSON import");
  return JSON.parse(text, (key, value) => {
    if (FORBIDDEN_KEYS.has(key)) {
      throw new Error(`Rejected forbidden object key: ${key}`);
    }
    return value;
  });
}
