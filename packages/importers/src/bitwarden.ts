import type {
  CustomField,
  CustomFieldKind,
  ImportIssue,
  ImportOptions,
  ImportResult,
  LoginUrl,
  PasswordHistoryEntry,
  TotpConfig,
  UrlMatchMode,
  VaultItem,
} from "./types.js";
import { parseTotpField } from "./otpauth.js";
import {
  getNowIso,
  makeId,
  parseCardExpiry,
  pushCustomField,
  sanitizeTags,
  sanitizeTitle,
  toUtcIso8601,
  truncate,
} from "./utils.js";
import { assertItemCount, parseJsonSafe } from "./limits.js";

interface BitwardenExport {
  encrypted?: boolean;
  folders?: Array<{ id?: string; name?: string }>;
  collections?: Array<{ id?: string; name?: string }>;
  items?: Array<{
    id?: string;
    folderId?: string | null;
    collectionIds?: string[];
    type?: number;
    name?: string;
    notes?: string | null;
    favorite?: boolean;
    creationDate?: string;
    revisionDate?: string;
    deletedDate?: string | null;
    fields?: Array<{ name?: string; value?: string; type?: number }>;
    passwordHistory?: Array<{ password?: string; lastUsedDate?: string }>;
    login?: {
      username?: string | null;
      password?: string | null;
      totp?: string | null;
      uris?: Array<{ uri?: string | null; match?: number | null }>;
    };
    card?: {
      cardholderName?: string | null;
      brand?: string | null;
      number?: string | null;
      expMonth?: string | number | null;
      expYear?: string | number | null;
      code?: string | null;
    };
    identity?: {
      title?: string | null;
      firstName?: string | null;
      middleName?: string | null;
      lastName?: string | null;
      address1?: string | null;
      address2?: string | null;
      address3?: string | null;
      city?: string | null;
      state?: string | null;
      postalCode?: string | null;
      country?: string | null;
      email?: string | null;
      phone?: string | null;
      company?: string | null;
      username?: string | null;
    };
  }>;
}

function mapBitwardenUriMatch(match: number | null | undefined): UrlMatchMode {
  switch (match) {
    case 0:
      return "domain";
    case 1:
      return "host";
    case 2:
      return "starts_with";
    case 3:
      return "exact";
    case 5:
      return "never";
    default:
      return "domain";
  }
}

function mapBitwardenFieldKind(type: number | undefined): CustomFieldKind {
  return type === 1 ? "hidden" : "text";
}

/**
 * Import Bitwarden unencrypted JSON exports (Personal & Organization exports).
 * Preserves folders/collections as tags, URI match modes, password history,
 * custom fields, TOTP secrets, and soft-delete timestamps.
 */
export function importBitwardenJson(
  jsonText: string,
  options?: ImportOptions
): ImportResult {
  const now = getNowIso(options);
  const items: VaultItem[] = [];
  const warnings: ImportIssue[] = [];
  const errors: ImportIssue[] = [];

  let data: BitwardenExport;
  try {
    data = parseJsonSafe(jsonText.replace(/^\uFEFF/, "")) as BitwardenExport;
  } catch (err) {
    errors.push({
      code: "INVALID_JSON",
      message: `Failed to parse Bitwarden JSON: ${err instanceof Error ? err.message : String(err)}`,
    });
    return {
      format: "bitwarden-json",
      items,
      warnings,
      errors,
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }

  if (data.encrypted === true) {
    errors.push({
      code: "ENCRYPTED_BITWARDEN_EXPORT",
      message:
        "Bitwarden export is encrypted. Please export as unencrypted JSON (.json) from Bitwarden, import into OpenPass, and securely delete the temporary plaintext file.",
    });
    return {
      format: "bitwarden-json",
      items,
      warnings,
      errors,
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }

  if (!Array.isArray(data.items)) {
    errors.push({
      code: "INVALID_BITWARDEN_SCHEMA",
      message: "Bitwarden JSON is missing top-level 'items' array",
    });
    return {
      format: "bitwarden-json",
      items,
      warnings,
      errors,
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }

  const folderMap = new Map<string, string>();
  if (Array.isArray(data.folders)) {
    for (const f of data.folders) {
      if (f.id && f.name) folderMap.set(f.id, f.name);
    }
  }
  const collectionMap = new Map<string, string>();
  if (Array.isArray(data.collections)) {
    for (const c of data.collections) {
      if (c.id && c.name) collectionMap.set(c.id, c.name);
    }
  }

  const includeTrashed = options?.includeTrashed ?? true;
  assertItemCount(data.items.length, "Bitwarden import");

  for (let i = 0; i < data.items.length; i++) {
    const raw = data.items[i]!;
    const isDeleted = Boolean(raw.deletedDate);
    if (isDeleted && !includeTrashed) {
      continue;
    }

    const title = sanitizeTitle(raw.name, "Untitled");
    const created_at = toUtcIso8601(raw.creationDate, now);
    const updated_at = toUtcIso8601(raw.revisionDate, created_at);
    const deleted_at = isDeleted ? toUtcIso8601(raw.deletedDate, updated_at) : null;
    const favorite = Boolean(raw.favorite);
    const notes = typeof raw.notes === "string" ? raw.notes : "";

    const rawTags: string[] = [];
    if (raw.folderId && folderMap.has(raw.folderId)) {
      rawTags.push(folderMap.get(raw.folderId)!);
    }
    if (Array.isArray(raw.collectionIds)) {
      for (const cid of raw.collectionIds) {
        if (collectionMap.has(cid)) rawTags.push(collectionMap.get(cid)!);
      }
    }
    const tags = sanitizeTags(rawTags);

    const custom_fields: CustomField[] = [];
    if (Array.isArray(raw.fields)) {
      for (const f of raw.fields) {
        pushCustomField(custom_fields, f.name, f.value, mapBitwardenFieldKind(f.type));
      }
    }

    // Type 1: Login
    if (raw.type === 1) {
      const urls: LoginUrl[] = [];
      if (Array.isArray(raw.login?.uris)) {
        for (const u of raw.login.uris) {
          if (typeof u.uri === "string" && u.uri.trim()) {
            urls.push({
              uri: truncate(u.uri.trim(), 2048),
              match: mapBitwardenUriMatch(u.match),
            });
          }
        }
      }

      let totp: TotpConfig | undefined;
      const rawTotp = raw.login?.totp?.trim() ?? "";
      if (rawTotp) {
        try {
          totp = parseTotpField(rawTotp);
        } catch (err) {
          warnings.push({
            code: "INVALID_TOTP_FIELD",
            message: `Preserved non-standard TOTP as custom field: ${err instanceof Error ? err.message : String(err)}`,
            sourceIndex: i,
            itemTitle: title,
          });
          pushCustomField(custom_fields, "Unparsed OTP", rawTotp, "hidden");
        }
      }

      const password_history: PasswordHistoryEntry[] = [];
      if (Array.isArray(raw.passwordHistory)) {
        for (const ph of raw.passwordHistory) {
          if (typeof ph.password === "string" && ph.password.length > 0) {
            password_history.push({
              password: ph.password,
              changed_at: toUtcIso8601(ph.lastUsedDate, updated_at),
            });
          }
        }
      }

      items.push({
        id: makeId(options, raw.id),
        type: "login",
        title,
        favorite,
        tags,
        created_at,
        updated_at,
        version: 1,
        deleted_at,
        notes,
        custom_fields,
        login: {
          username: truncate(raw.login?.username ?? "", 512),
          password: truncate(raw.login?.password ?? "", 4096),
          urls,
          password_history,
        },
        ...(totp ? { totp } : {}),
      });
      continue;
    }

    // Type 2: Secure Note
    if (raw.type === 2) {
      items.push({
        id: makeId(options, raw.id),
        type: "note",
        title,
        favorite,
        tags,
        created_at,
        updated_at,
        version: 1,
        deleted_at,
        notes: "",
        custom_fields,
        note: { content: notes },
      });
      continue;
    }

    // Type 3: Card
    if (raw.type === 3) {
      const { exp_month, exp_year } = parseCardExpiry(
        raw.card?.expMonth,
        raw.card?.expYear
      );
      items.push({
        id: makeId(options, raw.id),
        type: "card",
        title,
        favorite,
        tags,
        created_at,
        updated_at,
        version: 1,
        deleted_at,
        notes,
        custom_fields,
        card: {
          holder_name: truncate(raw.card?.cardholderName ?? "", 256),
          number: truncate(raw.card?.number ?? "", 32),
          exp_month,
          exp_year,
          cvv: truncate(raw.card?.code ?? "", 8),
          brand: truncate(raw.card?.brand ?? "", 64),
        },
      });
      continue;
    }

    // Type 4: Identity
    if (raw.type === 4) {
      const id = raw.identity;
      const fullName = [id?.firstName, id?.middleName, id?.lastName]
        .map((s) => (typeof s === "string" ? s.trim() : ""))
        .filter(Boolean)
        .join(" ");
      const address = [
        id?.address1,
        id?.address2,
        id?.address3,
        id?.city,
        id?.state,
        id?.postalCode,
        id?.country,
      ]
        .map((s) => (typeof s === "string" ? s.trim() : ""))
        .filter(Boolean)
        .join(", ");

      if (id?.username) pushCustomField(custom_fields, "Username", id.username, "text");

      items.push({
        id: makeId(options, raw.id),
        type: "identity",
        title,
        favorite,
        tags,
        created_at,
        updated_at,
        version: 1,
        deleted_at,
        notes,
        custom_fields,
        identity: {
          full_name: truncate(fullName || title, 256),
          email: truncate(id?.email ?? "", 512),
          phone: truncate(id?.phone ?? "", 64),
          address: truncate(address, 1024),
          ...(id?.company ? { company: truncate(id.company, 256) } : {}),
        },
      });
      continue;
    }

    warnings.push({
      code: "UNSUPPORTED_BITWARDEN_ITEM_TYPE",
      message: `Skipped unsupported Bitwarden item type: ${String(raw.type)}`,
      sourceIndex: i,
      itemTitle: title,
    });
  }

  return {
    format: "bitwarden-json",
    items,
    warnings,
    errors,
    stats: {
      total: data.items.length,
      imported: items.length,
      skipped: data.items.length - items.length,
    },
  };
}
