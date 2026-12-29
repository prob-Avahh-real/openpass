import type {
  CustomField,
  ImportIssue,
  ImportOptions,
  ImportResult,
  LoginUrl,
  PasswordHistoryEntry,
  TotpConfig,
  VaultItem,
} from "./types.js";
import { parseTotpField } from "./otpauth.js";
import {
  extractZipEntry,
  getNowIso,
  makeId,
  parseCardExpiry,
  parseCsv,
  pushCustomField,
  sanitizeTags,
  sanitizeTitle,
  toUtcIso8601,
  truncate,
} from "./utils.js";
import { assertImportByteSize, assertItemCount, parseJsonSafe } from "./limits.js";

/**
 * Import 1Password CSV exports (supports 1Password 7 & 8 column naming variants).
 * Preserves unknown columns as custom_fields for lossless migration.
 */
export function importOnePasswordCsv(
  csvText: string,
  options?: ImportOptions
): ImportResult {
  const now = getNowIso(options);
  const items: VaultItem[] = [];
  const warnings: ImportIssue[] = [];
  const errors: ImportIssue[] = [];

  const rows = parseCsv(csvText);
  if (rows.length < 2) {
    return {
      format: "onepassword-csv",
      items,
      warnings,
      errors,
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }

  const rawHeaders = rows[0]!.map((h) => h.trim());
  const normHeaders = rawHeaders.map((h) => h.toLowerCase());

  const findCol = (...candidates: string[]): number => {
    for (const c of candidates) {
      const idx = normHeaders.indexOf(c);
      if (idx !== -1) return idx;
    }
    return -1;
  };

  const colTitle = findCol("title", "name");
  const colUrl = findCol("url", "website", "urls");
  const colUsername = findCol("username", "login", "email");
  const colPassword = findCol("password");
  const colOtp = findCol("otpauth", "one-time password", "totp", "otp");
  const colNotes = findCol("notes", "notesplain", "note");
  const colType = findCol("type", "category");
  const colTags = findCol("tags", "tag");
  const colFavorite = findCol("favorite", "fav");

  const knownCols = new Set(
    [
      colTitle,
      colUrl,
      colUsername,
      colPassword,
      colOtp,
      colNotes,
      colType,
      colTags,
      colFavorite,
    ].filter((i) => i >= 0)
  );

  const dataRows = rows.slice(1);
  assertItemCount(dataRows.length, "1Password CSV import");

  for (let i = 0; i < dataRows.length; i++) {
    const row = dataRows[i]!;
    const get = (idx: number): string => (idx >= 0 ? (row[idx] ?? "").trim() : "");

    const rawTitle = get(colTitle);
    const rawUrl = get(colUrl);
    const username = truncate(get(colUsername), 512);
    const password = truncate(get(colPassword), 4096);
    const rawOtp = get(colOtp);
    const notes = colNotes >= 0 ? (row[colNotes] ?? "") : "";
    const rawType = get(colType).toLowerCase();
    const rawTags = get(colTags);
    const rawFav = get(colFavorite).toLowerCase();

    if (!rawTitle && !username && !password && !rawUrl && !rawOtp && !notes.trim()) {
      continue;
    }

    const title = sanitizeTitle(rawTitle || rawUrl || username, "Untitled");
    const tags = sanitizeTags(
      rawTags ? rawTags.split(/[;,]/).map((t) => t.trim()) : []
    );
    const favorite = rawFav === "true" || rawFav === "1" || rawFav === "yes";

    const custom_fields: CustomField[] = [];
    for (let c = 0; c < rawHeaders.length; c++) {
      if (knownCols.has(c)) continue;
      const cell = (row[c] ?? "").trim();
      if (cell) {
        pushCustomField(custom_fields, rawHeaders[c], cell, "text");
      }
    }

    let totp: TotpConfig | undefined;
    if (rawOtp) {
      try {
        totp = parseTotpField(rawOtp);
      } catch (err) {
        warnings.push({
          code: "INVALID_TOTP_FIELD",
          message: `Preserved invalid TOTP as custom field: ${err instanceof Error ? err.message : String(err)}`,
          sourceIndex: i + 2,
          itemTitle: title,
        });
        pushCustomField(custom_fields, "Unparsed OTP", rawOtp, "hidden");
      }
    }

    if (
      rawType === "secure note" ||
      rawType === "note" ||
      (!username && !password && !rawUrl && !totp && notes.trim().length > 0)
    ) {
      items.push({
        id: makeId(options),
        type: "note",
        title,
        favorite,
        tags,
        created_at: now,
        updated_at: now,
        version: 1,
        deleted_at: null,
        notes: "",
        custom_fields,
        note: { content: notes },
      });
      continue;
    }

    const urls: LoginUrl[] = rawUrl
      ? rawUrl
          .split(/[\n;]/)
          .map((u) => u.trim())
          .filter(Boolean)
          .map((uri) => ({ uri: truncate(uri, 2048), match: "domain" as const }))
      : [];

    items.push({
      id: makeId(options),
      type: "login",
      title,
      favorite,
      tags,
      created_at: now,
      updated_at: now,
      version: 1,
      deleted_at: null,
      notes,
      custom_fields,
      login: {
        username,
        password,
        urls,
        password_history: [],
      },
      ...(totp ? { totp } : {}),
    });
  }

  return {
    format: "onepassword-csv",
    items,
    warnings,
    errors,
    stats: {
      total: dataRows.length,
      imported: items.length,
      skipped: dataRows.length - items.length,
    },
  };
}

interface OnePuxField {
  title?: string;
  id?: string;
  value?: Record<string, unknown>;
}

interface OnePuxSection {
  title?: string;
  fields?: OnePuxField[];
}

interface OnePuxItem {
  uuid?: string;
  favIndex?: number;
  createdAt?: number;
  updatedAt?: number;
  state?: string;
  trashed?: boolean;
  categoryUuid?: string;
  overview?: {
    title?: string;
    url?: string;
    urls?: Array<{ url?: string; label?: string }>;
    tags?: string[];
  };
  details?: {
    loginFields?: Array<{
      value?: string;
      id?: string;
      name?: string;
      fieldType?: string;
      designation?: string;
    }>;
    notesPlain?: string;
    sections?: OnePuxSection[];
    passwordHistory?: Array<{ value?: string; time?: number }>;
  };
}

interface OnePuxData {
  accounts?: Array<{
    vaults?: Array<{
      attrs?: { name?: string };
      items?: OnePuxItem[];
    }>;
  }>;
}

function extract1PuxFieldValue(
  valObj: Record<string, unknown> | undefined
): { text: string; typeKey: string } {
  if (!valObj || typeof valObj !== "object") {
    return { text: "", typeKey: "string" };
  }
  const keys = Object.keys(valObj);
  if (keys.length === 0) return { text: "", typeKey: "string" };
  const key = keys[0]!;
  const inner = valObj[key];
  if (inner === null || inner === undefined) {
    return { text: "", typeKey: key };
  }
  if (typeof inner === "string" || typeof inner === "number" || typeof inner === "boolean") {
    return { text: String(inner), typeKey: key };
  }
  if (typeof inner === "object") {
    const parts = Object.values(inner as Record<string, unknown>)
      .map((v) => (typeof v === "string" ? v.trim() : ""))
      .filter(Boolean);
    return { text: parts.join(", "), typeKey: key };
  }
  return { text: "", typeKey: key };
}

/**
 * Import 1Password .1pux `export.data` JSON string directly.
 */
export function importOnePassword1PuxJson(
  jsonText: string,
  options?: ImportOptions
): ImportResult {
  const now = getNowIso(options);
  const items: VaultItem[] = [];
  const warnings: ImportIssue[] = [];
  const errors: ImportIssue[] = [];

  let data: OnePuxData;
  try {
    data = parseJsonSafe(jsonText.replace(/^\uFEFF/, "")) as OnePuxData;
  } catch (err) {
    errors.push({
      code: "INVALID_JSON",
      message: `Failed to parse 1PUX export.data JSON: ${err instanceof Error ? err.message : String(err)}`,
    });
    return {
      format: "onepassword-1pux-json",
      items,
      warnings,
      errors,
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }

  if (!Array.isArray(data?.accounts)) {
    errors.push({
      code: "INVALID_1PUX_STRUCTURE",
      message: "Missing top-level 'accounts' array in 1PUX export.data",
    });
    return {
      format: "onepassword-1pux-json",
      items,
      warnings,
      errors,
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }

  const includeTrashed = options?.includeTrashed ?? true;
  let total = 0;

  for (const account of data.accounts) {
    const vaults = Array.isArray(account.vaults) ? account.vaults : [];
    for (const vault of vaults) {
      const vaultName = vault.attrs?.name?.trim() ?? "";
      const vaultItems = Array.isArray(vault.items) ? vault.items : [];

      for (const raw of vaultItems) {
        total++;
        assertItemCount(total, "1Password 1PUX import");
        const isDeleted = raw.trashed === true || raw.state === "archived";
        if (isDeleted && !includeTrashed) {
          continue;
        }

        const title = sanitizeTitle(raw.overview?.title, "Untitled");
        const created_at = toUtcIso8601(raw.createdAt, now);
        const updated_at = toUtcIso8601(raw.updatedAt, created_at);
        const deleted_at = isDeleted ? updated_at : null;
        const favorite = typeof raw.favIndex === "number" && raw.favIndex > 0;
        const rawTags = [
          ...(Array.isArray(raw.overview?.tags) ? raw.overview.tags : []),
          ...(vaultName && vaultName.toLowerCase() !== "personal" ? [vaultName] : []),
        ];
        const tags = sanitizeTags(rawTags);
        const notes = typeof raw.details?.notesPlain === "string" ? raw.details.notesPlain : "";
        const category = raw.categoryUuid ?? "001";

        const custom_fields: CustomField[] = [];
        let totp: TotpConfig | undefined;
        const sectionFieldMap = new Map<string, string>();

        const sections = Array.isArray(raw.details?.sections) ? raw.details.sections : [];
        for (const sec of sections) {
          const fields = Array.isArray(sec.fields) ? sec.fields : [];
          for (const field of fields) {
            const { text, typeKey } = extract1PuxFieldValue(field.value);
            if (!text) continue;

            const fid = (field.id ?? "").toLowerCase();
            const ftitle = field.title?.trim() || field.id?.trim() || "Field";

            if (typeKey === "totp" || fid.startsWith("totp_") || text.toLowerCase().startsWith("otpauth://")) {
              if (!totp) {
                try {
                  totp = parseTotpField(text);
                  continue;
                } catch (err) {
                  warnings.push({
                    code: "INVALID_TOTP_FIELD",
                    message: `Preserved invalid TOTP in custom_fields: ${err instanceof Error ? err.message : String(err)}`,
                    itemTitle: title,
                  });
                }
              }
            }

            sectionFieldMap.set(fid, text);

            const kind =
              typeKey === "concealed" || typeKey === "totp"
                ? "hidden"
                : typeKey === "url"
                  ? "url"
                  : typeKey === "email"
                    ? "email"
                    : "text";

            pushCustomField(custom_fields, ftitle, text, kind);
          }
        }

        // Category 002: Credit Card
        if (category === "002") {
          const expiryRaw = sectionFieldMap.get("expiry") ?? "";
          let expMonthRaw: string | number = "";
          let expYearRaw: string | number = "";
          if (/^\d{6}$/.test(expiryRaw)) {
            expYearRaw = expiryRaw.slice(0, 4);
            expMonthRaw = expiryRaw.slice(4, 6);
          } else if (expiryRaw.includes("/")) {
            const [m, y] = expiryRaw.split("/");
            expMonthRaw = m ?? "";
            expYearRaw = y ?? "";
          }
          const { exp_month, exp_year } = parseCardExpiry(expMonthRaw, expYearRaw);
          const consumedCardIds = new Set(["cardholder", "ccnum", "expiry", "cvv", "type"]);
          const remainingFields = custom_fields.filter(
            (f) => !consumedCardIds.has(f.label.toLowerCase())
          );

          items.push({
            id: makeId(options, raw.uuid),
            type: "card",
            title,
            favorite,
            tags,
            created_at,
            updated_at,
            version: 1,
            deleted_at,
            notes,
            custom_fields: remainingFields,
            card: {
              holder_name: truncate(sectionFieldMap.get("cardholder") ?? "", 256),
              number: truncate(sectionFieldMap.get("ccnum") ?? "", 32),
              exp_month,
              exp_year,
              cvv: truncate(sectionFieldMap.get("cvv") ?? "", 8),
              brand: truncate(sectionFieldMap.get("type") ?? "", 64),
            },
          });
          continue;
        }

        // Category 003: Secure Note
        if (category === "003") {
          items.push({
            id: makeId(options, raw.uuid),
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

        // Category 004: Identity
        if (category === "004") {
          const fullName = [
            sectionFieldMap.get("firstname") ?? "",
            sectionFieldMap.get("initial") ?? "",
            sectionFieldMap.get("lastname") ?? "",
          ]
            .map((s) => s.trim())
            .filter(Boolean)
            .join(" ");

          items.push({
            id: makeId(options, raw.uuid),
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
              email: truncate(sectionFieldMap.get("email") ?? "", 512),
              phone: truncate(
                sectionFieldMap.get("cellphone") ??
                  sectionFieldMap.get("defphone") ??
                  sectionFieldMap.get("homephone") ??
                  "",
                64
              ),
              address: truncate(sectionFieldMap.get("address") ?? "", 1024),
              ...(sectionFieldMap.get("company")
                ? { company: truncate(sectionFieldMap.get("company")!, 256) }
                : {}),
            },
          });
          continue;
        }

        // Default (001 Login, 005 Password, and other credential categories)
        let username = "";
        let password = "";
        const loginFields = Array.isArray(raw.details?.loginFields)
          ? raw.details.loginFields
          : [];
        for (const lf of loginFields) {
          const val = typeof lf.value === "string" ? lf.value : "";
          if (!val) continue;
          if (lf.designation === "username" && !username) {
            username = truncate(val, 512);
          } else if (lf.designation === "password" && !password) {
            password = truncate(val, 4096);
          } else {
            pushCustomField(
              custom_fields,
              lf.name || lf.id || "Field",
              val,
              lf.fieldType === "P" ? "hidden" : "text"
            );
          }
        }

        const urlSet = new Set<string>();
        const urls: LoginUrl[] = [];
        const addUrl = (u: unknown) => {
          if (typeof u !== "string") return;
          const clean = truncate(u.trim(), 2048);
          if (!clean || urlSet.has(clean)) return;
          urlSet.add(clean);
          urls.push({ uri: clean, match: "domain" });
        };
        if (Array.isArray(raw.overview?.urls)) {
          for (const u of raw.overview.urls) addUrl(u.url);
        }
        addUrl(raw.overview?.url);

        const password_history: PasswordHistoryEntry[] = [];
        if (Array.isArray(raw.details?.passwordHistory)) {
          for (const ph of raw.details.passwordHistory) {
            if (typeof ph.value === "string" && ph.value.length > 0) {
              password_history.push({
                password: ph.value,
                changed_at: toUtcIso8601(ph.time, updated_at),
              });
            }
          }
        }

        items.push({
          id: makeId(options, raw.uuid),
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
            username,
            password,
            urls,
            password_history,
          },
          ...(totp ? { totp } : {}),
        });
      }
    }
  }

  return {
    format: "onepassword-1pux-json",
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

/**
 * Import a binary 1Password .1pux ZIP archive (extracts export.data in memory).
 */
export async function importOnePassword1Pux(
  archiveBytes: Uint8Array | ArrayBuffer,
  options?: ImportOptions
): Promise<ImportResult> {
  const bytes =
    archiveBytes instanceof Uint8Array
      ? archiveBytes
      : new Uint8Array(archiveBytes);
  assertImportByteSize(bytes, "1Password .1pux import");

  try {
    const entry = await extractZipEntry(bytes, "export.data");
    if (!entry) {
      return {
        format: "onepassword-1pux",
        items: [],
        warnings: [],
        errors: [
          {
            code: "MISSING_EXPORT_DATA",
            message: "Archive is a valid ZIP but does not contain 'export.data'",
          },
        ],
        stats: { total: 0, imported: 0, skipped: 0 },
      };
    }
    const jsonText = new TextDecoder("utf-8").decode(entry);
    const res = importOnePassword1PuxJson(jsonText, options);
    return { ...res, format: "onepassword-1pux" };
  } catch (err) {
    return {
      format: "onepassword-1pux",
      items: [],
      warnings: [],
      errors: [
        {
          code: "INVALID_1PUX_ARCHIVE",
          message: err instanceof Error ? err.message : String(err),
        },
      ],
      stats: { total: 0, imported: 0, skipped: 0 },
    };
  }
}
