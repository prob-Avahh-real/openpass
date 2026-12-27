import type { UrlMatchMode, VaultItem, VaultPayload } from "./types.js";
import { formatOtpAuthUri } from "./otpauth.js";
import { serializeCsv } from "./utils.js";

/**
 * Export an OpenPass VaultPayload as pretty-printed canonical JSON.
 */
export function exportOpenPassPlaintext(vault: VaultPayload): string {
  return JSON.stringify(vault, null, 2) + "\n";
}

/**
 * Export all TOTP/HOTP secrets (both standalone `totp` items and `login` items with `item.totp`)
 * as a newline-separated list of standard otpauth:// URIs.
 */
export function exportOtpAuthUris(
  items: VaultItem[],
  options?: { includeDeleted?: boolean }
): string {
  const includeDeleted = options?.includeDeleted ?? false;
  const uris: string[] = [];

  for (const item of items) {
    if (!includeDeleted && item.deleted_at) continue;
    if (!item.totp) continue;

    const fallbackIssuer = item.totp.issuer || item.title;
    const fallbackAccount =
      item.totp.account || item.login?.username || item.login?.email || item.title;
    uris.push(formatOtpAuthUri(item.totp, fallbackIssuer, fallbackAccount));
  }

  return uris.join("\n") + (uris.length > 0 ? "\n" : "");
}

function toBitwardenUriMatch(match: UrlMatchMode | undefined): number {
  switch (match) {
    case "host":
      return 1;
    case "starts_with":
      return 2;
    case "exact":
      return 3;
    case "never":
      return 5;
    case "domain":
    default:
      return 0;
  }
}

/**
 * Export OpenPass VaultItems to Bitwarden-compatible unencrypted JSON.
 */
export function exportBitwardenJson(
  items: VaultItem[],
  options?: { includeDeleted?: boolean }
): string {
  const includeDeleted = options?.includeDeleted ?? false;
  const activeItems = items.filter((it) => includeDeleted || !it.deleted_at);

  const folderNameToId = new Map<string, string>();
  const folders: Array<{ id: string; name: string }> = [];
  let folderCounter = 1;

  for (const it of activeItems) {
    const firstTag = it.tags?.[0];
    if (firstTag && !folderNameToId.has(firstTag)) {
      const id = `00000000-0000-4000-8000-${String(folderCounter++).padStart(12, "0")}`;
      folderNameToId.set(firstTag, id);
      folders.push({ id, name: firstTag });
    }
  }

  const bwItems = activeItems.map((it) => {
    const firstTag = it.tags?.[0];
    const folderId = firstTag ? (folderNameToId.get(firstTag) ?? null) : null;
    const fields = (it.custom_fields ?? []).map((cf) => ({
      name: cf.label,
      value: cf.value,
      type: cf.kind === "hidden" ? 1 : 0,
    }));

    const base = {
      id: it.id,
      folderId,
      name: it.title,
      notes: it.type === "note" ? (it.note?.content ?? it.notes ?? "") : it.notes || null,
      favorite: Boolean(it.favorite),
      creationDate: it.created_at,
      revisionDate: it.updated_at,
      deletedDate: it.deleted_at ?? null,
      ...(fields.length > 0 ? { fields } : {}),
    };

    if (it.type === "login" && it.login) {
      return {
        ...base,
        type: 1,
        login: {
          username: it.login.username || null,
          password: it.login.password || null,
          totp: it.totp
            ? formatOtpAuthUri(it.totp, it.title, it.login.username || it.title)
            : null,
          uris: (it.login.urls ?? []).map((u) => ({
            uri: u.uri,
            match: toBitwardenUriMatch(u.match),
          })),
        },
        passwordHistory: (it.login.password_history ?? []).map((ph) => ({
          password: ph.password,
          lastUsedDate: ph.changed_at,
        })),
      };
    }

    if (it.type === "totp" && it.totp) {
      return {
        ...base,
        type: 1,
        login: {
          username: it.totp.account || null,
          password: null,
          totp: formatOtpAuthUri(it.totp, it.title, it.totp.account || it.title),
          uris: [],
        },
      };
    }

    if (it.type === "card" && it.card) {
      return {
        ...base,
        type: 3,
        card: {
          cardholderName: it.card.holder_name || null,
          brand: it.card.brand || null,
          number: it.card.number || null,
          expMonth: it.card.exp_month ? String(it.card.exp_month) : null,
          expYear: it.card.exp_year ? String(it.card.exp_year) : null,
          code: it.card.cvv || null,
        },
      };
    }

    if (it.type === "identity" && it.identity) {
      const parts = (it.identity.full_name ?? "").trim().split(/\s+/);
      return {
        ...base,
        type: 4,
        identity: {
          firstName: parts[0] ?? "",
          lastName: parts.slice(1).join(" "),
          email: it.identity.email || null,
          phone: it.identity.phone || null,
          address1: it.identity.address || null,
          company: it.identity.company || null,
        },
      };
    }

    return {
      ...base,
      type: 2,
      secureNote: { type: 0 },
    };
  });

  return JSON.stringify({ encrypted: false, folders, items: bwItems }, null, 2) + "\n";
}

/**
 * Export OpenPass VaultItems to 1Password-compatible CSV.
 */
export function exportOnePasswordCsv(
  items: VaultItem[],
  options?: { includeDeleted?: boolean }
): string {
  const includeDeleted = options?.includeDeleted ?? false;
  const headers = [
    "Title",
    "Url",
    "Username",
    "Password",
    "OTPAuth",
    "Favorite",
    "Tags",
    "Type",
    "Notes",
  ];

  const rows: string[][] = [];
  for (const it of items) {
    if (!includeDeleted && it.deleted_at) continue;

    if (it.type === "login" && it.login) {
      rows.push([
        it.title,
        (it.login.urls ?? []).map((u) => u.uri).join(";"),
        it.login.username ?? "",
        it.login.password ?? "",
        it.totp
          ? formatOtpAuthUri(it.totp, it.title, it.login.username || it.title)
          : "",
        it.favorite ? "true" : "false",
        (it.tags ?? []).join(";"),
        "Login",
        it.notes ?? "",
      ]);
    } else if (it.type === "totp" && it.totp) {
      rows.push([
        it.title,
        "",
        it.totp.account ?? "",
        "",
        formatOtpAuthUri(it.totp, it.title, it.totp.account || it.title),
        it.favorite ? "true" : "false",
        (it.tags ?? []).join(";"),
        "Login",
        it.notes ?? "",
      ]);
    } else if (it.type === "note" && it.note) {
      rows.push([
        it.title,
        "",
        "",
        "",
        "",
        it.favorite ? "true" : "false",
        (it.tags ?? []).join(";"),
        "Secure Note",
        it.note.content,
      ]);
    }
  }

  return serializeCsv(headers, rows);
}
