import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { deflateRawSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import {
  deduplicateImportedItems,
  detectImportFormat,
  exportBitwardenJson,
  exportOnePasswordCsv,
  exportOpenPassPlaintext,
  exportOtpAuthUris,
  formatOtpAuthUri,
  importAuto,
  importAuthyJson,
  importBitwardenJson,
  importOnePassword1Pux,
  importOnePassword1PuxJson,
  importOnePasswordCsv,
  importOtpAuthList,
  parseOtpAuthUri,
  type VaultItem,
} from "../src/index.js";

const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const UTC_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const BASE32_RE = /^[A-Z2-7]{8,}$/;

const ALLOWED_ITEM_KEYS = new Set([
  "id",
  "type",
  "title",
  "folder_id",
  "favorite",
  "tags",
  "created_at",
  "updated_at",
  "version",
  "deleted_at",
  "notes",
  "custom_fields",
  "login",
  "totp",
  "note",
  "card",
  "identity",
  "ssh_key",
]);

const ALLOWED_LOGIN_KEYS = new Set([
  "username",
  "email",
  "password",
  "urls",
  "password_history",
]);

const ALLOWED_TOTP_KEYS = new Set([
  "type",
  "secret",
  "issuer",
  "account",
  "algorithm",
  "digits",
  "period",
  "counter",
]);

const ALLOWED_CARD_KEYS = new Set([
  "holder_name",
  "number",
  "brand",
  "exp_month",
  "exp_year",
  "cvv",
]);

function assertVaultItemSchema(item: VaultItem): void {
  for (const key of Object.keys(item)) {
    expect(ALLOWED_ITEM_KEYS.has(key), `unexpected VaultItem key: ${key}`).toBe(true);
  }
  expect(item.id).toMatch(UUID_V4_RE);
  expect(item.title.length).toBeGreaterThanOrEqual(1);
  expect(item.title.length).toBeLessThanOrEqual(256);
  if (item.tags) {
    expect(new Set(item.tags).size).toBe(item.tags.length);
  }
  expect(item.created_at).toMatch(UTC_ISO_RE);
  expect(item.updated_at).toMatch(UTC_ISO_RE);
  expect(item.version).toBeGreaterThanOrEqual(1);
  if (item.deleted_at !== null && item.deleted_at !== undefined) {
    expect(item.deleted_at).toMatch(UTC_ISO_RE);
  }

  if (item.login) {
    for (const key of Object.keys(item.login)) {
      expect(ALLOWED_LOGIN_KEYS.has(key), `unexpected LoginData key: ${key}`).toBe(true);
    }
  }
  if (item.totp) {
    for (const key of Object.keys(item.totp)) {
      expect(ALLOWED_TOTP_KEYS.has(key), `unexpected TotpConfig key: ${key}`).toBe(true);
    }
    expect(item.totp.secret).toMatch(BASE32_RE);
  }
  if (item.card) {
    for (const key of Object.keys(item.card)) {
      expect(ALLOWED_CARD_KEYS.has(key), `unexpected CardData key: ${key}`).toBe(true);
    }
    if (item.card.exp_month !== undefined) {
      expect(item.card.exp_month).toBeGreaterThanOrEqual(1);
      expect(item.card.exp_month).toBeLessThanOrEqual(12);
    }
    if (item.card.exp_year !== undefined) {
      expect(item.card.exp_year).toBeGreaterThanOrEqual(2000);
      expect(item.card.exp_year).toBeLessThanOrEqual(2200);
    }
  }
}

/** Build a real ZIP buffer containing a single file (method 0 or 8) for .1pux tests. */
function makeSingleFileZip(filename: string, content: string, deflate = true): Uint8Array {
  const nameBytes = Buffer.from(filename, "utf8");
  const rawBytes = Buffer.from(content, "utf8");
  const compBytes = deflate ? deflateRawSync(rawBytes) : rawBytes;
  const method = deflate ? 8 : 0;

  const local = Buffer.alloc(30 + nameBytes.length);
  local.writeUInt32LE(0x04034b50, 0);
  local.writeUInt16LE(20, 4);
  local.writeUInt16LE(method, 8);
  local.writeUInt32LE(compBytes.length, 18);
  local.writeUInt32LE(rawBytes.length, 22);
  local.writeUInt16LE(nameBytes.length, 26);
  nameBytes.copy(local, 30);

  const cdOffset = local.length + compBytes.length;
  const cd = Buffer.alloc(46 + nameBytes.length);
  cd.writeUInt32LE(0x02014b50, 0);
  cd.writeUInt16LE(20, 4);
  cd.writeUInt16LE(20, 6);
  cd.writeUInt16LE(method, 10);
  cd.writeUInt32LE(compBytes.length, 20);
  cd.writeUInt32LE(rawBytes.length, 24);
  cd.writeUInt16LE(nameBytes.length, 28);
  cd.writeUInt32LE(0, 42);
  nameBytes.copy(cd, 46);

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);

  return new Uint8Array(Buffer.concat([local, compBytes, cd, eocd]));
}

describe("Golden Test Vectors: specs/test-vectors/totp.json", () => {
  const vectorPath = resolve(process.cwd(), "../../specs/test-vectors/totp.json");
  const vectors = JSON.parse(readFileSync(vectorPath, "utf8")) as {
    otpauth_uri_cases: Array<{
      id: string;
      uri: string;
      expected: {
        type: "totp" | "hotp";
        issuer: string;
        account: string;
        secret: string;
        algorithm: "SHA1" | "SHA256" | "SHA512";
        digits: 6 | 7 | 8;
        period?: number;
        counter?: number;
      };
    }>;
    otpauth_negative_cases: Array<{
      id: string;
      uri: string;
      must_fail: boolean;
    }>;
  };

  for (const tc of vectors.otpauth_uri_cases) {
    it(`parses golden positive case: ${tc.id}`, () => {
      const parsed = parseOtpAuthUri(tc.uri);
      expect(parsed.type).toBe(tc.expected.type);
      expect(parsed.issuer).toBe(tc.expected.issuer);
      expect(parsed.account).toBe(tc.expected.account);
      expect(parsed.config.secret).toBe(tc.expected.secret);
      expect(parsed.config.algorithm).toBe(tc.expected.algorithm);
      expect(parsed.config.digits).toBe(tc.expected.digits);
      if (tc.expected.period !== undefined) {
        expect(parsed.config.period).toBe(tc.expected.period);
      }
      if (tc.expected.counter !== undefined) {
        expect(parsed.config.counter).toBe(tc.expected.counter);
      }

      // Round-trip format -> re-parse
      const formatted = formatOtpAuthUri(parsed.config, parsed.issuer, parsed.account);
      const reparsed = parseOtpAuthUri(formatted);
      expect(reparsed).toEqual(parsed);
    });
  }

  for (const tc of vectors.otpauth_negative_cases) {
    it(`rejects golden negative case: ${tc.id}`, () => {
      expect(() => parseOtpAuthUri(tc.uri)).toThrow();
    });
  }
});

describe("1Password .1pux & CSV importers", () => {
  const sample1Pux = JSON.stringify({
    accounts: [
      {
        vaults: [
          {
            attrs: { name: "Work" },
            items: [
              {
                uuid: "11111111-1111-4111-8111-111111111111",
                favIndex: 1,
                createdAt: 1700000000,
                updatedAt: 1700001000,
                state: "active",
                categoryUuid: "001",
                overview: {
                  title: "GitHub",
                  url: "https://github.com/login",
                  urls: [{ url: "https://github.com" }],
                  tags: ["dev", "dev"],
                },
                details: {
                  notesPlain: "Main org account",
                  loginFields: [
                    { designation: "username", value: "alice@example.com" },
                    { designation: "password", value: "s3cr3t!" },
                  ],
                  passwordHistory: [{ value: "old-pass", time: 1690000000 }],
                  sections: [
                    {
                      title: "Security",
                      fields: [
                        {
                          id: "TOTP_1",
                          title: "one-time password",
                          value: {
                            totp: "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                          },
                        },
                        {
                          id: "recovery",
                          title: "Recovery Key",
                          value: { concealed: "ABCD-EFGH" },
                        },
                      ],
                    },
                  ],
                },
              },
              {
                categoryUuid: "002",
                overview: { title: "Corporate Visa" },
                details: {
                  sections: [
                    {
                      fields: [
                        { id: "cardholder", title: "cardholder", value: { string: "Alice Chen" } },
                        { id: "ccnum", title: "ccnum", value: { string: "4111111111111111" } },
                        { id: "expiry", title: "expiry", value: { monthYear: 202811 } },
                        { id: "cvv", title: "cvv", value: { concealed: "123" } },
                        { id: "type", title: "type", value: { creditCardType: "visa" } },
                      ],
                    },
                  ],
                },
              },
              {
                categoryUuid: "003",
                overview: { title: "SSH Key Note" },
                details: { notesPlain: "Line 1\nLine 2" },
              },
              {
                categoryUuid: "004",
                overview: { title: "Primary Identity" },
                details: {
                  sections: [
                    {
                      fields: [
                        { id: "firstname", title: "First Name", value: { string: "Alice" } },
                        { id: "lastname", title: "Last Name", value: { string: "Chen" } },
                        { id: "email", title: "Email", value: { email: "alice@example.com" } },
                        { id: "cellphone", title: "Phone", value: { phone: "+1-555-0100" } },
                        {
                          id: "address",
                          title: "Address",
                          value: { address: { street: "123 Main St", city: "Hangzhou" } },
                        },
                      ],
                    },
                  ],
                },
              },
            ],
          },
        ],
      },
    ],
  });

  it("imports binary .1pux ZIP (deflate & stored) losslessly", async () => {
    const zipDeflate = makeSingleFileZip("export.data", sample1Pux, true);
    expect(detectImportFormat(zipDeflate)).toBe("onepassword-1pux");

    const res = await importAuto(zipDeflate);
    expect(res.format).toBe("onepassword-1pux");
    expect(res.errors).toEqual([]);
    expect(res.items).toHaveLength(4);
    for (const item of res.items) assertVaultItemSchema(item);

    const login = res.items[0]!;
    expect(login.id).toBe("11111111-1111-4111-8111-111111111111");
    expect(login.favorite).toBe(true);
    expect(login.tags).toEqual(["dev", "Work"]);
    expect(login.totp?.secret).toBe("JBSWY3DPEHPK3PXP");
    expect(login.login?.password_history).toHaveLength(1);
    expect(login.custom_fields).toEqual([
      { label: "Recovery Key", value: "ABCD-EFGH", kind: "hidden" },
    ]);

    const card = res.items[1]!;
    expect(card.type).toBe("card");
    expect(card.card).toEqual({
      holder_name: "Alice Chen",
      number: "4111111111111111",
      exp_month: 11,
      exp_year: 2028,
      cvv: "123",
      brand: "visa",
    });

    const note = res.items[2]!;
    expect(note.type).toBe("note");
    expect(note.note?.content).toBe("Line 1\nLine 2");

    const identity = res.items[3]!;
    expect(identity.type).toBe("identity");
    expect(identity.identity?.full_name).toBe("Alice Chen");
    expect(identity.identity?.address).toBe("123 Main St, Hangzhou");

    const zipStored = makeSingleFileZip("export.data", sample1Pux, false);
    const resStored = await importOnePassword1Pux(zipStored);
    expect(resStored.items).toHaveLength(4);
  });

  it("imports 1Password CSV with BOM, multiline notes, escaped quotes, extra columns, and dirty OTP", () => {
    const csv =
      '\uFEFFTitle,Url,Username,Password,OTPAuth,Notes,Team\r\n' +
      '"GitHub ""Prod""",https://github.com,alice,pw123,otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP,"Line 1\nLine 2",Infra\r\n' +
      'BrokenOTP,https://broken.test,bob,pw456,NOT_VALID_0189,"Some note",\r\n' +
      'OnlyNote,,,,,"Just a secret note",\r\n';

    const res = importOnePasswordCsv(csv);
    expect(res.errors).toEqual([]);
    expect(res.items).toHaveLength(3);
    expect(res.warnings).toHaveLength(1);
    expect(res.warnings[0]?.code).toBe("INVALID_TOTP_FIELD");

    for (const item of res.items) assertVaultItemSchema(item);

    expect(res.items[0]?.title).toBe('GitHub "Prod"');
    expect(res.items[0]?.notes).toBe("Line 1\nLine 2");
    expect(res.items[0]?.totp?.secret).toBe("JBSWY3DPEHPK3PXP");
    expect(res.items[0]?.custom_fields).toEqual([
      { label: "Team", value: "Infra", kind: "text" },
    ]);
    expect(res.items[1]?.custom_fields).toEqual([
      { label: "Unparsed OTP", value: "NOT_VALID_0189", kind: "hidden" },
    ]);
    expect(res.items[2]?.type).toBe("note");
  });

  it("handles malformed .1pux JSON gracefully without crashing", () => {
    const res = importOnePassword1PuxJson("{not json");
    expect(res.items).toHaveLength(0);
    expect(res.errors[0]?.code).toBe("INVALID_JSON");
  });
});

describe("Bitwarden JSON importer & lossless round-trip", () => {
  it("rejects encrypted Bitwarden JSON with clear instructions", () => {
    const res = importBitwardenJson(JSON.stringify({ encrypted: true, items: [] }));
    expect(res.items).toHaveLength(0);
    expect(res.errors[0]?.code).toBe("ENCRYPTED_BITWARDEN_EXPORT");
  });

  it("imports all 4 Bitwarden item types and round-trips losslessly", () => {
    const bw = JSON.stringify({
      encrypted: false,
      folders: [{ id: "f1", name: "Finance" }],
      items: [
        {
          id: "22222222-2222-4222-8222-222222222222",
          folderId: "f1",
          type: 1,
          name: "Cloudflare",
          favorite: true,
          notes: "DNS admin",
          creationDate: "2025-01-01T00:00:00.000Z",
          revisionDate: "2026-01-01T00:00:00.000Z",
          fields: [{ name: "Account ID", value: "acc-123", type: 0 }],
          login: {
            username: "admin@example.com",
            password: "ultra-strong-password",
            totp: "JBSW Y3DP EHPK 3PXP",
            uris: [
              { uri: "https://dash.cloudflare.com", match: 1 },
              { uri: "https://cloudflare.com", match: 0 },
            ],
          },
          passwordHistory: [
            { password: "prev-password", lastUsedDate: "2025-06-01T00:00:00.000Z" },
          ],
        },
        {
          type: 2,
          name: "Recovery Codes",
          notes: "1111-2222\n3333-4444",
        },
        {
          type: 3,
          name: "Backup Card",
          card: {
            cardholderName: "Bob",
            brand: "Mastercard",
            number: "5555444433332222",
            expMonth: "09",
            expYear: "2029",
            code: "999",
          },
        },
        {
          type: 4,
          name: "Work Profile",
          identity: {
            firstName: "Bob",
            lastName: "Li",
            email: "bob@example.com",
            phone: "13800138000",
            company: "Acme",
            city: "Shanghai",
            country: "CN",
          },
        },
      ],
    });

    const res = importBitwardenJson(bw);
    expect(res.errors).toEqual([]);
    expect(res.items).toHaveLength(4);
    for (const item of res.items) assertVaultItemSchema(item);

    expect(res.items[0]?.tags).toEqual(["Finance"]);
    expect(res.items[0]?.login?.urls?.[0]?.match).toBe("host");
    expect(res.items[0]?.totp?.secret).toBe("JBSWY3DPEHPK3PXP");
    expect(res.items[3]?.identity?.company).toBe("Acme");

    const exported = exportBitwardenJson(res.items);
    const reimported = importBitwardenJson(exported);
    expect(reimported.errors).toEqual([]);
    expect(reimported.items).toHaveLength(4);
    expect(reimported.items[0]?.totp?.secret).toBe("JBSWY3DPEHPK3PXP");
    expect(reimported.items[0]?.login?.urls?.[0]?.match).toBe("host");
    expect(reimported.items[2]?.card?.exp_month).toBe(9);
  });
});

describe("Authy JSON & otpauth:// URI list importers + dirty edge cases", () => {
  it("imports Authy JSON including 6-digit & 7-digit tokens, reports missing secret and invalid digits", () => {
    const authy = JSON.stringify({
      decrypted_authenticator_tokens: [
        {
          name: "GitHub:alice@example.com",
          issuer: "GitHub",
          decryptedSecret: "jbsw y3dp ehpk 3pxp====",
          digits: 6,
          period: 30,
        },
        {
          name: "Twilio Authy 7-digit",
          issuer: "Twilio",
          decryptedSecret: "GEZDGNBVGY3TQOJQ",
          digits: 7,
          period: 10,
        },
        {
          name: "BadDigits",
          issuer: "Invalid",
          decryptedSecret: "GEZDGNBVGY3TQOJQ",
          digits: 9,
          period: 30,
        },
        {
          name: "EncryptedOnly",
          issuer: "Missing",
        },
      ],
    });

    const res = importAuthyJson(authy);
    expect(res.items).toHaveLength(2);
    expect(res.errors).toHaveLength(2);
    expect(res.errors[0]?.code).toBe("UNSUPPORTED_AUTHY_DIGITS");
    expect(res.errors[1]?.code).toBe("MISSING_SECRET");
    for (const item of res.items) assertVaultItemSchema(item);
    expect(res.items[0]?.totp?.secret).toBe("JBSWY3DPEHPK3PXP");
    expect(res.items[1]?.totp?.digits).toBe(7);
    expect(res.items[1]?.totp?.period).toBe(10);
  });

  it("imports multi-line otpauth:// list with comments and partial dirty lines", () => {
    const text = [
      "# My 2FA backup",
      "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
      "otpauth://totp/Bad?secret=INVALID!0189",
      "otpauth://hotp/Yubi:bob?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=3",
    ].join("\n");

    const res = importOtpAuthList(text);
    expect(res.items).toHaveLength(2);
    expect(res.errors).toHaveLength(1);
    for (const item of res.items) assertVaultItemSchema(item);

    const exported = exportOtpAuthUris(res.items);
    const reparsed = importOtpAuthList(exported);
    expect(reparsed.errors).toEqual([]);
    expect(reparsed.items).toHaveLength(2);
  });
});

describe("Exporters & Deduplication", () => {
  it("exports OpenPass JSON and 1Password CSV, and deduplicates overlapping imports", async () => {
    const res = importOtpAuthList(
      "otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\n"
    );
    const now = "2026-12-27T04:00:00.000Z";
    const plaintextJson = exportOpenPassPlaintext({
      schema_version: 1,
      vault_id: "33333333-3333-4333-8333-333333333333",
      name: "Personal",
      created_at: now,
      updated_at: now,
      items: res.items,
    });

    const roundTrip = await importAuto(plaintextJson);
    expect(roundTrip.format).toBe("openpass-json");
    expect(roundTrip.items).toHaveLength(1);

    const csv = exportOnePasswordCsv(res.items);
    expect(csv).toContain("otpauth://totp/");

    const { unique, duplicates } = deduplicateImportedItems(res.items, roundTrip.items);
    expect(unique).toHaveLength(0);
    expect(duplicates).toHaveLength(1);
  });
});
