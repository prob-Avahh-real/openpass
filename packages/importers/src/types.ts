/**
 * OpenPass Vault Payload v1 types — 100% aligned with specs/vault.schema.json (v1).
 */

export type UrlMatchMode = "domain" | "host" | "exact" | "starts_with" | "never";

export interface LoginUrl {
  uri: string;
  match?: UrlMatchMode;
}

export interface PasswordHistoryEntry {
  password: string;
  changed_at: string;
}

export type OtpType = "totp" | "hotp";
export type OtpAlgorithm = "SHA1" | "SHA256" | "SHA512";

export interface TotpConfig {
  type?: OtpType;
  secret: string;
  issuer?: string;
  account?: string;
  algorithm?: OtpAlgorithm;
  digits?: 6 | 7 | 8;
  period?: number;
  counter?: number;
}

export interface LoginData {
  username?: string;
  email?: string;
  password?: string;
  urls?: LoginUrl[];
  password_history?: PasswordHistoryEntry[];
}

export interface NoteData {
  content: string;
}

export interface CardData {
  holder_name?: string;
  number?: string;
  brand?: string;
  exp_month?: number;
  exp_year?: number;
  cvv?: string;
}

export interface IdentityData {
  full_name?: string;
  email?: string;
  phone?: string;
  address?: string;
  company?: string;
}

export interface SshKeyData {
  public_key?: string;
  private_key?: string;
  fingerprint?: string;
  passphrase?: string;
}

export type CustomFieldKind = "text" | "hidden" | "url" | "email";

export interface CustomField {
  label: string;
  value: string;
  kind: CustomFieldKind;
}

export interface Folder {
  id: string;
  name: string;
  updated_at: string;
  deleted_at?: string | null;
}

export type VaultItemType = "login" | "totp" | "note" | "card" | "identity" | "ssh_key";

export interface VaultItem {
  id: string;
  type: VaultItemType;
  title: string;
  folder_id?: string | null;
  tags?: string[];
  favorite?: boolean;
  created_at: string;
  updated_at: string;
  deleted_at?: string | null;
  version: number;
  login?: LoginData;
  totp?: TotpConfig;
  note?: NoteData;
  card?: CardData;
  identity?: IdentityData;
  ssh_key?: SshKeyData;
  custom_fields?: CustomField[];
  notes?: string;
}

export interface VaultPayload {
  schema_version: 1;
  vault_id: string;
  name: string;
  created_at: string;
  updated_at: string;
  folders?: Folder[];
  items: VaultItem[];
}

/** Alias kept for ergonomics */
export type VaultPlaintext = VaultPayload;

export type ImportFormat =
  | "onepassword-1pux"
  | "onepassword-1pux-json"
  | "onepassword-csv"
  | "bitwarden-json"
  | "authy-json"
  | "otpauth-uri"
  | "openpass-json";

export interface ImportIssue {
  code: string;
  message: string;
  sourceIndex?: number;
  itemTitle?: string;
}

export interface ImportStats {
  total: number;
  imported: number;
  skipped: number;
}

export interface ImportResult {
  format: ImportFormat;
  items: VaultItem[];
  warnings: ImportIssue[];
  errors: ImportIssue[];
  stats: ImportStats;
}

export interface ImportOptions {
  /** Override current timestamp (UTC ISO-8601) for deterministic tests. */
  now?: string;
  /** Override UUIDv4 generator for deterministic tests. */
  generateId?: () => string;
  /** Include trashed/deleted items with deleted_at preserved (default: true). */
  includeTrashed?: boolean;
}
