export type CipherAlgorithm = 'xchacha20-poly1305' | 'aes-256-gcm';

export interface KdfParams {
  algorithm: 'argon2id';
  version: 19;
  memory_kib: number;
  iterations: number;
  parallelism: number;
  salt: string;
}

export interface CipherParams {
  algorithm: CipherAlgorithm;
  nonce: string;
}

export interface RecoveryInfo {
  key_id: string;
  nonce: string;
  wrapped_key: string;
}

export interface VaultEnvelope {
  format: 'openpass.vault';
  version: 1;
  vault_id: string;
  revision: number;
  updated_at: string;
  kdf: KdfParams;
  cipher: CipherParams;
  ciphertext: string;
  recovery?: RecoveryInfo;
}

export interface Folder {
  id: string;
  name: string;
  updated_at: string;
  deleted_at?: string | null;
}

export interface LoginUrl {
  uri: string;
  match?: 'domain' | 'host' | 'exact' | 'starts_with' | 'never';
}

export interface PasswordHistoryEntry {
  password: string;
  changed_at: string;
}

export interface LoginData {
  username?: string;
  email?: string;
  password?: string;
  urls?: LoginUrl[];
  password_history?: PasswordHistoryEntry[];
}

export interface TotpConfig {
  type?: 'totp' | 'hotp';
  secret: string;
  issuer?: string;
  account?: string;
  algorithm?: 'SHA1' | 'SHA256' | 'SHA512';
  digits?: 6 | 7 | 8;
  period?: number;
  counter?: number;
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

export interface CustomField {
  label: string;
  value: string;
  kind: 'text' | 'hidden' | 'url' | 'email';
}

export type VaultItemType = 'login' | 'totp' | 'note' | 'card' | 'identity' | 'ssh_key';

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

export type SyncAdapterKind = 'local-file' | 'webdav' | 'git';

export interface RemoteSnapshot {
  envelope: VaultEnvelope;
  /** Lowercase hex SHA-256 of envelope.ciphertext */
  ciphertextHash: string;
  /** Optimistic concurrency token: ETag, file signature, or Git blob SHA */
  remoteToken?: string;
}

export interface WriteResult {
  remoteToken?: string;
  ciphertextHash: string;
}

export interface ConflictBackupResult {
  path: string;
}

export interface SyncAdapter {
  readonly kind: SyncAdapterKind;
  readRemote(): Promise<RemoteSnapshot | null>;
  writeRemote(envelope: VaultEnvelope, expectedToken?: string): Promise<WriteResult>;
  writeConflictBackup(envelope: VaultEnvelope, reason: string): Promise<ConflictBackupResult>;
}

/**
 * Crypto bridge injected by caller (vault-wasm in production, test stub in unit tests).
 * Sync adapters themselves NEVER see plaintext or master passwords.
 */
export interface SyncCryptoBridge {
  decrypt(envelope: VaultEnvelope): Promise<VaultPayload>;
  encrypt(
    payload: VaultPayload,
    meta: { revision: number; updatedAt: string }
  ): Promise<VaultEnvelope>;
}

export interface MergeReport {
  addedFromRemote: number;
  keptLocal: number;
  mergedIdentical: number;
  tombstonesApplied: number;
  deleteVsEditPreserved: number;
  conflictCopiesCreated: number;
  foldersMerged: number;
}

export type SyncAction = 'noop' | 'pushed-initial' | 'pushed' | 'pulled' | 'merged';

export interface SyncOutcome {
  action: SyncAction;
  envelope: VaultEnvelope;
  payload?: VaultPayload;
  lastSyncedHash: string;
  remoteToken?: string;
  mergeReport?: MergeReport;
  backupPath?: string;
}

export class SyncError extends Error {
  constructor(message: string, public readonly code: string) {
    super(message);
    this.name = 'SyncError';
  }
}

export class SyncConflictError extends SyncError {
  constructor(message = 'Remote vault changed concurrently (CAS mismatch)') {
    super(message, 'SYNC_CONFLICT');
    this.name = 'SyncConflictError';
  }
}

export class SyncAuthError extends SyncError {
  constructor(message = 'Sync backend authentication failed') {
    super(message, 'SYNC_AUTH');
    this.name = 'SyncAuthError';
  }
}

export class VaultMismatchError extends SyncError {
  constructor(localVaultId: string, remoteVaultId: string) {
    super(
      `Vault ID mismatch: local=${localVaultId}, remote=${remoteVaultId}. Refusing to merge different vaults.`,
      'VAULT_MISMATCH'
    );
    this.name = 'VaultMismatchError';
  }
}

export class InvalidEnvelopeError extends SyncError {
  constructor(message: string) {
    super(message, 'INVALID_ENVELOPE');
    this.name = 'InvalidEnvelopeError';
  }
}
