import type { VaultPayload } from "@openpass/importers";
import { loadVaultWasm } from "./wasm-loader";

export interface KdfParams {
  algorithm: "argon2id";
  version: 19;
  memory_kib: number;
  iterations: number;
  parallelism: number;
  salt: string;
}

export interface CipherParams {
  algorithm: "xchacha20-poly1305" | "aes-256-gcm";
  nonce: string;
}

export interface RecoveryMetadata {
  key_id: string;
  nonce: string;
  wrapped_key: string;
}

export interface VaultEnvelope {
  format: "openpass.vault";
  version: 1;
  vault_id: string;
  revision: number;
  updated_at: string;
  kdf: KdfParams;
  cipher: CipherParams;
  ciphertext: string;
  recovery?: RecoveryMetadata;
}

export interface UnlockedVaultSession {
  envelope: VaultEnvelope;
  payload: VaultPayload;
  /** Raw 32-byte vault key kept only in volatile memory; zeroed on lock(). */
  vaultKeyBytes: Uint8Array;
  engineKind: "wasm-argon2id";
}

export interface VaultCryptoEngine {
  readonly kind: "wasm-argon2id";
  createVault(
    name: string,
    masterPassword: string,
    options?: { createRecoveryKey?: boolean; cipherAlgorithm?: "xchacha20-poly1305" | "aes-256-gcm" }
  ): Promise<{ session: UnlockedVaultSession; recoveryKey?: string }>;
  unlockVault(
    envelope: VaultEnvelope,
    masterPassword: string,
    options?: { strictKdf?: boolean }
  ): Promise<UnlockedVaultSession>;
  unlockWithRecoveryKey(
    envelope: VaultEnvelope,
    recoveryKey: string,
    options?: { strictKdf?: boolean }
  ): Promise<UnlockedVaultSession>;
  saveVault(
    session: UnlockedVaultSession,
    nextPayload: VaultPayload
  ): Promise<UnlockedVaultSession>;
  changeMasterPassword(
    session: UnlockedVaultSession,
    newMasterPassword: string,
    options?: { createRecoveryKey?: boolean }
  ): Promise<{ session: UnlockedVaultSession; recoveryKey?: string }>;
  lockSession(session: UnlockedVaultSession | null): void;
}

const ALLOWED_CIPHERS = new Set(["xchacha20-poly1305", "aes-256-gcm"]);
const UUID_RE =
  /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/;
const UTC_TS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
export const MAX_VAULT_FILE_BYTES = 32 * 1024 * 1024;

function decodedBase64Length(value: string): number {
  return Math.floor((value.replace(/=+$/, "").length * 3) / 4);
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function zeroize(buf: Uint8Array | null | undefined): void {
  if (!buf) return;
  buf.fill(0);
}

export function validateEnvelopeStructure(raw: unknown): VaultEnvelope {
  if (!raw || typeof raw !== "object") {
    throw new Error("无效的密码库文件：不是 JSON 对象");
  }
  const env = raw as Partial<VaultEnvelope>;
  if (env.format !== "openpass.vault" || env.version !== 1) {
    throw new Error("不支持的密码库格式或版本（需要 openpass.vault v1）");
  }
  if (!env.vault_id || typeof env.vault_id !== "string" || !UUID_RE.test(env.vault_id)) {
    throw new Error("密码库缺少合法 vault_id");
  }
  if (typeof env.revision !== "number" || !Number.isInteger(env.revision) || env.revision < 0) {
    throw new Error("密码库 revision 非法");
  }
  if (typeof env.updated_at !== "string" || !UTC_TS_RE.test(env.updated_at)) {
    throw new Error("密码库 updated_at 非法");
  }
  if (!env.kdf || env.kdf.algorithm !== "argon2id" || env.kdf.version !== 19) {
    throw new Error("不支持的 KDF 算法（需要 argon2id v19）");
  }
  if (
    typeof env.kdf.memory_kib !== "number" ||
    env.kdf.memory_kib < 32 ||
    env.kdf.memory_kib > 1_048_576 ||
    typeof env.kdf.iterations !== "number" ||
    env.kdf.iterations < 1 ||
    env.kdf.iterations > 100 ||
    typeof env.kdf.salt !== "string" ||
    !BASE64_RE.test(env.kdf.salt) ||
    decodedBase64Length(env.kdf.salt) !== 16
  ) {
    throw new Error("KDF 参数非法或超出安全上限");
  }
  if (!env.cipher || !ALLOWED_CIPHERS.has(env.cipher.algorithm)) {
    throw new Error("不支持的加密算法");
  }
  const expectedNonce = env.cipher.algorithm === "aes-256-gcm" ? 12 : 24;
  if (
    typeof env.cipher.nonce !== "string" ||
    !BASE64_RE.test(env.cipher.nonce) ||
    decodedBase64Length(env.cipher.nonce) !== expectedNonce
  ) {
    throw new Error("密码库 nonce 非法");
  }
  if (
    !env.ciphertext ||
    typeof env.ciphertext !== "string" ||
    env.ciphertext.length > MAX_VAULT_FILE_BYTES ||
    !BASE64_RE.test(env.ciphertext) ||
    decodedBase64Length(env.ciphertext) < 16
  ) {
    throw new Error("密码库缺少密文或密文被截断");
  }
  return env as VaultEnvelope;
}

/**
 * Production Rust WASM VaultCryptoEngine:
 * Argon2id (64 MiB, 3 iterations, p=1) + HKDF-SHA256 + XChaCha20-Poly1305 / AES-256-GCM
 * strictly conforming to docs/VAULT-FORMAT.md and verified against specs/test-vectors/.
 */
export class WasmVaultEngine implements VaultCryptoEngine {
  readonly kind = "wasm-argon2id" as const;

  async createVault(
    name: string,
    masterPassword: string,
    options: { createRecoveryKey?: boolean; cipherAlgorithm?: "xchacha20-poly1305" | "aes-256-gcm" } = {
      createRecoveryKey: true,
    }
  ): Promise<{ session: UnlockedVaultSession; recoveryKey?: string }> {
    if (!masterPassword || masterPassword.length < 8) {
      throw new Error("主密码至少需要 8 位字符");
    }

    const wasm = await loadVaultWasm();
    const now = new Date().toISOString();
    const vaultId = crypto.randomUUID();
    const payload: VaultPayload = {
      schema_version: 1,
      vault_id: vaultId,
      name: name.trim() || "我的密码库",
      created_at: now,
      updated_at: now,
      folders: [],
      items: [],
    };

    const raw = wasm.create_vault_envelope(
      vaultId,
      JSON.stringify(payload),
      masterPassword,
      now,
      options.cipherAlgorithm ?? "xchacha20-poly1305",
      options.createRecoveryKey !== false
    );
    const parsed = JSON.parse(raw) as {
      envelope: VaultEnvelope;
      vault_key_base64: string;
      recovery_key?: string;
    };

    return {
      session: {
        envelope: validateEnvelopeStructure(parsed.envelope),
        payload,
        vaultKeyBytes: base64ToBytes(parsed.vault_key_base64),
        engineKind: this.kind,
      },
      recoveryKey: parsed.recovery_key,
    };
  }

  async unlockVault(
    envelope: VaultEnvelope,
    masterPassword: string,
    options: { strictKdf?: boolean } = {}
  ): Promise<UnlockedVaultSession> {
    const valid = validateEnvelopeStructure(envelope);
    const wasm = await loadVaultWasm();
    try {
      const raw = wasm.unlock_vault_with_password(
        JSON.stringify(valid),
        masterPassword,
        options.strictKdf ?? true
      );
      const parsed = JSON.parse(raw) as {
        plaintext_json: string;
        vault_key_base64: string;
      };
      const payload = JSON.parse(parsed.plaintext_json) as VaultPayload;
      return {
        envelope: valid,
        payload,
        vaultKeyBytes: base64ToBytes(parsed.vault_key_base64),
        engineKind: this.kind,
      };
    } catch {
      throw new Error("主密码错误或密码库文件已被篡改");
    }
  }

  async unlockWithRecoveryKey(
    envelope: VaultEnvelope,
    recoveryKey: string,
    options: { strictKdf?: boolean } = {}
  ): Promise<UnlockedVaultSession> {
    const valid = validateEnvelopeStructure(envelope);
    if (!valid.recovery) {
      throw new Error("该密码库未启用紧急恢复密钥");
    }
    const wasm = await loadVaultWasm();
    try {
      const raw = wasm.unlock_vault_with_recovery_key(
        JSON.stringify(valid),
        recoveryKey.trim(),
        options.strictKdf ?? true
      );
      const parsed = JSON.parse(raw) as {
        plaintext_json: string;
        vault_key_base64: string;
      };
      const payload = JSON.parse(parsed.plaintext_json) as VaultPayload;
      return {
        envelope: valid,
        payload,
        vaultKeyBytes: base64ToBytes(parsed.vault_key_base64),
        engineKind: this.kind,
      };
    } catch {
      throw new Error("紧急恢复码无效或密文已被篡改");
    }
  }

  async saveVault(
    session: UnlockedVaultSession,
    nextPayload: VaultPayload
  ): Promise<UnlockedVaultSession> {
    const wasm = await loadVaultWasm();
    const now = new Date().toISOString();
    const updatedPayload: VaultPayload = {
      ...nextPayload,
      schema_version: 1,
      vault_id: session.envelope.vault_id,
      updated_at: now,
    };

    const nextEnvelopeJson = wasm.seal_vault_with_key(
      JSON.stringify(session.envelope),
      JSON.stringify(updatedPayload),
      bytesToBase64(session.vaultKeyBytes),
      now
    );
    const nextEnvelope = validateEnvelopeStructure(JSON.parse(nextEnvelopeJson));

    return {
      envelope: nextEnvelope,
      payload: updatedPayload,
      vaultKeyBytes: session.vaultKeyBytes,
      engineKind: this.kind,
    };
  }

  async changeMasterPassword(
    session: UnlockedVaultSession,
    newMasterPassword: string,
    options: { createRecoveryKey?: boolean } = {}
  ): Promise<{ session: UnlockedVaultSession; recoveryKey?: string }> {
    if (!newMasterPassword || newMasterPassword.length < 8) {
      throw new Error("新主密码至少需要 8 位字符");
    }
    const wasm = await loadVaultWasm();
    const now = new Date().toISOString();
    const updatedPayload: VaultPayload = {
      ...session.payload,
      updated_at: now,
    };
    const raw = wasm.rekey_vault_password(
      JSON.stringify(session.envelope),
      JSON.stringify(updatedPayload),
      newMasterPassword,
      now,
      options.createRecoveryKey ?? Boolean(session.envelope.recovery)
    );
    const parsed = JSON.parse(raw) as {
      envelope: VaultEnvelope;
      vault_key_base64: string;
      recovery_key?: string;
    };
    zeroize(session.vaultKeyBytes);
    return {
      session: {
        envelope: validateEnvelopeStructure(parsed.envelope),
        payload: updatedPayload,
        vaultKeyBytes: base64ToBytes(parsed.vault_key_base64),
        engineKind: this.kind,
      },
      recoveryKey: parsed.recovery_key,
    };
  }

  lockSession(session: UnlockedVaultSession | null): void {
    if (!session) return;
    zeroize(session.vaultKeyBytes);
    session.payload.items = [];
  }
}

export const defaultVaultEngine = new WasmVaultEngine();
