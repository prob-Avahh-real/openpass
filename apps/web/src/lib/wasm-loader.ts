import initWasm, {
  initSync,
  core_version,
  create_vault_envelope,
  unlock_vault_with_password,
  unlock_vault_with_recovery_key,
  seal_vault_with_key,
  rekey_vault_password,
  generate_totp,
  generate_hotp,
  parse_otpauth_uri,
  ciphertext_sha256_hex,
  merge_vault_payloads,
} from "../../../../crates/vault-wasm/pkg/vault_wasm.js";

export interface VaultWasmApi {
  core_version: typeof core_version;
  create_vault_envelope: typeof create_vault_envelope;
  unlock_vault_with_password: typeof unlock_vault_with_password;
  unlock_vault_with_recovery_key: typeof unlock_vault_with_recovery_key;
  seal_vault_with_key: typeof seal_vault_with_key;
  rekey_vault_password: typeof rekey_vault_password;
  generate_totp: typeof generate_totp;
  generate_hotp: typeof generate_hotp;
  parse_otpauth_uri: typeof parse_otpauth_uri;
  ciphertext_sha256_hex: typeof ciphertext_sha256_hex;
  merge_vault_payloads: typeof merge_vault_payloads;
}

let readyPromise: Promise<VaultWasmApi> | null = null;

const api: VaultWasmApi = {
  core_version,
  create_vault_envelope,
  unlock_vault_with_password,
  unlock_vault_with_recovery_key,
  seal_vault_with_key,
  rekey_vault_password,
  generate_totp,
  generate_hotp,
  parse_otpauth_uri,
  ciphertext_sha256_hex,
  merge_vault_payloads,
};

async function loadWasmInNode(): Promise<void> {
  const fsMod = "node:fs";
  const urlMod = "node:url";
  const pathMod = "node:path";
  const [fs, url, path] = await Promise.all([
    import(/* @vite-ignore */ fsMod),
    import(/* @vite-ignore */ urlMod),
    import(/* @vite-ignore */ pathMod),
  ]);
  const here = path.dirname(url.fileURLToPath(import.meta.url));
  const wasmPath = path.resolve(here, "../../../../crates/vault-wasm/pkg/vault_wasm_bg.wasm");
  const bytes = fs.readFileSync(wasmPath);
  initSync({ module: bytes });
}

/**
 * Loads and caches the Rust `vault-wasm` module once.
 * - Browser / PWA: fetches `/vault_wasm_bg.wasm` (precached by Service Worker for offline use).
 * - Node / Vitest: reads the compiled `.wasm` binary from disk via `initSync`.
 */
export function loadVaultWasm(): Promise<VaultWasmApi> {
  if (!readyPromise) {
    readyPromise = (async () => {
      const nodeProc = (globalThis as { process?: { versions?: { node?: string } } }).process;
      const isNode = typeof nodeProc?.versions?.node === "string" && typeof window === "undefined";

      if (isNode) {
        await loadWasmInNode();
      } else {
        const wasmUrl = new URL("vault_wasm_bg.wasm", window.location.href).href;
        await initWasm({ module_or_path: wasmUrl });
      }
      return api;
    })().catch((err) => {
      readyPromise = null;
      throw err;
    });
  }
  return readyPromise;
}
