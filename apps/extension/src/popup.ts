import type { VaultItem, VaultPayload } from "@openpass/importers";
import initWasm, {
  generate_totp,
  unlock_vault_with_password,
} from "../../../crates/vault-wasm/pkg/vault_wasm.js";

declare const chrome: {
  storage: {
    local: {
      get(keys: string[]): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
    };
  };
  runtime: {
    getURL(path: string): string;
    sendMessage<T = unknown>(msg: Record<string, unknown>): Promise<T>;
  };
};

interface EnvelopeLike {
  format: "openpass.vault";
  version: 1;
  vault_id: string;
  revision: number;
  updated_at: string;
  kdf: {
    algorithm: "argon2id";
    version: 19;
    memory_kib: number;
    iterations: number;
    parallelism: number;
    salt: string;
  };
  cipher: {
    algorithm: "aes-256-gcm" | "xchacha20-poly1305";
    nonce: string;
  };
  ciphertext: string;
}

const ENVELOPE_STORAGE_KEY = "openpass.ext.v1.envelope";
let wasmReady: Promise<void> | null = null;

function ensureWasm(): Promise<void> {
  if (wasmReady !== null) {
    return wasmReady;
  }
  const pending = initWasm({
    module_or_path: chrome.runtime.getURL("vault_wasm_bg.wasm"),
  }).then(() => undefined);
  wasmReady = pending;
  return pending;
}

const MAX_VAULT_FILE_BYTES = 32 * 1024 * 1024;

function isEnvelopeLike(value: unknown): value is EnvelopeLike {
  if (!value || typeof value !== "object") return false;
  const env = value as Partial<EnvelopeLike>;
  return env.format === "openpass.vault" && env.version === 1 && typeof env.ciphertext === "string";
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function decryptEnvelopeWasm(
  env: EnvelopeLike,
  password: string
): Promise<{ payload: VaultPayload; keyBytes: Uint8Array }> {
  if (!isEnvelopeLike(env)) {
    throw new Error("仅支持 OpenPass v1 加密信封");
  }
  await ensureWasm();
  try {
    const raw = unlock_vault_with_password(JSON.stringify(env), password, true);
    const parsed = JSON.parse(raw) as { plaintext_json: string; vault_key_base64: string };
    return {
      payload: JSON.parse(parsed.plaintext_json) as VaultPayload,
      keyBytes: base64ToBytes(parsed.vault_key_base64),
    };
  } catch {
    throw new Error("主密码错误或密文校验失败");
  }
}

async function copySecretWithClear(value: string, button?: HTMLButtonElement): Promise<void> {
  await navigator.clipboard.writeText(value);
  if (button) button.textContent = "已复制";
  window.setTimeout(() => {
    void navigator.clipboard
      .readText()
      .then((current) => {
        if (current === value) return navigator.clipboard.writeText("");
        return undefined;
      })
      .catch(() => navigator.clipboard.writeText("").catch(() => undefined));
    if (button) button.textContent = button.dataset.label ?? button.textContent;
  }, 30_000);
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  opts?: { className?: string; text?: string; style?: string }
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (opts?.className) node.className = opts.className;
  if (opts?.text !== undefined) node.textContent = opts.text;
  if (opts?.style) node.setAttribute("style", opts.style);
  return node;
}

async function render(): Promise<void> {
  const root = document.getElementById("app");
  if (!root) return;

  const status = await chrome.runtime.sendMessage<{ ok: boolean; unlocked: boolean }>({
    type: "GET_STATUS",
  });

  root.textContent = "";

  if (!status.unlocked) {
    const stored = await chrome.storage.local.get([ENVELOPE_STORAGE_KEY]);
    const hasEnv = Boolean(stored[ENVELOPE_STORAGE_KEY]);

    const header = el("div", { className: "row" });
    header.append(el("strong", { text: "OpenPass 扩展" }), el("span", { className: "muted", text: "已锁定" }));

    const card = el("div", { className: "card" });
    card.append(
      el("div", {
        className: "muted",
        text: hasEnv ? "输入主密码（Argon2id WASM）解锁本地加密库" : "先选择 .opvault 加密文件",
      })
    );

    const fileInput = el("input", { style: "margin-top:8px;width:100%" });
    fileInput.type = "file";
    fileInput.accept = ".opvault,.json";

    const pwInput = el("input", { className: "input" });
    pwInput.type = "password";
    pwInput.placeholder = "主密码";

    const unlockBtn = el("button", {
      className: "btn btn-primary",
      text: "解锁",
      style: "width:100%;margin-top:8px",
    });
    const errBox = el("div");

    card.append(fileInput, pwInput, unlockBtn, errBox);
    root.append(header, card);

    fileInput.addEventListener("change", async () => {
      const file = fileInput.files?.[0];
      if (!file) return;
      try {
        if (file.size > MAX_VAULT_FILE_BYTES) {
          errBox.textContent = "";
          errBox.append(el("div", { className: "error", text: "密码库文件超过大小上限" }));
          return;
        }
        const parsed = JSON.parse(await file.text()) as EnvelopeLike;
        if (!isEnvelopeLike(parsed)) {
          errBox.textContent = "";
          errBox.append(el("div", { className: "error", text: "不是有效的 .opvault 文件" }));
          return;
        }
        await chrome.storage.local.set({ [ENVELOPE_STORAGE_KEY]: parsed });
        void render();
      } catch {
        errBox.textContent = "";
        errBox.append(el("div", { className: "error", text: "无法解析 JSON 文件" }));
      }
    });

    unlockBtn.addEventListener("click", async () => {
      const latest = await chrome.storage.local.get([ENVELOPE_STORAGE_KEY]);
      const env = latest[ENVELOPE_STORAGE_KEY] as EnvelopeLike | undefined;
      if (!env) {
        errBox.textContent = "";
        errBox.append(el("div", { className: "error", text: "请先加载 .opvault 文件" }));
        return;
      }
      unlockBtn.disabled = true;
      unlockBtn.textContent = "Argon2id 解密中...";
      try {
        const unlocked = await decryptEnvelopeWasm(env, pwInput.value);
        pwInput.value = "";
        await chrome.runtime.sendMessage({
          type: "SET_UNLOCKED_PAYLOAD",
          payload: unlocked.payload,
          keyBytes: Array.from(unlocked.keyBytes),
        });
        unlocked.keyBytes.fill(0);
        void render();
      } catch (err) {
        errBox.textContent = "";
        errBox.append(
          el("div", { className: "error", text: err instanceof Error ? err.message : "解锁失败" })
        );
      } finally {
        unlockBtn.disabled = false;
        unlockBtn.textContent = "解锁";
      }
    });
    return;
  }

  const res = await chrome.runtime.sendMessage<{
    ok: boolean;
    activeUrl?: string;
    matches?: Array<{ item: VaultItem; score: number }>;
  }>({ type: "GET_MATCHES" });

  const matches = res.matches ?? [];
  const host = (() => {
    try {
      return new URL(res.activeUrl ?? "").hostname;
    } catch {
      return "当前标签页";
    }
  })();

  const header = el("div", { className: "row" });
  const titleWrap = el("div");
  titleWrap.append(el("strong", { text: "OpenPass" }), el("div", { className: "muted", text: host }));
  const lockBtn = el("button", { className: "btn btn-danger", text: "锁定" });
  lockBtn.addEventListener("click", async () => {
    await chrome.runtime.sendMessage({ type: "LOCK" });
    void render();
  });
  header.append(titleWrap, lockBtn);
  root.append(header);

  const list = el("div");
  root.append(list);

  if (matches.length === 0) {
    list.append(el("div", { className: "card muted", text: "当前域名暂无匹配的登录凭据。" }));
    return;
  }

  for (const { item } of matches) {
    const card = el("div", { className: "card" });
    const row = el("div", { className: "row" });
    const info = el("div");
    info.append(
      el("div", { text: item.title, style: "font-weight:600" }),
      el("div", { className: "muted", text: item.login?.username ?? item.login?.email ?? "" })
    );

    const actions = el("div", { className: "row" });
    const fillBtn = el("button", { className: "btn btn-primary", text: "填充" });
    fillBtn.addEventListener("click", async () => {
      await chrome.runtime.sendMessage({ type: "FILL_ACTIVE_TAB", itemId: item.id });
    });

    const copyBtn = el("button", { className: "btn", text: "复制密码" });
    copyBtn.dataset.label = "复制密码";
    copyBtn.addEventListener("click", async () => {
      const secret = await chrome.runtime.sendMessage<{ ok: boolean; value?: string }>({
        type: "GET_SECRET",
        itemId: item.id,
        field: "password",
      });
      if (secret.ok && secret.value) {
        await copySecretWithClear(secret.value, copyBtn);
      }
    });

    actions.append(fillBtn, copyBtn);

    if (item.totp?.secret) {
      const totpBtn = el("button", { className: "btn", text: "2FA" });
      totpBtn.dataset.label = "2FA";
      totpBtn.addEventListener("click", async () => {
        const secret = await chrome.runtime.sendMessage<{ ok: boolean; value?: string }>({
          type: "GET_SECRET",
          itemId: item.id,
          field: "totp",
        });
        if (!secret.ok || !secret.value) return;
        await ensureWasm();
        const raw = generate_totp(
          secret.value,
          Math.floor(Date.now() / 1000),
          item.totp!.period ?? 30,
          item.totp!.digits ?? 6,
          item.totp!.algorithm ?? "SHA1"
        );
        const parsed = JSON.parse(raw) as { code: string };
        await copySecretWithClear(parsed.code, totpBtn);
        totpBtn.textContent = parsed.code;
      });
      actions.append(totpBtn);
    }

    row.append(info, actions);
    card.append(row);
    list.append(card);
  }
}

void render();
