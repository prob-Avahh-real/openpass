# OpenPass 上线前安全与生产验收清单（Wave 3 必过项）

> 状态说明：内核、WASM、同步层、导入器、Web/PWA 与 MV3 扩展自动化验收项均已通过（`cargo test --workspace`、`node crates/vault-wasm/test-wasm.mjs`、`node scripts/e2e-wave3-check.mjs`、`pnpm -r test` 36/36、`pnpm -r build` 全绿）；离线 PWA 已完成 Service Worker 预缓存与产物核验，仅余真机断网刷新人工冒烟。

- [x] **密码学对拍通过**：`crates/vault-core`（`cargo test --workspace`）与 `crates/vault-wasm`（`node crates/vault-wasm/test-wasm.mjs`）100% 通过 `specs/test-vectors/` 中的 Argon2id、AEAD（含 8 组负例）与 RFC 6238 TOTP / RFC 4226 HOTP 黄金测试向量。
- [x] **每次保存换新 Nonce 与篡改拦截**：`scripts/e2e-wave3-check.mjs` 与 `apps/web/test/web-core.test.ts` 实测连续两次 `seal_vault_with_key` 生成不同 nonce 与密文，且翻转密文任意 1 字节或篡改 AAD（如 `revision`）即触发 AEAD 鉴权失败。
- [x] **内核零明文泄漏与防锁死恢复**：实测 `.opvault` 密文信封不含任何密码/TOTP/用户名明文；支持 `OPRK-...` 应急恢复码离线解锁并完整还原全部条目。
- [x] **同步冲突安全**：`packages/sync-adapters`（11/11）、`apps/web/test/web-core.test.ts` 与 `scripts/e2e-wave3-check.mjs` 实测双端离线分叉时先落 `vault.conflict.<ts>.r<rev>.opvault` 冲突备份，再执行零丢数据合并，不静默覆盖任意一端条目。
- [x] **TOTP 精确性与无损导入**：`packages/importers`（16/16）、`apps/web` 与 `apps/extension` 实测 1Password/Bitwarden/Authy/`otpauth://` 无损导入，并与 RFC 6238 / RFC 4226 黄金测试向量一致。
- [x] **Web/扩展替换真 WASM 内核**：`apps/web/` 与 `apps/extension/` 已彻底移除 PBKDF2 过渡实现（源码零 `PBKDF2`/`webcrypto-bridge` 残留），全面切换至 `crates/vault-wasm/pkg/vault_wasm.js` 真 Argon2id（64 MiB/3/1）+ `xchacha20-poly1305` / `aes-256-gcm` + TOTP。
- [x] **前端/扩展零明文落盘与锁定清零**：`apps/web/src/lib/storage.ts` 与 `apps/extension/src/popup.ts` 仅持久化 `.opvault` 密文信封与非敏感 UI 偏好；锁定后自动将内存 `vaultKeyBytes` 全量清零并清空已解锁条目，`ExtensionSessionGuard` 未解锁前拒绝全部读取与填充，弹窗 DOM 渲染统一改用 `textContent` 防 XSS。
- [x] **MV3 扩展最小权限与域名精确匹配**：`apps/extension/dist/manifest.json` 仅申请 `["storage", "activeTab", "alarms", "scripting"]` 并配置 `'wasm-unsafe-eval'` CSP，无 `<all_urls>` / `host_permissions` / 被动 `content_scripts`；单测（5/5）核验钓鱼域名拦截、防 HTTP 降级与用户显式触发填充。
- [ ] **离线 PWA 真机断网人工冒烟**：`apps/web/public/sw.js` 已配置 `/`、`/index.html`、`/manifest.webmanifest`、`/icon.svg`、`/vault_wasm_bg.wasm` 预缓存且 `apps/web/dist` 生产构建通过，待在浏览器中实测断网刷新打开本地加密库、搜索与实时计算 TOTP 后勾选。
