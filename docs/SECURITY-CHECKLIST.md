# OpenPass 生产安全验收清单

> 本清单反映当前仓库的自动化验收状态。勾选表示对应自动化检查已纳入实现与测试，**不代表**已完成独立第三方安全审计。

## 密码学内核
- [x] Argon2id 生产默认 64 MiB / 3 / 1，salt 为 16 字节 CSPRNG；生产解锁拒绝低于该下限的参数。
- [x] KDF 参数设有上限，防止恶意信封触发内存 DoS。
- [x] HKDF-SHA256 使用不同 `info` 派生 VaultKey 与 RecoveryKEK。
- [x] AEAD 每次保存生成新 nonce；AAD 绑定 format/version、vault_id、revision、updated_at、algorithm。
- [x] 解密失败、错误 AAD、篡改密文、跨 vault_id 替换均失败。
- [x] TOTP/HOTP 校验使用常数时间比较；支持 RFC 6238 时间窗校验。
- [x] 恢复码 `OPRK-...` 可离线解锁；截断/畸形恢复码被拒绝。
- [x] 敏感密钥使用 `Zeroizing`；锁定路径清零前端 `vaultKeyBytes`。

## 格式、同步与导入
- [x] 信封解析拒绝降级版本、截断密文、未知字段、非法 UUID/时间戳/nonce。
- [x] 本地 / WebDAV / Git 适配器拒绝路径穿越文件名与 Git 路径。
- [x] WebDAV / Git 拒绝 URL 内嵌凭据、metadata 主机、公共主机明文 HTTP，并禁用重定向跟随。
- [x] 同步冲突先写密文备份再合并，不静默丢弃条目。
- [x] 导入器限制体积/条目数，拒绝原型污染键、ZIP 炸弹与畸形输入。

## Web PWA 与 MV3 扩展
- [x] Web `index.html` 配置 CSP、`no-referrer`；扩展 CSP 含 `wasm-unsafe-eval` 且无 `<all_urls>`。
- [x] `localStorage` / `chrome.storage.local` 只保存密文信封与非敏感偏好。
- [x] 自动锁定、页面隐藏锁定、剪贴板条件清空已实现。
- [x] 扩展消息校验发送方；匹配列表脱敏；填充仅主框架且校验当前 Origin。
- [x] 公共 HTTP 源与 `github.io` 等公共后缀跨租户填充被拒绝。

## macOS 桌面应用（Tauri v2）
- [x] 桌面壳复用 `apps/web` 与 WASM 内核；独立 Web/PWA 与扩展构建保持可用。
- [x] 严格 CSP（含 `wasm-unsafe-eval`，IPC 仅 `ipc:` / `ipc.localhost`）；capability 仅授予主窗口核心事件/窗口权限。
- [x] 不授予前端任意文件系统权限；打开/保存仅限用户选择或系统关联打开的 `.opvault` 路径。
- [x] 打开与保存前校验文件大小、扩展名与 `openpass.vault` v1 信封；只持久化密文。
- [x] Finder /「打开方式」通过 `RunEvent::Opened` 与启动参数把文件送入解锁流程。

## CI
- [x] `cargo fmt --check`、`cargo clippy -D warnings`、`cargo test --workspace`
- [x] `cargo audit` / `pnpm audit --prod --audit-level=high`
- [x] WASM 构建、`test-wasm.mjs`、TypeScript typecheck / test / build
- [x] macOS `desktop-macos` 任务构建 Tauri `.app` / `.dmg` 并上传 Actions 产物

## 仍需人工或外部完成
- [ ] 独立第三方安全审计（密码学实现、WASM 边界、浏览器扩展、同步适配器）。**尚未进行，不得声称已完成。**
- [ ] 真机断网 PWA 冒烟与真实 WebDAV/Git/iCloud 互操作测试。
- [ ] 浏览器扩展商店上架前的权限与隐私披露复核。
