# OpenPass

**零知识、本地优先、零成本永久免费的跨端密码与 2FA（TOTP/HOTP）管理工具。**
集合 1Password 的多条目密码库体验与 Authy 的 2FA 验证码能力，无中心化托管服务器，同步完全由用户自选本地加密库 + iCloud Drive / WebDAV / Git 仓库完成。

## 核心特性
- **Rust + WASM 零知识密码内核（`crates/vault-core`、`crates/vault-wasm`）**：
  - KDF：Argon2id（生产默认 `64 MiB / 3 iterations / p=1`）+ HKDF-SHA256 域隔离。
  - AEAD：XChaCha20-Poly1305 / AES-256-GCM，每次保存生成全新 CSPRNG Nonce，信封元数据绑定定稿 AAD（`openpass.vault:v1:<vault_id>:<revision>:<updated_at>:<cipher.algorithm>`）防篡改与防回滚。
  - 防锁死：内置 `OPRK-...` 应急恢复密钥（Emergency Kit），支持单设备丢失后的离线恢复与主密码轮换，锁定后自动 `zeroize` 清零内存密钥。
  - 生产加固：严格信封校验、KDF 上下限、导入/同步尺寸与 URL 安全闸、CSP 与扩展消息来源校验。完整威胁模型见 `docs/THREAT-MODEL.md`。**尚未完成独立第三方安全审计。**
  - 2FA：RFC 6238 TOTP（SHA1/SHA256/SHA512、6/7/8 位）与 RFC 4226 HOTP，原生支持 `otpauth://` URI 解析与实时倒计时。
- **零成本多端同步（`packages/sync-adapters`）**：
  - 支持 **本地目录 / iCloud Drive**（File System Access API）、**WebDAV**（`ETag`/`If-Match` CAS）、**Git**（GitHub / Gitea / GitLab Contents API + SHA CAS）。
  - 远端仅存 `.opvault` 密文信封；双端离线分叉时自动保留远端冲突备份 `vault.conflict.<ts>.r<rev>.opvault` 并执行条目级零丢数据合并。
- **无锁定迁移导入导出（`packages/importers`）**：
  - 支持 1Password `.1pux` / CSV、Bitwarden JSON、Authy 解密 JSON 与批量 `otpauth://` 导入，支持自动格式识别、增量去重与无锁定标准导出。
- **全端交付（`apps/web`、`apps/extension`、`apps/desktop`）**：
  - `apps/web`：离线可用 PWA（桌面 + 移动浏览器通用）。
  - `apps/extension`：Chrome / Edge / Brave Manifest V3 最小权限扩展。
  - `apps/desktop`：Tauri v2 原生桌面应用，macOS 提供 `OpenPass.app` / `.dmg`，支持 Finder 双击打开 `.opvault`。

## 目录结构
```text
openpass/
├── crates/
│   ├── vault-core/          # Rust 密码学、信封格式、TOTP/HOTP 与条目合并内核
│   └── vault-wasm/          # wasm-bindgen 封装与 pkg/（.wasm + .js + .d.ts）
├── packages/
│   ├── sync-adapters/       # 本地/iCloud、WebDAV、Git 零知识同步与冲突合并
│   └── importers/           # 1Password / Bitwarden / Authy / otpauth:// 导入导出
├── apps/
│   ├── web/                 # 全端离线 PWA
│   ├── extension/           # Chrome/Edge/Brave MV3 浏览器扩展
│   └── desktop/             # Tauri v2 原生桌面应用（macOS .app / .dmg）
├── specs/
│   ├── vault.schema.json    # .opvault 信封与明文负载 JSON Schema (v1)
│   └── test-vectors/        # Argon2id / AEAD / RFC 6238 TOTP / RFC 4226 HOTP 黄金测试向量
├── scripts/
│   └── e2e-wave3-check.mjs  # 跨包端到端联调脚本（importers -> vault-wasm -> sync-adapters）
└── docs/
    ├── CHARTER.md           # 架构总纲与协作边界
    ├── VAULT-FORMAT.md      # .opvault v1 二进制/JSON 信封与同步协议规范
    ├── THREAT-MODEL.md      # 威胁模型与缓解措施
    ├── SECURITY-CHECKLIST.md# 上线前安全与生产验收清单
    ├── MIGRATION.md         # 从 1Password / Bitwarden / Authy 迁移指南
    └── USER-GUIDE.md        # 日常使用、同步配置与应急恢复手册
```

## 快速开始与本地验证
环境要求：Node.js `>= 20`、pnpm `>= 9`、Rust stable（重新编译 WASM 需 `wasm32-unknown-unknown` 与 `wasm-pack`）。

```bash
# 1. 安装 JS/TS 依赖
pnpm install

# 2. 校验加密与 TOTP 黄金测试向量
node specs/test-vectors/verify-vectors.mjs

# 3. 运行 Rust 内核与 WASM 验证
cargo test --workspace
pnpm build:wasm
node crates/vault-wasm/test-wasm.mjs

# 4. 先构建 workspace 包与 vault-wasm 产物，再运行 TS 类型检查、测试与构建
pnpm build:packages
pnpm -r typecheck
pnpm -r test
pnpm -r build

# 5. 运行跨包全链路 E2E 联调（导入 -> 64MiB Argon2id 加密 -> TOTP -> 恢复码 -> 双端冲突合并）
node scripts/e2e-wave3-check.mjs
```

### macOS 桌面应用（Tauri v2）
桌面端复用 `apps/web` 界面与现有 Rust/WASM 密码内核，并通过系统文件对话框读写用户选择的 `.opvault`（含本地文件夹与 iCloud Drive）。

```bash
# 开发调试（需已安装 Rust / Xcode Command Line Tools）
pnpm build:wasm
pnpm build:packages
pnpm --filter @openpass/desktop dev

# 本地打包 macOS .app 与 .dmg
pnpm --filter @openpass/desktop build:mac
```

产物位于 `target/release/bundle/macos/OpenPass.app` 与 `target/release/bundle/dmg/`。也可在 GitHub Actions 的 `desktop-macos` 任务中下载 `OpenPass-macos-dmg` 产物。

在 Finder 中双击 `.opvault`，或使用「打开方式 → OpenPass」即可进入解锁流程。当前 CI 产出为未签名构建：若 Gatekeeper 提示无法打开，请右键应用选择「打开」，或执行：

```bash
xattr -dr com.apple.quarantine /Applications/OpenPass.app
```

### 本地加载浏览器扩展（Chrome / Edge / Brave）
1. 执行 `pnpm --filter @openpass/extension build`，生成 `apps/extension/dist`。
2. 打开浏览器扩展管理页（`chrome://extensions`），开启「开发者模式」。
3. 点击「加载已解压的扩展程序」，选择 `apps/extension/dist` 即可。

## 安全与迁移文档
- 密文信封与同步协议：`docs/VAULT-FORMAT.md`
- 威胁模型与上线验收：`docs/THREAT-MODEL.md`、`docs/SECURITY-CHECKLIST.md`
- 迁移与使用指南：`docs/MIGRATION.md`、`docs/USER-GUIDE.md`
