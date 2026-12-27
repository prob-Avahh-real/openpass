# OpenPass — 零知识免费全端密码与 2FA 管理工具（MVP 协作宪章）

## 1. 已拍板规格（2026-12-27）
- **定位**：集 1Password（多端密码库）与 Authy（TOTP/2FA 加密同步）于一体，**零成本永久免费、全端可用**。
- **同步方案**：Local-first 本地加密库 + 自选 **iCloud（文件目录）/ WebDAV / Git** 端到端加密文件同步（无中心化服务器，零运维成本）。
- **MVP 交付范围**：
  1. `crates/vault-core`：Rust 加密内核 + WASM 绑定（Argon2id + XChaCha20-Poly1305/AES-256-GCM、RFC 6238 TOTP / RFC 4226 HOTP、密钥擦除 Zeroize、确定性版本/冲突合并基础）
  2. `packages/sync-adapters`：TypeScript 同步适配层（本地文件 / File System Access API 适配 iCloud 目录、WebDAV、Git 远端加密快照同步 + 冲突保留策略）
  3. `packages/importers`：1Password（`.1pux` / CSV）、Bitwarden JSON、Authy / `otpauth://` URI 与二维码批量无损导入导出
  4. `apps/web`：全端 Web / PWA（React + TypeScript + Vite + WASM，支持离线缓存、密码生成、搜索、TOTP 30 秒倒计时一键复制、恢复码导出与解锁保护）
  5. `apps/extension`：Chrome / Edge / Brave Manifest V3 浏览器扩展（复用同套 WASM 内核，支持域名精准匹配、一键填充、TOTP 快速复制、锁定超时）
- **共享工作区**：`/workspace/openpass`

## 2. 六小只模块分工（严控目录边界，避免文件冲突）
| 成员 | 负责模块 | 独占目录 / 产出路径 | 关键交付物 |
|---|---|---|---|
| **Lark（总控 & PRD/安全）** | 总协调、产品规格、威胁模型、安全验收与最终集成发布 | `docs/CHARTER.md`、`docs/THREAT-MODEL.md`、`docs/SECURITY-CHECKLIST.md`、`README.md` | 接口契约、威胁模型、全链路联调收口与发布说明 |
| **Uno（安全协议 & 同步）** | 加密文件格式规范 + 同步适配层（WebDAV / Git / 本地文件-iCloud 目录）+ 冲突合并策略 | `docs/VAULT-FORMAT.md`、`packages/sync-adapters/` | Vault 二进制/JSON 信封规范、WebDAV/Git/File 同步器及单元测试 |
| **透透（格式测试向量 & 迁移基准）** | 跨端加密测试向量 + RFC 6238 TOTP 测试向量 + Vault Schema 校验器 | `specs/test-vectors/`、`specs/vault.schema.json` | 标准密码学与 TOTP 黄金测试向量（供 Rust/TS 双端对拍）、JSON Schema |
| **Wilds（Rust 内核 & WASM & 仓库脚手架）** | Cargo Workspace + pnpm Monorepo 脚手架、`vault-core`（Rust + `wasm-bindgen`）+ TOTP 引擎 + CI | `Cargo.toml`、`package.json`、`pnpm-workspace.yaml`、`crates/vault-core/`、`crates/vault-wasm/` | 通过透透测试向量的 Rust/WASM 内核与 TS 类型定义 |
| **听TA说（导入导出 & 用户文档）** | 1Password / Bitwarden / Authy / `otpauth://` 导入导出器 + 边界测试 + 中文/英文使用文档 | `packages/importers/`、`docs/USER-GUIDE.md`、`docs/MIGRATION.md` | 无损迁移模块、异常/脏数据边界用例、清晰迁移指南 |
| **Nori（Web/PWA & 扩展 UI & 生产验收）** | 全端 Web/PWA + Manifest V3 浏览器扩展前端 + 端到端回归与生产级质检 | `apps/web/`、`apps/extension/` | 高颜值零阻塞 Web/PWA、可加载的 MV3 扩展、上线前安全与防锁死验收报告 |

## 3. 推进节奏（并行三步走）
1. **Wave 1（契约与脚手架，先对齐再写业务）**：
   - Uno 出 `docs/VAULT-FORMAT.md`；透透出 `specs/vault.schema.json` 与 `specs/test-vectors/`；Wilds 搭好 monorepo 与 Cargo/pnpm 脚手架；Lark 补齐 `docs/THREAT-MODEL.md`。
2. **Wave 2（核心与适配并行）**：
   - Wilds 实现 `vault-core` + `vault-wasm` 并跑通黄金测试向量；Uno 实现 `packages/sync-adapters`；听TA说 实现 `packages/importers`；Nori 基于 TS 接口先行搭建 `apps/web` 与 `apps/extension`。
3. **Wave 3（联调、安全验收与打包）**：
   - 全模块接入真 WASM 内核，Nori + Lark 过一遍 `SECURITY-CHECKLIST.md`（零明文落盘、恢复码防锁死、剪贴板自动清理、离线可用、MV3 权限最小化），打包交付可运行产物。
