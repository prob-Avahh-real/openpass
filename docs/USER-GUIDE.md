# OpenPass 使用指南（User Guide）

OpenPass 是一款**零知识、本地优先（Local-first）、永久免费、全端可用**的密码与 2FA（TOTP/HOTP）管理工具，把 1Password 的密码库体验与 Authy 的多端 2FA 同步合并到同一个端到端加密 Vault 中。

---

## 1. 快速上手

1. **创建密码库（Vault）**：打开 OpenPass Web/PWA、macOS 桌面应用或浏览器扩展，设置一条高强度**主密码（Master Password）**。
2. **立即保存恢复码（Recovery Key）**：
   - OpenPass 采用零知识加密，没有任何服务器保存你的主密码，**一旦遗忘主密码且没有恢复码，数据无法找回**。
   - 创建时系统会生成一个独立密钥槽的恢复码，请打印或抄写在离线纸质介质上妥善保管。
3. **导入已有数据**：参考 [迁移指南](./MIGRATION.md)，一键导入 1Password、Bitwarden、Authy 或 `otpauth://` 备份。

---

## 2. 零成本全端同步配置

OpenPass 不依赖收费中心化服务器，你的加密文件（`.opvault`）只在本地加解密，同步走你自己的存储通道：

| 同步方式 | 适用场景 | 配置要点 |
|---|---|---|
| **本地文件 / iCloud Drive 目录** | macOS / iOS / 桌面浏览器 | 通过 File System Access API 选中 iCloud Drive 或任意网盘同步目录中的 `.opvault` 文件即可，系统自动同步密文。 |
| **WebDAV** | 坚果云、Nextcloud、NAS、自建 WebDAV | 填入 WebDAV 地址、用户名与应用专用密码，OpenPass 直接以端到端密文读写。 |
| **Git 私有仓库** | 开发者 / 免费版本历史 | 配置私有仓库与 Personal Access Token，每次保存自动推送加密快照，自带完整历史版本回溯。 |

### 多端并发冲突处理
- OpenPass 在文件头维护 `revision` 与 `parent_hash`，在密文内部维护条目级 `updated_at`、`version` 与软删除墓碑（`deleted_at`）。
- 若两台设备离线同时修改了同一密码库，同步时会自动按条目合并；同一条目发生双端冲突时，保留较新版本并将另一版本另存为冲突副本，**绝不静默丢数据**。

---

## 3. 日常使用

### 密码与 2FA 一体化
- **内置密码生成器**：支持自定义长度与字符集，更新密码时自动归档旧密码到 `password_history`。
- **内置 TOTP/HOTP（替代 Authy）**：支持将 2FA 密钥直接绑定到登录条目，或作为独立 2FA 条目管理；界面实时显示 30 秒倒计时与一键复制。
- **全端离线 PWA**：在手机或桌面浏览器中「添加到主屏幕 / 安装应用」后，即使断网也能解锁查看全部密码与实时生成 2FA 验证码。

### macOS 桌面应用
- 安装 `OpenPass.app`（或从 `.dmg` 拖入「应用程序」）后，可像普通 Mac 应用一样启动。
- 在 Finder 中双击 `.opvault` 文件，或通过「打开方式 → OpenPass」，应用会载入该加密库并进入主密码解锁流程；应用已在运行时再次打开文件也会切换到该库。
- 使用「打开 .opvault 文件…」可通过系统对话框选择本地文件夹或 iCloud Drive 中的密码库；保存与导出同样走系统保存对话框，避免 WKWebView 文件系统限制。
- 本地构建：`pnpm --filter @openpass/desktop build:mac`。GitHub Actions 的 `desktop-macos` 任务会上传 `OpenPass-macos-dmg`。
- 未签名构建若被 Gatekeeper 拦截：在 Finder 中右键 `OpenPass.app` 选择「打开」，或执行 `xattr -dr com.apple.quarantine /Applications/OpenPass.app`。

### 浏览器扩展（Chrome / Edge / Brave MV3）
- 与 Web/PWA 共享同一套 Rust/WASM 加密内核。
- 打开登录页时按 URL 匹配规则（默认主域名精准匹配，防钓鱼域名误填充）筛选候选账号，点击一键填充账号密码，并可一键复制对应 TOTP 验证码。
- 支持自动锁定超时，锁定时立即擦除内存中的解密密钥。

---

## 4. 安全与防锁死建议

- **零明文落盘**：Vault 在磁盘、iCloud、WebDAV 和 Git 中永远是 Argon2id + AEAD（XChaCha20-Poly1305 / AES-256-GCM）密文。
- **剪贴板自动清理**：复制密码或 TOTP 后，建议保持默认的剪贴板定时清空开关开启。
- **定期验证恢复码**：每半年确认一次纸质恢复码与同步远端的 `.opvault` 文件均完整可用。
