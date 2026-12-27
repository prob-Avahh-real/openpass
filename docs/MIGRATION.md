# OpenPass 数据迁移指南（Migration Guide）

OpenPass 内置无损迁移模块（`@openpass/importers`），支持从 **1Password、Bitwarden、Authy** 以及任意支持标准 `otpauth://` URI 的 2FA 工具迁移，并支持随时无锁定导出。所有解析均在**本地浏览器/客户端内存中完成**，不经过任何服务器。

---

## 1. 从 1Password 迁移

### 方式 A：`.1pux`（推荐，无损保留最多信息）
1. 在 1Password 桌面端选择 **File → Export → All Items**（或指定 Vault）。
2. 格式选择 **1Password Unencrypted Export (`.1pux`)**。
3. 在 OpenPass 中打开 **设置 → 导入数据**，直接拖入 `.1pux` 文件（自动识别 ZIP 内的 `export.data`）。
4. **保留内容**：登录账号/密码、多 URL、内嵌 TOTP/2FA、密码历史记录、信用卡、安全笔记、身份信息、自定义字段、标签与 Vault 分组、收藏状态与软删除状态。

### 方式 B：`.csv`（通用兼容）
1. 在 1Password 导出为 CSV。
2. 在 OpenPass 中导入 CSV；标准列之外的额外列会自动保留为 `custom_fields`，不会丢失。
3. 若某条目的 OTP 列格式异常，OpenPass 会将其保留到自定义隐藏字段 `Unparsed OTP` 中并给出告警提示，避免导入中断。

---

## 2. 从 Bitwarden 迁移

1. 在 Bitwarden（Web/桌面/扩展）进入 **Tools → Export Vault**。
2. 格式必须选择 **`.json`（未加密 / Unencrypted）**。
   - *说明*：若误选加密 JSON，OpenPass 会直接拦截并提示，因为 Bitwarden 加密导出依赖其私有密钥派生格式。
3. 在 OpenPass 中导入该 `.json` 文件。
4. **保留内容**：Login / Secure Note / Card / Identity 四类条目、文件夹与集合（自动转为标签）、URL 匹配模式（`domain` / `host` / `starts_with` / `exact` / `never`）、TOTP、密码历史与自定义字段。

---

## 3. 从 Authy 或其他 2FA 应用迁移

### 方式 A：标准 `otpauth://` URI 列表（推荐）
将导出的一行一条 `otpauth://totp/...` 或 `otpauth://hotp/...` 文本文件（支持 `#` 注释行与空行）直接导入 OpenPass，即可批量生成独立 2FA 条目。

### 方式 B：Authy 解密 JSON
若已通过社区工具将 Authy 本地令牌导出为明文 JSON（含 `decrypted_authenticator_tokens` / `authenticator_tokens` / `tokens` 字段或令牌数组），可直接导入 OpenPass：
- **标准 6 位 / 8 位 RFC 6238 TOTP 令牌**：完整无损导入。
- **Authy 私有 7 位 / 10 秒令牌**（如部分 Twilio/Authy 专属账号）：OpenPass v1 Schema 已兼容 6/7/8 位与自定义周期（1–300 秒），可一并无损导入。

---

## 4. 迁移后必做的安全清理（重要）

1. **先核对再停用旧工具**：随机抽查 2–3 个重要账号的密码与 2FA 动态码，确认在目标网站验证通过后再卸载旧工具。
2. **彻底删除临时明文导出文件**：`.1pux`、`.csv`、未加密 `.json` 均包含明文密码与 2FA 密钥；导入完成并确认 Vault 已加密同步后，请**立即永久删除**（同时清空系统废纸篓，避免被网盘或备份工具同步留存）。

---

## 5. 从 OpenPass 导出（零锁定）

OpenPass 拒绝任何形式的数据锁定，你随时可以在本地解锁后导出为：
- **OpenPass Plaintext JSON**（完整 Schema v1 明文备份）
- **Bitwarden JSON**（标准未加密 JSON）
- **1Password CSV**（RFC 4180 标准 CSV）
- **`otpauth://` URI 列表**（导出所有独立 2FA 条目及登录条目中附带的 TOTP）
