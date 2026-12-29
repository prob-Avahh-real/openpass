# OpenPass Vault 加密格式与多端同步合并规范（v1）

本文档定义 OpenPass 的零知识加密信封格式（`.opvault`）、密钥派生与认证加密体系、明文数据结构，以及面向 **本地文件 / iCloud 目录、WebDAV、Git** 的无中心化同步与冲突合并协议。

本规范与 `specs/vault.schema.json` 严格对齐，`crates/vault-core`、`specs/test-vectors/`、`packages/sync-adapters/` 与 `packages/importers/` 均以二者为统一契约。

---

## 1. 设计原则

1. **零知识端到端加密**：远端同步介质（iCloud Drive 目录、WebDAV 服务器、Git 仓库）只存储经过认证加密的 `.opvault` 文件，不暴露任何账号、密码、URL、笔记或 TOTP 密钥明文。
2. **单文件原子快照**：每个 Vault 对应单个 UTF-8 JSON 信封文件（默认 `vault.opvault`），二进制字段统一采用 **标准 Base64 编码（RFC 4648 §4，与 `specs/vault.schema.json` `#/$defs/Base64` 一致）**，跨平台无字节序差异，便于 Schema 校验、WebDAV/iCloud 同步与 Git 历史追踪。
3. **防锁死恢复机制**：支持可选 `recovery` 字段封装 Emergency Kit 恢复密钥，主密码遗忘时可通过恢复密钥解锁。
4. **零数据丢失合并**：多端离线并发编辑时按 `items` / `folders` 粒度确定性合并，真冲突自动保留冲突副本与远端冲突备份文件，绝不静默覆盖。
5. **WASM 友好**：默认 KDF 与 AEAD 参数在浏览器 WASM（无 `SharedArrayBuffer` 场景）和原生 Rust 下行为完全一致。

---

## 2. 密码学原语与密钥派生

### 2.1 主密钥派生（KDF）

- **算法**：Argon2id（RFC 9106，version `0x13` / `19`）
- **生产默认参数**：
  - `memory_kib`: `65536`（64 MiB）
  - `iterations`: `3`
  - `parallelism`: `1`（单线程，确保浏览器 PWA / MV3 扩展 WASM 与原生端结果一致）
  - `salt`: 16 字节 CSPRNG 随机数（标准 Base64 编码，新建 Vault 或修改主密码时重新生成）
  - `output_len`: 32 字节（256-bit `MasterKey`）
- **密码编码**：用户主密码按 UTF-8 字节序列输入，**不做** trim 或大小写转换。
- **测试向量说明**：`specs/test-vectors/` 可使用较低 `memory_kib`（如 `32`–`1024`）和 `iterations = 1` 加速测试，但生产建库必须使用 `memory_kib >= 65536`、`iterations >= 3`、`parallelism >= 1`。

### 2.2 数据密钥与恢复密钥封装

- **主路径加密密钥**：
  - `VaultKey = HKDF-SHA256(ikm = MasterKey, salt = vault_id_utf8, info = "openpass-v1-vault-key", len = 32)`
  - 若实现为直用 `MasterKey` 加密 `ciphertext` 且 `recovery` 封装 `VaultKey`/`MasterKey`，需与 `specs/test-vectors/` 保持完全一致；推荐通过 HKDF-SHA256 做域隔离，便于未来扩展子密钥。
- **Recovery Key（防锁死 Emergency Kit）**：
  - 32 字节（256-bit）CSPRNG 随机密钥，向用户展示为可读恢复码（如 `OPRK-XXXX-XXXX-...`）。
  - 使用恢复密钥派生 `RecoveryKEK = HKDF-SHA256(ikm = RecoveryKeyBytes, salt = vault_id_utf8, info = "openpass-v1-recovery-kek", len = 32)`，以 AEAD 封装当前 Vault 数据密钥写入外层 `recovery: { key_id, nonce, wrapped_key }`。

### 2.3 认证加密（AEAD）

- **默认算法**：`xchacha20-poly1305`
  - 密钥长度：32 字节
  - Nonce 长度：24 字节（每次加密必须由 CSPRNG 全新生成，**严禁复用**）
  - 认证标签：16 字节，拼接在密文末尾（`ciphertext || tag`），整体标准 Base64 编码写入 `ciphertext`
- **可选支持算法**：`aes-256-gcm`
  - 密钥长度：32 字节
  - Nonce 长度：12 字节（CSPRNG 随机生成）
  - 认证标签：16 字节，拼接在密文末尾（`ciphertext || tag`）

### 2.4 附加认证数据（AAD）

为避免 Rust 与 TypeScript 之间的 JSON 规范化差异，同时将防回滚/防篡改元数据绑定到密文，AAD 采用**确定性 ASCII 冒号拼接字符串**（UTF-8 编码）：

```text
EnvelopeAAD = "openpass.vault:v1:" + vault_id + ":" + revision + ":" + updated_at + ":" + cipher.algorithm
```

示例：
```text
openpass.vault:v1:550e8400-e29b-41d4-a716-446655440000:12:2026-12-27T04:45:00.000Z:xchacha20-poly1305
```

- 任何对 `vault_id`、`revision`、`updated_at` 或 `cipher.algorithm` 的篡改或回滚都会导致 AEAD 解密认证失败。
- `recovery` 槽位封装密钥时的 AAD：
  ```text
  RecoveryAAD = "openpass.vault:v1:recovery:" + vault_id + ":" + recovery.key_id
  ```

---

## 3. 外层信封格式（`VaultEnvelope`，`.opvault`）

与 `specs/vault.schema.json#/$defs/VaultEnvelope` 严格一致（`additionalProperties: false`）：

```json
{
  "format": "openpass.vault",
  "version": 1,
  "vault_id": "550e8400-e29b-41d4-a716-446655440000",
  "revision": 12,
  "updated_at": "2026-12-27T04:45:00.000Z",
  "kdf": {
    "algorithm": "argon2id",
    "version": 19,
    "memory_kib": 65536,
    "iterations": 3,
    "parallelism": 1,
    "salt": "<standard-base64-16-bytes>"
  },
  "cipher": {
    "algorithm": "xchacha20-poly1305",
    "nonce": "<standard-base64-24-bytes>"
  },
  "ciphertext": "<standard-base64-ciphertext-plus-16-byte-tag>",
  "recovery": {
    "key_id": "rc-2026-12-27",
    "nonce": "<standard-base64-24-bytes>",
    "wrapped_key": "<standard-base64-48-bytes>"
  }
}
```

### 字段说明

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `format` | string | 是 | 固定为 `"openpass.vault"` |
| `version` | integer | 是 | 固定为 `1` |
| `vault_id` | UUID | 是 | Vault 终身唯一标识，创建后不可变 |
| `revision` | integer (>= 0) | 是 | 单调递增修订号，每次保存 +1，参与 AAD 计算 |
| `updated_at` | UTC ISO 8601 | 是 | 本次保存的 UTC 时间戳（以 `Z` 结尾），参与 AAD 计算 |
| `kdf` | `KdfParams` | 是 | Argon2id 参数与标准 Base64 编码的 16 字节 `salt` |
| `cipher` | `CipherParams` | 是 | `algorithm`（`xchacha20-poly1305` / `aes-256-gcm`）与 `nonce` |
| `ciphertext` | Base64 | 是 | `VaultPayload` UTF-8 JSON 明文经 AEAD 加密后的 `ciphertext \|\| tag` |
| `recovery` | object | 否 | 可选 Emergency Kit 恢复密钥封装块 |

---

## 4. 内层明文结构（`VaultPayload`）

`ciphertext` 解密后为 UTF-8 JSON 对象，与 `specs/vault.schema.json#/$defs/VaultPayload` 严格一致：

- 顶层字段：`schema_version`（固定 `1`）、`vault_id`、`name`、`created_at`、`updated_at`、`folders`（`Folder[]`）、`items`（`VaultItem[]`）。
- **解密后强制校验**：
  1. `VaultPayload.vault_id === VaultEnvelope.vault_id`，否则拒绝加载（防止跨库密文替换）。
  2. `schema_version > 1` 时拒绝覆盖写入，提示用户升级客户端。
- **条目类型（`VaultItem.type`）**：`login` | `totp` | `note` | `card` | `identity` | `ssh_key`。
  - 所有条目共享：`id`、`type`、`title`、`folder_id`、`tags`、`favorite`、`created_at`、`updated_at`、`deleted_at`（软删除墓碑）、`version`（条目级单调递增版本号 >= 1）、`custom_fields`、`notes`。
  - `totp`（`TotpConfig`）作为 `VaultItem` 的一级可选字段，既可直接挂在 `login` 条目上实现 1Password 式「密码 + 2FA 一体」，也可配合 `type: "totp"` 作为独立 Authy 式验证码条目使用。

---

## 5. 多端同步协议与冲突合并规范

### 5.1 同步适配器统一契约（`packages/sync-adapters/`）

所有同步后端（本地文件 / iCloud 目录、WebDAV、Git）只接触加密后的 `VaultEnvelope`，绝不接触明文或主密码：

```ts
export interface RemoteSnapshot {
  envelope: VaultEnvelope;
  /** envelope.ciphertext 原文字符串的 SHA-256 小写 hex，用于不解密快速判重 */
  ciphertextHash: string;
  /** 远端并发令牌：WebDAV ETag / 本地文件 mtime+size / Git blob SHA */
  remoteToken?: string;
}

export interface SyncAdapter {
  readonly kind: 'local-file' | 'webdav' | 'git';
  readRemote(): Promise<RemoteSnapshot | null>;
  writeRemote(
    envelope: VaultEnvelope,
    expectedToken?: string
  ): Promise<{ remoteToken?: string; ciphertextHash: string }>;
  writeConflictBackup(
    envelope: VaultEnvelope,
    reason: string
  ): Promise<{ path: string }>;
}
```

客户端在本地同步元数据中保存 `lastSyncedHash`（上次成功同步的 `ciphertextHash`）与 `deviceId`（本地随机 UUID，不写入外层信封以保持 `VaultEnvelope` 严格符合 Schema）。

### 5.2 三类同步后端的落地约束

1. **本地文件 / iCloud 目录（`LocalFileSyncAdapter`）**
   - 浏览器侧支持 File System Access API（`FileSystemDirectoryHandle`），Node/桌面侧支持原生文件系统目录（如 macOS/iOS iCloud Drive 目录 `~/Library/Mobile Documents/com~apple~CloudDocs/OpenPass/`）。
   - 写入采用原子替换（先写临时文件再重命名/覆盖），并在写入前通过 `expectedToken` / `ciphertextHash` 校验远端是否被并发修改。
2. **WebDAV（`WebDavSyncAdapter`）**
    - 仅使用标准 HTTP `GET` / `PUT` / `HEAD` / `MKCOL`（兼容 Nextcloud、坚果云、群晖 NAS、自建 WebDAV）。
   - 通过 `ETag` 与 `If-Match` 请求头实现乐观并发锁（CAS）；遇到 `412 Precondition Failed` 抛出 `SyncConflictError` 触发拉取合并重试。
   - 认证凭据仅存于客户端运行期或本地安全配置，绝不写入 `.opvault`。
   - 公共主机必须 HTTPS；仅 loopback 与 RFC1918 局域网允许 HTTP（自建 NAS）。拒绝 URL 内嵌凭据、云 metadata 地址与自动重定向。
3. **Git 加密快照（`GitSyncAdapter`）**
   - 支持 GitHub / Gitea / GitLab Contents HTTP API（浏览器 PWA 零原生依赖直连）及本地 Git 仓库适配器。
   - 将 `vault.opvault` 以加密快照形式提交到指定分支，以文件 `sha` 作为 `expectedToken` 做 CAS；遇到 `409 Conflict` / `422` 触发拉取合并重试。
   - Git commit 历史天然提供免费的历史版本回滚。

### 5.3 确定性同步状态机

1. **远端为空**：直接 `writeRemote(localEnvelope)`，更新 `lastSyncedHash`。
2. **远端未变**（`remote.ciphertextHash === lastSyncedHash`）：
   - 本地也未变 -> `no-op`。
   - 本地有修改 -> 以 `expectedToken = remote.remoteToken` 推送 `localEnvelope`。
3. **仅远端有更新**（`localHash === lastSyncedHash && remote.ciphertextHash !== lastSyncedHash`）：
   - 直接采纳 `remote.envelope`，解密刷新本地并更新 `lastSyncedHash`。
4. **双端分叉（Diverged）**：
   - 先校验 `localEnvelope.vault_id === remote.envelope.vault_id`；不一致则立即中止并报错，防止覆盖错误的库。
   - 先调用 `writeConflictBackup(remote.envelope, "diverged-pre-merge")` 落盘备份：
     `vault.conflict.<YYYYMMDDTHHMMSSZ>.<rev>.opvault`
   - 在内存中解密双端 `VaultPayload`，执行 **5.4 条目级确定性合并**。
   - 生成合并后新信封：`revision = Math.max(local.revision, remote.revision) + 1`，更新 `updated_at`，**生成全新随机 Nonce** 重新加密。
   - 以 `expectedToken = remote.remoteToken` 写回远端；若 CAS 再次冲突，最多重试 3 次，仍失败则保留备份并提示用户手动重试。

### 5.4 条目级与目录级合并规则（Item-Level Merge）

对 `folders` 与 `items` 分别按 `id` 做并集：

1. **单边存在**：直接保留。
2. **双边内容完全一致**（除 `updated_at` 外无字段差异）：保留 `version` 较大者。
3. **软删除墓碑（`deleted_at !== null`）**：
   - 一方为墓碑且其 `version` 严格大于另一方（且另一方未修改内容）-> 接受删除，保留墓碑。
   - 一方删除、另一方并发修改内容 -> 优先**保留未删除的条目**，并追加标签 `"sync-conflict"`，防止误删刚修改的凭据。
4. **双边并发修改（真冲突）**：
   - 比较 `updated_at` 较新者（若时间戳完全相同，按条目内容规范化哈希字典序较大者）作为主条目，保留原 `id`，并将其 `version` 置为 `Math.max(localItem.version, remoteItem.version) + 1`。
   - 将另一方条目克隆为**冲突副本**：分配新 UUID `id`，`title` 追加 `" (冲突副本 YYYY-MM-DD HH:mm)"`，`tags` 追加 `"sync-conflict"`，`version = 1`。
   - 合并结果保证**双方密码、历史密码与 TOTP 密钥全部完整保留，零数据丢失**。

---

## 6. 安全与内存卫生要求

- **密钥擦除**：Rust 内核中 `MasterKey`、`VaultKey`、`RecoveryKEK` 及明文缓冲区必须使用 `zeroize` 在锁定或 Drop 时清零。
- **剪贴板与自动锁定**：前端（PWA / MV3 扩展）复制敏感字段后默认 30 秒清空剪贴板，空闲超时自动锁定。
- **防降级校验**：加载外部 `.opvault` 时必须校验 `format === "openpass.vault"`、`version === 1`、`vault_id` 为 UUID、`updated_at` 为 UTC `Z` 时间戳、salt 恰好 16 字节、nonce 长度与算法匹配、密文至少包含 16 字节 tag、`cipher.algorithm` 在白名单内，且生产模式下拒绝弱 KDF 参数。
- **结构封闭**：信封、KDF、cipher、recovery 对象拒绝未知字段（`additionalProperties: false`）。
- **KDF 上限**：`memory_kib <= 1048576`、`iterations <= 100`、`parallelism <= 16`，防止恶意信封触发内存/CPU DoS。测试向量可使用较低成本，但生产解锁必须 `strict_kdf = true`。
- **尺寸上限**：信封 JSON ≤ 32 MiB，解密后明文 ≤ 16 MiB，条目数 ≤ 50,000。
- **AAD 范围**：当前 v1 将整个 `VaultPayload` 作为单一 AEAD 消息。条目 ID 位于密文内部，因此无法在不破坏 tag 的情况下做跨条目密文替换。跨库替换由 AAD 中的 `vault_id` 与解密后的 payload `vault_id` 双重拒绝。
- **同步传输**：远端适配器只读写密文信封；公共网络必须 HTTPS；禁止路径穿越文件名与自动跟随重定向。
