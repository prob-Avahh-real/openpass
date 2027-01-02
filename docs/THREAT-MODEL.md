# OpenPass 安全威胁模型（Threat Model）

> 本文档描述当前实现的威胁模型与缓解措施。OpenPass **尚未**经过独立第三方安全审计；上线或托管真实生产密码库前必须完成外部审计。

## 1. 安全目标
- **零知识存储与同步**：任何云盘（iCloud Drive）、WebDAV 服务器、Git 仓库仅持有端到端加密后的密文信封（`.opvault`），无法获知站点名、用户名、密码、TOTP 密钥或备注明文。
- **离线可用与防锁死**：脱离网络可完整解锁与生成 TOTP；提供离线加密恢复包与明文应急恢复码（Emergency Kit），防止单设备遗失导致永久锁死。
- **最小暴露面**：主密钥与明文仅在解锁期间驻留内存，支持空闲自动锁定、页面隐藏锁定、锁定时显式清零（Rust `zeroize`）、剪贴板限时自动清空。

## 2. 攻击面与缓解措施
| 威胁场景 | 潜在攻击者 | 缓解措施 |
|---|---|---|
| 同步远端泄露（Git 公开误提交 / WebDAV 被拖库 / iCloud 账号被盗） | 远端存储控制者 | Argon2id（生产默认 64 MiB / 3 / 1，每库 16 字节 CSPRNG salt）派生 MasterKey，再经 HKDF-SHA256 域隔离得到 VaultKey；AEAD（XChaCha20-Poly1305 或 AES-256-GCM）每次写入换新随机 nonce。 |
| 密文回滚 / 篡改 / 跨库替换 / 算法降级 | 中间人或异常客户端 | EnvelopeAAD 绑定 `openpass.vault:v1`、`vault_id`、`revision`、`updated_at`、`cipher.algorithm`。解密后强制校验 payload `vault_id`、`schema_version === 1` 与条目 `id` 唯一性。未知字段、截断密文、错误 nonce 长度、超限 KDF 参数一律拒绝。 |
| 恶意 `.opvault` 导致 KDF DoS | 本地文件投递者 | 拒绝 `memory_kib > 1 GiB`、`iterations > 100`、`parallelism > 16`，并限制信封/明文最大尺寸。 |
| 浏览器扩展钓鱼 / 跨站误填 / iframe 填充 | 恶意网页 / 仿冒子域名 / 公共后缀托管 | 按 eTLD+1（含 `github.io` 等常见公共后缀）匹配；`exact`/`starts_with`/`host` 要求同源；拒绝公共 HTTP 填充与 HTTPS→HTTP 降级；仅主框架、用户显式点击后填充。扩展消息校验 `sender.id` 且拒绝来自 tab/content script 的消息。 |
| 本地设备被短暂物理接触 | 同机旁观者 | 空闲超时自动锁定（默认 5 分钟）、页面隐藏/关闭立即锁定、手动锁定；锁定后销毁内存密钥与明文；剪贴板仅在内容仍为刚复制的秘密时清空。 |
| 供应链与前端 XSS | 恶意第三方依赖 / 注入脚本 | Web/PWA 与 MV3 使用严格 CSP（`wasm-unsafe-eval`，禁止任意 `unsafe-eval`）；密码学走审计成熟 crate（`argon2`, `chacha20poly1305` / `aes-gcm`, `hkdf`, `hmac`, `subtle`, `zeroize`）。CI 运行 clippy、cargo audit、pnpm audit。 |
| 明文残留 | 浏览器缓存 / localStorage / 日志 | 仅持久化 `.opvault` 密文信封与非敏感 UI 偏好。扩展匹配列表对密码/TOTP 脱敏，复制时再按当前标签页 Origin 取密。 |
| 同步 SSRF / 路径穿越 / 重定向泄漏凭据 | 恶意同步 URL 或文件名 | WebDAV/Git 拒绝非 HTTP(S)、URL 内嵌凭据、云 metadata 主机；公共主机强制 HTTPS；文件名/Git 路径禁止 `..`；`fetch` 使用 `redirect: 'error'` 与 `credentials: 'omit'`，并限制响应大小。 |
| 导入炸弹 / 原型污染 | 恶意导出文件 | 导入限制文本/二进制大小、条目数、CSV 行列、ZIP 解压体积；JSON 解析拒绝 `__proto__` / `prototype` / `constructor`。 |

## 3. 浏览器 / WASM 运行时限制
- JavaScript 字符串与 WASM 线性内存无法提供与原生桌面进程相同的内存隔离；锁定后只能尽力 `fill(0)` / `zeroize`，不能保证操作系统交换分区或浏览器堆快照中无残留。
- `vault-wasm` 解锁接口必须把 `vault_key_base64` 与明文 JSON 交回 JS，以便后续保存。调用方必须在锁定时清零 `Uint8Array`，且不得把这些值写入持久存储。
- 浏览器扩展 Service Worker 可被随时终止，内存会话会丢失（表现为锁定），这是可接受的安全默认。
- CSP 无法替代对 XSS 的代码审计；PWA Service Worker 会缓存同源静态资源，但不得缓存解密后的库。
- `frame-ancestors` 写在 HTML meta CSP 中会被浏览器忽略，真正的点击劫持防护需要由托管方通过 HTTP 响应头下发 CSP。
- macOS 桌面壳（Tauri v2 / WKWebView）沿用同一套 WASM 内核与严格 CSP；前端仅能调用最小 IPC 命令。`.opvault` 读写限制在用户通过系统对话框或 Finder 打开的路径，Rust 侧校验扩展名、大小上限与信封格式，只落盘密文。桌面端不注册 Service Worker，避免额外缓存面。

## 4. 明确不在当前防御范围内的威胁
- 已被 root / 植入键盘记录器或内存读取木马的受控终端操作系统。
- 用户选择极弱主密码且拒绝使用高熵密码时的离线暴力破解（通过 Argon2id 参数抬高破解成本）。
- 用户主动导出的明文 CSV/JSON/otpauth 备份。
- 尚未完成的独立第三方安全审计。在外部审计完成前，不得宣称 OpenPass 已通过外部安全评估。
