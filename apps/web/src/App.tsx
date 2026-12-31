import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { VaultItem } from "@openpass/importers";
import {
  defaultVaultEngine,
  MAX_VAULT_FILE_BYTES,
  validateEnvelopeStructure,
  type UnlockedVaultSession,
  type VaultEnvelope,
} from "./lib/vault-engine";
import {
  loadEncryptedEnvelope,
  loadUiPreferences,
  saveEncryptedEnvelope,
  saveUiPreferences,
  type UiPreferences,
} from "./lib/storage";
import {
  buildEmergencyKitText,
  downloadTextFile,
  mergeVaultPayloads,
  serializeEnvelopeForSync,
} from "./lib/file-sync";
import {
  currentDesktopVaultFileName,
  isDesktopApp,
  listenForDesktopVaultOpen,
  pickAndOpenDesktopVault,
  saveCurrentDesktopVault,
  takePendingDesktopVault,
  type DesktopOpenedVault,
} from "./lib/desktop";
import { TotpBadge } from "./components/TotpBadge";
import { ItemModal } from "./components/ItemModal";
import { ImportExportModal } from "./components/ImportExportModal";

type AuthMode = "unlock" | "create" | "recovery";
type CategoryFilter = "all" | "login" | "totp" | "note" | "favorite";

export function App() {
  const [storedEnvelope, setStoredEnvelope] = useState<VaultEnvelope | null>(() =>
    loadEncryptedEnvelope()
  );
  const [prefs, setPrefs] = useState<UiPreferences>(() => loadUiPreferences());
  const [session, setSession] = useState<UnlockedVaultSession | null>(null);

  const [authMode, setAuthMode] = useState<AuthMode>(() =>
    loadEncryptedEnvelope() ? "unlock" : "create"
  );
  const [vaultName, setVaultName] = useState("我的 OpenPass 密码库");
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [recoveryKeyInput, setRecoveryKeyInput] = useState("");
  const [freshRecoveryKey, setFreshRecoveryKey] = useState<string | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [category, setCategory] = useState<CategoryFilter>("all");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [editingItem, setEditingItem] = useState<VaultItem | null | undefined>(undefined);
  const [showImportExport, setShowImportExport] = useState(false);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [desktopFileName, setDesktopFileName] = useState<string | null>(null);
  const desktopApp = isDesktopApp();

  const [clipboardNotice, setClipboardNotice] = useState<{
    label: string;
    secondsLeft: number;
  } | null>(null);
  const clipboardTimerRef = useRef<number | null>(null);
  const idleTimerRef = useRef<number | null>(null);

  const lockVault = useCallback(() => {
    setSession((prev) => {
      defaultVaultEngine.lockSession(prev);
      return null;
    });
    setSelectedId(null);
    setShowPassword(false);
    setEditingItem(undefined);
    setShowImportExport(false);
    setMasterPassword("");
    setRecoveryKeyInput("");
    setAuthMode("unlock");
  }, []);

  // Idle auto-lock timer
  useEffect(() => {
    if (!session) return;
    const resetIdle = () => {
      if (idleTimerRef.current) window.clearTimeout(idleTimerRef.current);
      idleTimerRef.current = window.setTimeout(
        () => lockVault(),
        prefs.autoLockMinutes * 60 * 1000
      );
    };
    resetIdle();
    const events = ["pointerdown", "keydown", "scroll"];
    for (const ev of events) window.addEventListener(ev, resetIdle, { passive: true });
    const onHide = () => {
      if (document.visibilityState === "hidden") lockVault();
    };
    document.addEventListener("visibilitychange", onHide);
    window.addEventListener("pagehide", lockVault);
    return () => {
      if (idleTimerRef.current) window.clearTimeout(idleTimerRef.current);
      for (const ev of events) window.removeEventListener(ev, resetIdle);
      document.removeEventListener("visibilitychange", onHide);
      window.removeEventListener("pagehide", lockVault);
    };
  }, [session, prefs.autoLockMinutes, lockVault]);

  const copySecret = useCallback(
    async (value: string, label: string) => {
      try {
        await navigator.clipboard.writeText(value);
      } catch {
        // Fallback when clipboard permission is unavailable
      }
      if (clipboardTimerRef.current) window.clearInterval(clipboardTimerRef.current);
      let left = prefs.clipboardClearSeconds;
      setClipboardNotice({ label, secondsLeft: left });
      clipboardTimerRef.current = window.setInterval(() => {
        left -= 1;
        if (left <= 0) {
          if (clipboardTimerRef.current) window.clearInterval(clipboardTimerRef.current);
          clipboardTimerRef.current = null;
          setClipboardNotice(null);
          void navigator.clipboard
            ?.readText()
            .then((current) => {
              if (current === value) {
                return navigator.clipboard.writeText("");
              }
              return undefined;
            })
            .catch(() => {
              void navigator.clipboard?.writeText("").catch(() => {});
            });
        } else {
          setClipboardNotice({ label, secondsLeft: left });
        }
      }, 1000);
    },
    [prefs.clipboardClearSeconds]
  );

  const persistSessionPayload = useCallback(
    async (nextItems: VaultItem[]) => {
      if (!session) return;
      const updated = await defaultVaultEngine.saveVault(session, {
        ...session.payload,
        items: nextItems,
      });
      saveEncryptedEnvelope(updated.envelope);
      setStoredEnvelope(updated.envelope);
      setSession(updated);
      if (desktopApp) {
        void saveCurrentDesktopVault(serializeEnvelopeForSync(updated.envelope)).catch(() => {
          // Native file write is best-effort after local ciphertext persistence.
        });
      }
    },
    [session, desktopApp]
  );

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    if (masterPassword.length < 8) {
      setAuthError("主密码至少 8 位");
      return;
    }
    if (masterPassword !== confirmPassword) {
      setAuthError("两次输入的主密码不一致");
      return;
    }
    setBusy(true);
    try {
      const { session: created, recoveryKey } = await defaultVaultEngine.createVault(
        vaultName,
        masterPassword,
        { createRecoveryKey: true }
      );
      saveEncryptedEnvelope(created.envelope);
      setStoredEnvelope(created.envelope);
      setSession(created);
      if (desktopApp) {
        void saveCurrentDesktopVault(serializeEnvelopeForSync(created.envelope)).catch(() => {});
      }
      setFreshRecoveryKey(recoveryKey ?? null);
      setMasterPassword("");
      setConfirmPassword("");
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "创建加密库失败");
    } finally {
      setBusy(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!storedEnvelope) return;
    setAuthError(null);
    setBusy(true);
    try {
      const unlocked = await defaultVaultEngine.unlockVault(storedEnvelope, masterPassword);
      setSession(unlocked);
      setMasterPassword("");
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "解锁失败");
    } finally {
      setBusy(false);
    }
  };

  const handleRecoveryUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!storedEnvelope) return;
    setAuthError(null);
    setBusy(true);
    try {
      const unlocked = await defaultVaultEngine.unlockWithRecoveryKey(
        storedEnvelope,
        recoveryKeyInput
      );
      setSession(unlocked);
      setRecoveryKeyInput("");
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "恢复码解锁失败");
    } finally {
      setBusy(false);
    }
  };

  const applyOpenedVaultContents = useCallback((raw: string, fileName?: string) => {
    if (raw.length > MAX_VAULT_FILE_BYTES) {
      throw new Error("密码库文件超过大小上限");
    }
    const parsed = validateEnvelopeStructure(JSON.parse(raw));
    saveEncryptedEnvelope(parsed);
    setStoredEnvelope(parsed);
    setAuthMode("unlock");
    if (fileName) setDesktopFileName(fileName);
    setSession((prev) => {
      defaultVaultEngine.lockSession(prev);
      return null;
    });
    setMasterPassword("");
    setRecoveryKeyInput("");
  }, []);

  const applyDesktopOpenedVault = useCallback(
    (opened: DesktopOpenedVault) => {
      try {
        setAuthError(null);
        applyOpenedVaultContents(opened.contents, opened.file_name);
      } catch (err) {
        setAuthError(err instanceof Error ? err.message : "无效的 .opvault 文件");
      }
    },
    [applyOpenedVaultContents]
  );

  useEffect(() => {
    if (!desktopApp) return;
    let cancelled = false;
    let unlisten: (() => void) | undefined;
    void (async () => {
      try {
        const pending = await takePendingDesktopVault();
        if (!cancelled && pending) applyDesktopOpenedVault(pending);
        const currentName = await currentDesktopVaultFileName();
        if (!cancelled && currentName) setDesktopFileName(currentName);
        unlisten = await listenForDesktopVaultOpen(
          (opened) => {
            if (!cancelled) applyDesktopOpenedVault(opened);
          },
          (message) => {
            if (!cancelled) setAuthError(message);
          }
        );
      } catch (err) {
        if (!cancelled) {
          setAuthError(err instanceof Error ? err.message : "无法读取已打开的密码库文件");
        }
      }
    })();
    return () => {
      cancelled = true;
      unlisten?.();
    };
  }, [desktopApp, applyDesktopOpenedVault]);

  const handleLoadVaultFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setAuthError(null);
    try {
      if (file.size > MAX_VAULT_FILE_BYTES) {
        throw new Error("密码库文件超过大小上限");
      }
      applyOpenedVaultContents(await file.text(), file.name);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "无效的 .opvault 文件");
    }
  };

  const handleDesktopOpenVault = async () => {
    setAuthError(null);
    try {
      const opened = await pickAndOpenDesktopVault();
      if (opened) applyDesktopOpenedVault(opened);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "无法打开 .opvault 文件");
    }
  };

  const handleMergeRemoteVault = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file || !session) return;
    setSyncNotice(null);
    try {
      if (file.size > MAX_VAULT_FILE_BYTES) {
        throw new Error("密码库文件超过大小上限");
      }
      const remoteEnv = validateEnvelopeStructure(JSON.parse(await file.text()));
      const pw = window.prompt("请输入待合并 .opvault 文件的主密码：");
      if (!pw) return;
      const remoteSession = await defaultVaultEngine.unlockVault(remoteEnv, pw);
      const { merged, conflicts } = mergeVaultPayloads(session.payload, remoteSession.payload);
      defaultVaultEngine.lockSession(remoteSession);
      await persistSessionPayload(merged.items);
      setSyncNotice(
        conflicts > 0
          ? `合并完成：发现 ${conflicts} 处并发编辑，已自动保留冲突副本（标签 sync-conflict）`
          : `合并完成：共 ${merged.items.filter((i) => !i.deleted_at).length} 条凭据，零冲突`
      );
    } catch (err) {
      setSyncNotice(`合并失败: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const activeItems = useMemo(() => {
    if (!session) return [];
    return session.payload.items.filter((i) => !i.deleted_at);
  }, [session]);

  const filteredItems = useMemo(() => {
    const q = query.trim().toLowerCase();
    return activeItems.filter((item) => {
      if (category === "favorite" && !item.favorite) return false;
      if (category === "login" && item.type !== "login") return false;
      if (category === "totp" && !item.totp) return false;
      if (category === "note" && item.type !== "note") return false;
      if (!q) return true;
      const hay = [
        item.title,
        item.login?.username,
        item.login?.email,
        item.login?.urls?.map((u) => u.uri).join(" "),
        item.totp?.issuer,
        item.totp?.account,
        item.tags?.join(" "),
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [activeItems, category, query]);

  const selectedItem = useMemo(
    () => activeItems.find((i) => i.id === selectedId) ?? filteredItems[0] ?? null,
    [activeItems, filteredItems, selectedId]
  );

  if (!session) {
    return (
      <div className="auth-shell">
        <div className="auth-card">
          <div className="brand-row">
            <div className="brand-badge">OP</div>
            <div>
              <h2 style={{ margin: 0 }}>OpenPass</h2>
              <div className="muted">零知识本地加密密码库 & 2FA 验证器</div>
            </div>
          </div>

          <div className="tabs">
            {storedEnvelope && (
              <button
                type="button"
                className={`tab-btn ${authMode === "unlock" ? "active" : ""}`}
                onClick={() => setAuthMode("unlock")}
              >
                解锁本地库
              </button>
            )}
            <button
              type="button"
              className={`tab-btn ${authMode === "create" ? "active" : ""}`}
              onClick={() => setAuthMode("create")}
            >
              新建加密库
            </button>
            {storedEnvelope?.recovery && (
              <button
                type="button"
                className={`tab-btn ${authMode === "recovery" ? "active" : ""}`}
                onClick={() => setAuthMode("recovery")}
              >
                紧急恢复码
              </button>
            )}
          </div>

          {authError && <div className="alert alert-error">{authError}</div>}

          {authMode === "unlock" && storedEnvelope && (
            <form onSubmit={(e) => void handleUnlock(e)}>
              <div className="muted" style={{ marginBottom: 12 }}>
                本地库修订号 v{storedEnvelope.revision} · 更新于{" "}
                {new Date(storedEnvelope.updated_at).toLocaleString()}
              </div>
              <div className="field">
                <label>主密码</label>
                <input
                  className="input"
                  type="password"
                  autoComplete="current-password"
                  autoFocus
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary" style={{ width: "100%" }} disabled={busy}>
                {busy ? "解密中..." : "解锁密码库"}
              </button>
            </form>
          )}

          {authMode === "create" && (
            <form onSubmit={(e) => void handleCreateVault(e)}>
              <div className="field">
                <label>密码库名称</label>
                <input
                  className="input"
                  value={vaultName}
                  onChange={(e) => setVaultName(e.target.value)}
                />
              </div>
              <div className="field">
                <label>设置主密码（至少 8 位，切勿遗忘）</label>
                <input
                  className="input"
                  type="password"
                  autoComplete="new-password"
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                />
              </div>
              <div className="field">
                <label>确认主密码</label>
                <input
                  className="input"
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary" style={{ width: "100%" }} disabled={busy}>
                {busy ? "生成加密库与恢复码..." : "创建本地加密库"}
              </button>
            </form>
          )}

          {authMode === "recovery" && storedEnvelope && (
            <form onSubmit={(e) => void handleRecoveryUnlock(e)}>
              <div className="field">
                <label>紧急恢复码（OPRK-...）</label>
                <input
                  className="input mono"
                  placeholder="OPRK-XXXX-XXXX-..."
                  value={recoveryKeyInput}
                  onChange={(e) => setRecoveryKeyInput(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary" style={{ width: "100%" }} disabled={busy}>
                {busy ? "恢复解密中..." : "使用恢复码解锁"}
              </button>
            </form>
          )}

          <div style={{ marginTop: 18, paddingTop: 14, borderTop: "1px solid var(--border)" }}>
            <label className="muted" style={{ display: "block", marginBottom: 6 }}>
              或加载已有的 `.opvault` 加密文件（来自本地文件夹 / iCloud Drive / WebDAV / Git）：
            </label>
            {desktopFileName && (
              <div className="muted" style={{ marginBottom: 8 }}>
                当前文件：{desktopFileName}
              </div>
            )}
            {desktopApp ? (
              <button type="button" className="btn" onClick={() => void handleDesktopOpenVault()}>
                打开 .opvault 文件…
              </button>
            ) : (
              <input type="file" accept=".opvault,.json" onChange={(e) => void handleLoadVaultFile(e)} />
            )}
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="brand-row">
          <div className="brand-badge">OP</div>
          <div>
            <div style={{ fontWeight: 700 }}>{session.payload.name}</div>
            <div className="muted">
              v{session.envelope.revision} · 离线就绪
              {desktopFileName ? ` · ${desktopFileName}` : ""}
            </div>
          </div>
        </div>

        <nav style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          {(
            [
              ["all", "全部条目", activeItems.length],
              ["login", "登录账号", activeItems.filter((i) => i.type === "login").length],
              ["totp", "2FA / TOTP", activeItems.filter((i) => Boolean(i.totp)).length],
              ["note", "安全笔记", activeItems.filter((i) => i.type === "note").length],
              ["favorite", "常用标星", activeItems.filter((i) => i.favorite).length],
            ] as const
          ).map(([key, label, count]) => (
            <button
              key={key}
              type="button"
              className={`nav-item ${category === key ? "active" : ""}`}
              onClick={() => setCategory(key)}
            >
              <span>{label}</span>
              <span className="muted">{count}</span>
            </button>
          ))}
        </nav>

        <div style={{ marginTop: "auto", display: "flex", flexDirection: "column", gap: 8 }}>
          <button type="button" className="btn" onClick={() => setShowImportExport(true)}>
            导入 / 导出 / 备份
          </button>
          {desktopApp ? (
            <button
              type="button"
              className="btn"
              onClick={() => {
                void (async () => {
                  try {
                    const opened = await pickAndOpenDesktopVault();
                    if (!opened || !session) return;
                    if (opened.contents.length > MAX_VAULT_FILE_BYTES) {
                      throw new Error("密码库文件超过大小上限");
                    }
                    const remoteEnv = validateEnvelopeStructure(JSON.parse(opened.contents));
                    const pw = window.prompt("请输入待合并 .opvault 文件的主密码：");
                    if (!pw) return;
                    const remoteSession = await defaultVaultEngine.unlockVault(remoteEnv, pw);
                    const { merged, conflicts } = mergeVaultPayloads(session.payload, remoteSession.payload);
                    defaultVaultEngine.lockSession(remoteSession);
                    await persistSessionPayload(merged.items);
                    setSyncNotice(
                      conflicts > 0
                        ? `合并完成：发现 ${conflicts} 处并发编辑，已自动保留冲突副本（标签 sync-conflict）`
                        : `合并完成：共 ${merged.items.filter((i) => !i.deleted_at).length} 条凭据，零冲突`
                    );
                  } catch (err) {
                    setSyncNotice(`合并失败: ${err instanceof Error ? err.message : String(err)}`);
                  }
                })();
              }}
            >
              合并远端 .opvault
            </button>
          ) : (
            <label className="btn" style={{ textAlign: "center" }}>
              合并远端 .opvault
              <input
                type="file"
                accept=".opvault,.json"
                style={{ display: "none" }}
                onChange={(e) => void handleMergeRemoteVault(e)}
              />
            </label>
          )}
          <div className="muted" style={{ fontSize: 12 }}>
            自动锁定：
            <select
              className="select"
              style={{ marginTop: 4, padding: "4px 8px" }}
              value={prefs.autoLockMinutes}
              onChange={(e) => {
                const next = { ...prefs, autoLockMinutes: Number(e.target.value) };
                setPrefs(next);
                saveUiPreferences(next);
              }}
            >
              <option value={1}>1 分钟</option>
              <option value={5}>5 分钟</option>
              <option value={15}>15 分钟</option>
              <option value={30}>30 分钟</option>
            </select>
          </div>
          <button type="button" className="btn btn-danger" onClick={lockVault}>
            立即锁定并清零内存
          </button>
        </div>
      </aside>

      <section className="list-pane">
        <div className="list-header">
          <input
            className="input"
            placeholder="搜索标题、账号、域名、标签..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setEditingItem(null)}
          >
            + 新建
          </button>
        </div>

        <div className="item-list">
          {filteredItems.length === 0 ? (
            <div className="muted" style={{ padding: 20, textAlign: "center" }}>
              暂无匹配条目，点击右上角「+ 新建」或「导入」添加凭据。
            </div>
          ) : (
            filteredItems.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`item-row ${selectedItem?.id === item.id ? "selected" : ""}`}
                onClick={() => {
                  setSelectedId(item.id);
                  setShowPassword(false);
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis" }}>
                    {item.favorite ? "★ " : ""}
                    {item.title}
                  </div>
                  <div className="muted" style={{ overflow: "hidden", textOverflow: "ellipsis" }}>
                    {item.login?.username || item.login?.email || item.totp?.account || item.type}
                  </div>
                </div>
                {item.totp && <TotpBadge config={item.totp} onCopy={copySecret} compact />}
              </button>
            ))
          )}
        </div>
      </section>

      <main className="detail-pane">
        {freshRecoveryKey && (
          <div className="alert alert-warn" style={{ maxWidth: 720 }}>
            <div style={{ fontWeight: 700, marginBottom: 6 }}>
              防锁死提醒：请立即保存您的紧急恢复码（仅展示这一次）
            </div>
            <div className="mono" style={{ fontSize: 13, wordBreak: "break-all", marginBottom: 10 }}>
              {freshRecoveryKey}
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => {
                  downloadTextFile(
                    `OpenPass-Emergency-Kit-${session.envelope.vault_id.slice(0, 8)}.txt`,
                    buildEmergencyKitText({
                      vaultName: session.payload.name,
                      vaultId: session.envelope.vault_id,
                      recoveryKey: freshRecoveryKey,
                      createdAt: session.payload.created_at,
                    }),
                    "text/plain"
                  );
                }}
              >
                下载 Emergency Kit
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  downloadTextFile(
                    `openpass-${session.envelope.vault_id.slice(0, 8)}.opvault`,
                    serializeEnvelopeForSync(session.envelope)
                  )
                }
              >
                下载加密备份 (.opvault)
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setFreshRecoveryKey(null)}
              >
                我已妥善保存
              </button>
            </div>
          </div>
        )}

        {syncNotice && (
          <div className="alert alert-success" style={{ maxWidth: 720 }}>
            {syncNotice}
          </div>
        )}

        {selectedItem ? (
          <div className="detail-card">
            <div className="row-between" style={{ marginBottom: 16 }}>
              <div>
                <h2 style={{ margin: 0 }}>{selectedItem.title}</h2>
                <div style={{ display: "flex", gap: 6, marginTop: 6, flexWrap: "wrap" }}>
                  <span className="pill-tag">{selectedItem.type}</span>
                  {selectedItem.tags?.map((t) => (
                    <span key={t} className="pill-tag">
                      #{t}
                    </span>
                  ))}
                </div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setEditingItem(selectedItem)}
                >
                  编辑
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  onClick={() => {
                    const now = new Date().toISOString();
                    const next = session.payload.items.map((i) =>
                      i.id === selectedItem.id
                        ? { ...i, deleted_at: now, updated_at: now, version: i.version + 1 }
                        : i
                    );
                    void persistSessionPayload(next);
                  }}
                >
                  删除
                </button>
              </div>
            </div>

            {selectedItem.login?.username && (
              <div className="kv-row">
                <div>
                  <div className="muted">用户名</div>
                  <div className="mono">{selectedItem.login.username}</div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void copySecret(selectedItem.login!.username!, "用户名")}
                >
                  复制
                </button>
              </div>
            )}

            {selectedItem.login?.email && (
              <div className="kv-row">
                <div>
                  <div className="muted">邮箱</div>
                  <div className="mono">{selectedItem.login.email}</div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => void copySecret(selectedItem.login!.email!, "邮箱")}
                >
                  复制
                </button>
              </div>
            )}

            {selectedItem.login?.password && (
              <div className="kv-row">
                <div>
                  <div className="muted">密码</div>
                  <div className="mono">
                    {showPassword ? selectedItem.login.password : "••••••••••••••••"}
                  </div>
                </div>
                <div style={{ display: "flex", gap: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => setShowPassword((v) => !v)}
                  >
                    {showPassword ? "隐藏" : "显示"}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => void copySecret(selectedItem.login!.password!, "密码")}
                  >
                    复制密码
                  </button>
                </div>
              </div>
            )}

            {selectedItem.totp && (
              <div className="kv-row">
                <div>
                  <div className="muted">2FA 动态验证码（RFC 6238）</div>
                  <div style={{ marginTop: 6 }}>
                    <TotpBadge config={selectedItem.totp} onCopy={copySecret} />
                  </div>
                </div>
              </div>
            )}

            {selectedItem.login?.urls && selectedItem.login.urls.length > 0 && (
              <div className="kv-row">
                <div>
                  <div className="muted">绑定域名 / URL</div>
                  {selectedItem.login.urls.map((u) => (
                    <div key={u.uri} className="mono" style={{ fontSize: 13 }}>
                      {u.uri}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {(selectedItem.note?.content || selectedItem.notes) && (
              <div className="kv-row" style={{ borderBottom: "none" }}>
                <div style={{ width: "100%" }}>
                  <div className="muted">备注 / 笔记</div>
                  <pre style={{ whiteSpace: "pre-wrap", margin: "6px 0 0", fontFamily: "inherit" }}>
                    {selectedItem.note?.content || selectedItem.notes}
                  </pre>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="muted" style={{ paddingTop: 40 }}>
            选择左侧条目查看详情，或点击「+ 新建」添加你的第一条密码与 2FA 验证码。
          </div>
        )}
      </main>

      {editingItem !== undefined && (
        <ItemModal
          initial={editingItem}
          onClose={() => setEditingItem(undefined)}
          onSave={(saved) => {
            const exists = session.payload.items.some((i) => i.id === saved.id);
            const next = exists
              ? session.payload.items.map((i) => (i.id === saved.id ? saved : i))
              : [saved, ...session.payload.items];
            void persistSessionPayload(next);
            setSelectedId(saved.id);
            setEditingItem(undefined);
          }}
        />
      )}

      {showImportExport && (
        <ImportExportModal
          envelope={session.envelope}
          payload={session.payload}
          onImportItems={(newItems) => {
            void persistSessionPayload([...newItems, ...session.payload.items]);
          }}
          onClose={() => setShowImportExport(false)}
        />
      )}

      {clipboardNotice && (
        <div className="clipboard-bar">
          <span>
            已复制 {clipboardNotice.label} · {clipboardNotice.secondsLeft}s 后自动清空剪贴板
          </span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              if (clipboardTimerRef.current) window.clearInterval(clipboardTimerRef.current);
              setClipboardNotice(null);
              void navigator.clipboard?.writeText("").catch(() => {});
            }}
          >
            立即清空
          </button>
        </div>
      )}
    </div>
  );
}
