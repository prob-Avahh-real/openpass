import { useState } from "react";
import type { VaultItem, VaultItemType } from "@openpass/importers";
import { parseTotpField } from "@openpass/importers";
import { estimateEntropyBits, generatePassword, type PasswordOptions } from "../lib/password-generator";

interface ItemModalProps {
  initial?: VaultItem | null;
  onClose: () => void;
  onSave: (item: VaultItem) => void;
}

const DEFAULT_PW_OPTS: PasswordOptions = {
  length: 20,
  uppercase: true,
  lowercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: true,
};

export function ItemModal({ initial, onClose, onSave }: ItemModalProps) {
  const [type, setType] = useState<VaultItemType>(initial?.type ?? "login");
  const [title, setTitle] = useState(initial?.title ?? "");
  const [username, setUsername] = useState(initial?.login?.username ?? "");
  const [email, setEmail] = useState(initial?.login?.email ?? "");
  const [password, setPassword] = useState(initial?.login?.password ?? "");
  const [urlText, setUrlText] = useState(
    initial?.login?.urls?.map((u) => u.uri).join("\n") ?? ""
  );
  const [totpInput, setTotpInput] = useState(initial?.totp?.secret ?? "");
  const [noteContent, setNoteContent] = useState(initial?.note?.content ?? initial?.notes ?? "");
  const [tagsText, setTagsText] = useState(initial?.tags?.join(", ") ?? "");
  const [favorite, setFavorite] = useState(Boolean(initial?.favorite));
  const [pwOpts, setPwOpts] = useState<PasswordOptions>(DEFAULT_PW_OPTS);
  const [error, setError] = useState<string | null>(null);

  const handleGenerate = () => {
    setPassword(generatePassword(pwOpts));
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) {
      setError("请填写条目标题");
      return;
    }

    let totp = initial?.totp;
    if (totpInput.trim()) {
      try {
        totp = parseTotpField(totpInput.trim()) ?? undefined;
      } catch (err) {
        setError(err instanceof Error ? err.message : "TOTP 密钥或 otpauth:// URI 格式无效");
        return;
      }
    } else {
      totp = undefined;
    }

    if (type === "totp" && !totp) {
      setError("独立 2FA 条目必须填写 Base32 密钥或 otpauth:// URI");
      return;
    }

    const now = new Date().toISOString();
    const urls = urlText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((uri) => ({ uri, match: "domain" as const }));

    const tags = Array.from(
      new Set(
        tagsText
          .split(/[,，]/)
          .map((t) => t.trim())
          .filter(Boolean)
      )
    );

    const nextItem: VaultItem = {
      id: initial?.id ?? crypto.randomUUID(),
      type,
      title: title.trim(),
      folder_id: initial?.folder_id ?? null,
      tags: tags.length > 0 ? tags : undefined,
      favorite,
      created_at: initial?.created_at ?? now,
      updated_at: now,
      deleted_at: null,
      version: (initial?.version ?? 0) + 1,
      ...(type === "login"
        ? {
            login: {
              username: username.trim() || undefined,
              email: email.trim() || undefined,
              password: password || undefined,
              urls: urls.length > 0 ? urls : undefined,
              password_history: initial?.login?.password_history,
            },
          }
        : {}),
      ...(totp ? { totp } : {}),
      ...(type === "note" ? { note: { content: noteContent } } : {}),
      ...(type !== "note" && noteContent.trim() ? { notes: noteContent } : {}),
    };

    onSave(nextItem);
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true">
      <div className="modal-box">
        <div className="row-between" style={{ marginBottom: 14 }}>
          <h3 style={{ margin: 0 }}>{initial ? "编辑条目" : "新建条目"}</h3>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            关闭
          </button>
        </div>

        {error && <div className="alert alert-error">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="field">
            <label>类型</label>
            <select
              className="select"
              value={type}
              onChange={(e) => setType(e.target.value as VaultItemType)}
              disabled={Boolean(initial)}
            >
              <option value="login">登录账号（含可选 2FA）</option>
              <option value="totp">独立 2FA / TOTP 令牌</option>
              <option value="note">安全笔记</option>
            </select>
          </div>

          <div className="field">
            <label>标题 *</label>
            <input
              className="input"
              placeholder="例如 GitHub / Cloudflare"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>

          {type === "login" && (
            <>
              <div className="field">
                <label>用户名</label>
                <input
                  className="input"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                />
              </div>
              <div className="field">
                <label>邮箱</label>
                <input
                  className="input"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>
              <div className="field">
                <div className="row-between">
                  <label>密码（约 {estimateEntropyBits(pwOpts)} bits 熵）</label>
                  <button type="button" className="btn btn-sm" onClick={handleGenerate}>
                    生成强密码
                  </button>
                </div>
                <input
                  className="input mono"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <div className="row-between muted" style={{ fontSize: 12 }}>
                  <label>
                    长度: {pwOpts.length}
                    <input
                      type="range"
                      min={12}
                      max={40}
                      value={pwOpts.length}
                      onChange={(e) =>
                        setPwOpts({ ...pwOpts, length: Number(e.target.value) })
                      }
                      style={{ marginLeft: 8 }}
                    />
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      checked={pwOpts.symbols}
                      onChange={(e) => setPwOpts({ ...pwOpts, symbols: e.target.checked })}
                    />{" "}
                    符号
                  </label>
                </div>
              </div>
              <div className="field">
                <label>网站 URL（每行一个，用于浏览器扩展域名匹配）</label>
                <textarea
                  className="textarea"
                  rows={2}
                  placeholder="https://github.com/login"
                  value={urlText}
                  onChange={(e) => setUrlText(e.target.value)}
                />
              </div>
            </>
          )}

          {(type === "login" || type === "totp") && (
            <div className="field">
              <label>TOTP / 2FA 密钥（支持 Base32 或粘贴 otpauth:// URI）</label>
              <input
                className="input mono"
                placeholder="JBSWY3DPEHPK3PXP 或 otpauth://totp/..."
                value={totpInput}
                onChange={(e) => setTotpInput(e.target.value)}
              />
            </div>
          )}

          <div className="field">
            <label>{type === "note" ? "笔记内容" : "备注"}</label>
            <textarea
              className="textarea"
              rows={3}
              value={noteContent}
              onChange={(e) => setNoteContent(e.target.value)}
            />
          </div>

          <div className="field">
            <label>标签（逗号分隔）</label>
            <input
              className="input"
              placeholder="work, dev, 2fa"
              value={tagsText}
              onChange={(e) => setTagsText(e.target.value)}
            />
          </div>

          <div className="row-between" style={{ marginTop: 16 }}>
            <label style={{ fontSize: 13 }}>
              <input
                type="checkbox"
                checked={favorite}
                onChange={(e) => setFavorite(e.target.checked)}
              />{" "}
              标为常用
            </label>
            <div style={{ display: "flex", gap: 8 }}>
              <button type="button" className="btn" onClick={onClose}>
                取消
              </button>
              <button type="submit" className="btn btn-primary">
                加密保存
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
