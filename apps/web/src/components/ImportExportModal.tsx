import { useState } from "react";
import {
  deduplicateImportedItems,
  exportBitwardenJson,
  exportOnePasswordCsv,
  exportOpenPassPlaintext,
  exportOtpAuthUris,
  importAuto,
  type VaultItem,
  type VaultPayload,
} from "@openpass/importers";
import type { VaultEnvelope } from "../lib/vault-engine";
import { downloadTextFile, serializeEnvelopeForSync } from "../lib/file-sync";

interface ImportExportModalProps {
  envelope: VaultEnvelope;
  payload: VaultPayload;
  onImportItems: (newItems: VaultItem[]) => void;
  onClose: () => void;
}

export function ImportExportModal({
  envelope,
  payload,
  onImportItems,
  onClose,
}: ImportExportModalProps) {
  const [pasteText, setPasteText] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runImport = async (input: string | ArrayBuffer) => {
    setError(null);
    setStatus(null);
    const res = await importAuto(input);
    if (res.errors.length > 0 && res.items.length === 0) {
      setError(res.errors.map((e) => e.message).join("; "));
      return;
    }
    const { unique, duplicates } = deduplicateImportedItems(payload.items, res.items);
    if (unique.length > 0) {
      onImportItems(unique);
    }
    setStatus(
      `识别格式 ${res.format}：成功导入 ${unique.length} 条，自动去重 ${duplicates.length} 条` +
        (res.warnings.length > 0 ? `（${res.warnings.length} 条警告）` : "")
    );
  };

  const handleFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 32 * 1024 * 1024) {
      setError("导入文件超过 32 MiB 上限");
      return;
    }
    const buf = await file.arrayBuffer();
    await runImport(buf);
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true">
      <div className="modal-box">
        <div className="row-between" style={{ marginBottom: 14 }}>
          <h3 style={{ margin: 0 }}>导入 / 导出与同步备份</h3>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            关闭
          </button>
        </div>

        {status && <div className="alert alert-success">{status}</div>}
        {error && <div className="alert alert-error">{error}</div>}

        <div className="field">
          <label>从 1Password (.1pux / CSV)、Bitwarden JSON、Authy JSON 或 otpauth:// 导入</label>
          <input type="file" onChange={(e) => void handleFile(e)} />
        </div>

        <div className="field">
          <label>或直接粘贴 JSON / CSV / otpauth:// URI 列表</label>
          <textarea
            className="textarea mono"
            rows={4}
            placeholder="otpauth://totp/GitHub:alice@example.com?secret=..."
            value={pasteText}
            onChange={(e) => setPasteText(e.target.value)}
          />
          <button
            type="button"
            className="btn btn-primary"
            disabled={!pasteText.trim()}
            onClick={() => void runImport(pasteText)}
          >
            解析并导入
          </button>
        </div>

        <hr style={{ borderColor: "var(--border)", margin: "18px 0" }} />

        <div className="field">
          <label>加密同步备份（推荐：可放到 iCloud Drive / WebDAV / Git 仓库）</label>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() =>
              downloadTextFile(
                `openpass-${envelope.vault_id.slice(0, 8)}.opvault`,
                serializeEnvelopeForSync(envelope)
              )
            }
          >
            导出加密库 (.opvault)
          </button>
        </div>

        <div className="field">
          <label>明文迁移导出（防锁定，导出后请妥善保管并及时清理临时文件）</label>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                downloadTextFile("openpass-otpauth.txt", exportOtpAuthUris(payload.items), "text/plain")
              }
            >
              导出 otpauth:// 列表
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                downloadTextFile("openpass-bitwarden.json", exportBitwardenJson(payload.items))
              }
            >
              导出 Bitwarden JSON
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                downloadTextFile("openpass-1password.csv", exportOnePasswordCsv(payload.items), "text/csv")
              }
            >
              导出 1Password CSV
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                downloadTextFile("openpass-plaintext.json", exportOpenPassPlaintext(payload))
              }
            >
              导出 OpenPass JSON
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
