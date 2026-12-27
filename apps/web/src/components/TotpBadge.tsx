import { useEffect, useState } from "react";
import type { TotpConfig } from "@openpass/importers";
import { formatOtpCode, generateTotp } from "../lib/totp";

interface TotpBadgeProps {
  config: TotpConfig;
  onCopy: (code: string, label: string) => void;
  compact?: boolean;
}

export function TotpBadge({ config, onCopy, compact = false }: TotpBadgeProps) {
  const [code, setCode] = useState<string>("------");
  const [remaining, setRemaining] = useState<number>(config.period ?? 30);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const update = async () => {
      try {
        const res = await generateTotp(config);
        if (!active) return;
        setCode(res.code);
        setRemaining(res.remainingSeconds);
        setError(null);
      } catch (err) {
        if (!active) return;
        setError(err instanceof Error ? err.message : "TOTP 计算失败");
      }
    };
    void update();
    const timer = window.setInterval(() => void update(), 1000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [config]);

  if (error) {
    return <span className="muted">2FA 无效: {error}</span>;
  }

  if (compact) {
    return (
      <span className="mono" style={{ color: "var(--accent)", fontSize: 13, fontWeight: 700 }}>
        {formatOtpCode(code)}
      </span>
    );
  }

  return (
    <div className="totp-pill">
      <span className="totp-code mono">{formatOtpCode(code)}</span>
      {config.type !== "hotp" && (
        <span
          className="muted"
          style={{
            minWidth: 34,
            textAlign: "center",
            color: remaining <= 5 ? "var(--danger)" : "var(--muted)",
            fontWeight: 700,
          }}
        >
          {remaining}s
        </span>
      )}
      <button
        type="button"
        className="btn btn-sm btn-primary"
        onClick={() => onCopy(code, "2FA 验证码")}
      >
        复制
      </button>
    </div>
  );
}
