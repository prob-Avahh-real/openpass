import type { OtpAlgorithm, TotpConfig } from "@openpass/importers";
import { loadVaultWasm } from "./wasm-loader";

export interface TotpResult {
  code: string;
  remainingSeconds: number;
  period: number;
  timeStep: number;
}

/**
 * Generates an RFC 4226 HOTP code via the Rust `vault-wasm` kernel.
 */
export async function generateHotp(
  secretBase32: string,
  counter: number,
  digits: 6 | 7 | 8 = 6,
  algorithm: OtpAlgorithm = "SHA1"
): Promise<string> {
  const wasm = await loadVaultWasm();
  return wasm.generate_hotp(secretBase32, counter, digits, algorithm);
}

/**
 * Generates an RFC 6238 TOTP code + countdown via the Rust `vault-wasm` kernel.
 */
export async function generateTotp(
  config: TotpConfig,
  unixTimeSeconds: number = Math.floor(Date.now() / 1000)
): Promise<TotpResult> {
  const wasm = await loadVaultWasm();
  const period = config.period ?? 30;
  const digits = config.digits ?? 6;
  const algorithm = config.algorithm ?? "SHA1";
  const raw = wasm.generate_totp(config.secret, unixTimeSeconds, period, digits, algorithm);
  const parsed = JSON.parse(raw) as {
    code: string;
    remaining_seconds: number;
    period: number;
    time_step: number;
  };
  return {
    code: parsed.code,
    remainingSeconds: parsed.remaining_seconds,
    period: parsed.period,
    timeStep: parsed.time_step,
  };
}

export function formatOtpCode(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}
