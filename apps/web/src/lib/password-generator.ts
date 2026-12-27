export interface PasswordOptions {
  length: number;
  uppercase: boolean;
  lowercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?";
const AMBIGUOUS = /[Il1O0o]/g;

function randomInt(maxExclusive: number): number {
  if (maxExclusive <= 1) return 0;
  const maxUint32 = 0xffffffff;
  const limit = maxUint32 - ((maxUint32 + 1) % maxExclusive);
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    const val = buf[0] ?? 0;
    if (val <= limit) {
      return val % maxExclusive;
    }
  }
}

export function generatePassword(options: PasswordOptions): string {
  const length = Math.max(8, Math.min(128, Math.floor(options.length)));
  const pools: string[] = [];

  const filter = (s: string) => (options.excludeAmbiguous ? s.replace(AMBIGUOUS, "") : s);
  if (options.uppercase) pools.push(filter(UPPER));
  if (options.lowercase) pools.push(filter(LOWER));
  if (options.digits) pools.push(filter(DIGITS));
  if (options.symbols) pools.push(SYMBOLS);

  if (pools.length === 0) {
    pools.push(filter(LOWER), filter(DIGITS));
  }

  const combined = pools.join("");
  const chars: string[] = [];

  // Guarantee at least one character from each enabled pool.
  for (const pool of pools) {
    if (chars.length < length) {
      chars.push(pool.charAt(randomInt(pool.length)));
    }
  }
  while (chars.length < length) {
    chars.push(combined.charAt(randomInt(combined.length)));
  }

  // Fisher-Yates shuffle with CSPRNG.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    const tmp = chars[i]!;
    chars[i] = chars[j]!;
    chars[j] = tmp;
  }

  return chars.join("");
}

export function estimateEntropyBits(options: PasswordOptions): number {
  const filter = (s: string) => (options.excludeAmbiguous ? s.replace(AMBIGUOUS, "") : s);
  let alphabet = 0;
  if (options.uppercase) alphabet += filter(UPPER).length;
  if (options.lowercase) alphabet += filter(LOWER).length;
  if (options.digits) alphabet += filter(DIGITS).length;
  if (options.symbols) alphabet += SYMBOLS.length;
  if (alphabet <= 1) return 0;
  return Math.round(options.length * Math.log2(alphabet));
}
