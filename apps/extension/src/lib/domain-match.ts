import type { LoginUrl, VaultItem } from "@openpass/importers";

const MULTI_PART_TLDS = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "com.hk",
  "com.tw",
  "co.jp",
  "com.au",
  "com.sg",
  "co.nz",
  "com.br",
  "com.mx",
  "co.in",
  "com.tr",
  "github.io",
  "herokuapp.com",
  "pages.dev",
  "netlify.app",
  "vercel.app",
  "web.app",
  "firebaseapp.com",
  "azurewebsites.net",
  "cloudfront.net",
  "blogspot.com",
  "appspot.com",
  "workers.dev",
  "trycloudflare.com",
  "ngrok.io",
  "ngrok-free.app",
  "gitlab.io",
  "bitbucket.io",
  "s3.amazonaws.com",
]);

export function parseSafeUrl(raw: string): URL | null {
  try {
    const normalized = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw) ? raw : `https://${raw}`;
    return new URL(normalized);
  } catch {
    return null;
  }
}

export function extractRegistrableDomain(hostname: string): string {
  const lower = hostname.toLowerCase().replace(/\.$/, "");
  if (lower === "localhost" || /^\d{1,3}(\.\d{1,3}){3}$/.test(lower) || lower.includes(":")) {
    return lower;
  }
  const parts = lower.split(".");
  if (parts.length <= 2) return lower;
  const lastThree = parts.length >= 3 ? `${parts[parts.length - 3]}.${parts[parts.length - 2]}.${parts[parts.length - 1]}` : "";
  if (lastThree && MULTI_PART_TLDS.has(lastThree) && parts.length >= 4) {
    return `${parts[parts.length - 4]}.${lastThree}`;
  }
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function isLocalHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "localhost" || h === "127.0.0.1" || h === "[::1]";
}

/**
 * Match a single saved LoginUrl against the active tab URL.
 * Returns a positive specificity score (higher = stronger match) or 0 for no match.
 */
export function scoreUrlMatch(saved: LoginUrl, activeUrl: URL): number {
  const mode = saved.match ?? "domain";
  if (mode === "never") return 0;

  if (activeUrl.protocol !== "https:" && activeUrl.protocol !== "http:") {
    return 0;
  }

  // Never autofill credentials on public HTTP origins.
  if (activeUrl.protocol === "http:" && !isLocalHost(activeUrl.hostname)) {
    return 0;
  }

  const savedUrl = parseSafeUrl(saved.uri);
  if (!savedUrl) return 0;

  // Prevent HTTPS -> HTTP protocol downgrade autofill on non-localhost origins.
  if (
    savedUrl.protocol === "https:" &&
    activeUrl.protocol === "http:" &&
    !isLocalHost(activeUrl.hostname)
  ) {
    return 0;
  }

  const activeHost = activeUrl.hostname.toLowerCase();
  const savedHost = savedUrl.hostname.toLowerCase();

  switch (mode) {
    case "exact":
      return activeUrl.origin === savedUrl.origin && activeUrl.href === savedUrl.href ? 100 : 0;
    case "starts_with":
      return activeUrl.origin === savedUrl.origin && activeUrl.href.startsWith(savedUrl.href) ? 80 : 0;
    case "host":
      return activeUrl.origin === savedUrl.origin ? 60 : 0;
    case "domain": {
      if (activeHost === savedHost) return 50;
      const activeReg = extractRegistrableDomain(activeHost);
      const savedReg = extractRegistrableDomain(savedHost);
      if (activeReg === savedReg && (activeHost.endsWith(`.${savedReg}`) || activeHost === savedReg)) {
        return 40;
      }
      return 0;
    }
    default: {
      const exhaustive: never = mode;
      void exhaustive;
      return 0;
    }
  }
}

export interface MatchedVaultItem {
  item: VaultItem;
  score: number;
}

export function findMatchingItems(items: VaultItem[], activeTabUrl: string): MatchedVaultItem[] {
  const parsed = parseSafeUrl(activeTabUrl);
  if (!parsed) return [];

  const matches: MatchedVaultItem[] = [];
  for (const item of items) {
    if (item.deleted_at) continue;
    const urls = item.login?.urls ?? [];
    let bestScore = 0;
    for (const u of urls) {
      const s = scoreUrlMatch(u, parsed);
      if (s > bestScore) bestScore = s;
    }
    if (bestScore > 0) {
      matches.push({ item, score: bestScore });
    }
  }

  return matches.sort((a, b) => b.score - a.score || a.item.title.localeCompare(b.item.title));
}
