export const NATIVE_HOST_NAME = "ai.nddev.oxi.browser_use";

export const RESTRICTED_SCHEMES = ["chrome-extension:", "chrome:", "devtools:", "edge:"] as const;

export interface OwnedTabGroup {
  readonly groupId: string;
  readonly recoveryDigest: string;
  readonly verifiedTabIds: ReadonlySet<number>;
}

export function isRestrictedUrl(rawUrl: string): boolean {
  const lower = rawUrl.trim().toLowerCase();
  return RESTRICTED_SCHEMES.some((scheme) => lower.startsWith(scheme));
}

export function isDomainProtected(hostname: string, protectedDomains: readonly string[]): boolean {
  const normalizedHost = hostname.trim().toLowerCase();
  if (normalizedHost.length === 0) {
    return false;
  }
  for (const entry of protectedDomains) {
    const pattern = entry.trim().toLowerCase();
    if (pattern.length === 0) {
      continue;
    }
    if (normalizedHost === pattern || normalizedHost.endsWith(`.${pattern}`)) {
      return true;
    }
  }
  return false;
}
