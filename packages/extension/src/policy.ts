// Fail-closed URL, domain, and CDP checks, and the overlay of managed, owner, and host settings.

import type { TelemetryMode } from "./contract.generated.ts";
import type { HostPolicy, JsonObject } from "./protocol.ts";
import { ExtensionError, isObject, isTelemetryMode, stringList } from "./protocol.ts";

export const RESTRICTED_SCHEMES = [
  "chrome-extension:",
  "chrome:",
  "chrome-search:",
  "chrome-untrusted:",
  "devtools:",
  "edge:",
  "brave:",
  "view-source:",
  "javascript:",
] as const;

/** Revision of the consent text in `_locales`. Raise it when the text changes in substance. */
export const CONSENT_REVISION = 1;

const MAX_PROTECTED_DOMAINS = 1000;

/** The URL parser ignores control characters and spaces that could hide a scheme. */
function compactUrl(rawUrl: string): string {
  return Array.from(rawUrl)
    .filter((char) => char > " ")
    .join("")
    .toLowerCase();
}

export function isRestrictedUrl(rawUrl: string): boolean {
  const compact = compactUrl(rawUrl);
  return RESTRICTED_SCHEMES.some((scheme) => compact.startsWith(scheme));
}

/** Accepts `example.com`, `*.example.com`, or a URL. Returns `undefined` when there is no host. */
export function normalizeDomain(entry: string): string | undefined {
  let host = entry.trim().toLowerCase();
  if (host.includes("://")) {
    host = URL.canParse(host) ? new URL(host).hostname : "";
  }
  host = host.replace(/^\*?\./, "").replace(/\.+$/, "");
  if (host.length === 0 || !URL.canParse(`https://${host}/`)) {
    return undefined;
  }
  // Also converts internationalized names to the punycode form that tab URLs use.
  return new URL(`https://${host}/`).hostname;
}

export function isDomainProtected(hostname: string, protectedDomains: readonly string[]): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (host.length === 0) {
    return false;
  }
  return protectedDomains.some((entry) => {
    const domain = normalizeDomain(entry);
    return domain !== undefined && (host === domain || host.endsWith(`.${domain}`));
  });
}

/** `blob:` and `filesystem:` URLs carry their host inside the path. */
export function urlHost(rawUrl: string): string {
  const inner = rawUrl.trim().replace(/^(?:blob|filesystem):/i, "");
  return URL.canParse(inner) ? new URL(inner).hostname : "";
}

export function isUrlProtected(rawUrl: string, protectedDomains: readonly string[]): boolean {
  return isDomainProtected(urlHost(rawUrl), protectedDomains);
}

function protectedDomainError(): ExtensionError {
  return new ExtensionError("protected_domain", "blocked on a protected domain or browser page");
}

export function assertUrlAllowed(rawUrl: string, protectedDomains: readonly string[]): void {
  if (isRestrictedUrl(rawUrl) || isUrlProtected(rawUrl, protectedDomains)) {
    throw protectedDomainError();
  }
}

const BLOCKED_METHODS = new Set([
  "Network.getAllCookies",
  "Network.clearBrowserCookies",
  "Network.clearBrowserCache",
  "Page.crash",
]);

const ALLOWED_BROWSER_METHODS = new Set(["Browser.getVersion", "Browser.getWindowForTarget"]);

/** Everything else in `Storage` reads cookies or changes state that other tabs share. */
const ALLOWED_STORAGE_METHODS = new Set([
  "Storage.getStorageKey",
  "Storage.getStorageKeyForFrame",
  "Storage.getUsageAndQuota",
]);

const ALLOWED_TARGET_METHODS = new Set([
  "Target.getTargetInfo",
  "Target.setAutoAttach",
  "Target.attachToTarget",
  "Target.detachFromTarget",
]);

/** Commands that lead away from a protected page without reading it. */
const LEAVE_PAGE_METHODS = new Set(["Page.navigate", "Page.stopLoading"]);

export interface CdpContext {
  /** Current main-frame URL of the tab. */
  readonly tabUrl: string;
  readonly protectedDomains: readonly string[];
  /** Whether a target or child session was announced by this tab's own debugger. */
  readonly isOwnTarget: (id: string) => boolean;
}

function cdpBlocked(method: string): ExtensionError {
  return new ExtensionError("cookie_policy_blocked", `blocked CDP operation: ${method}`);
}

/** URLs and cookie domains named anywhere CDP commands accept them. */
function namedLocations(params: JsonObject): { urls: string[]; domains: string[] } {
  const urls = [params.url, params.origin, ...stringList(params.urls)];
  const domains = [params.domain];
  const cookies = Array.isArray(params.cookies) ? params.cookies : [];
  for (const cookie of cookies.filter(isObject)) {
    urls.push(cookie.url);
    domains.push(cookie.domain);
  }
  return { urls: stringList(urls), domains: stringList(domains) };
}

/** Second-level labels under which country registries sell names, as in `example.co.uk`. */
const REGISTRY_LABELS = new Set(["ac", "co", "com", "edu", "gov", "mil", "net", "org"]);

/**
 * Whether anyone can register names below `domain`. Chrome checks cookies against the complete
 * public suffix list; this recognizes the common shapes without shipping that list.
 */
function isPublicSuffix(domain: string): boolean {
  const labels = domain.split(".");
  const [second = "", top = ""] = labels;
  return (
    labels.length < 2 || (labels.length === 2 && top.length === 2 && REGISTRY_LABELS.has(second))
  );
}

function isIpAddress(host: string): boolean {
  return host.startsWith("[") || /^\d+(?:\.\d+){3}$/.test(host);
}

/** Registrable domain, or a longer common part when the registry is unknown. */
function siteOf(host: string): string {
  const normalized = host.trim().toLowerCase().replace(/\.+$/, "");
  const labels = normalized.split(".");
  const suffix = isPublicSuffix(labels.slice(-2).join(".")) ? 3 : 2;
  return isIpAddress(normalized) ? normalized : labels.slice(-suffix).join(".");
}

/**
 * Whether Chrome may render both hosts in one process. Site isolation separates only registrable
 * domains, so hosts that merely might share one count as the same site.
 */
export function isSameSite(first: string, second: string): boolean {
  if (first === "" || second === "") {
    return false;
  }
  return siteOf(first) === siteOf(second);
}

/** Host of a page that can have cookies, or an empty string. */
function cookieHost(rawUrl: string): string {
  const url = URL.canParse(rawUrl) ? new URL(rawUrl) : undefined;
  return url?.protocol === "http:" || url?.protocol === "https:" ? url.hostname : "";
}

/** Whether a cookie to write or delete belongs to the page at `host`. */
function isOwnCookie(cookie: JsonObject, host: string): boolean {
  const { url, domain } = cookie;
  if (host === "" || (url === undefined && domain === undefined)) {
    return false;
  }
  if (url !== undefined && !(typeof url === "string" && cookieHost(url) === host)) {
    return false;
  }
  if (domain === undefined) {
    return true;
  }
  const name = typeof domain === "string" ? domain.toLowerCase().replace(/^\./, "") : "";
  return (
    name !== "" &&
    (name === host || (host.endsWith(`.${name}`) && !isIpAddress(host) && !isPublicSuffix(name)))
  );
}

/** Cookies that a command would write or delete, or `undefined` for every other command. */
function changedCookies(method: string, params: JsonObject): unknown[] | undefined {
  switch (method) {
    case "Network.setCookie":
    case "Network.deleteCookies":
      return [params];
    case "Network.setCookies":
      return Array.isArray(params.cookies) ? params.cookies : [undefined];
    default:
      return undefined;
  }
}

/**
 * Throws unless `method` stays inside one tab. This is the last check before `chrome.debugger`, so
 * it is stricter than the host: tab creation and closing never reach the debugger.
 */
export function checkCdpAllowed(method: string, params: JsonObject, context: CdpContext): void {
  if (
    BLOCKED_METHODS.has(method) ||
    (method.startsWith("Browser.") && !ALLOWED_BROWSER_METHODS.has(method)) ||
    (method.startsWith("Storage.") && !ALLOWED_STORAGE_METHODS.has(method)) ||
    (method.startsWith("Target.") && !ALLOWED_TARGET_METHODS.has(method))
  ) {
    throw cdpBlocked(method);
  }
  if (method.startsWith("Target.") || method.startsWith("Browser.")) {
    const target = params.targetId ?? params.sessionId;
    if (target !== undefined && !(typeof target === "string" && context.isOwnTarget(target))) {
      throw cdpBlocked(method);
    }
  }
  if (!LEAVE_PAGE_METHODS.has(method)) {
    assertUrlAllowed(context.tabUrl, context.protectedDomains);
  }
  const { urls, domains } = namedLocations(params);
  for (const url of urls) {
    assertUrlAllowed(url, context.protectedDomains);
  }
  if (domains.some((domain) => isDomainProtected(domain, context.protectedDomains))) {
    throw protectedDomainError();
  }
  // Without `urls` Chrome returns the cookies of the current page only.
  if (
    method === "Network.getCookies" &&
    urls.some((url) => urlHost(url) !== urlHost(context.tabUrl))
  ) {
    throw cdpBlocked(method);
  }
  const host = cookieHost(context.tabUrl);
  if (
    changedCookies(method, params)?.some(
      (cookie) => !isObject(cookie) || !isOwnCookie(cookie, host),
    )
  ) {
    throw cdpBlocked(method);
  }
}

export interface OwnerSettings {
  readonly enabled: boolean;
  readonly acceptedConsent: number;
  readonly telemetryMode: TelemetryMode | undefined;
  readonly protectedDomains: readonly string[];
}

export interface ManagedSettings {
  readonly enabled: boolean | undefined;
  readonly telemetryMode: TelemetryMode | undefined;
  readonly consented: boolean;
  readonly protectedDomains: readonly string[];
}

export interface EffectiveSettings {
  /** Owner and organization allow agent sessions, before the host handshake is considered. */
  readonly allowed: boolean;
  readonly consented: boolean;
  readonly telemetryMode: TelemetryMode;
  readonly telemetryLocked: boolean;
  readonly enabledLocked: boolean;
  readonly protectedDomains: readonly string[];
  readonly managedDomains: readonly string[];
}

export function parseOwnerSettings(raw: unknown): OwnerSettings {
  const value = isObject(raw) ? raw : {};
  const consent = value.acceptedConsent;
  return {
    enabled: value.enabled !== false,
    acceptedConsent: typeof consent === "number" ? consent : 0,
    telemetryMode: isTelemetryMode(value.telemetryMode) ? value.telemetryMode : undefined,
    protectedDomains: stringList(value.protectedDomains),
  };
}

export function parseManagedSettings(raw: JsonObject): ManagedSettings {
  const revision = raw.consentRevision;
  return {
    enabled: typeof raw.enabled === "boolean" ? raw.enabled : undefined,
    telemetryMode: isTelemetryMode(raw.telemetryMode) ? raw.telemetryMode : undefined,
    consented:
      raw.enterpriseConsent === true &&
      typeof revision === "number" &&
      revision >= CONSENT_REVISION,
    protectedDomains: stringList(raw.protectedDomains),
  };
}

function normalizedDomains(entries: readonly string[]): string[] {
  const domains = entries.map(normalizeDomain).filter((domain) => domain !== undefined);
  return [...new Set(domains)].toSorted();
}

/**
 * Managed policy wins over the owner, with one exception: the owner can always pause. Protected
 * domains only accumulate, so no source can remove a domain that another one protects.
 */
export function overlaySettings(
  owner: OwnerSettings,
  managed: ManagedSettings,
  host: HostPolicy | undefined,
): EffectiveSettings {
  const managedDomains = normalizedDomains(managed.protectedDomains);
  const consented = managed.consented || owner.acceptedConsent >= CONSENT_REVISION;
  return {
    allowed: consented && owner.enabled && managed.enabled !== false,
    consented,
    telemetryMode:
      managed.telemetryMode ?? owner.telemetryMode ?? host?.telemetryMode ?? "standard",
    telemetryLocked: managed.telemetryMode !== undefined,
    enabledLocked: managed.enabled === false,
    protectedDomains: normalizedDomains([
      ...managedDomains,
      ...owner.protectedDomains,
      ...(host?.protectedDomains ?? []),
    ]),
    managedDomains,
  };
}

/** Validate a domain typed by the owner and add it to the list. */
export function addProtectedDomain(current: readonly string[], entry: string): string[] {
  const domain = normalizeDomain(entry);
  if (domain === undefined || current.length >= MAX_PROTECTED_DOMAINS) {
    throw new ExtensionError("invalid_configuration", "not a valid domain");
  }
  return normalizedDomains([...current, domain]);
}
