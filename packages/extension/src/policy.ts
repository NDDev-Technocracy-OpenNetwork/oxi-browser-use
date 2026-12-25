// Fail-closed URL, domain, and CDP checks, and the overlay of managed, owner, and host settings.

import type { RoutineConsentGrant, TelemetryMode } from "./contract.generated.ts";
import {
  DEFAULT_LOGIN_TIMEOUT_MS,
  DEFAULT_OWNER_TAB_LEASE_TTL_SECS,
  MAX_ACCOUNT_HINT_CHARS,
  MAX_LOGIN_TIMEOUT_MS,
  MAX_OWNER_TAB_LEASE_TTL_SECS,
  MAX_OWNER_TAB_PURPOSE_CHARS,
  MAX_ROUTINE_CONSENT_GRANTS,
  MAX_ROUTINE_CONSENT_LABEL_CHARS,
  MAX_ROUTINE_CONSENT_PROMPT_CHARS,
  MIN_LOGIN_TIMEOUT_MS,
} from "./contract.generated.ts";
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

const OWNER_TAB_RESTRICTED_SCHEMES = [
  ...RESTRICTED_SCHEMES,
  "file:",
  "data:",
  "about:",
  "blob:",
  "filesystem:",
] as const;

const PURPOSE_SECRET_MARKERS = [
  "bearer ",
  "authorization:",
  "password=",
  "password:",
  "cookie=",
  "cookie:",
  "-----begin ",
  "api_key=",
] as const;

const PURPOSE_SECRET_PREFIXES = [
  "sk-",
  "sk_",
  "ghp_",
  "gho_",
  "ghu_",
  "ghs_",
  "ghr_",
  "github_pat_",
  "glpat-",
  "xox",
  "eyj",
] as const;

const MAX_URL_PREFIX_CHARS = 512;
const MAX_LOGIN_URL_CHARS = 2048;
const MAX_FINAL_PATH_CHARS = 128;

/**
 * Material-obligation and permission-elevation consent terms that MUST fail closed to
 * `owner_handoff_required` (`material_consent_required`). Kept strictly aligned with
 * `MATERIAL_CONSENT_TERMS` in `crates/oxi-browser-use-contract/src/lib.rs`.
 */
export const MATERIAL_CONSENT_TERMS = [
  "payment",
  "billing",
  "credit card",
  "debit card",
  "purchase",
  "buy now",
  "subscribe",
  "subscription",
  "fee",
  "charge",
  "invoice",
  "wire transfer",
  "bank transfer",
  "transfer funds",
  "delete account",
  "permanently delete",
  "erase",
  "irreversible",
  "admin access",
  "full access",
  "grant admin",
  "write access",
  "manage account",
  "authorize app",
  "grant permission",
  "new permission",
  "access your data",
  "terms of service",
  "terms and conditions",
  "privacy policy",
  "legal agreement",
  "accept terms",
  "agree to terms",
  "binding contract",
] as const;

export function normalizeConsentPhrase(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

/** Whether `text` contains any material-obligation or permission-elevation term. */
export function containsMaterialConsentTerm(text: string): boolean {
  const normalized = normalizeConsentPhrase(text);
  if (normalized.length === 0) {
    return false;
  }
  const padded = ` ${normalized} `;
  return MATERIAL_CONSENT_TERMS.some(
    (term) => padded.includes(` ${term} `) || padded.includes(` ${term}s `),
  );
}

function containsSecretPattern(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  if (PURPOSE_SECRET_MARKERS.some((marker) => lower.includes(marker))) {
    return true;
  }
  for (const token of lower.split(/[\s=:,;"']+/)) {
    if (PURPOSE_SECRET_PREFIXES.some((prefix) => token.startsWith(prefix))) {
      return true;
    }
    if (token.length >= 32 && /^[a-z0-9]+$/.test(token)) {
      return true;
    }
  }
  return false;
}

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

/** Validate and canonicalize an `http(s)` origin for task-scoped owner-tab matching. */
export function parseAllowedOrigin(rawOrigin: string, protectedDomains: readonly string[]): string {
  const trimmed = rawOrigin.trim();
  if (trimmed.length === 0 || Array.from(rawOrigin).some((ch) => ch < " ")) {
    throw new ExtensionError("invalid_configuration", "allowed_origin must be a valid origin");
  }
  const compact = compactUrl(trimmed);
  if (OWNER_TAB_RESTRICTED_SCHEMES.some((scheme) => compact.startsWith(scheme))) {
    throw protectedDomainError();
  }
  if (!URL.canParse(trimmed)) {
    throw new ExtensionError("invalid_configuration", "allowed_origin is malformed");
  }
  const parsed = new URL(trimmed);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw protectedDomainError();
  }
  if (
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== "" ||
    (parsed.pathname !== "/" && parsed.pathname !== "")
  ) {
    throw new ExtensionError(
      "invalid_configuration",
      "allowed_origin must contain only scheme, host, and optional port",
    );
  }
  if (isDomainProtected(parsed.hostname, protectedDomains)) {
    throw protectedDomainError();
  }
  return parsed.origin;
}

/** Validate and normalize an optional URL prefix within `canonicalOrigin`. */
export function normalizeUrlPrefix(
  rawPrefix: string | undefined,
  canonicalOrigin: string,
  protectedDomains: readonly string[],
): string | undefined {
  if (rawPrefix === undefined) {
    return undefined;
  }
  if (
    rawPrefix.length === 0 ||
    rawPrefix.length > MAX_URL_PREFIX_CHARS ||
    Array.from(rawPrefix).some((ch) => ch < " ")
  ) {
    throw new ExtensionError("invalid_configuration", "invalid url_prefix");
  }
  const compact = compactUrl(rawPrefix);
  if (OWNER_TAB_RESTRICTED_SCHEMES.some((scheme) => compact.startsWith(scheme))) {
    throw protectedDomainError();
  }
  if (rawPrefix.startsWith("//")) {
    throw new ExtensionError("invalid_configuration", "url_prefix must not be protocol-relative");
  }
  const candidate = rawPrefix.startsWith("/") ? `${canonicalOrigin}${rawPrefix}` : rawPrefix;
  if (!URL.canParse(candidate)) {
    throw new ExtensionError("invalid_configuration", "url_prefix is malformed");
  }
  const parsed = new URL(candidate);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw protectedDomainError();
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new ExtensionError("invalid_configuration", "url_prefix must not embed credentials");
  }
  if (isDomainProtected(parsed.hostname, protectedDomains)) {
    throw protectedDomainError();
  }
  if (parsed.origin !== canonicalOrigin) {
    throw new ExtensionError(
      "invalid_configuration",
      "url_prefix origin must match allowed_origin",
    );
  }
  return parsed.href;
}

/** Whether a live tab URL falls strictly inside `canonicalOrigin`, optional prefix, and policy. */
export function matchesOwnerTabUrl(
  tabUrl: string,
  canonicalOrigin: string,
  normalizedPrefix: string | undefined,
  protectedDomains: readonly string[],
): boolean {
  if (
    tabUrl === "" ||
    isRestrictedUrl(tabUrl) ||
    isUrlProtected(tabUrl, protectedDomains) ||
    !URL.canParse(tabUrl)
  ) {
    return false;
  }
  const parsed = new URL(tabUrl);
  if (
    (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
    parsed.origin !== canonicalOrigin
  ) {
    return false;
  }
  return normalizedPrefix === undefined || parsed.href.startsWith(normalizedPrefix);
}

/** Validate a bounded, non-secret purpose string for audit logs and extension UI. */
export function validateOwnerTabPurpose(purpose: string): string {
  const trimmed = purpose.trim();
  const chars = Array.from(trimmed);
  if (
    chars.length === 0 ||
    chars.length > MAX_OWNER_TAB_PURPOSE_CHARS ||
    Array.from(purpose).some((ch) => ch < " ")
  ) {
    throw new ExtensionError("invalid_configuration", "invalid owner tab purpose");
  }
  const lower = trimmed.toLowerCase();
  if (PURPOSE_SECRET_MARKERS.some((marker) => lower.includes(marker))) {
    throw new ExtensionError("invalid_configuration", "purpose must not contain secrets");
  }
  for (const token of lower.split(/[\s=:,;"']+/)) {
    if (PURPOSE_SECRET_PREFIXES.some((prefix) => token.startsWith(prefix))) {
      throw new ExtensionError("invalid_configuration", "purpose must not contain secret tokens");
    }
    if (token.length >= 32 && /^[a-z0-9]+$/.test(token)) {
      throw new ExtensionError("invalid_configuration", "purpose must not contain opaque keys");
    }
  }
  return trimmed;
}

/** Clamp requested lease TTL to `[1, MAX_OWNER_TAB_LEASE_TTL_SECS]`. */
export function clampOwnerTabTtlSecs(ttlSecs: number | undefined): number {
  const value = ttlSecs ?? DEFAULT_OWNER_TAB_LEASE_TTL_SECS;
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new ExtensionError("invalid_configuration", "lease_ttl_secs must be positive");
  }
  return Math.min(value, MAX_OWNER_TAB_LEASE_TTL_SECS);
}

/** Clamp requested login timeout to `[MIN_LOGIN_TIMEOUT_MS, MAX_LOGIN_TIMEOUT_MS]`. */
export function clampLoginTimeoutMs(timeoutMs: number | undefined): number {
  const value = timeoutMs ?? DEFAULT_LOGIN_TIMEOUT_MS;
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new ExtensionError("invalid_configuration", "timeout_ms must be positive");
  }
  return Math.min(Math.max(value, MIN_LOGIN_TIMEOUT_MS), MAX_LOGIN_TIMEOUT_MS);
}

/** Validate a login entry URL strictly within `canonicalOrigin` and outside protected domains. */
export function validateLoginUrl(
  rawUrl: string,
  canonicalOrigin: string,
  protectedDomains: readonly string[],
): string {
  const trimmed = rawUrl.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_LOGIN_URL_CHARS ||
    Array.from(rawUrl).some((ch) => ch < " ")
  ) {
    throw new ExtensionError("invalid_configuration", "login_url is invalid");
  }
  const compact = compactUrl(trimmed);
  if (OWNER_TAB_RESTRICTED_SCHEMES.some((scheme) => compact.startsWith(scheme))) {
    throw protectedDomainError();
  }
  if (!URL.canParse(trimmed)) {
    throw new ExtensionError("invalid_configuration", "login_url is malformed");
  }
  const parsed = new URL(trimmed);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw protectedDomainError();
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new ExtensionError("invalid_configuration", "login_url must not embed credentials");
  }
  if (isDomainProtected(parsed.hostname, protectedDomains)) {
    throw protectedDomainError();
  }
  if (parsed.origin !== canonicalOrigin) {
    throw new ExtensionError("invalid_configuration", "login_url origin must match allowed_origin");
  }
  return parsed.href;
}

/** Validate and normalize `authenticated_url_prefix` strictly inside `canonicalOrigin`. */
export function normalizeAuthenticatedUrlPrefix(
  rawPrefix: string,
  canonicalOrigin: string,
  protectedDomains: readonly string[],
): string {
  if (rawPrefix.startsWith("/\\")) {
    throw new ExtensionError(
      "invalid_configuration",
      "authenticated_url_prefix must not contain backslash authority prefix",
    );
  }
  const normalized = normalizeUrlPrefix(rawPrefix, canonicalOrigin, protectedDomains);
  if (normalized === undefined) {
    throw new ExtensionError("invalid_configuration", "authenticated_url_prefix is required");
  }
  return normalized;
}

/** Validate a non-secret account hint (username/email identifier only). */
export function validateAccountHint(rawHint: string): string {
  const trimmed = rawHint.trim();
  const chars = Array.from(trimmed);
  if (
    chars.length === 0 ||
    chars.length > MAX_ACCOUNT_HINT_CHARS ||
    Array.from(rawHint).some((ch) => ch < " ")
  ) {
    throw new ExtensionError("invalid_configuration", "invalid account_hint");
  }
  if (containsSecretPattern(trimmed)) {
    throw new ExtensionError(
      "invalid_configuration",
      "account_hint must not contain credentials or secret tokens",
    );
  }
  return trimmed;
}

function validateRoutineConsentField(raw: string, field: string, maxChars: number): string {
  const trimmed = raw.trim();
  const chars = Array.from(trimmed);
  if (chars.length === 0 || chars.length > maxChars || Array.from(raw).some((ch) => ch < " ")) {
    throw new ExtensionError("invalid_configuration", `invalid routine consent ${field}`);
  }
  if (containsSecretPattern(trimmed)) {
    throw new ExtensionError(
      "invalid_configuration",
      `routine consent ${field} must not contain secrets`,
    );
  }
  if (containsMaterialConsentTerm(trimmed)) {
    throw new ExtensionError(
      "invalid_configuration",
      `routine consent ${field} must not authorize material obligations or elevated permissions`,
    );
  }
  return trimmed;
}

/** Validate explicit structured routine consent grants against `canonicalOrigin` and policy. */
export function validateRoutineConsentGrants(
  grants: readonly RoutineConsentGrant[],
  canonicalOrigin: string,
  protectedDomains: readonly string[],
): RoutineConsentGrant[] {
  if (grants.length > MAX_ROUTINE_CONSENT_GRANTS) {
    throw new ExtensionError(
      "invalid_configuration",
      `allowed_routine_consents exceeds maximum of ${MAX_ROUTINE_CONSENT_GRANTS}`,
    );
  }
  return grants.map((grant) => {
    const grantOrigin = parseAllowedOrigin(grant.origin, protectedDomains);
    if (grantOrigin !== canonicalOrigin) {
      throw new ExtensionError(
        "invalid_configuration",
        "routine consent grant origin must match allowed_origin",
      );
    }
    if (grant.decision !== "allow" && grant.decision !== "dismiss") {
      throw new ExtensionError("invalid_configuration", "invalid routine consent decision");
    }
    return {
      origin: grantOrigin,
      scope: validateRoutineConsentField(grant.scope, "scope", MAX_ROUTINE_CONSENT_LABEL_CHARS),
      expected_prompt_text: validateRoutineConsentField(
        grant.expected_prompt_text,
        "expected_prompt_text",
        MAX_ROUTINE_CONSENT_PROMPT_CHARS,
      ),
      button_label: validateRoutineConsentField(
        grant.button_label,
        "button_label",
        MAX_ROUTINE_CONSENT_LABEL_CHARS,
      ),
      decision: grant.decision,
    };
  });
}

/** Extract strictly non-secret canonical origin and bounded pathname (never query or fragment). */
export function sanitizeFinalUrlMetadata(
  rawUrl: string,
  protectedDomains: readonly string[],
): { finalOrigin: string; finalPath: string } {
  const trimmed = rawUrl.trim();
  if (
    trimmed.length === 0 ||
    isRestrictedUrl(trimmed) ||
    isUrlProtected(trimmed, protectedDomains) ||
    !URL.canParse(trimmed)
  ) {
    return { finalOrigin: "", finalPath: "" };
  }
  const parsed = new URL(trimmed);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { finalOrigin: "", finalPath: "" };
  }
  return {
    finalOrigin: parsed.origin,
    finalPath: parsed.pathname.slice(0, MAX_FINAL_PATH_CHARS),
  };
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

/**
 * Verified ICANN ccTLD second-level registries where Chrome's site isolation separates sibling
 * third-level domains (e.g. `a.co.uk` and `b.co.uk`) into distinct sites.
 *
 * Non-ICANN/private suffixes (such as `github.io` or `eu.org`) and unregistered pairs (such as
 * `com.ca`, `com.de`, `com.fr`) are deliberately excluded so `isSameSite` fails closed whenever
 * Chrome may render two hosts in one process. Kept strictly aligned with
 * `VERIFIED_CCTLD_REGISTRIES` in `crates/oxi-browser-use/src/security.rs`.
 */
const VERIFIED_CCTLD_REGISTRIES = new Set([
  "ac.cn",
  "ac.id",
  "ac.il",
  "ac.in",
  "ac.jp",
  "ac.kr",
  "ac.nz",
  "ac.th",
  "ac.uk",
  "ac.za",
  "ad.jp",
  "asn.au",
  "co.id",
  "co.il",
  "co.in",
  "co.jp",
  "co.kr",
  "co.nz",
  "co.th",
  "co.uk",
  "co.za",
  "com.ar",
  "com.au",
  "com.br",
  "com.cn",
  "com.co",
  "com.eg",
  "com.hk",
  "com.kz",
  "com.mx",
  "com.my",
  "com.ng",
  "com.pe",
  "com.ph",
  "com.pk",
  "com.pl",
  "com.sa",
  "com.sg",
  "com.tr",
  "com.tw",
  "com.ua",
  "com.vn",
  "ed.jp",
  "edu.ar",
  "edu.au",
  "edu.br",
  "edu.cn",
  "edu.co",
  "edu.eg",
  "edu.hk",
  "edu.in",
  "edu.kz",
  "edu.mx",
  "edu.my",
  "edu.ng",
  "edu.pe",
  "edu.ph",
  "edu.pk",
  "edu.pl",
  "edu.sa",
  "edu.sg",
  "edu.tr",
  "edu.tw",
  "edu.ua",
  "edu.vn",
  "edu.za",
  "go.id",
  "go.jp",
  "go.kr",
  "go.th",
  "gob.ar",
  "gob.mx",
  "gob.pe",
  "gov.ar",
  "gov.au",
  "gov.br",
  "gov.cn",
  "gov.co",
  "gov.eg",
  "gov.hk",
  "gov.il",
  "gov.in",
  "gov.kz",
  "gov.my",
  "gov.ng",
  "gov.ph",
  "gov.pk",
  "gov.pl",
  "gov.sa",
  "gov.sg",
  "gov.tr",
  "gov.tw",
  "gov.ua",
  "gov.uk",
  "gov.vn",
  "gov.za",
  "govt.nz",
  "gr.jp",
  "id.au",
  "in.th",
  "lg.jp",
  "ltd.uk",
  "me.uk",
  "ne.jp",
  "ne.kr",
  "net.ar",
  "net.au",
  "net.br",
  "net.cn",
  "net.co",
  "net.eg",
  "net.hk",
  "net.il",
  "net.in",
  "net.kz",
  "net.mx",
  "net.my",
  "net.ng",
  "net.nz",
  "net.pe",
  "net.ph",
  "net.pk",
  "net.pl",
  "net.sa",
  "net.sg",
  "net.tr",
  "net.tw",
  "net.ua",
  "net.uk",
  "net.vn",
  "net.za",
  "nhs.uk",
  "or.id",
  "or.jp",
  "or.kr",
  "or.th",
  "org.ar",
  "org.au",
  "org.br",
  "org.cn",
  "org.co",
  "org.eg",
  "org.hk",
  "org.il",
  "org.in",
  "org.kz",
  "org.mx",
  "org.my",
  "org.ng",
  "org.nz",
  "org.pe",
  "org.ph",
  "org.pk",
  "org.pl",
  "org.sa",
  "org.sg",
  "org.tr",
  "org.tw",
  "org.ua",
  "org.uk",
  "org.vn",
  "org.za",
  "plc.uk",
  "police.uk",
  "web.id",
]);

/**
 * Shared hosting and private public suffixes refused as parent cookie domains in addition to
 * `VERIFIED_CCTLD_REGISTRIES`. Never used by `siteOf` / `isSameSite`. Kept strictly aligned with
 * `SHARED_PUBLIC_SUFFIXES` in `crates/oxi-browser-use/src/security.rs`.
 */
const SHARED_PUBLIC_SUFFIXES = new Set([
  "amazonaws.com",
  "appspot.com",
  "azurewebsites.net",
  "blogspot.com",
  "cloudfront.net",
  "eu.org",
  "firebaseapp.com",
  "fly.dev",
  "github.io",
  "gitlab.io",
  "herokuapp.com",
  "netlify.app",
  "onrender.com",
  "pages.dev",
  "s3.amazonaws.com",
  "vercel.app",
  "web.app",
  "wordpress.com",
  "workers.dev",
]);

/**
 * Whether anyone can register names below `domain`. Chrome checks cookies against the complete
 * public suffix list; this recognizes single-label TLDs, verified ccTLD registries, and common
 * shared hosting suffixes without shipping the full list.
 */
function isPublicSuffix(domain: string): boolean {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, "");
  return (
    !normalized.includes(".") ||
    VERIFIED_CCTLD_REGISTRIES.has(normalized) ||
    SHARED_PUBLIC_SUFFIXES.has(normalized)
  );
}

function isIpAddress(host: string): boolean {
  return host.startsWith("[") || /^\d+(?:\.\d+){3}$/.test(host);
}

/** Registrable domain under verified ICANN registries, or the two-label suffix when unknown. */
function siteOf(host: string): string {
  const normalized = host.trim().toLowerCase().replace(/\.+$/, "");
  if (normalized === "" || isIpAddress(normalized)) {
    return normalized;
  }
  const labels = normalized.split(".");
  const suffix = VERIFIED_CCTLD_REGISTRIES.has(labels.slice(-2).join(".")) ? 3 : 2;
  return labels.slice(-suffix).join(".");
}

/**
 * Whether Chrome may render both hosts in one process. Site isolation separates only registrable
 * domains under verified registries, so hosts that merely might share a site count as the same
 * site.
 */
export function isSameSite(first: string, second: string): boolean {
  const left = siteOf(first);
  const right = siteOf(second);
  return left !== "" && right !== "" && left === right;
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
  readonly allowTaskScopedOwnerTabs: boolean;
}

export interface ManagedSettings {
  readonly enabled: boolean | undefined;
  readonly telemetryMode: TelemetryMode | undefined;
  readonly consented: boolean;
  readonly protectedDomains: readonly string[];
  readonly allowTaskScopedOwnerTabs: boolean | undefined;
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
  /** Explicit gate for task-scoped existing owner-tab borrowing (default `false`). */
  readonly allowTaskScopedOwnerTabs: boolean;
  readonly ownerTabsLocked: boolean;
}

export function parseOwnerSettings(raw: unknown): OwnerSettings {
  const value = isObject(raw) ? raw : {};
  const consent = value.acceptedConsent;
  return {
    enabled: value.enabled !== false,
    acceptedConsent: typeof consent === "number" ? consent : 0,
    telemetryMode: isTelemetryMode(value.telemetryMode) ? value.telemetryMode : undefined,
    protectedDomains: stringList(value.protectedDomains),
    allowTaskScopedOwnerTabs: value.allowTaskScopedOwnerTabs === true,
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
    allowTaskScopedOwnerTabs:
      typeof raw.allowTaskScopedOwnerTabs === "boolean" ? raw.allowTaskScopedOwnerTabs : undefined,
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
  const allowed = consented && owner.enabled && managed.enabled !== false;
  return {
    allowed,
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
    allowTaskScopedOwnerTabs:
      allowed && (managed.allowTaskScopedOwnerTabs ?? owner.allowTaskScopedOwnerTabs),
    ownerTabsLocked: managed.allowTaskScopedOwnerTabs !== undefined,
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
