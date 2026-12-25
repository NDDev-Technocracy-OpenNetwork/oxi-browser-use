// Fail-closed URL, domain, and CDP checks, and the overlay of managed, owner, and host settings.

import type { RoutineConsentGrant, TelemetryMode } from "./contract.generated.ts";
import {
  ALLOWED_BROWSER_METHODS,
  ALLOWED_STORAGE_METHODS,
  ALLOWED_TARGET_METHODS,
  BLOCKED_METHODS,
  DEFAULT_LOGIN_TIMEOUT_MS,
  DEFAULT_OWNER_TAB_LEASE_TTL_SECS,
  LEAVE_PAGE_METHODS,
  MATERIAL_CONSENT_TERMS,
  MAX_ACCOUNT_HINT_CHARS,
  MAX_ALLOWED_AUTH_ORIGINS,
  MAX_LOGIN_TIMEOUT_MS,
  MAX_OWNER_TAB_LEASE_TTL_SECS,
  MAX_OWNER_TAB_PURPOSE_CHARS,
  MAX_ROUTINE_CONSENT_GRANTS,
  MAX_ROUTINE_CONSENT_LABEL_CHARS,
  MAX_ROUTINE_CONSENT_PROMPT_CHARS,
  MIN_LOGIN_TIMEOUT_MS,
  OWNER_TAB_RESTRICTED_SCHEMES,
  PURPOSE_SECRET_MARKERS,
  PURPOSE_SECRET_PREFIXES,
  RESTRICTED_SCHEMES,
  SHARED_PUBLIC_SUFFIXES,
  VERIFIED_CCTLD_REGISTRIES,
} from "./contract.generated.ts";
import type { HostPolicy, JsonObject } from "./protocol.ts";
import { ExtensionError, isObject, isTelemetryMode, stringList } from "./protocol.ts";

export { MATERIAL_CONSENT_TERMS, RESTRICTED_SCHEMES } from "./contract.generated.ts";

const MAX_URL_PREFIX_CHARS = 512;
const MAX_LOGIN_URL_CHARS = 2048;
const MAX_FINAL_PATH_CHARS = 128;
const MAX_WRAPPER_UNWRAP_DEPTH = 8;

/**
 * Normalize free text into space-separated lowercase ASCII alphanumeric words.
 * Matches `normalize_phrase_text` in `crates/oxi-browser-use-contract/src/policy.rs`.
 */
export function normalizeConsentPhrase(raw: string): string {
  return raw
    .replace(/[^A-Za-z0-9]+/g, " ")
    .trim()
    .toLowerCase();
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

export function containsSecretPattern(raw: string): boolean {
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
  let slice = compactUrl(rawUrl);
  for (let depth = 0; depth <= MAX_WRAPPER_UNWRAP_DEPTH; depth += 1) {
    if (RESTRICTED_SCHEMES.some((scheme) => slice.startsWith(scheme))) {
      return true;
    }
    if (slice.startsWith("blob:")) {
      slice = slice.slice("blob:".length);
      continue;
    }
    if (slice.startsWith("filesystem:")) {
      slice = slice.slice("filesystem:".length);
      continue;
    }
    return false;
  }
  return true;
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
  const raw = hostname
    .trim()
    .toLowerCase()
    .replace(/^\.+|\.+$/g, "");
  if (raw.length === 0) {
    return false;
  }
  const host = URL.canParse(`https://${raw}/`)
    ? new URL(`https://${raw}/`).hostname.replace(/\.+$/, "")
    : raw;
  return protectedDomains.some((entry) => {
    const domain = normalizeDomain(entry);
    return domain !== undefined && (host === domain || host.endsWith(`.${domain}`));
  });
}

/** `blob:` and `filesystem:` URLs carry their host inside the path. */
export function urlHost(rawUrl: string): string {
  let current = rawUrl.trim();
  for (let depth = 0; depth <= MAX_WRAPPER_UNWRAP_DEPTH; depth += 1) {
    if (!URL.canParse(current)) {
      return "";
    }
    const parsed = new URL(current);
    if (parsed.protocol === "blob:" || parsed.protocol === "filesystem:") {
      current = parsed.pathname;
      continue;
    }
    return parsed.hostname;
  }
  return "";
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
  if (trimmed.includes("*")) {
    throw new ExtensionError("invalid_configuration", "allowed_origin must not contain wildcards");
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
  if (parsed.hostname.includes("*")) {
    throw new ExtensionError("invalid_configuration", "allowed_origin must not contain wildcards");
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
  if (containsSecretPattern(trimmed)) {
    throw new ExtensionError(
      "invalid_configuration",
      "purpose must not contain credentials, secrets, or secret tokens",
    );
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

/**
 * Validate and canonicalize bounded explicit intermediate authentication hop origins.
 * Never allows wildcards, duplicates, `allowed_origin` itself, or protected domains.
 */
export function parseAllowedAuthOrigins(
  rawOrigins: readonly string[],
  canonicalAllowedOrigin: string,
  protectedDomains: readonly string[],
): string[] {
  if (rawOrigins.length > MAX_ALLOWED_AUTH_ORIGINS) {
    throw new ExtensionError(
      "invalid_configuration",
      `allowed_auth_origins exceeds maximum of ${MAX_ALLOWED_AUTH_ORIGINS}`,
    );
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of rawOrigins) {
    const canonical = parseAllowedOrigin(raw, protectedDomains);
    if (canonical === canonicalAllowedOrigin) {
      throw new ExtensionError(
        "invalid_configuration",
        "allowed_auth_origins must not duplicate allowed_origin",
      );
    }
    if (seen.has(canonical)) {
      throw new ExtensionError(
        "invalid_configuration",
        "allowed_auth_origins must not contain duplicate origins",
      );
    }
    seen.add(canonical);
    out.push(canonical);
  }
  return out;
}

/** Whether a live tab URL belongs to `canonicalOrigin` or an explicit bounded auth hop origin. */
export function matchesAnyAllowedOrigin(
  tabUrl: string,
  canonicalOrigin: string,
  allowedAuthOrigins: readonly string[],
  protectedDomains: readonly string[],
): boolean {
  if (matchesOwnerTabUrl(tabUrl, canonicalOrigin, undefined, protectedDomains)) {
    return true;
  }
  return allowedAuthOrigins.some((hop) =>
    matchesOwnerTabUrl(tabUrl, hop, undefined, protectedDomains),
  );
}

/** Validate a login entry URL strictly within `canonicalOrigin` or explicit `allowedAuthOrigins`. */
export function validateLoginUrl(
  rawUrl: string,
  canonicalOrigin: string,
  protectedDomains: readonly string[],
  allowedAuthOrigins: readonly string[] = [],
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
  if (parsed.origin !== canonicalOrigin && !allowedAuthOrigins.includes(parsed.origin)) {
    throw new ExtensionError(
      "invalid_configuration",
      "login_url origin must match allowed_origin or allowed_auth_origins",
    );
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

/** Validate explicit structured routine consent grants against approved origins and policy. */
export function validateRoutineConsentGrants(
  grants: readonly RoutineConsentGrant[],
  canonicalOrigin: string,
  protectedDomains: readonly string[],
  allowedAuthOrigins: readonly string[] = [],
): RoutineConsentGrant[] {
  if (grants.length > MAX_ROUTINE_CONSENT_GRANTS) {
    throw new ExtensionError(
      "invalid_configuration",
      `allowed_routine_consents exceeds maximum of ${MAX_ROUTINE_CONSENT_GRANTS}`,
    );
  }
  return grants.map((grant) => {
    const grantOrigin = parseAllowedOrigin(grant.origin, protectedDomains);
    if (grantOrigin !== canonicalOrigin && !allowedAuthOrigins.includes(grantOrigin)) {
      throw new ExtensionError(
        "invalid_configuration",
        "routine consent grant origin must match allowed_origin or allowed_auth_origins",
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

const BLOCKED_METHOD_SET = new Set<string>(BLOCKED_METHODS);
const ALLOWED_BROWSER_METHOD_SET = new Set<string>(ALLOWED_BROWSER_METHODS);
/** Everything else in `Storage` reads cookies or changes state that other tabs share. */
const ALLOWED_STORAGE_METHOD_SET = new Set<string>(ALLOWED_STORAGE_METHODS);
const ALLOWED_TARGET_METHOD_SET = new Set<string>(ALLOWED_TARGET_METHODS);
/** Commands that lead away from a protected page without reading it. */
const LEAVE_PAGE_METHOD_SET = new Set<string>(LEAVE_PAGE_METHODS);
const VERIFIED_CCTLD_REGISTRY_SET = new Set<string>(VERIFIED_CCTLD_REGISTRIES);
const SHARED_PUBLIC_SUFFIX_SET = new Set<string>(SHARED_PUBLIC_SUFFIXES);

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
 * Whether anyone can register names below `domain`. Chrome checks cookies against the complete
 * public suffix list; this recognizes single-label TLDs, verified ccTLD registries, and common
 * shared hosting suffixes without shipping the full list.
 */
function isPublicSuffix(domain: string): boolean {
  const normalized = domain.trim().toLowerCase().replace(/\.+$/, "");
  return (
    !normalized.includes(".") ||
    VERIFIED_CCTLD_REGISTRY_SET.has(normalized) ||
    SHARED_PUBLIC_SUFFIX_SET.has(normalized)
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
  const suffix = VERIFIED_CCTLD_REGISTRY_SET.has(labels.slice(-2).join(".")) ? 3 : 2;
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
    BLOCKED_METHOD_SET.has(method) ||
    (method.startsWith("Browser.") && !ALLOWED_BROWSER_METHOD_SET.has(method)) ||
    (method.startsWith("Storage.") && !ALLOWED_STORAGE_METHOD_SET.has(method)) ||
    (method.startsWith("Target.") && !ALLOWED_TARGET_METHOD_SET.has(method))
  ) {
    throw cdpBlocked(method);
  }
  if (method.startsWith("Target.") || method.startsWith("Browser.")) {
    const target = params.targetId ?? params.sessionId;
    if (target !== undefined && !(typeof target === "string" && context.isOwnTarget(target))) {
      throw cdpBlocked(method);
    }
  }
  if (!LEAVE_PAGE_METHOD_SET.has(method)) {
    assertUrlAllowed(context.tabUrl, context.protectedDomains);
  }
  const { urls, domains } = namedLocations(params);
  for (const url of urls) {
    assertUrlAllowed(url, context.protectedDomains);
  }
  if (domains.some((domain) => isDomainProtected(domain, context.protectedDomains))) {
    throw protectedDomainError();
  }
  // Without `urls` Chrome returns the cookies of the current page only; fail closed whenever
  // `urls` is specified to stay strictly aligned with host `security.rs`.
  if (
    method === "Network.getCookies" &&
    Object.hasOwn(params, "urls") &&
    params.urls !== undefined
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
  readonly useTabGroups: boolean;
}

export interface ManagedSettings {
  readonly enabled: boolean | undefined;
  readonly telemetryMode: TelemetryMode | undefined;
  readonly consented: boolean;
  readonly protectedDomains: readonly string[];
  readonly allowTaskScopedOwnerTabs: boolean | undefined;
  readonly useTabGroups: boolean | undefined;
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
  /** Explicit opt-in to place agent tabs in Chrome tab groups (default `false`). */
  readonly useTabGroups: boolean;
  readonly useTabGroupsLocked: boolean;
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
    useTabGroups: value.useTabGroups === true,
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
    useTabGroups: typeof raw.useTabGroups === "boolean" ? raw.useTabGroups : undefined,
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
    useTabGroups: managed.useTabGroups ?? owner.useTabGroups,
    useTabGroupsLocked: managed.useTabGroups !== undefined,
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
