// Extension-mediated, secret-isolated native-autofill login state machine.
//
// Security invariants enforced here:
// - NEVER calls Network.enable, Fetch.enable, DOM.enable, Page.captureScreenshot,
//   Network.getCookies, Storage.getCookies, Network.getRequestPostData, or Runtime.getProperties.
// - NEVER reads input[type="password"].value, .value.length, document.cookie, localStorage,
//   sessionStorage, or raw HTML.
// - Inspects ONLY el.matches(":-webkit-autofill") (boolean) and visibility/bounding box on
//   password inputs.
// - Fails closed to owner_handoff_required on multi-account 1-page mismatch, missing saved
//   credential, MFA/OTP/WebAuthn/biometric/CAPTCHA, material/unmatched/ambiguous consent,
//   wrong origin, login rejection, or timeout.
// - Strictly verifies post-auth safe settlement (canonical origin + authenticated_url_prefix +
//   document.readyState === "complete" + ZERO input[type="password"] anywhere in document,
//   open shadow DOM, or same-origin iframes) and detaches chrome.debugger cleanly BEFORE
//   releasing blind login isolation.

import type { ChromeApi, ChromeTab } from "./chrome.ts";
import type {
  AuthorizedLoginCredentialSource,
  AuthorizedLoginHandoffReason,
  AuthorizedLoginOutcome,
  AuthorizedLoginReport,
  RoutineConsentGrant,
} from "./contract.generated.ts";
import {
  MATERIAL_CONSENT_TERMS,
  MAX_ACCOUNT_HINT_CHARS,
  PURPOSE_SECRET_MARKERS,
  PURPOSE_SECRET_PREFIXES,
} from "./contract.generated.ts";
import { type LoginFocusDeps, loginFocus } from "./login-focus.ts";
import {
  clampLoginTimeoutMs,
  containsMaterialConsentTerm,
  containsSecretPattern,
  isRestrictedUrl,
  isUrlProtected,
  matchesAnyAllowedOrigin,
  matchesOwnerTabUrl,
  normalizeAuthenticatedUrlPrefix,
  parseAllowedAuthOrigins,
  parseAllowedOrigin,
  sanitizeFinalUrlMetadata,
  validateAccountHint,
  validateLoginUrl,
  validateOwnerTabPurpose,
  validateRoutineConsentGrants,
} from "./policy.ts";
import type { SessionLoginRequest } from "./protocol.ts";
import { describeError, ExtensionError, isObject } from "./protocol.ts";
import { isAlreadyDetachedError, withTimeout } from "./restore.ts";

const DEBUGGER_VERSION = "1.3";
const ATTACH_TIMEOUT_MS = 5_000;
const COMMAND_TIMEOUT_MS = 3_000;
const DETACH_TIMEOUT_MS = 2_000;
const AUTOFILL_POLL_MS = 2_500;
const SPA_SETTLE_MS = 1_200;
const POLL_STEP_MS = 100;
const POST_ACTION_SETTLE_MS = 150;
const NATIVE_ACTIVATE_SETTLE_MS = 120;
const NATIVE_CLICK_SETTLE_MS = 200;
const NATIVE_KEY_SETTLE_MS = 140;
const NATIVE_ENTER_SETTLE_MS = 200;
const NATIVE_ESCAPE_SETTLE_MS = 100;

export interface Point {
  readonly x: number;
  readonly y: number;
}

export interface PasswordFieldProbe {
  readonly autofilled: boolean;
  readonly x: number;
  readonly y: number;
}

export interface UsernameFieldProbe {
  readonly value: string;
  readonly x: number;
  readonly y: number;
}

export interface ConsentButtonProbe {
  readonly label: string;
  readonly x: number;
  readonly y: number;
}

export interface ConsentGateProbe {
  readonly isModal: boolean;
  readonly containerText: string;
  readonly buttons: readonly ConsentButtonProbe[];
}

export interface PostHandoffScope {
  readonly canonicalOrigin: string;
  readonly normalizedAuthPrefix: string;
}

export interface ActivePasswordFocusProbe {
  readonly present: boolean;
  readonly focused: boolean;
  readonly autofilled: boolean;
  readonly readyState: string;
}

export interface ActiveInputFocusProbe {
  readonly present: boolean;
  readonly focused: boolean;
  readonly readyState: string;
}

export interface LoginPageProbe {
  readonly readyState: string;
  readonly anyPasswordInputCount: number;
  readonly opaqueIframeCount: number;
  readonly visiblePassword: PasswordFieldProbe | null;
  readonly visibleUsername: UsernameFieldProbe | null;
  readonly lockedAccountIdentifier: string | null;
  readonly lockedAccountConflict?: boolean;
  readonly submitButton: Point | null;
  readonly mfaDetected: boolean;
  readonly consentGate: ConsentGateProbe | null;
  readonly loginRejected: boolean;
}

export type ConsentEvaluation =
  | {
      readonly action: "click";
      readonly button: ConsentButtonProbe;
      readonly grant: RoutineConsentGrant;
    }
  | { readonly action: "handoff_material"; readonly reason: string };

export interface LoginRunnerDeps extends LoginFocusDeps {
  readonly protectedDomains: readonly string[];
  readonly detachStrict: (tabId: number) => Promise<void>;
  readonly getSpawnedPopupTabs: () => number[];
  readonly closeTab: (tabId: number) => Promise<void>;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly now?: () => number;
  readonly pollStepMs?: number;
  readonly autofillPollMs?: number;
  readonly focusRetryPollMs?: number;
  readonly spaSettleMs?: number;
}

export interface LoginRunResult {
  readonly report: AuthorizedLoginReport;
  readonly handoffMessage?: string;
}

/**
 * Normalize visible DOM text for exact prompt-containment and button-label checks.
 */
export function normalizeVisibleText(raw: string): string {
  return raw.replace(/\s+/g, " ").trim().toLowerCase();
}

/**
 * Evaluate a detected consent gate strictly against explicit structured `RoutineConsentGrant`s.
 *
 * A button may ONLY be clicked when ALL hold simultaneously:
 * 1. Exact canonical page origin === grant.origin === canonicalAllowedOrigin.
 * 2. Zero material-obligation or new-permission terms appear in the container text or any button.
 * 3. Container normalized visible text contains `grant.expected_prompt_text`.
 * 4. Exactly ONE visible button matches `grant.button_label` (case-insensitive trimmed).
 * 5. No ambiguous multiple grants match different buttons.
 */
export function evaluateConsentGate(
  gate: ConsentGateProbe,
  currentOrigin: string,
  canonicalAllowedOrigin: string,
  grants: readonly RoutineConsentGrant[],
  allowedAuthOrigins: readonly string[] = [],
): ConsentEvaluation {
  const approvedOrigins = [canonicalAllowedOrigin, ...allowedAuthOrigins];
  if (!approvedOrigins.includes(currentOrigin)) {
    return { action: "handoff_material", reason: "origin_mismatch" };
  }
  if (containsMaterialConsentTerm(gate.containerText)) {
    return { action: "handoff_material", reason: "material_term_in_container" };
  }
  for (const button of gate.buttons) {
    if (containsMaterialConsentTerm(button.label)) {
      return { action: "handoff_material", reason: "material_term_in_button" };
    }
  }
  if (grants.length === 0) {
    return { action: "handoff_material", reason: "no_explicit_grant" };
  }
  const normalizedContainer = normalizeVisibleText(gate.containerText);
  const candidates: { grant: RoutineConsentGrant; button: ConsentButtonProbe }[] = [];

  for (const grant of grants) {
    if (grant.origin !== currentOrigin || !approvedOrigins.includes(grant.origin)) {
      continue;
    }
    const expectedPrompt = normalizeVisibleText(grant.expected_prompt_text);
    if (expectedPrompt.length === 0 || !normalizedContainer.includes(expectedPrompt)) {
      continue;
    }
    const wantedLabel = normalizeVisibleText(grant.button_label);
    const matchingButtons = gate.buttons.filter(
      (button) => normalizeVisibleText(button.label) === wantedLabel,
    );
    if (matchingButtons.length !== 1) {
      return { action: "handoff_material", reason: "ambiguous_or_missing_button" };
    }
    const [matched] = matchingButtons;
    if (matched !== undefined) {
      candidates.push({ grant, button: matched });
    }
  }

  if (candidates.length === 1) {
    const [selected] = candidates;
    if (selected !== undefined) {
      return { action: "click", button: selected.button, grant: selected.grant };
    }
  }
  return {
    action: "handoff_material",
    reason: candidates.length > 1 ? "ambiguous_grant_match" : "unmatched_consent_prompt",
  };
}

/**
 * Safe, non-secret owner handoff message describing `reason`.
 */
export function safeHandoffMessage(reason: AuthorizedLoginHandoffReason): string {
  switch (reason) {
    case "wrong_origin":
      return "Sign-in navigated outside the allowed site origin. Review the tab, complete sign-in if intended, and press Done.";
    case "no_saved_credential":
      return "Chrome did not autofill a saved password on this sign-in page. Enter your credentials manually and press Done.";
    case "account_picker_required":
      return "Multiple saved accounts exist for this sign-in form. Choose the intended account manually, complete sign-in, and press Done.";
    case "user_presence_or_mfa_required":
      return "This sign-in requires manual verification (MFA, passkey, biometric, or CAPTCHA). Complete verification and press Done.";
    case "material_consent_required":
      return "This page requests a consent or permission confirmation requiring owner approval. Review it manually and press Done.";
    case "login_rejected":
      return "The sign-in attempt was rejected or still requires credentials. Complete sign-in manually and press Done.";
    case "login_timeout":
      return "Sign-in did not complete within the time limit. Complete sign-in manually and press Done.";
  }
}

/**
 * Shared JS helper snippet for checking whether an `<iframe>` is same-origin and inspectable,
 * or opaque / cross-origin / sandboxed.
 */
const SAME_ORIGIN_IFRAME_HELPER = `
  const isSameOriginFrameDoc = (iframe, doc) => {
    if (!doc || typeof doc.querySelectorAll !== "function") return false;
    if (typeof iframe.hasAttribute === "function" && iframe.hasAttribute("sandbox")) {
      const tokens = String(iframe.getAttribute("sandbox") || "")
        .toLowerCase()
        .split(/\\s+/);
      if (!tokens.includes("allow-same-origin")) return false;
    }
    const topHref = String(document.location?.href || "");
    const topOrigin = String(document.location?.origin || "");
    const src = String(iframe.getAttribute?.("src") || "").trim();
    if (
      src !== "" &&
      src.toLowerCase() !== "about:blank" &&
      topOrigin &&
      topOrigin !== "null" &&
      typeof URL === "function"
    ) {
      try {
        const parsedSrc = new URL(src, topHref || topOrigin);
        if (parsedSrc.origin !== topOrigin) return false;
      } catch {
        return false;
      }
    }
    try {
      const frameOrigin = String(doc.location?.origin || "");
      const frameHref = String(doc.location?.href || "");
      const isBlank = frameHref === "about:blank" || frameHref === "about:srcdoc";
      if (
        topOrigin &&
        topOrigin !== "null" &&
        frameOrigin &&
        !isBlank &&
        frameOrigin !== topOrigin
      ) {
        return false;
      }
      void doc.readyState;
      return true;
    } catch {
      return false;
    }
  };
`;

/**
 * Shared JS helper snippet for deep `elementFromPoint` hit-testing across open `shadowRoot`s
 * and same-origin iframes only, stopping immediately at any cross-origin/opaque iframe or
 * zero-opacity element/ancestor.
 */
const DEEP_HIT_TEST_HELPER = `
  const isZeroOpacity = (el) => {
    const style = el?.ownerDocument?.defaultView?.getComputedStyle?.(el);
    if (!style) return false;
    const op = Number.parseFloat(style.opacity);
    return style.opacity === "0" || (Number.isFinite(op) && op === 0);
  };
  const hasZeroOpacityInChain = (el) => {
    let cur = el;
    for (let i = 0; i < 64 && cur; i += 1) {
      if (cur.nodeType === 1 || typeof cur.getBoundingClientRect === "function") {
        if (isZeroOpacity(cur)) return true;
      }
      if (cur.parentElement) {
        cur = cur.parentElement;
      } else if (cur.parentNode && cur.parentNode.host) {
        cur = cur.parentNode.host;
      } else {
        break;
      }
    }
    return false;
  };
  const isSameOrContained = (container, node) => {
    let cur = node;
    for (let i = 0; i < 64 && cur; i += 1) {
      if (cur === container) return true;
      if (typeof container.contains === "function" && container.contains(cur)) return true;
      if (cur.parentNode) {
        cur = cur.parentNode;
      } else if (cur.host) {
        cur = cur.host;
      } else {
        break;
      }
    }
    return false;
  };
  const deepHitTest = (x, y) => {
    if (typeof document.elementFromPoint !== "function") {
      return { hit: null, blocked: true, reason: "no_element_from_point" };
    }
    let curRoot = document;
    let curX = x;
    let curY = y;
    let hit = null;
    const visited = new Set();
    for (let depth = 0; depth < 32; depth += 1) {
      if (typeof curRoot.elementFromPoint !== "function") {
        return { hit: null, blocked: true, reason: "no_element_from_point" };
      }
      const next = curRoot.elementFromPoint(curX, curY);
      if (!next) {
        return { hit: null, blocked: true, reason: "no_hit" };
      }
      if (hasZeroOpacityInChain(next)) {
        return { hit: null, blocked: true, reason: "transparent_overlay" };
      }
      if (next.tagName === "IFRAME") {
        let frameDoc = null;
        try {
          frameDoc = next.contentDocument;
        } catch {
          frameDoc = null;
        }
        if (!isSameOriginFrameDoc(next, frameDoc) || visited.has(frameDoc)) {
          return { hit: null, blocked: true, reason: "opaque_iframe" };
        }
        visited.add(frameDoc);
        const rect = next.getBoundingClientRect();
        curX -= rect.left;
        curY -= rect.top;
        curRoot = frameDoc;
        hit = null;
        continue;
      }
      hit = next;
      if (next.shadowRoot && typeof next.shadowRoot.elementFromPoint === "function") {
        if (visited.has(next.shadowRoot)) {
          break;
        }
        visited.add(next.shadowRoot);
        const inner = next.shadowRoot.elementFromPoint(curX, curY);
        if (inner && inner !== next) {
          if (hasZeroOpacityInChain(inner)) {
            return { hit: null, blocked: true, reason: "transparent_overlay" };
          }
          curRoot = next.shadowRoot;
          continue;
        }
      }
      break;
    }
    return { hit, blocked: hit === null, reason: hit === null ? "no_hit" : "ok" };
  };
`;

function escapeRegExp(raw: string): string {
  return raw.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const GENERAL_CONSENT_CUE_PATTERNS = [
  "consent",
  "permissions?",
  "authoriz(e|ation)",
  "authoris(e|ation)",
  "cookie policy",
  "user agreement",
  "i agree",
  "i accept",
  "accept (and|&) continue",
  "agree (and|&) continue",
  "approve(?!d\\b)",
  "approval",
  "grant(ed)? (access|admin|permission)",
  "access your account",
  "requesting access",
  "wants to access",
  "would like to access",
  "keep this browser session",
  "continue to workspace",
  "session confirm(ation)?",
  "confirm (workspace|access|sign[- ]?in|login|authorization|permission|consent|billing|payment|purchase)",
  "trust this device",
  "remember this device",
  "stay signed in",
  "keep me signed in",
  "policy agreement",
  "privacy notice",
  "data sharing",
] as const;

const MATERIAL_CONSENT_REGEX_SOURCE = `\\b(${MATERIAL_CONSENT_TERMS.map(escapeRegExp).join("|")})s?\\b`;
const CONSENT_CUE_REGEX_SOURCE = `\\b(${GENERAL_CONSENT_CUE_PATTERNS.join("|")})\\b|${MATERIAL_CONSENT_REGEX_SOURCE}`;

/**
 * Self-contained non-secret DOM probe expression evaluated via Runtime.evaluate on an isolated
 * internal debugger session.
 *
 * SECURITY INVARIANT: NEVER reads password input `.value`, `.value.length`, `.defaultValue`,
 * `document.cookie`, `localStorage`, `sessionStorage`, or raw form HTML. Inspects ONLY
 * `el.matches(":-webkit-autofill")` and geometry on password fields.
 */
export const NON_SECRET_LOGIN_PROBE_EXPRESSION = `(() => {
  ${SAME_ORIGIN_IFRAME_HELPER}
  ${DEEP_HIT_TEST_HELPER}
  const SECRET_MARKERS = ${JSON.stringify(PURPOSE_SECRET_MARKERS)};
  const SECRET_PREFIXES = ${JSON.stringify(PURPOSE_SECRET_PREFIXES)};
  const MAX_HINT_LEN = ${JSON.stringify(MAX_ACCOUNT_HINT_CHARS)};
  const containsSecretVal = (raw) => {
    const lower = String(raw || "").trim().toLowerCase();
    if (SECRET_MARKERS.some((marker) => lower.includes(marker))) return true;
    for (const token of lower.split(/[\\s=:,;"']+/)) {
      if (SECRET_PREFIXES.some((prefix) => token.startsWith(prefix))) return true;
      if (token.length >= 32 && /^[a-z0-9]+$/.test(token)) return true;
    }
    return false;
  };
  const isSafeAccountIdentifier = (raw) => {
    if (typeof raw !== "string") return false;
    const trimmed = raw.replace(/\\s+/g, " ").trim();
    if (trimmed.length === 0 || Array.from(trimmed).length > MAX_HINT_LEN) return false;
    if (Array.from(raw).some((ch) => ch < " ")) return false;
    return !containsSecretVal(trimmed);
  };
  const isVisible = (el) => {
    if (!el || typeof el.getBoundingClientRect !== "function") return false;
    const style = el.ownerDocument?.defaultView?.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    if (hasZeroOpacityInChain(el)) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const isOffscreen = (el) => {
    if (!el || typeof el.getBoundingClientRect !== "function") return true;
    const rect = el.getBoundingClientRect();
    return (
      rect.left + rect.width <= 0 ||
      rect.top + rect.height <= 0 ||
      (rect.width <= 2 && rect.height <= 2)
    );
  };
  const centerOf = (el, ox, oy) => {
    const r = el.getBoundingClientRect();
    return { x: Math.round(ox + r.left + r.width / 2), y: Math.round(oy + r.top + r.height / 2) };
  };
  const isPasswordInput = (el) => {
    if (!el || el.tagName !== "INPUT") return false;
    const t = String(el.type || el.getAttribute("type") || "").toLowerCase();
    const ac = String(el.getAttribute("autocomplete") || "").toLowerCase();
    return t === "password" || ac.includes("current-password") || ac.includes("new-password");
  };
  const isAutofilled = (el) => {
    try { return Boolean(el.matches(":-webkit-autofill")); } catch { return false; }
  };
  const labelTextFor = (el, root) => {
    const parts = [];
    const aria = el.getAttribute("aria-label");
    if (aria) parts.push(aria);
    const ph = el.getAttribute("placeholder");
    if (ph) parts.push(ph);
    const nm = el.getAttribute("name");
    if (nm) parts.push(nm);
    const id = el.getAttribute("id");
    if (id) {
      parts.push(id);
      try {
        const lbl = root.querySelector('label[for="' + CSS.escape(id) + '"]');
        if (lbl && lbl.textContent) parts.push(lbl.textContent);
      } catch {}
    }
    const parentLabel = el.closest ? el.closest("label") : null;
    if (parentLabel && parentLabel.textContent) parts.push(parentLabel.textContent);
    return parts.join(" ").replace(/\\s+/g, " ").trim();
  };
  const buttonLabelOf = (el) => {
    if (isPasswordInput(el)) return "";
    if (el.tagName === "INPUT") {
      return String(el.getAttribute("value") || el.getAttribute("aria-label") || "").replace(/\\s+/g, " ").trim();
    }
    return String(el.innerText || el.textContent || el.getAttribute("aria-label") || "").replace(/\\s+/g, " ").trim();
  };

  const roots = [{ root: document, ox: 0, oy: 0 }];
  const seenRoots = new Set([document]);
  let anyPasswordInputCount = 0;
  let opaqueIframeCount = 0;
  let visiblePassword = null;
  let visiblePasswordEl = null;
  let visiblePasswordForm = null;
  let visibleUsername = null;
  let visibleUsernameEl = null;
  let visibleUsernameForm = null;
  const lockedAccountReaders = [];
  let lockedAccountIdentifier = null;
  let lockedAccountLower = "";
  let lockedAccountConflict = false;
  let submitButton = null;
  let mfaDetected = false;
  let loginRejected = false;
  let materialConsent = null;
  let modalConsent = null;
  let pageConsent = null;

  const recordLockedAccount = (raw) => {
    if (!isSafeAccountIdentifier(raw)) return;
    const cleaned = raw.replace(/\\s+/g, " ").trim();
    const lowered = cleaned.toLowerCase();
    if (lockedAccountIdentifier === null) {
      lockedAccountIdentifier = cleaned;
      lockedAccountLower = lowered;
    } else if (lockedAccountLower !== lowered) {
      lockedAccountConflict = true;
    }
  };

  const MFA_INPUT_RE = /(?<![\\p{L}\\p{N}])(otp|2fa|mfa|totp|one[- ]?time[- ]?code|two[- ]?factor|verification[- ]?code|authenticator|security[- ]?key|passkey|webauthn|biometric|touch[- ]?id|face[- ]?id|captcha|код\\s+подтверждения|одноразов\\p{L}*\\s+код|двухэтапн\\p{L}*|двухфакторн\\p{L}*|ключ\\s+доступа|ключ\\s+безопасности|биометри\\p{L}*|капч\\p{L}*|растау\\s+коды|бір\\s+реттік\\s+код|екі\\s+факторлы|екі\\s+сатылы|кіру\\s+кілті|қауіпсіздік\\s+кілті|биометрия)(?![\\p{L}\\p{N}])/iu;
  const MFA_TEXT_RE = /(?<![\\p{L}\\p{N}])(two[- ]?factor|multi[- ]?factor|2[- ]?step\\s+verification|one[- ]?time[- ]?(code|passcode|password)|verification[- ]?code|authenticator[- ]?app|enter[- ]+(the[- ]+)?(6[- ]?digit|security)[- ]?code|security[- ]?key|passkey|webauthn|biometric|touch[- ]?id|face[- ]?id|verify[- ]+you[- ]+are[- ]+human|complete[- ]+(the[- ]+)?captcha|i'?m[- ]+not[- ]+a[- ]+robot|двухэтапн\\p{L}*|двухфакторн\\p{L}*|многофакторн\\p{L}*|код\\s+подтверждения|одноразов\\p{L}*\\s+(код|пароль)|ключ\\s+доступа|ключ\\s+безопасности|приложение[- ]+аутентификатор|подтвердите,?\\s+что\\s+вы\\s+не\\s+робот|я\\s+не\\s+робот|екі\\s+факторлы|екі\\s+сатылы|көп\\s+факторлы|растау\\s+коды|бір\\s+реттік\\s+(код|құпия\\s+сөз)|кіру\\s+кілті|қауіпсіздік\\s+кілті|робот\\s+емес\\s+екеніңізді\\s+растаңыз|мен\\s+робот\\s+емеспін)(?![\\p{L}\\p{N}])/iu;
  const CAPTCHA_RE = /recaptcha|hcaptcha|turnstile|arkoselabs|funcaptcha|captcha|капч/iu;
  const REJECT_RE = /(?<![\\p{L}\\p{N}])(invalid (credentials|password|username|email|login)|incorrect (password|username|credentials)|wrong password|authentication failed|login failed|sign[- ]?in failed|account locked|too many attempts|неверный\\s+пароль|неправильный\\s+пароль|неверные\\s+(данные|учетные\\s+данные|учётные\\s+данные|логин)|ошибка\\s+(входа|аутентификации|авторизации)|не\\s+удалось\\s+войти|повторите\\s+попытку|аккаунт\\s+заблокирован|слишком\\s+много\\s+попыток|қате\\s+құпия\\s+сөз|дұрыс\\s+емес\\s+құпия\\s+сөз|кіру\\s+қатесі|аутентификация\\s+сәтсіз|қайта\\s+көріңіз|аккаунт\\s+бұғатталған|тым\\s+көп\\s+әрекет)(?![\\p{L}\\p{N}])/iu;
  const CONSENT_CUE_RE = new RegExp(${JSON.stringify(CONSENT_CUE_REGEX_SOURCE)}, "i");
  const CONSENT_ATTR_RE = /(consent|authoriz|permission|policy|agreement|approval)/i;
  const CONSENT_BUTTON_RE = /\\b(accept|agree|approve|authorize|authorise|grant|allow access|consent|subscribe|buy now|confirm purchase|confirm billing|confirm payment|stay signed in|trust device)\\b/i;
  const SECRET_INPUT_RE = /\\b(pass(word|wd|code|phrase)?|pwd|secret|token|pin|cvv|cvc|ssn|otp|2fa|mfa|totp|security[-_ ]?code)\\b/i;
  const USER_HINT_RE = /user|email|login|account|identifier|handle/i;
  const SUBMIT_LABEL_RE = /(?<![\\p{L}\\p{N}])(sign[- ]?in|log[- ]?in|next|continue|submit|proceed|verify|confirm|далее|войти|продолжить|подтвердить|отправить|келесі|кіру|жалғастыру|растау)(?![\\p{L}\\p{N}])/iu;
  const DECOY_BUTTON_RE = /(?<![\\p{L}\\p{N}])(forgot[- ]?password|show[- ]?password|hide[- ]?password|try[- ]?another[- ]?way|use[- ]?another[- ]?account|back|cancel|create[- ]?account|забыли\\s+пароль|показать\\s+пароль|скрыть\\s+пароль|другой\\s+способ|сменить\\s+аккаунт|назад|отмена|создать\\s+аккаунт|құпия\\s+сөзді\\s+ұмыттыңыз\\s+ба|құпия\\s+сөзді\\s+көрсету|басқа\\s+тәсіл|басқа\\s+аккаунт|артқа|бас\\s+тарту)(?![\\p{L}\\p{N}])/iu;
  const isSecretInput = (el, ac) => {
    const attrs = [
      ac,
      String(el.getAttribute("name") || ""),
      String(el.getAttribute("id") || ""),
      String(el.getAttribute("placeholder") || ""),
      String(el.getAttribute("aria-label") || ""),
    ].join(" ");
    return (
      attrs.toLowerCase().includes("password") ||
      SECRET_INPUT_RE.test(attrs) ||
      SECRET_INPUT_RE.test(attrs.replace(/[_-]+/g, " "))
    );
  };

  const loginButtonLabel = (btn) => {
    if (btn.tagName === "INPUT") {
      // Only native button controls use a static value attribute as their label.
      const type = String(btn.type || btn.getAttribute("type") || "").toLowerCase();
      if (type !== "submit" && type !== "button") return "";
    }
    return buttonLabelOf(btn);
  };
  const inspectSubmitButton = (btn, ox, oy) => {
    if (!isVisible(btn) || isOffscreen(btn)) return null;
    if (btn.disabled || btn.getAttribute("aria-disabled") === "true") return null;
    const label = loginButtonLabel(btn);
    const ariaLabel = String(btn.getAttribute("aria-label") || "").trim();
    if (
      (label !== "" && DECOY_BUTTON_RE.test(label)) ||
      (ariaLabel !== "" && DECOY_BUTTON_RE.test(ariaLabel))
    ) {
      return null;
    }
    const pt = centerOf(btn, ox, oy);
    if (typeof document.elementFromPoint === "function") {
      const hitResult = deepHitTest(pt.x, pt.y);
      if (hitResult.blocked || !hitResult.hit || !isSameOrContained(btn, hitResult.hit)) {
        return null;
      }
    }
    const type = String(btn.getAttribute("type") || "").toLowerCase();
    const isNativeSubmit = type === "submit" || (btn.tagName === "BUTTON" && type === "");
    const matchesLabel =
      (label !== "" && SUBMIT_LABEL_RE.test(label)) ||
      (ariaLabel !== "" && SUBMIT_LABEL_RE.test(ariaLabel));
    return { pt, isNativeSubmit, matchesLabel, btn };
  };

  const BUTTON_SELECTOR = 'button, input[type="submit"], input[type="button"], [role="button"]';
  const MATERIAL_RE = new RegExp(${JSON.stringify(MATERIAL_CONSENT_REGEX_SOURCE)});
  // Match policy.ts normalization before truncation. Only a canonical term can leave the page.
  const materialTermIn = (text) =>
    MATERIAL_RE.exec(String(text || "").replace(/[^A-Za-z0-9]+/g, " ").toLowerCase())?.[1];
  const materialButtonTerm = (btn) => {
    const label = btn.tagName === "INPUT" ? loginButtonLabel(btn) : btn.innerText ?? btn.textContent;
    return materialTermIn(label) || materialTermIn(btn.getAttribute("aria-label"));
  };
  const materialGate = (term, isModal) => ({ isModal, containerText: term, buttons: [] });
  const loginMaterialGate = (container, isModal) => {
    const term = materialTermIn(container.innerText ?? container.textContent);
    if (term) return materialGate(term, isModal);
    for (const btn of container.querySelectorAll(BUTTON_SELECTOR)) {
      if (!isVisible(btn) || isOffscreen(btn) || isPasswordInput(btn)) continue;
      const buttonTerm = materialButtonTerm(btn);
      if (buttonTerm) return materialGate(buttonTerm, isModal);
    }
    return null;
  };

  const extractButtons = (container, ox, oy) => {
    const out = [];
    const rawLabels = [];
    const candidates = container.querySelectorAll(BUTTON_SELECTOR);
    for (const btn of candidates) {
      if (!isVisible(btn)) continue;
      if (btn.disabled || btn.getAttribute("aria-disabled") === "true") continue;
      const label = buttonLabelOf(btn);
      if (!label) continue;
      rawLabels.push(label);
      const pt = centerOf(btn, ox, oy);
      const hitResult = deepHitTest(pt.x, pt.y);
      if (hitResult.blocked || !hitResult.hit || !isSameOrContained(btn, hitResult.hit)) {
        continue;
      }
      out.push({ label, x: pt.x, y: pt.y });
    }
    return { buttons: out, rawCount: rawLabels.length, rawLabels };
  };

  for (let i = 0; i < roots.length; i += 1) {
    const { root, ox, oy } = roots[i];
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot && !seenRoots.has(el.shadowRoot)) {
        seenRoots.add(el.shadowRoot);
        roots.push({ root: el.shadowRoot, ox, oy });
      }
      if (el.tagName === "IFRAME") {
        const src = String(el.getAttribute("src") || "");
        const title = String(el.getAttribute("title") || "");
        if (isVisible(el) && (CAPTCHA_RE.test(src) || CAPTCHA_RE.test(title))) {
          mfaDetected = true;
        }
        let doc = null;
        try {
          doc = el.contentDocument;
        } catch {
          doc = null;
        }
        if (!isSameOriginFrameDoc(el, doc)) {
          opaqueIframeCount += 1;
        } else if (doc && !seenRoots.has(doc)) {
          const rect = el.getBoundingClientRect();
          seenRoots.add(doc);
          roots.push({ root: doc, ox: ox + rect.left, oy: oy + rect.top });
        }
      }
    }

    for (const cap of root.querySelectorAll('[data-sitekey], .g-recaptcha, .h-captcha, .cf-turnstile, [id*="captcha" i], [class*="captcha" i]')) {
      if (isVisible(cap)) {
        mfaDetected = true;
      }
    }

    for (const idEl of root.querySelectorAll("[data-identifier], [data-email]")) {
      if (!isVisible(idEl) || isPasswordInput(idEl)) continue;
      if (isSecretInput(idEl, String(idEl.getAttribute("autocomplete") || "").toLowerCase())) {
        continue;
      }
      lockedAccountReaders.push(() => String(
        idEl.getAttribute("data-identifier") || idEl.getAttribute("data-email") || "",
      ));
    }

    const rootInputs = root.querySelectorAll("input");
    for (const input of rootInputs) {
      if (isPasswordInput(input)) {
        anyPasswordInputCount += 1;
        if (visiblePassword === null && isVisible(input) && !isOffscreen(input)) {
          const pt = centerOf(input, ox, oy);
          visiblePassword = { autofilled: isAutofilled(input), x: pt.x, y: pt.y };
          visiblePasswordEl = input;
          visiblePasswordForm = input.form || null;
        }
      }
    }

    for (const input of rootInputs) {
      if (isPasswordInput(input)) continue;
      const type = String(input.type || input.getAttribute("type") || "text").toLowerCase();
      const ac = String(input.getAttribute("autocomplete") || "").toLowerCase();
      const secret = isSecretInput(input, ac);
      const name = String(input.getAttribute("name") || "").toLowerCase();
      const isHiddenOrOffscreenOrReadonly =
        type === "hidden" ||
        !isVisible(input) ||
        isOffscreen(input) ||
        input.readOnly === true ||
        input.getAttribute("aria-hidden") === "true";
      if (!secret && isHiddenOrOffscreenOrReadonly) {
        const isLockedUserField =
          ac.includes("username") ||
          (type === "email" &&
            (ac.includes("email") || name === "email" || name === "identifier" || name === "username")) ||
          (type === "hidden" &&
            (name === "email" || name === "username" || name === "identifier" || name === "login"));
        if (isLockedUserField) {
          lockedAccountReaders.push(() => String(input.value || input.getAttribute("value") || ""));
        }
      }
      if (!isVisible(input) || isOffscreen(input) || input.getAttribute("aria-hidden") === "true") {
        continue;
      }
      if (type === "hidden" || type === "submit" || type === "button" || type === "checkbox" || type === "radio" || type === "file" || type === "reset") {
        continue;
      }
      const desc = labelTextFor(input, root);
      if (ac.includes("one-time-code") || MFA_INPUT_RE.test(desc)) {
        mfaDetected = true;
        continue;
      }
      if (visibleUsername === null && !secret) {
        const matchesUser =
          type === "email" ||
          ac.includes("username") ||
          ac.includes("email") ||
          USER_HINT_RE.test(desc) ||
          (visiblePasswordForm !== null && input.form === visiblePasswordForm && type === "text");
        if (matchesUser) {
          visibleUsername = centerOf(input, ox, oy);
          visibleUsernameEl = input;
          visibleUsernameForm = input.form || null;
        }
      }
    }

    const activeForm = visiblePasswordForm || visibleUsernameForm || root.querySelector("form");
    if (submitButton === null && (visiblePassword !== null || visibleUsername !== null || activeForm !== null)) {
      const materialSelectors =
        visiblePassword !== null
          ? ['#passwordNext button', '#passwordNext [role="button"]', '#passwordNext']
          : ['#identifierNext button', '#identifierNext [role="button"]', '#identifierNext'];
      for (const sel of materialSelectors) {
        for (const el of root.querySelectorAll(sel)) {
          const isContainerOnly =
            el.tagName !== "BUTTON" &&
            el.tagName !== "INPUT" &&
            String(el.getAttribute("role") || "").toLowerCase() !== "button";
          if (isContainerOnly) continue;
          const cand = inspectSubmitButton(el, ox, oy);
          if (cand !== null && (cand.matchesLabel || cand.isNativeSubmit)) {
            submitButton = cand;
            break;
          }
        }
        if (submitButton !== null) break;
      }

      if (submitButton === null && activeForm) {
        const formButtons = activeForm.querySelectorAll(
          'button[type="submit"], input[type="submit"], button:not([type]), button[type="button"], [role="button"]',
        );
        let labeledFallback = null;
        let nativeFallback = null;
        for (const btn of formButtons) {
          const cand = inspectSubmitButton(btn, ox, oy);
          if (cand === null) continue;
          if (cand.isNativeSubmit && cand.matchesLabel) {
            submitButton = cand;
            break;
          }
          if (labeledFallback === null && cand.matchesLabel) {
            labeledFallback = cand;
          } else if (nativeFallback === null && cand.isNativeSubmit) {
            nativeFallback = cand;
          }
        }
        if (submitButton === null) {
          submitButton = labeledFallback || nativeFallback;
        }
      }

      if (submitButton === null && (visiblePassword !== null || visibleUsername !== null)) {
        const adjacentRoot = activeForm?.parentElement || root;
        const adjacentButtons =
          typeof adjacentRoot.querySelectorAll === "function"
            ? adjacentRoot.querySelectorAll(
                '#passwordNext button, #passwordNext [role="button"], #identifierNext button, #identifierNext [role="button"], button[type="submit"], input[type="submit"], button[type="button"], [role="button"]',
              )
            : [];
        for (const btn of adjacentButtons) {
          const cand = inspectSubmitButton(btn, ox, oy);
          if (cand !== null && cand.matchesLabel) {
            submitButton = cand;
            break;
          }
        }
      }
    }

    for (const heading of root.querySelectorAll('h1, h2, h3, [role="heading"], [role="dialog"], [role="alertdialog"], dialog[open], p, label, [role="status"]')) {
      if (!isVisible(heading)) continue;
      const txt = String(heading.innerText || heading.textContent || "").replace(/\\s+/g, " ").trim();
      if (MFA_TEXT_RE.test(txt)) {
        mfaDetected = true;
      }
    }

    for (const alertEl of root.querySelectorAll('[role="alert"], .error, .alert-danger, .login-error, [data-error]')) {
      if (!isVisible(alertEl)) continue;
      const txt = String(alertEl.innerText || alertEl.textContent || "").replace(/\\s+/g, " ").trim();
      if (txt.length > 0 && REJECT_RE.test(txt)) {
        loginRejected = true;
      }
    }
    if (!loginRejected) {
      const bodyText = String(root.body?.innerText || "").replace(/\\s+/g, " ").trim();
      if (REJECT_RE.test(bodyText)) {
        loginRejected = true;
      }
    }

    if (materialConsent === null) {
      for (const dialog of root.querySelectorAll('[role="dialog"], [role="alertdialog"], dialog[open], [data-consent], [data-testid*="consent" i]')) {
        if (!isVisible(dialog)) continue;
        const dialogInputs =
          typeof dialog.querySelectorAll === "function" ? dialog.querySelectorAll("input") : [];
        const containsLoginInput =
          (visiblePasswordEl !== null && isSameOrContained(dialog, visiblePasswordEl)) ||
          (visibleUsernameEl !== null && isSameOrContained(dialog, visibleUsernameEl)) ||
          Array.from(dialogInputs).some((inp) => isVisible(inp) && isPasswordInput(inp));
        if (containsLoginInput) {
          materialConsent = loginMaterialGate(dialog, true);
          if (materialConsent) break;
          continue;
        }
        if (modalConsent !== null) continue;
        const extracted = extractButtons(dialog, ox, oy);
        const text = String(dialog.innerText || dialog.textContent || "").replace(/\\s+/g, " ").trim();
        if (extracted.rawCount > 0 && text.length > 0) {
          modalConsent = {
            isModal: true,
            containerText: text.slice(0, 2000),
            buttons: extracted.buttons,
          };
        }
      }
    }
  }

  for (const form of new Set([visiblePasswordForm, visibleUsernameForm])) {
    if (!materialConsent && isVisible(form)) materialConsent = loginMaterialGate(form, false);
  }
  // A selected Next/Continue control can live outside the login form.
  if (!materialConsent && submitButton && (visibleUsername || visiblePassword)) {
    const term = materialButtonTerm(submitButton.btn);
    if (term) materialConsent = materialGate(term, false);
  }

  // A material login prompt needs no account data. Defer existing identifier reads until now.
  if (!materialConsent) {
    for (const readAccount of lockedAccountReaders) recordLockedAccount(readAccount());
    if (visibleUsernameEl) visibleUsername.value = String(visibleUsernameEl.value || "");
  }

  if (modalConsent === null && visiblePassword === null && visibleUsername === null && !mfaDetected) {
    for (const { root, ox, oy } of roots) {
      const candidates = [
        ...root.querySelectorAll("form, section"),
        ...root.querySelectorAll("main"),
      ];
      if (root.body) candidates.push(root.body);
      for (const container of candidates) {
        if (!isVisible(container)) continue;
        const extracted = extractButtons(container, ox, oy);
        if (extracted.rawCount === 0) continue;
        const text = String(container.innerText || container.textContent || "").replace(/\\s+/g, " ").trim();
        const attrHint = [
          container.getAttribute?.("id") || "",
          container.getAttribute?.("class") || "",
          container.getAttribute?.("aria-label") || "",
          container.getAttribute?.("data-testid") || "",
        ].join(" ");
        const hasCue =
          CONSENT_CUE_RE.test(text) ||
          CONSENT_ATTR_RE.test(attrHint) ||
          extracted.rawLabels.some((lbl) => CONSENT_BUTTON_RE.test(lbl));
        if (hasCue && text.length > 0) {
          pageConsent = {
            isModal: false,
            containerText: text.slice(0, 2000),
            buttons: extracted.buttons,
          };
          break;
        }
      }
      if (pageConsent !== null) break;
    }
  }

  return {
    readyState: String(document.readyState || "complete"),
    anyPasswordInputCount,
    opaqueIframeCount,
    visiblePassword,
    visibleUsername: materialConsent ? null : visibleUsername,
    lockedAccountIdentifier,
    lockedAccountConflict,
    submitButton: materialConsent ? null : submitButton?.pt ?? null,
    mfaDetected,
    consentGate: materialConsent || modalConsent || pageConsent,
    loginRejected,
  };
})()`;

/**
 * Strictly zero-secret active-focus & native autofill pseudo-class probe for the visible password
 * input across open shadow DOM and same-origin iframes.
 *
 * SECURITY INVARIANT: NEVER reads `.value`, `.value.length`, `getAttribute("value")`,
 * `.defaultValue`, cookies, storage, or HTML. Checks ONLY exact `deepActiveElement` identity and
 * `input.matches(":-webkit-autofill")`.
 */
export const NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION = `/* oxi-active-password-focus-probe */ (() => {
  ${SAME_ORIGIN_IFRAME_HELPER}
  ${DEEP_HIT_TEST_HELPER}
  const isVisible = (el) => {
    if (!el || typeof el.getBoundingClientRect !== "function") return false;
    const style = el.ownerDocument?.defaultView?.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    if (hasZeroOpacityInChain(el)) return false;
    const rect = el.getBoundingClientRect();
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      rect.left + rect.width > 0 &&
      rect.top + rect.height > 0 &&
      !(rect.width <= 2 && rect.height <= 2)
    );
  };
  const isPasswordInput = (el) => {
    if (!el || el.tagName !== "INPUT") return false;
    const t = String(el.type || el.getAttribute("type") || "").toLowerCase();
    const ac = String(el.getAttribute("autocomplete") || "").toLowerCase();
    return t === "password" || ac.includes("current-password") || ac.includes("new-password");
  };
  const isAutofilled = (el) => {
    try { return Boolean(el.matches(":-webkit-autofill")); } catch { return false; }
  };
  const deepActiveElement = () => {
    let active = document.activeElement || null;
    const visited = new Set();
    for (let depth = 0; depth < 32 && active; depth += 1) {
      if (visited.has(active)) break;
      visited.add(active);
      if (
        active.shadowRoot &&
        active.shadowRoot.activeElement &&
        active.shadowRoot.activeElement !== active
      ) {
        active = active.shadowRoot.activeElement;
        continue;
      }
      if (active.tagName === "IFRAME") {
        let frameDoc = null;
        try {
          frameDoc = active.contentDocument;
        } catch {
          frameDoc = null;
        }
        if (isSameOriginFrameDoc(active, frameDoc) && frameDoc.activeElement) {
          active = frameDoc.activeElement;
          continue;
        }
      }
      break;
    }
    return active;
  };
  const roots = [document];
  const seenRoots = new Set([document]);
  let visiblePasswordEl = null;
  for (let i = 0; i < roots.length && visiblePasswordEl === null; i += 1) {
    const root = roots[i];
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot && !seenRoots.has(el.shadowRoot)) {
        seenRoots.add(el.shadowRoot);
        roots.push(el.shadowRoot);
      }
      if (el.tagName === "IFRAME") {
        let doc = null;
        try {
          doc = el.contentDocument;
        } catch {
          doc = null;
        }
        if (isSameOriginFrameDoc(el, doc) && doc && !seenRoots.has(doc)) {
          seenRoots.add(doc);
          roots.push(doc);
        }
      }
    }
    for (const input of root.querySelectorAll("input")) {
      if (isPasswordInput(input) && isVisible(input)) {
        visiblePasswordEl = input;
        break;
      }
    }
  }
  const activeEl = deepActiveElement();
  const present = visiblePasswordEl !== null;
  const focused = present && activeEl !== null && activeEl === visiblePasswordEl;
  const autofilled = present ? isAutofilled(visiblePasswordEl) : false;
  return {
    present,
    focused,
    autofilled,
    readyState: String(document.readyState || "complete"),
  };
})()`;

/**
 * Quick non-secret check whether a tab currently has ANY password input or uninspectable
 * cross-origin / opaque iframe (including open shadow DOM and same-origin iframes).
 * Used when `HandoffRequests` reports `user_done` on a pending handoff tab.
 */
export const NON_SECRET_PASSWORD_PRESENCE_EXPRESSION = `(() => {
  ${SAME_ORIGIN_IFRAME_HELPER}
  const roots = [document];
  const seen = new Set([document]);
  let count = 0;
  let opaqueIframeCount = 0;
  for (let i = 0; i < roots.length; i += 1) {
    const root = roots[i];
    for (const input of root.querySelectorAll("input")) {
      const t = String(input.type || input.getAttribute("type") || "").toLowerCase();
      const ac = String(input.getAttribute("autocomplete") || "").toLowerCase();
      if (t === "password" || ac.includes("current-password") || ac.includes("new-password")) count += 1;
    }
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot && !seen.has(el.shadowRoot)) {
        seen.add(el.shadowRoot);
        roots.push(el.shadowRoot);
      }
      if (el.tagName === "IFRAME") {
        let doc = null;
        try {
          doc = el.contentDocument;
        } catch {
          doc = null;
        }
        if (!isSameOriginFrameDoc(el, doc)) {
          opaqueIframeCount += 1;
        } else if (doc && !seen.has(doc)) {
          seen.add(doc);
          roots.push(doc);
        }
      }
    }
  }
  return {
    readyState: String(document.readyState || "complete"),
    anyPasswordInputCount: count,
    opaqueIframeCount,
  };
})()`;

/**
 * Build a click-time non-secret hit-test verification expression evaluated immediately before
 * dispatching a trusted mouse click on an explicitly granted routine consent button.
 */
export function buildConsentHitTestExpression(
  x: number,
  y: number,
  expectedButtonLabel: string,
): string {
  const safeX = JSON.stringify(x);
  const safeY = JSON.stringify(y);
  const safeExpected = JSON.stringify(normalizeVisibleText(expectedButtonLabel));
  return `/* oxi-consent-hit-test */ (() => {
  ${SAME_ORIGIN_IFRAME_HELPER}
  ${DEEP_HIT_TEST_HELPER}
  const isVisible = (el) => {
    if (!el || typeof el.getBoundingClientRect !== "function") return false;
    const style = el.ownerDocument?.defaultView?.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    if (hasZeroOpacityInChain(el)) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const isPasswordInput = (el) => {
    if (!el || el.tagName !== "INPUT") return false;
    const t = String(el.type || el.getAttribute?.("type") || "").toLowerCase();
    const ac = String(el.getAttribute?.("autocomplete") || "").toLowerCase();
    return t === "password" || ac.includes("current-password") || ac.includes("new-password");
  };
  const isButtonEl = (el) => {
    if (!el || !el.tagName) return false;
    if (el.tagName === "BUTTON") return true;
    if (el.tagName === "INPUT") {
      const t = String(el.type || el.getAttribute?.("type") || "").toLowerCase();
      return t === "submit" || t === "button";
    }
    return String(el.getAttribute?.("role") || "").toLowerCase() === "button";
  };
  const buttonLabelOf = (el) => {
    if (isPasswordInput(el)) return "";
    if (el.tagName === "INPUT") {
      return String(el.getAttribute("value") || el.getAttribute("aria-label") || "").replace(/\\s+/g, " ").trim();
    }
    return String(el.innerText || el.textContent || el.getAttribute("aria-label") || "").replace(/\\s+/g, " ").trim();
  };
  const hitResult = deepHitTest(${safeX}, ${safeY});
  if (hitResult.blocked || !hitResult.hit || hitResult.hit.tagName === "IFRAME") {
    return { ok: false, reason: hitResult.reason || "blocked", label: "" };
  }
  let btn = null;
  let cur = hitResult.hit;
  for (let i = 0; i < 32 && cur; i += 1) {
    if (isButtonEl(cur)) {
      btn = cur;
      break;
    }
    if (cur.parentElement) {
      cur = cur.parentElement;
    } else if (cur.parentNode && cur.parentNode.host) {
      cur = cur.parentNode.host;
    } else {
      break;
    }
  }
  if (!btn || !isVisible(btn) || btn.disabled || btn.getAttribute?.("aria-disabled") === "true") {
    return { ok: false, reason: "not_clickable_button", label: "" };
  }
  const label = buttonLabelOf(btn);
  const normalized = label.replace(/\\s+/g, " ").trim().toLowerCase();
  return {
    ok: normalized.length > 0 && normalized === ${safeExpected},
    reason: normalized === ${safeExpected} ? "ok" : "label_mismatch",
    label,
  };
})()`;
}

const SELECT_NON_PASSWORD_USERNAME_EXPRESSION = `(() => {
  const active = document.activeElement;
  if (active && active.tagName === "INPUT") {
    const t = String(active.type || active.getAttribute("type") || "").toLowerCase();
    const ac = String(active.getAttribute("autocomplete") || "").toLowerCase();
    if (t !== "password" && !ac.includes("current-password") && !ac.includes("new-password")) {
      active.select();
      return true;
    }
  }
  return false;
})()`;

/**
 * Strictly non-secret active-focus, occlusion hit-test, and selection probe for the visible
 * username/email input during isolated resolver UI fill.
 *
 * SECURITY INVARIANT: NEVER reads password inputs, cookies, storage, or HTML, and refuses
 * to select or confirm focus on any password/secret input or occluded element.
 */
export const NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION = `/* oxi-active-username-focus-probe */ (() => {
  ${SAME_ORIGIN_IFRAME_HELPER}
  ${DEEP_HIT_TEST_HELPER}
  const isVisible = (el) => {
    if (!el || typeof el.getBoundingClientRect !== "function") return false;
    const style = el.ownerDocument?.defaultView?.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    if (hasZeroOpacityInChain(el)) return false;
    const rect = el.getBoundingClientRect();
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      rect.left + rect.width > 0 &&
      rect.top + rect.height > 0 &&
      !(rect.width <= 2 && rect.height <= 2)
    );
  };
  const isPasswordInput = (el) => {
    if (!el || el.tagName !== "INPUT") return false;
    const t = String(el.type || el.getAttribute("type") || "").toLowerCase();
    const ac = String(el.getAttribute("autocomplete") || "").toLowerCase();
    return t === "password" || ac.includes("current-password") || ac.includes("new-password");
  };
  const SECRET_INPUT_RE = /\\b(pass(word|wd|code|phrase)?|pwd|secret|token|pin|cvv|cvc|ssn|otp|2fa|mfa|totp|security[-_ ]?code)\\b/i;
  const isSecretInput = (el) => {
    const attrs = [
      String(el.getAttribute("autocomplete") || ""),
      String(el.getAttribute("name") || ""),
      String(el.getAttribute("id") || ""),
      String(el.getAttribute("placeholder") || ""),
      String(el.getAttribute("aria-label") || ""),
    ].join(" ");
    return (
      attrs.toLowerCase().includes("password") ||
      SECRET_INPUT_RE.test(attrs) ||
      SECRET_INPUT_RE.test(attrs.replace(/[_-]+/g, " "))
    );
  };
  const deepActiveWithOffset = () => {
    let active = document.activeElement || null;
    let ox = 0;
    let oy = 0;
    const visited = new Set();
    for (let depth = 0; depth < 32 && active; depth += 1) {
      if (visited.has(active)) break;
      visited.add(active);
      if (
        active.shadowRoot &&
        active.shadowRoot.activeElement &&
        active.shadowRoot.activeElement !== active
      ) {
        active = active.shadowRoot.activeElement;
        continue;
      }
      if (active.tagName === "IFRAME") {
        let frameDoc = null;
        try {
          frameDoc = active.contentDocument;
        } catch {
          frameDoc = null;
        }
        if (isSameOriginFrameDoc(active, frameDoc) && frameDoc.activeElement) {
          const rect = active.getBoundingClientRect();
          ox += rect.left;
          oy += rect.top;
          active = frameDoc.activeElement;
          continue;
        }
      }
      break;
    }
    return { active, ox, oy };
  };
  const { active, ox, oy } = deepActiveWithOffset();
  if (!active || active.tagName !== "INPUT" || isPasswordInput(active) || isSecretInput(active)) {
    return { present: false, focused: false, readyState: String(document.readyState || "complete") };
  }
  const type = String(active.type || active.getAttribute("type") || "text").toLowerCase();
  if (
    type === "hidden" ||
    type === "submit" ||
    type === "button" ||
    type === "checkbox" ||
    type === "radio" ||
    type === "file" ||
    type === "reset" ||
    !isVisible(active)
  ) {
    return { present: false, focused: false, readyState: String(document.readyState || "complete") };
  }
  let unoccluded = true;
  if (typeof document.elementFromPoint === "function") {
    const r = active.getBoundingClientRect();
    const hitResult = deepHitTest(Math.round(ox + r.left + r.width / 2), Math.round(oy + r.top + r.height / 2));
    unoccluded = !hitResult.blocked && hitResult.hit !== null && isSameOrContained(active, hitResult.hit);
  }
  if (unoccluded && typeof active.select === "function") {
    active.select();
  }
  return {
    present: true,
    focused: unoccluded,
    readyState: String(document.readyState || "complete"),
  };
})()`;

/**
 * Strictly zero-secret active-focus, hit-test occlusion check, and selection helper for the
 * visible password input during isolated resolver UI fill.
 *
 * SECURITY INVARIANT: NEVER reads `.value`, `.value.length`, `getAttribute("value")`,
 * `.defaultValue`, cookies, storage, or HTML, and NEVER contains any credential string.
 */
export const NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION = `/* oxi-select-active-password */ (() => {
  ${SAME_ORIGIN_IFRAME_HELPER}
  ${DEEP_HIT_TEST_HELPER}
  const isVisible = (el) => {
    if (!el || typeof el.getBoundingClientRect !== "function") return false;
    const style = el.ownerDocument?.defaultView?.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || style.opacity === "0") {
      return false;
    }
    if (hasZeroOpacityInChain(el)) return false;
    const rect = el.getBoundingClientRect();
    return (
      rect.width > 0 &&
      rect.height > 0 &&
      rect.left + rect.width > 0 &&
      rect.top + rect.height > 0 &&
      !(rect.width <= 2 && rect.height <= 2)
    );
  };
  const isPasswordInput = (el) => {
    if (!el || el.tagName !== "INPUT") return false;
    const t = String(el.type || el.getAttribute("type") || "").toLowerCase();
    const ac = String(el.getAttribute("autocomplete") || "").toLowerCase();
    return t === "password" || ac.includes("current-password") || ac.includes("new-password");
  };
  const deepActiveElement = () => {
    let active = document.activeElement || null;
    const visited = new Set();
    for (let depth = 0; depth < 32 && active; depth += 1) {
      if (visited.has(active)) break;
      visited.add(active);
      if (
        active.shadowRoot &&
        active.shadowRoot.activeElement &&
        active.shadowRoot.activeElement !== active
      ) {
        active = active.shadowRoot.activeElement;
        continue;
      }
      if (active.tagName === "IFRAME") {
        let frameDoc = null;
        try {
          frameDoc = active.contentDocument;
        } catch {
          frameDoc = null;
        }
        if (isSameOriginFrameDoc(active, frameDoc) && frameDoc.activeElement) {
          active = frameDoc.activeElement;
          continue;
        }
      }
      break;
    }
    return active;
  };
  const roots = [{ root: document, ox: 0, oy: 0 }];
  const seenRoots = new Set([document]);
  let visiblePasswordEl = null;
  let pwOx = 0;
  let pwOy = 0;
  for (let i = 0; i < roots.length && visiblePasswordEl === null; i += 1) {
    const { root, ox, oy } = roots[i];
    for (const el of root.querySelectorAll("*")) {
      if (el.shadowRoot && !seenRoots.has(el.shadowRoot)) {
        seenRoots.add(el.shadowRoot);
        roots.push({ root: el.shadowRoot, ox, oy });
      }
      if (el.tagName === "IFRAME") {
        let doc = null;
        try {
          doc = el.contentDocument;
        } catch {
          doc = null;
        }
        if (isSameOriginFrameDoc(el, doc) && doc && !seenRoots.has(doc)) {
          const rect = el.getBoundingClientRect();
          seenRoots.add(doc);
          roots.push({ root: doc, ox: ox + rect.left, oy: oy + rect.top });
        }
      }
    }
    for (const input of root.querySelectorAll("input")) {
      if (isPasswordInput(input) && isVisible(input)) {
        visiblePasswordEl = input;
        pwOx = ox;
        pwOy = oy;
        break;
      }
    }
  }
  const activeEl = deepActiveElement();
  const present = visiblePasswordEl !== null;
  let focused = present && activeEl !== null && activeEl === visiblePasswordEl;
  if (focused && typeof document.elementFromPoint === "function") {
    const r = visiblePasswordEl.getBoundingClientRect();
    const hitResult = deepHitTest(
      Math.round(pwOx + r.left + r.width / 2),
      Math.round(pwOy + r.top + r.height / 2),
    );
    focused =
      !hitResult.blocked &&
      hitResult.hit !== null &&
      isSameOrContained(visiblePasswordEl, hitResult.hit);
  }
  if (focused && typeof visiblePasswordEl.select === "function") {
    visiblePasswordEl.select();
  }
  return {
    present,
    focused,
    readyState: String(document.readyState || "complete"),
  };
})()`;

function parsePoint(value: unknown): Point | null {
  return isObject(value) && typeof value.x === "number" && typeof value.y === "number"
    ? { x: value.x, y: value.y }
    : null;
}

function currentTabUrl(tab: ChromeTab): string {
  return tab.url || tab.pendingUrl || "";
}

function sanitizeLockedAccountIdentifier(raw: unknown): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.replace(/\s+/g, " ").trim();
  if (
    trimmed.length === 0 ||
    Array.from(trimmed).length > MAX_ACCOUNT_HINT_CHARS ||
    Array.from(raw).some((ch) => ch < " ") ||
    containsSecretPattern(trimmed)
  ) {
    return null;
  }
  return trimmed;
}

function parseActivePasswordFocusProbe(raw: unknown): ActivePasswordFocusProbe | null {
  if (!isObject(raw)) {
    return null;
  }
  if (
    typeof raw.present !== "boolean" ||
    typeof raw.focused !== "boolean" ||
    typeof raw.autofilled !== "boolean"
  ) {
    return null;
  }
  return {
    present: raw.present,
    focused: raw.focused,
    autofilled: raw.autofilled,
    readyState: typeof raw.readyState === "string" ? raw.readyState : "loading",
  };
}

function parseActiveInputFocusProbe(raw: unknown): ActiveInputFocusProbe | null {
  if (!isObject(raw)) {
    return null;
  }
  if (typeof raw.present !== "boolean" || typeof raw.focused !== "boolean") {
    return null;
  }
  return {
    present: raw.present,
    focused: raw.focused,
    readyState: typeof raw.readyState === "string" ? raw.readyState : "loading",
  };
}

function formAttemptKey(rawUrl: string): string {
  if (!URL.canParse(rawUrl)) {
    return rawUrl;
  }
  const parsed = new URL(rawUrl);
  return `${parsed.origin}${parsed.pathname}`;
}

function isSameLoginPageUrl(currentUrl: string, targetLoginUrl: string): boolean {
  if (!URL.canParse(currentUrl) || !URL.canParse(targetLoginUrl)) {
    return false;
  }
  const current = new URL(currentUrl);
  const target = new URL(targetLoginUrl);
  return current.origin === target.origin && current.pathname === target.pathname;
}

function parseProbe(raw: unknown): LoginPageProbe {
  if (!isObject(raw)) {
    throw new ExtensionError("browser_error", "login probe returned malformed result");
  }

  const vp = raw.visiblePassword;
  const visiblePassword: PasswordFieldProbe | null =
    isObject(vp) &&
    typeof vp.autofilled === "boolean" &&
    typeof vp.x === "number" &&
    typeof vp.y === "number"
      ? { autofilled: vp.autofilled, x: vp.x, y: vp.y }
      : null;

  const vu = raw.visibleUsername;
  const visibleUsername: UsernameFieldProbe | null =
    isObject(vu) &&
    typeof vu.value === "string" &&
    typeof vu.x === "number" &&
    typeof vu.y === "number"
      ? { value: vu.value, x: vu.x, y: vu.y }
      : null;

  const cg = raw.consentGate;
  let consentGate: ConsentGateProbe | null = null;
  if (isObject(cg) && typeof cg.containerText === "string" && Array.isArray(cg.buttons)) {
    const buttons: ConsentButtonProbe[] = [];
    for (const item of cg.buttons) {
      if (
        isObject(item) &&
        typeof item.label === "string" &&
        typeof item.x === "number" &&
        typeof item.y === "number"
      ) {
        buttons.push({ label: item.label, x: item.x, y: item.y });
      }
    }
    if (cg.containerText.length > 0) {
      consentGate = {
        isModal: cg.isModal === true,
        containerText: cg.containerText,
        buttons,
      };
    }
  }

  return {
    readyState: typeof raw.readyState === "string" ? raw.readyState : "loading",
    anyPasswordInputCount:
      typeof raw.anyPasswordInputCount === "number" &&
      Number.isFinite(raw.anyPasswordInputCount) &&
      raw.anyPasswordInputCount >= 0
        ? raw.anyPasswordInputCount
        : 1,
    opaqueIframeCount:
      typeof raw.opaqueIframeCount === "number" &&
      Number.isFinite(raw.opaqueIframeCount) &&
      raw.opaqueIframeCount >= 0
        ? raw.opaqueIframeCount
        : 1,
    visiblePassword,
    visibleUsername,
    lockedAccountIdentifier: sanitizeLockedAccountIdentifier(raw.lockedAccountIdentifier),
    lockedAccountConflict: raw.lockedAccountConflict === true,
    submitButton: parsePoint(raw.submitButton),
    mfaDetected: raw.mfaDetected === true,
    consentGate,
    loginRejected: raw.loginRejected === true,
  };
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const finish = (): void => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", finish);
      resolve();
    };
    const timer = setTimeout(finish, ms);
    signal?.addEventListener("abort", finish, { once: true });
  });
}

/**
 * Probe whether a tab is currently safe to release from `pendingLoginHandoffTabs`
 * (non-protected/non-restricted, matching expected post-auth scope when provided,
 * `readyState === "complete"`, zero `input[type="password"]`, and zero opaque/cross-origin iframes).
 */
export async function isTabSafePostHandoff(
  api: ChromeApi,
  tabId: number,
  protectedDomains: readonly string[],
  detachStrict: (id: number) => Promise<void>,
  scope?: PostHandoffScope,
): Promise<boolean> {
  const tab = await withTimeout(api.tabs.get(tabId), ATTACH_TIMEOUT_MS, "tab lookup").catch(
    () => undefined,
  );
  if (tab === undefined) {
    return true;
  }
  const url = tab.url || tab.pendingUrl || "";
  if (url === "" || isRestrictedUrl(url) || isUrlProtected(url, protectedDomains)) {
    return false;
  }
  if (
    scope !== undefined &&
    !matchesOwnerTabUrl(url, scope.canonicalOrigin, scope.normalizedAuthPrefix, protectedDomains)
  ) {
    return false;
  }
  if (tab.status === "loading") {
    return false;
  }
  let attached = false;
  try {
    await withTimeout(
      api.debugger.attach({ tabId }, DEBUGGER_VERSION),
      ATTACH_TIMEOUT_MS,
      "handoff safety attach",
    );
    attached = true;
    const response = await withTimeout(
      api.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
        expression: NON_SECRET_PASSWORD_PRESENCE_EXPRESSION,
        returnByValue: true,
      }),
      COMMAND_TIMEOUT_MS,
      "handoff safety probe",
    );
    const val = isObject(response) && isObject(response.result) ? response.result.value : undefined;
    if (!isObject(val)) {
      return false;
    }
    return (
      val.readyState === "complete" &&
      val.anyPasswordInputCount === 0 &&
      val.opaqueIframeCount === 0
    );
  } catch {
    return false;
  } finally {
    if (attached) {
      await detachStrict(tabId).catch(() => undefined);
    }
  }
}

/**
 * Execute the full deterministic, secret-isolated native-autofill login state machine.
 */
export async function runAuthorizedLogin(
  request: SessionLoginRequest,
  primaryTabId: number,
  createdForLogin: boolean,
  deps: LoginRunnerDeps,
): Promise<LoginRunResult> {
  const now = deps.now ?? Date.now;
  const sleep = (ms: number): Promise<void> =>
    deps.sleep === undefined ? defaultSleep(ms, deps.signal) : deps.sleep(ms);
  const pollStepMs = deps.pollStepMs ?? POLL_STEP_MS;
  const autofillPollMs = deps.autofillPollMs ?? AUTOFILL_POLL_MS;
  const spaSettleMs = deps.spaSettleMs ?? SPA_SETTLE_MS;
  const startedAt = now();

  // Keep any host-resolved credential strictly ephemeral and wipe unconditionally in finally.
  let credential = request.credential;
  const resolverCredentialId = credential?.credentialId;
  const tabFocus = loginFocus(deps, primaryTabId, COMMAND_TIMEOUT_MS);
  const attachedTabs = new Set<number>();

  const detachOne = async (tabId: number): Promise<void> => {
    attachedTabs.delete(tabId);
    try {
      await deps.detachStrict(tabId);
    } catch (error) {
      if (!isAlreadyDetachedError(error)) {
        await withTimeout(
          deps.api.debugger.detach({ tabId }),
          DETACH_TIMEOUT_MS,
          "login debugger detach",
        ).catch(() => undefined);
      }
    }
  };

  const detachAll = async (): Promise<void> => {
    const ids = new Set<number>([primaryTabId, ...attachedTabs, ...deps.getSpawnedPopupTabs()]);
    await Promise.allSettled([...ids].map((id) => detachOne(id)));
  };

  try {
    // 1. Validate origin, bounded auth hops, login_url, authenticated_url_prefix, account_hint, purpose, grants, timeout.
    const canonicalOrigin = parseAllowedOrigin(request.allowedOrigin, deps.protectedDomains);
    const allowedAuthOrigins = parseAllowedAuthOrigins(
      request.allowedAuthOrigins,
      canonicalOrigin,
      deps.protectedDomains,
    );
    const loginUrl = validateLoginUrl(
      request.loginUrl,
      canonicalOrigin,
      deps.protectedDomains,
      allowedAuthOrigins,
    );
    const normalizedAuthPrefix = normalizeAuthenticatedUrlPrefix(
      request.authenticatedUrlPrefix,
      canonicalOrigin,
      deps.protectedDomains,
    );
    const accountHint =
      request.accountHint === undefined ? undefined : validateAccountHint(request.accountHint);
    validateOwnerTabPurpose(request.purpose);
    const grants = validateRoutineConsentGrants(
      request.allowedRoutineConsents,
      canonicalOrigin,
      deps.protectedDomains,
      allowedAuthOrigins,
    );
    // The host already applied the public minimum before starting the resolver.
    // Validate the remaining wire budget without granting a second minimum.
    const timeoutMs = Math.min(request.timeoutMs, clampLoginTimeoutMs(request.timeoutMs));
    const deadline = startedAt + timeoutMs;

    let resolvedMatchedOrigin: string | undefined;
    if (credential !== undefined) {
      resolvedMatchedOrigin = parseAllowedOrigin(credential.matchedOrigin, deps.protectedDomains);
      if (
        resolvedMatchedOrigin !== canonicalOrigin &&
        !allowedAuthOrigins.includes(resolvedMatchedOrigin)
      ) {
        throw new ExtensionError(
          "invalid_configuration",
          "credential matched_origin must match allowed_origin or allowed_auth_origins",
        );
      }
    }

    let autofillUsed = false;
    let credentialSource: AuthorizedLoginCredentialSource = "none";
    let consentAccepted = false;
    let recoveredPopup = false;
    let twoStepSubmitted = false;
    let passwordSubmitted = false;
    let passwordSubmittedAt = 0;
    let resolverFillAttempted = false;
    let lastSubmittedUrlKey: string | undefined;
    const handledConsentKeys = new Set<string>();
    const nativePopupAttempted = new Set<string>();

    const isAllowedIntermediateUrl = (candidateUrl: string): boolean =>
      matchesAnyAllowedOrigin(
        candidateUrl,
        canonicalOrigin,
        allowedAuthOrigins,
        deps.protectedDomains,
      );

    const liveCanonicalOrigin = (candidateUrl: string): string | undefined => {
      if (
        candidateUrl === "" ||
        isRestrictedUrl(candidateUrl) ||
        isUrlProtected(candidateUrl, deps.protectedDomains) ||
        !URL.canParse(candidateUrl)
      ) {
        return undefined;
      }
      const parsed = new URL(candidateUrl);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        return undefined;
      }
      try {
        return parseAllowedOrigin(parsed.origin, deps.protectedDomains);
      } catch {
        return undefined;
      }
    };

    const accountHintMismatch = (p: LoginPageProbe): boolean => {
      if (accountHint === undefined) {
        return false;
      }
      const expected = accountHint.trim().toLowerCase();
      if (p.lockedAccountConflict === true) {
        return true;
      }
      if (p.visibleUsername !== null) {
        const filled = p.visibleUsername.value.trim();
        if (filled.length > 0 && filled.toLowerCase() !== expected) {
          return true;
        }
      }
      if (p.lockedAccountIdentifier !== null) {
        const locked = p.lockedAccountIdentifier.trim();
        if (locked.length > 0 && locked.toLowerCase() !== expected) {
          return true;
        }
      }
      return false;
    };

    const checkAbort = (): void => {
      if (deps.signal.aborted) {
        throw new ExtensionError("browser_unavailable", "authorized login aborted");
      }
    };

    const remainingMs = (): number => Math.max(0, deadline - now());

    const ensureAttached = async (tabId: number): Promise<void> => {
      checkAbort();
      if (attachedTabs.has(tabId)) {
        return;
      }
      try {
        await withTimeout(
          deps.api.debugger.attach({ tabId }, DEBUGGER_VERSION),
          Math.min(ATTACH_TIMEOUT_MS, Math.max(500, remainingMs())),
          "login debugger attach",
        );
        attachedTabs.add(tabId);
      } catch (error) {
        const msg = describeError(error).toLowerCase();
        if (msg.includes("already attached")) {
          attachedTabs.add(tabId);
          return;
        }
        throw error;
      }
    };

    const getTab = async (tabId: number): Promise<ChromeTab> => {
      checkAbort();
      if (!deps.ownedTabIds().includes(tabId)) {
        throw new ExtensionError("browser_unavailable", "login tab released");
      }
      const tab = await withTimeout(
        deps.api.tabs.get(tabId),
        Math.min(COMMAND_TIMEOUT_MS, Math.max(500, remainingMs())),
        "login tab get",
      );
      checkAbort();
      if (!deps.ownsLiveTab(tab)) {
        throw new ExtensionError("browser_unavailable", "login tab released");
      }
      return tab;
    };

    const assertNotProtected = (url: string): void => {
      if (url !== "" && (isRestrictedUrl(url) || isUrlProtected(url, deps.protectedDomains))) {
        throw new ExtensionError(
          "protected_domain",
          "blocked on a protected domain or browser page",
        );
      }
    };

    const probeTab = async (tabId: number): Promise<LoginPageProbe> => {
      await ensureAttached(tabId);
      const response = await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
          expression: NON_SECRET_LOGIN_PROBE_EXPRESSION,
          returnByValue: true,
        }),
        Math.min(COMMAND_TIMEOUT_MS, Math.max(500, remainingMs())),
        "login DOM probe",
      );
      const value =
        isObject(response) && isObject(response.result) ? response.result.value : undefined;
      return parseProbe(value);
    };

    const probeActivePasswordFocus = async (
      tabId: number,
    ): Promise<ActivePasswordFocusProbe | null> => {
      await ensureAttached(tabId);
      const response = await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
          expression: NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION,
          returnByValue: true,
        }),
        Math.min(COMMAND_TIMEOUT_MS, Math.max(500, remainingMs())),
        "login active password focus probe",
      ).catch(() => undefined);
      const value =
        isObject(response) && isObject(response.result) ? response.result.value : undefined;
      return parseActivePasswordFocusProbe(value);
    };

    const probeAndSelectActiveUsername = async (
      tabId: number,
    ): Promise<ActiveInputFocusProbe | null> => {
      await ensureAttached(tabId);
      const response = await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
          expression: NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION,
          returnByValue: true,
        }),
        Math.min(COMMAND_TIMEOUT_MS, Math.max(500, remainingMs())),
        "login active username focus probe",
      ).catch(() => undefined);
      const value =
        isObject(response) && isObject(response.result) ? response.result.value : undefined;
      return parseActiveInputFocusProbe(value);
    };

    const probeAndSelectActivePassword = async (
      tabId: number,
    ): Promise<ActiveInputFocusProbe | null> => {
      await ensureAttached(tabId);
      const response = await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
          expression: NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION,
          returnByValue: true,
        }),
        Math.min(COMMAND_TIMEOUT_MS, Math.max(500, remainingMs())),
        "login select active password probe",
      ).catch(() => undefined);
      const value =
        isObject(response) && isObject(response.result) ? response.result.value : undefined;
      return parseActiveInputFocusProbe(value);
    };

    const acquireFocus = async (currentTab: ChromeTab): Promise<boolean> => {
      if (!(await tabFocus.acquire(currentTab.windowId).catch(() => false))) return false;
      await sleep(Math.min(NATIVE_ACTIVATE_SETTLE_MS, remainingMs()));
      return tabFocus.acquire(currentTab.windowId).catch(() => false);
    };

    const verifyInputTab = async (tabId: number, expectedOrigin?: string): Promise<void> => {
      const liveUrl = currentTabUrl(await getTab(tabId));
      assertNotProtected(liveUrl);
      if (
        !isAllowedIntermediateUrl(liveUrl) ||
        (expectedOrigin !== undefined && liveCanonicalOrigin(liveUrl) !== expectedOrigin)
      ) {
        throw new ExtensionError("unauthorized_caller", "login tab changed origin");
      }
    };

    const dispatchKey = async (
      tabId: number,
      key: string,
      code: string,
      virtualKeyCode: number,
    ): Promise<void> => {
      await ensureAttached(tabId);
      await verifyInputTab(tabId);
      await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Input.dispatchKeyEvent", {
          type: "rawKeyDown",
          key,
          code,
          windowsVirtualKeyCode: virtualKeyCode,
          nativeVirtualKeyCode: virtualKeyCode,
        }),
        COMMAND_TIMEOUT_MS,
        `login ${key} keydown`,
      );
      checkAbort();
      await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Input.dispatchKeyEvent", {
          type: "keyUp",
          key,
          code,
          windowsVirtualKeyCode: virtualKeyCode,
          nativeVirtualKeyCode: virtualKeyCode,
        }),
        COMMAND_TIMEOUT_MS,
        `login ${key} keyup`,
      );
    };

    const dispatchClick = async (
      tabId: number,
      point: Point,
      expectedOrigin?: string,
    ): Promise<void> => {
      await ensureAttached(tabId);
      await verifyInputTab(tabId, expectedOrigin);
      const base = { x: point.x, y: point.y, button: "left", clickCount: 1 };
      await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Input.dispatchMouseEvent", {
          ...base,
          type: "mousePressed",
          buttons: 1,
        }),
        COMMAND_TIMEOUT_MS,
        "login mousePressed",
      );
      checkAbort();
      await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Input.dispatchMouseEvent", {
          ...base,
          type: "mouseReleased",
          buttons: 0,
        }),
        COMMAND_TIMEOUT_MS,
        "login mouseReleased",
      );
    };

    const enterUsernameStep1 = async (
      tabId: number,
      field: UsernameFieldProbe,
      hint: string,
    ): Promise<void> => {
      await dispatchClick(tabId, { x: field.x, y: field.y });
      await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
          expression: SELECT_NON_PASSWORD_USERNAME_EXPRESSION,
          returnByValue: true,
        }),
        COMMAND_TIMEOUT_MS,
        "select username field",
      );
      await dispatchKey(tabId, "Backspace", "Backspace", 8);
      await verifyInputTab(tabId);
      await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Input.insertText", { text: hint }),
        COMMAND_TIMEOUT_MS,
        "insert account hint",
      );
    };

    const fillResolverUsername = async (
      tabId: number,
      currentTab: ChromeTab,
      field: UsernameFieldProbe,
      username: string,
    ): Promise<boolean> => {
      await dispatchClick(tabId, { x: field.x, y: field.y });
      let focus = await probeAndSelectActiveUsername(tabId);
      if (focus === null || !focus.focused) {
        if (!currentTab.active) {
          if (!(await acquireFocus(currentTab))) return false;
          checkAbort();
          await dispatchClick(tabId, { x: field.x, y: field.y });
          focus = await probeAndSelectActiveUsername(tabId);
        }
      }
      if (focus === null || !focus.present || !focus.focused) {
        return false;
      }
      await dispatchKey(tabId, "Backspace", "Backspace", 8);
      await verifyInputTab(tabId, resolvedMatchedOrigin);
      await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Input.insertText", { text: username }),
        COMMAND_TIMEOUT_MS,
        "insert resolver username",
      );
      return true;
    };

    const waitForTabLoad = async (tabId: number, maxWaitMs: number): Promise<ChromeTab> => {
      const end = Math.min(deadline, now() + maxWaitMs);
      for (;;) {
        checkAbort();
        const tab = await getTab(tabId);
        const url = currentTabUrl(tab);
        assertNotProtected(url);
        if (tab.status !== "loading" && url !== "" && url !== "about:blank") {
          return tab;
        }
        if (now() >= end) {
          return tab;
        }
        await sleep(Math.min(pollStepMs, Math.max(10, end - now())));
      }
    };

    const buildReport = (
      tabId: number,
      outcome: AuthorizedLoginOutcome,
      handoffReason: AuthorizedLoginHandoffReason | null,
      settledUrl: string,
    ): LoginRunResult => {
      const { finalOrigin, finalPath } = sanitizeFinalUrlMetadata(
        settledUrl,
        deps.protectedDomains,
      );
      const reportSource: AuthorizedLoginCredentialSource =
        outcome === "authenticated"
          ? credentialSource === "resolver"
            ? "resolver"
            : autofillUsed
              ? "native_autofill"
              : "none"
          : "none";
      const reportCredentialId =
        outcome === "authenticated" && reportSource === "resolver"
          ? resolverCredentialId
          : undefined;
      const report: AuthorizedLoginReport = {
        session_id: request.proof.sessionId,
        tab_id: tabId,
        outcome,
        handoff_reason: handoffReason,
        final_origin: finalOrigin,
        final_path: finalPath,
        autofill_used: autofillUsed,
        consent_accepted: consentAccepted,
        recovered_popup: recoveredPopup,
        elapsed_ms: Math.max(0, now() - startedAt),
        credential_source: reportSource,
        ...(reportCredentialId === undefined ? {} : { credential_id: reportCredentialId }),
      };
      return handoffReason === null
        ? { report }
        : { report, handoffMessage: safeHandoffMessage(handoffReason) };
    };

    const finishSuccess = async (
      settledTabId: number,
      outcome: "already_authenticated" | "authenticated",
      settledUrl: string,
    ): Promise<LoginRunResult> => {
      // Verified Post-Auth Release Gate step 4 & 5:
      // Close lingering temporary login popups (and unused primary tab if popup became the auth tab)
      // and strictly detach ALL internal debuggers BEFORE returning to release blindLoginTabs.
      const popups = deps.getSpawnedPopupTabs();
      const tabsToClose = new Set<number>();
      for (const popupId of popups) {
        if (popupId !== settledTabId) {
          tabsToClose.add(popupId);
        }
      }
      if (settledTabId !== primaryTabId && createdForLogin) {
        tabsToClose.add(primaryTabId);
      }
      await detachAll();
      for (const closeId of tabsToClose) {
        await deps.closeTab(closeId).catch(() => undefined);
      }
      return buildReport(settledTabId, outcome, null, settledUrl);
    };

    const finishHandoff = async (
      tabId: number,
      reason: AuthorizedLoginHandoffReason,
      settledUrl: string,
    ): Promise<LoginRunResult> => {
      await detachAll();
      return buildReport(tabId, "owner_handoff_required", reason, settledUrl);
    };

    const verifyConsentClickTarget = async (
      tabId: number,
      x: number,
      y: number,
      expectedButtonLabel: string,
    ): Promise<boolean> => {
      if (!Number.isFinite(x) || !Number.isFinite(y)) {
        return false;
      }
      await ensureAttached(tabId);
      const response = await withTimeout(
        deps.api.debugger.sendCommand({ tabId }, "Runtime.evaluate", {
          expression: buildConsentHitTestExpression(x, y, expectedButtonLabel),
          returnByValue: true,
        }),
        Math.min(COMMAND_TIMEOUT_MS, Math.max(500, remainingMs())),
        "consent click hit-test",
      );
      const val =
        isObject(response) && isObject(response.result) ? response.result.value : undefined;
      if (!isObject(val) || val.ok !== true || typeof val.label !== "string") {
        return false;
      }
      if (normalizeVisibleText(val.label) !== normalizeVisibleText(expectedButtonLabel)) {
        return false;
      }
      if (containsMaterialConsentTerm(val.label)) {
        return false;
      }
      return true;
    };

    const isVerifiedSafeAuthenticated = (url: string, probe: LoginPageProbe): boolean =>
      matchesOwnerTabUrl(url, canonicalOrigin, normalizedAuthPrefix, deps.protectedDomains) &&
      probe.readyState === "complete" &&
      probe.anyPasswordInputCount === 0 &&
      probe.opaqueIframeCount === 0 &&
      !probe.mfaDetected &&
      !probe.loginRejected &&
      probe.consentGate === null &&
      !(isSameLoginPageUrl(url, loginUrl) && !passwordSubmitted && probe.visibleUsername !== null);

    const settleSameUrlSpa = async (
      tabId: number,
      initialUrl: string,
      initialProbe: LoginPageProbe,
      mode: "initial" | "post_submit",
    ): Promise<{
      readonly url: string;
      readonly probe: LoginPageProbe;
      readonly settled: boolean;
      readonly wrongOrigin: boolean;
    }> => {
      const settleEnd = Math.min(deadline, now() + spaSettleMs);
      const initialKey = formAttemptKey(initialUrl);
      let latestUrl = initialUrl;
      let latestProbe = initialProbe;
      while (now() < settleEnd) {
        await sleep(Math.min(pollStepMs, Math.max(0, settleEnd - now())));
        checkAbort();
        if (now() >= deadline) break;
        const liveTab = await getTab(tabId);
        latestUrl = currentTabUrl(liveTab);
        assertNotProtected(latestUrl);
        if (!isAllowedIntermediateUrl(latestUrl)) {
          return { url: latestUrl, probe: latestProbe, settled: false, wrongOrigin: true };
        }
        if (liveTab.status === "loading") {
          continue;
        }
        latestProbe = await probeTab(tabId).catch(() => latestProbe);
        if (formAttemptKey(latestUrl) !== initialKey) {
          return { url: latestUrl, probe: latestProbe, settled: false, wrongOrigin: false };
        }
        if (
          latestProbe.mfaDetected ||
          latestProbe.loginRejected ||
          latestProbe.consentGate !== null ||
          latestProbe.anyPasswordInputCount > 0 ||
          latestProbe.visiblePassword !== null ||
          latestProbe.opaqueIframeCount > 0 ||
          (mode === "initial" && latestProbe.visibleUsername !== null)
        ) {
          return { url: latestUrl, probe: latestProbe, settled: false, wrongOrigin: false };
        }
      }
      return {
        url: latestUrl,
        probe: latestProbe,
        // A loading shell that first appeared near the deadline hasn't proved a safe release.
        settled: now() < deadline && isVerifiedSafeAuthenticated(latestUrl, latestProbe),
        wrongOrigin: false,
      };
    };

    const verifyResolverPrefillGuards = async (
      tabId: number,
      probe: LoginPageProbe,
    ): Promise<
      | { readonly ok: true; readonly tab: ChromeTab; readonly url: string }
      | {
          readonly ok: false;
          readonly reason: AuthorizedLoginHandoffReason;
          readonly url: string;
        }
    > => {
      const liveTab = await getTab(tabId);
      const liveUrl = currentTabUrl(liveTab);
      assertNotProtected(liveUrl);
      if (!isAllowedIntermediateUrl(liveUrl)) {
        return { ok: false, reason: "wrong_origin", url: liveUrl };
      }
      if (liveCanonicalOrigin(liveUrl) !== resolvedMatchedOrigin) {
        return { ok: false, reason: "wrong_origin", url: liveUrl };
      }
      if (probe.opaqueIframeCount > 0) {
        return { ok: false, reason: "no_saved_credential", url: liveUrl };
      }
      if (probe.mfaDetected) {
        return { ok: false, reason: "user_presence_or_mfa_required", url: liveUrl };
      }
      if (probe.consentGate !== null) {
        return { ok: false, reason: "material_consent_required", url: liveUrl };
      }
      return { ok: true, tab: liveTab, url: liveUrl };
    };

    const inspectConsentAndMaybeClick = async (
      tabId: number,
      url: string,
      probe: LoginPageProbe,
    ): Promise<
      | { readonly status: "none" }
      | { readonly status: "clicked" }
      | { readonly status: "handoff"; readonly result: LoginRunResult }
    > => {
      const gate = probe.consentGate;
      if (gate === null) {
        return { status: "none" };
      }
      const origin = URL.canParse(url) ? new URL(url).origin : "";
      const evalResult = evaluateConsentGate(
        gate,
        origin,
        canonicalOrigin,
        grants,
        allowedAuthOrigins,
      );
      if (evalResult.action === "handoff_material") {
        return {
          status: "handoff",
          result: await finishHandoff(tabId, "material_consent_required", url),
        };
      }
      const key = JSON.stringify([
        tabId,
        evalResult.grant.origin,
        evalResult.grant.scope,
        evalResult.grant.button_label.toLowerCase(),
      ]);
      if (handledConsentKeys.has(key)) {
        return {
          status: "handoff",
          result: await finishHandoff(tabId, "material_consent_required", url),
        };
      }
      const hitVerified = await verifyConsentClickTarget(
        tabId,
        evalResult.button.x,
        evalResult.button.y,
        evalResult.grant.button_label,
      ).catch(() => false);
      if (!hitVerified) {
        return {
          status: "handoff",
          result: await finishHandoff(tabId, "material_consent_required", url),
        };
      }
      handledConsentKeys.add(key);
      await dispatchClick(
        tabId,
        { x: evalResult.button.x, y: evalResult.button.y },
        evalResult.grant.origin,
      );
      consentAccepted = true;
      await sleep(Math.min(POST_ACTION_SETTLE_MS, remainingMs()));
      return { status: "clicked" };
    };

    // 2. Already-Authenticated Fast Path (zero navigation, zero extra POST, never touches credentials)
    let skipInitialLoginNavigation = false;
    const initialTab = await getTab(primaryTabId);
    const initialUrl = currentTabUrl(initialTab);
    assertNotProtected(initialUrl);
    if (
      matchesOwnerTabUrl(initialUrl, canonicalOrigin, normalizedAuthPrefix, deps.protectedDomains)
    ) {
      const settledInitial = await waitForTabLoad(primaryTabId, Math.min(3_000, remainingMs()));
      const settledInitialUrl = currentTabUrl(settledInitial);
      assertNotProtected(settledInitialUrl);
      if (
        matchesOwnerTabUrl(
          settledInitialUrl,
          canonicalOrigin,
          normalizedAuthPrefix,
          deps.protectedDomains,
        )
      ) {
        const probe = await probeTab(primaryTabId);
        if (probe.mfaDetected) {
          return await finishHandoff(
            primaryTabId,
            "user_presence_or_mfa_required",
            settledInitialUrl,
          );
        }
        const initialConsent = await inspectConsentAndMaybeClick(
          primaryTabId,
          settledInitialUrl,
          probe,
        );
        if (initialConsent.status === "handoff") {
          return initialConsent.result;
        }
        if (initialConsent.status === "clicked") {
          await waitForTabLoad(primaryTabId, Math.min(3_000, remainingMs()));
          skipInitialLoginNavigation = true;
        } else if (isVerifiedSafeAuthenticated(settledInitialUrl, probe)) {
          if (isSameLoginPageUrl(settledInitialUrl, loginUrl)) {
            const spa = await settleSameUrlSpa(primaryTabId, settledInitialUrl, probe, "initial");
            if (spa.wrongOrigin) {
              return await finishHandoff(primaryTabId, "wrong_origin", spa.url);
            }
            if (spa.settled) {
              return await finishSuccess(primaryTabId, "already_authenticated", spa.url);
            }
            // Same-URL SPA mounted login/MFA/consent controls during the settle window.
            skipInitialLoginNavigation = true;
          } else {
            return await finishSuccess(primaryTabId, "already_authenticated", settledInitialUrl);
          }
        }
      }
    }

    // Navigate to login_url and wait for load/redirect settle
    if (!skipInitialLoginNavigation) {
      checkAbort();
      await withTimeout(
        deps.api.tabs.update(primaryTabId, { url: loginUrl }),
        Math.min(COMMAND_TIMEOUT_MS, Math.max(500, remainingMs())),
        "login navigation",
      );
      await waitForTabLoad(primaryTabId, Math.min(5_000, remainingMs()));
    }

    // Main deterministic state loop
    while (now() < deadline) {
      checkAbort();

      // Check spawned login popups first whenever any exist inside this session
      const popupIds = deps.getSpawnedPopupTabs();
      if (popupIds.length > 0) {
        recoveredPopup = true;
        for (const popupId of popupIds) {
          const popupTab = await getTab(popupId).catch(() => undefined);
          if (popupTab === undefined) {
            continue;
          }
          const popupUrl = currentTabUrl(popupTab);
          if (popupUrl === "" || popupUrl === "about:blank") {
            continue;
          }
          assertNotProtected(popupUrl);
          if (!isAllowedIntermediateUrl(popupUrl)) {
            return await finishHandoff(popupId, "wrong_origin", popupUrl);
          }
          if (popupTab.status === "loading") {
            continue;
          }
          const popupProbe = await probeTab(popupId).catch(() => undefined);
          if (popupProbe === undefined) {
            continue;
          }
          if (popupProbe.mfaDetected) {
            return await finishHandoff(popupId, "user_presence_or_mfa_required", popupUrl);
          }
          const popupConsent = await inspectConsentAndMaybeClick(popupId, popupUrl, popupProbe);
          if (popupConsent.status === "handoff") {
            return popupConsent.result;
          }
          if (popupConsent.status === "clicked") {
            await sleep(Math.min(POST_ACTION_SETTLE_MS, remainingMs()));
            continue;
          }
          if (isVerifiedSafeAuthenticated(popupUrl, popupProbe)) {
            const primaryNow = await getTab(primaryTabId).catch(() => undefined);
            const primaryNowUrl = primaryNow === undefined ? "" : currentTabUrl(primaryNow);
            if (
              !matchesOwnerTabUrl(
                primaryNowUrl,
                canonicalOrigin,
                normalizedAuthPrefix,
                deps.protectedDomains,
              )
            ) {
              return await finishSuccess(popupId, "authenticated", popupUrl);
            }
          }
        }
      }

      const tab = await getTab(primaryTabId);
      const url = currentTabUrl(tab);
      assertNotProtected(url);
      if (url === "" || url === "about:blank" || tab.status === "loading") {
        await sleep(Math.min(pollStepMs, remainingMs()));
        continue;
      }

      // 3. Post-navigation origin check (allowed_origin + explicit bounded allowed_auth_origins only)
      if (!isAllowedIntermediateUrl(url)) {
        return await finishHandoff(primaryTabId, "wrong_origin", url);
      }

      let probe: LoginPageProbe;
      try {
        probe = await probeTab(primaryTabId);
      } catch {
        // Navigation may be mid-commit; retry until deadline.
        await sleep(Math.min(pollStepMs, remainingMs()));
        continue;
      }

      if (probe.readyState !== "complete") {
        await sleep(Math.min(pollStepMs, remainingMs()));
        continue;
      }

      // 4a. MFA / User Presence / Biometric / CAPTCHA gate (ALWAYS fail closed!)
      if (probe.mfaDetected) {
        return await finishHandoff(primaryTabId, "user_presence_or_mfa_required", url);
      }

      // 4b. Consent & Permission gate (explicit authority + zero material terms)
      const consent = await inspectConsentAndMaybeClick(primaryTabId, url, probe);
      if (consent.status === "handoff") {
        return consent.result;
      }
      if (consent.status === "clicked") {
        await waitForTabLoad(primaryTabId, Math.min(3_000, remainingMs()));
        continue;
      }

      // 4c. Verified Post-Auth Safe Release Gate (with Same-URL SPA settle guards)
      if (isVerifiedSafeAuthenticated(url, probe)) {
        const isUnchangedPreSubmitSpa =
          !passwordSubmitted &&
          !twoStepSubmitted &&
          !consentAccepted &&
          isSameLoginPageUrl(url, loginUrl);
        if (isUnchangedPreSubmitSpa) {
          const spa = await settleSameUrlSpa(primaryTabId, url, probe, "initial");
          if (spa.wrongOrigin) {
            return await finishHandoff(primaryTabId, "wrong_origin", spa.url);
          }
          if (spa.settled) {
            return await finishSuccess(primaryTabId, "already_authenticated", spa.url);
          }
          continue;
        }

        const isUnchangedPostSubmitSpa =
          passwordSubmitted &&
          (isSameLoginPageUrl(url, loginUrl) || formAttemptKey(url) === lastSubmittedUrlKey);
        if (isUnchangedPostSubmitSpa) {
          const spa = await settleSameUrlSpa(primaryTabId, url, probe, "post_submit");
          if (spa.wrongOrigin) {
            return await finishHandoff(primaryTabId, "wrong_origin", spa.url);
          }
          if (spa.settled) {
            return await finishSuccess(primaryTabId, "authenticated", spa.url);
          }
          continue;
        }

        const outcome: "already_authenticated" | "authenticated" =
          !passwordSubmitted &&
          !autofillUsed &&
          credentialSource !== "resolver" &&
          !consentAccepted &&
          !twoStepSubmitted
            ? "already_authenticated"
            : "authenticated";
        return await finishSuccess(primaryTabId, outcome, url);
      }

      // Never release agent CDP if authenticated_url_prefix still carries a password input
      // or an uninspectable cross-origin / opaque iframe.
      if (
        matchesOwnerTabUrl(url, canonicalOrigin, normalizedAuthPrefix, deps.protectedDomains) &&
        (probe.anyPasswordInputCount > 0 || probe.opaqueIframeCount > 0) &&
        passwordSubmitted
      ) {
        const onSubmittedPage = formAttemptKey(url) === lastSubmittedUrlKey;
        const stillSettling =
          (onSubmittedPage || isSameLoginPageUrl(url, loginUrl)) &&
          now() - passwordSubmittedAt < spaSettleMs;
        // A form can stay mounted until an async response replaces it with an MFA challenge.
        // Only the submitted page without opaque frames may keep waiting past settlement.
        const pendingPassword = onSubmittedPage && probe.opaqueIframeCount === 0;
        if (probe.loginRejected || (!stillSettling && !pendingPassword)) {
          return await finishHandoff(primaryTabId, "login_rejected", url);
        }
        await sleep(Math.min(pollStepMs, remainingMs()));
        continue;
      }

      // If we already submitted the password form, check rejection or wait for redirect/popup
      if (passwordSubmitted) {
        if (probe.loginRejected) {
          return await finishHandoff(primaryTabId, "login_rejected", url);
        }
        await sleep(Math.min(pollStepMs, remainingMs()));
        continue;
      }

      // 5a. 2-step username-then-password flow (visible username, NO visible password)
      if (probe.visiblePassword === null && probe.visibleUsername !== null && !twoStepSubmitted) {
        if (credential !== undefined) {
          const guard = await verifyResolverPrefillGuards(primaryTabId, probe);
          if (!guard.ok) {
            return await finishHandoff(primaryTabId, guard.reason, guard.url);
          }
          if (probe.lockedAccountConflict === true) {
            return await finishHandoff(primaryTabId, "account_picker_required", guard.url);
          }
          const resolverUsername = credential.username?.trim();
          if (resolverUsername === undefined || resolverUsername.length === 0) {
            return await finishHandoff(primaryTabId, "no_saved_credential", guard.url);
          }
          if (
            accountHint !== undefined &&
            resolverUsername.toLowerCase() !== accountHint.trim().toLowerCase()
          ) {
            return await finishHandoff(primaryTabId, "account_picker_required", guard.url);
          }
          if (
            probe.lockedAccountIdentifier !== null &&
            probe.lockedAccountIdentifier.trim().toLowerCase() !== resolverUsername.toLowerCase()
          ) {
            return await finishHandoff(primaryTabId, "account_picker_required", guard.url);
          }
          if (probe.submitButton === null) {
            return await finishHandoff(primaryTabId, "login_rejected", guard.url);
          }
          const focusedUser = await fillResolverUsername(
            primaryTabId,
            guard.tab,
            probe.visibleUsername,
            resolverUsername,
          );
          if (!focusedUser) {
            return await finishHandoff(primaryTabId, "no_saved_credential", guard.url);
          }
        } else {
          if (accountHintMismatch(probe)) {
            return await finishHandoff(primaryTabId, "account_picker_required", url);
          }
          if (accountHint === undefined) {
            return await finishHandoff(primaryTabId, "no_saved_credential", url);
          }
          if (probe.submitButton === null) {
            return await finishHandoff(primaryTabId, "login_rejected", url);
          }
          await enterUsernameStep1(primaryTabId, probe.visibleUsername, accountHint);
        }

        // Input handlers can reveal new terms or replace the original form.
        const afterEntry = await probeTab(primaryTabId);
        const afterUrl = currentTabUrl(await getTab(primaryTabId));
        if (liveCanonicalOrigin(afterUrl) !== liveCanonicalOrigin(url)) {
          return await finishHandoff(primaryTabId, "wrong_origin", afterUrl);
        }
        if (afterEntry.mfaDetected) {
          return await finishHandoff(primaryTabId, "user_presence_or_mfa_required", afterUrl);
        }
        if (afterEntry.consentGate !== null) {
          return await finishHandoff(primaryTabId, "material_consent_required", afterUrl);
        }
        if (
          afterEntry.submitButton === null ||
          afterEntry.visibleUsername === null ||
          afterEntry.anyPasswordInputCount > 0 ||
          afterEntry.opaqueIframeCount > 0
        ) {
          return await finishHandoff(primaryTabId, "login_rejected", afterUrl);
        }
        await dispatchClick(primaryTabId, afterEntry.submitButton);
        twoStepSubmitted = true;
        await sleep(Math.min(POST_ACTION_SETTLE_MS, remainingMs()));
        await waitForTabLoad(primaryTabId, Math.min(3_000, remainingMs()));
        continue;
      }

      // 5b. 1-page or Step-2 password form (visible password input)
      if (probe.visiblePassword !== null) {
        const initialPasswordField = probe.visiblePassword;
        let currentProbe = probe;
        if (accountHintMismatch(currentProbe)) {
          return await finishHandoff(primaryTabId, "account_picker_required", url);
        }

        // If Chrome already natively autofilled a matching credential, submit it directly.
        const nativeAutofillMatches =
          initialPasswordField.autofilled &&
          (credential === undefined ||
            credential.username === undefined ||
            currentProbe.visibleUsername === null ||
            currentProbe.visibleUsername.value.trim() === "" ||
            currentProbe.visibleUsername.value.trim().toLowerCase() ===
              credential.username.trim().toLowerCase());

        if (credential !== undefined && !nativeAutofillMatches) {
          if (resolverFillAttempted) {
            return await finishHandoff(primaryTabId, "login_rejected", url);
          }
          const guard = await verifyResolverPrefillGuards(primaryTabId, currentProbe);
          if (!guard.ok) {
            return await finishHandoff(primaryTabId, guard.reason, guard.url);
          }
          if (currentProbe.lockedAccountConflict === true) {
            return await finishHandoff(primaryTabId, "account_picker_required", guard.url);
          }
          const resolverUsername = credential.username?.trim();
          if (
            accountHint !== undefined &&
            resolverUsername !== undefined &&
            resolverUsername.length > 0 &&
            resolverUsername.toLowerCase() !== accountHint.trim().toLowerCase()
          ) {
            return await finishHandoff(primaryTabId, "account_picker_required", guard.url);
          }
          if (currentProbe.lockedAccountIdentifier !== null) {
            const lockedLower = currentProbe.lockedAccountIdentifier.trim().toLowerCase();
            if (accountHint !== undefined && lockedLower !== accountHint.trim().toLowerCase()) {
              return await finishHandoff(primaryTabId, "account_picker_required", guard.url);
            }
            if (
              resolverUsername !== undefined &&
              resolverUsername.length > 0 &&
              lockedLower !== resolverUsername.toLowerCase()
            ) {
              return await finishHandoff(primaryTabId, "account_picker_required", guard.url);
            }
          }
          if (currentProbe.submitButton === null) {
            return await finishHandoff(primaryTabId, "login_rejected", guard.url);
          }
          if (currentProbe.visibleUsername !== null) {
            if (resolverUsername === undefined || resolverUsername.length === 0) {
              return await finishHandoff(primaryTabId, "no_saved_credential", guard.url);
            }
            const focusedUser = await fillResolverUsername(
              primaryTabId,
              guard.tab,
              currentProbe.visibleUsername,
              resolverUsername,
            );
            if (!focusedUser) {
              return await finishHandoff(primaryTabId, "no_saved_credential", guard.url);
            }
          }

          resolverFillAttempted = true;
          await dispatchClick(primaryTabId, {
            x: initialPasswordField.x,
            y: initialPasswordField.y,
          });
          let pwSelect = await probeAndSelectActivePassword(primaryTabId);
          if (pwSelect === null || !pwSelect.focused) {
            if (!guard.tab.active) {
              if (!(await acquireFocus(guard.tab))) {
                return await finishHandoff(primaryTabId, "no_saved_credential", guard.url);
              }
              checkAbort();
              await dispatchClick(primaryTabId, {
                x: initialPasswordField.x,
                y: initialPasswordField.y,
              });
              pwSelect = await probeAndSelectActivePassword(primaryTabId);
            }
          }

          const preTypeTab = await getTab(primaryTabId);
          const preTypeUrl = currentTabUrl(preTypeTab);
          assertNotProtected(preTypeUrl);
          if (liveCanonicalOrigin(preTypeUrl) !== resolvedMatchedOrigin) {
            return await finishHandoff(primaryTabId, "wrong_origin", preTypeUrl);
          }
          if (pwSelect === null || !pwSelect.present || !pwSelect.focused) {
            return await finishHandoff(primaryTabId, "no_saved_credential", preTypeUrl);
          }

          // Clear any stale characters and insert the password strictly via CDP Input.insertText
          // (never in Runtime.evaluate JS source, never reading .value or .value.length).
          await dispatchKey(primaryTabId, "Backspace", "Backspace", 8);
          await verifyInputTab(primaryTabId, resolvedMatchedOrigin);
          await withTimeout(
            deps.api.debugger.sendCommand({ tabId: primaryTabId }, "Input.insertText", {
              text: credential.password,
            }),
            COMMAND_TIMEOUT_MS,
            "insert resolver password",
          );

          const preSubmitTab = await getTab(primaryTabId);
          const preSubmitUrl = currentTabUrl(preSubmitTab);
          assertNotProtected(preSubmitUrl);
          if (liveCanonicalOrigin(preSubmitUrl) !== resolvedMatchedOrigin) {
            return await finishHandoff(primaryTabId, "wrong_origin", preSubmitUrl);
          }
          const postTypeFocus = await probeActivePasswordFocus(primaryTabId);
          if (postTypeFocus === null || !postTypeFocus.present || !postTypeFocus.focused) {
            return await finishHandoff(primaryTabId, "no_saved_credential", preSubmitUrl);
          }
          const postFillProbe = await probeTab(primaryTabId);
          if (postFillProbe.mfaDetected) {
            return await finishHandoff(primaryTabId, "user_presence_or_mfa_required", preSubmitUrl);
          }
          if (postFillProbe.opaqueIframeCount > 0) {
            return await finishHandoff(primaryTabId, "no_saved_credential", preSubmitUrl);
          }
          if (postFillProbe.consentGate !== null) {
            return await finishHandoff(primaryTabId, "material_consent_required", preSubmitUrl);
          }
          if (postFillProbe.submitButton === null) {
            return await finishHandoff(primaryTabId, "login_rejected", preSubmitUrl);
          }

          await dispatchClick(primaryTabId, postFillProbe.submitButton, resolvedMatchedOrigin);
          passwordSubmitted = true;
          passwordSubmittedAt = now();
          lastSubmittedUrlKey = formAttemptKey(preSubmitUrl);
          credentialSource = "resolver";
          autofillUsed = false;
          await sleep(Math.min(POST_ACTION_SETTLE_MS, remainingMs()));
          await waitForTabLoad(primaryTabId, Math.min(4_000, remainingMs()));
          continue;
        }

        // Poll boundedly for Chrome passive native autofill (:-webkit-autofill === true)
        const pollEnd = Math.min(deadline, now() + autofillPollMs);
        while (currentProbe.visiblePassword?.autofilled !== true && now() < pollEnd) {
          await sleep(Math.min(pollStepMs, Math.max(10, pollEnd - now())));
          checkAbort();
          const liveTab = await getTab(primaryTabId);
          const liveUrl = currentTabUrl(liveTab);
          assertNotProtected(liveUrl);
          if (!isAllowedIntermediateUrl(liveUrl)) {
            return await finishHandoff(primaryTabId, "wrong_origin", liveUrl);
          }
          currentProbe = await probeTab(primaryTabId);
          if (currentProbe.mfaDetected) {
            return await finishHandoff(primaryTabId, "user_presence_or_mfa_required", liveUrl);
          }
          if (currentProbe.consentGate !== null) {
            return await finishHandoff(primaryTabId, "material_consent_required", liveUrl);
          }
          if (accountHintMismatch(currentProbe)) {
            return await finishHandoff(primaryTabId, "account_picker_required", liveUrl);
          }
          if (isVerifiedSafeAuthenticated(liveUrl, currentProbe)) {
            return await finishSuccess(primaryTabId, "already_authenticated", liveUrl);
          }
        }

        if (accountHintMismatch(currentProbe)) {
          return await finishHandoff(primaryTabId, "account_picker_required", url);
        }

        // Single-attempt native Chrome Views saved-password popup selection (zero password reads,
        // strict deepActiveElement identity verification before every key event).
        //
        // Chromium security boundary note: MV3 chrome.debugger sessions run with
        // ExtensionDevToolsClientHost::IsTrusted() == false, so protocol::InputHandler sets
        // allow_sending_input_to_browser_ = false and marks Input.dispatchKeyEvent with
        // event.skip_if_unhandled = true, which RenderWidgetHostImpl::ShouldProcessKeyEventForListeners
        // drops before AutofillPopupControllerImpl::HandleKeyPressEvent. Consequently, username-less
        // password-only forms that rely solely on the Chromium Views popup terminate after
        // Click -> ArrowDown #1 (autofilled=false) -> Escape (zero Enter, zero submit) and fail
        // closed to owner_handoff_required (no_saved_credential) without bypassing the browser.
        // Forms that include a pre-filled/offscreen autocomplete="username" field (such as
        // Google-style reauth) passively autofill on load and succeed natively without Views keys.
        if (
          currentProbe.visiblePassword !== null &&
          !currentProbe.visiblePassword.autofilled &&
          now() < deadline
        ) {
          const attemptKey = formAttemptKey(url);
          if (nativePopupAttempted.has(attemptKey)) {
            return await finishHandoff(primaryTabId, "no_saved_credential", url);
          }
          nativePopupAttempted.add(attemptKey);

          // Native Chromium Views AutofillPopupViewViews only opens on an active, focused tab.
          if (!(await acquireFocus(tab))) {
            return await finishHandoff(primaryTabId, "no_saved_credential", url);
          }
          checkAbort();

          currentProbe = await probeTab(primaryTabId);
          if (currentProbe.mfaDetected) {
            return await finishHandoff(primaryTabId, "user_presence_or_mfa_required", url);
          }
          if (currentProbe.consentGate !== null) {
            return await finishHandoff(primaryTabId, "material_consent_required", url);
          }
          if (accountHintMismatch(currentProbe)) {
            return await finishHandoff(primaryTabId, "account_picker_required", url);
          }
          if (currentProbe.visiblePassword === null) {
            continue;
          }

          if (!currentProbe.visiblePassword.autofilled) {
            // Step A: Trusted click on the visible password input, then verify exact focus.
            await dispatchClick(primaryTabId, {
              x: currentProbe.visiblePassword.x,
              y: currentProbe.visiblePassword.y,
            });
            await sleep(Math.min(NATIVE_CLICK_SETTLE_MS, remainingMs()));
            checkAbort();

            const afterClickTab = await getTab(primaryTabId);
            const afterClickUrl = currentTabUrl(afterClickTab);
            assertNotProtected(afterClickUrl);
            if (!isAllowedIntermediateUrl(afterClickUrl)) {
              return await finishHandoff(primaryTabId, "wrong_origin", afterClickUrl);
            }

            const focusA = await probeActivePasswordFocus(primaryTabId);
            if (focusA?.present && focusA.autofilled) {
              // Passive click itself triggered native autofill: verify persistence.
              await sleep(Math.min(NATIVE_ESCAPE_SETTLE_MS, remainingMs()));
              checkAbort();
              const persistA = await probeActivePasswordFocus(primaryTabId);
              if (persistA === null || !persistA.present) {
                autofillUsed = true;
                credentialSource = "native_autofill";
                passwordSubmitted = true;
                passwordSubmittedAt = now();
                lastSubmittedUrlKey = formAttemptKey(afterClickUrl);
                continue;
              }
              if (!persistA.autofilled) {
                return await finishHandoff(
                  primaryTabId,
                  "user_presence_or_mfa_required",
                  afterClickUrl,
                );
              }
              currentProbe = await probeTab(primaryTabId);
              if (currentProbe.mfaDetected) {
                return await finishHandoff(
                  primaryTabId,
                  "user_presence_or_mfa_required",
                  afterClickUrl,
                );
              }
              if (currentProbe.visiblePassword === null) {
                autofillUsed = true;
                credentialSource = "native_autofill";
                passwordSubmitted = true;
                passwordSubmittedAt = now();
                lastSubmittedUrlKey = formAttemptKey(afterClickUrl);
                continue;
              }
            } else if (focusA === null || !focusA.present || !focusA.focused) {
              // Focus is not on the exact visible password input: stop immediately without keys.
              return await finishHandoff(primaryTabId, "no_saved_credential", afterClickUrl);
            } else {
              // Step B: ArrowDown #1 to probe suggestion preview.
              await dispatchKey(primaryTabId, "ArrowDown", "ArrowDown", 40);
              await sleep(Math.min(NATIVE_KEY_SETTLE_MS, remainingMs()));
              checkAbort();
              const focusB = await probeActivePasswordFocus(primaryTabId);
              if (focusB === null || !focusB.present || !focusB.focused) {
                return await finishHandoff(primaryTabId, "no_saved_credential", url);
              }
              if (!focusB.autofilled) {
                // 0 saved credentials: never send Enter, dismiss any unrelated UI with Escape.
                await dispatchKey(primaryTabId, "Escape", "Escape", 27);
                return await finishHandoff(primaryTabId, "no_saved_credential", url);
              }

              // Step C: ArrowDown #2 to distinguish unambiguous 1 suggestion vs >=2 suggestions.
              await dispatchKey(primaryTabId, "ArrowDown", "ArrowDown", 40);
              await sleep(Math.min(NATIVE_KEY_SETTLE_MS, remainingMs()));
              checkAbort();
              const focusC = await probeActivePasswordFocus(primaryTabId);
              if (focusC === null || !focusC.present || !focusC.focused) {
                return await finishHandoff(primaryTabId, "account_picker_required", url);
              }
              if (focusC.autofilled) {
                // >= 2 saved credentials (ambiguous): dismiss immediately, zero submission.
                await dispatchKey(primaryTabId, "Escape", "Escape", 27);
                await sleep(Math.min(NATIVE_ESCAPE_SETTLE_MS, remainingMs()));
                await probeActivePasswordFocus(primaryTabId);
                return await finishHandoff(primaryTabId, "account_picker_required", url);
              }

              // Step D: Unambiguously 1 suggestion (ArrowDown #2 moved to "Manage passwords...").
              // Move back up to the single suggestion and verify both focus and preview.
              await dispatchKey(primaryTabId, "ArrowUp", "ArrowUp", 38);
              await sleep(Math.min(NATIVE_KEY_SETTLE_MS, remainingMs()));
              checkAbort();
              const focusD = await probeActivePasswordFocus(primaryTabId);
              if (focusD === null || !focusD.present || !focusD.focused || !focusD.autofilled) {
                if (focusD?.present && focusD.focused) {
                  await dispatchKey(primaryTabId, "Escape", "Escape", 27);
                }
                return await finishHandoff(primaryTabId, "account_picker_required", url);
              }

              // Step E: Commit the unambiguous single saved credential with Enter, then dismiss any
              // transient popup with Escape and verify autofill persisted (or page navigated).
              const beforeEnter = await probeTab(primaryTabId);
              if (beforeEnter.mfaDetected) {
                return await finishHandoff(primaryTabId, "user_presence_or_mfa_required", url);
              }
              if (beforeEnter.consentGate !== null) {
                return await finishHandoff(primaryTabId, "material_consent_required", url);
              }
              await dispatchKey(primaryTabId, "Enter", "Enter", 13);
              await sleep(Math.min(NATIVE_ENTER_SETTLE_MS, remainingMs()));
              checkAbort();

              const afterEnterTab = await getTab(primaryTabId);
              const afterEnterUrl = currentTabUrl(afterEnterTab);
              assertNotProtected(afterEnterUrl);
              if (!isAllowedIntermediateUrl(afterEnterUrl)) {
                return await finishHandoff(primaryTabId, "wrong_origin", afterEnterUrl);
              }
              if (afterEnterTab.status === "loading" || afterEnterUrl !== url) {
                autofillUsed = true;
                credentialSource = "native_autofill";
                passwordSubmitted = true;
                passwordSubmittedAt = now();
                lastSubmittedUrlKey = formAttemptKey(url);
                await waitForTabLoad(primaryTabId, Math.min(4_000, remainingMs()));
                continue;
              }

              await dispatchKey(primaryTabId, "Escape", "Escape", 27);
              await sleep(Math.min(NATIVE_ESCAPE_SETTLE_MS, remainingMs()));
              checkAbort();

              const afterEscTab = await getTab(primaryTabId);
              const afterEscUrl = currentTabUrl(afterEscTab);
              assertNotProtected(afterEscUrl);
              if (!isAllowedIntermediateUrl(afterEscUrl)) {
                return await finishHandoff(primaryTabId, "wrong_origin", afterEscUrl);
              }
              if (afterEscTab.status === "loading" || afterEscUrl !== url) {
                autofillUsed = true;
                credentialSource = "native_autofill";
                passwordSubmitted = true;
                passwordSubmittedAt = now();
                lastSubmittedUrlKey = formAttemptKey(url);
                await waitForTabLoad(primaryTabId, Math.min(4_000, remainingMs()));
                continue;
              }

              const focusE = await probeActivePasswordFocus(primaryTabId);
              if (focusE === null || !focusE.present) {
                autofillUsed = true;
                credentialSource = "native_autofill";
                passwordSubmitted = true;
                passwordSubmittedAt = now();
                lastSubmittedUrlKey = formAttemptKey(afterEscUrl);
                continue;
              }
              if (!focusE.autofilled) {
                // Chrome/OS biometric or keyring user presence cancelled/denied the fill.
                return await finishHandoff(
                  primaryTabId,
                  "user_presence_or_mfa_required",
                  afterEscUrl,
                );
              }

              currentProbe = await probeTab(primaryTabId);
              if (currentProbe.mfaDetected) {
                return await finishHandoff(
                  primaryTabId,
                  "user_presence_or_mfa_required",
                  afterEscUrl,
                );
              }
              if (currentProbe.visiblePassword === null) {
                autofillUsed = true;
                credentialSource = "native_autofill";
                passwordSubmitted = true;
                passwordSubmittedAt = now();
                lastSubmittedUrlKey = formAttemptKey(afterEscUrl);
                continue;
              }
              if (!currentProbe.visiblePassword.autofilled) {
                return await finishHandoff(
                  primaryTabId,
                  "user_presence_or_mfa_required",
                  afterEscUrl,
                );
              }
            }
          }
        }

        if (accountHintMismatch(currentProbe)) {
          return await finishHandoff(primaryTabId, "account_picker_required", url);
        }

        if (currentProbe.consentGate !== null) {
          return await finishHandoff(primaryTabId, "material_consent_required", url);
        }
        if (currentProbe.visiblePassword?.autofilled !== true) {
          return await finishHandoff(primaryTabId, "no_saved_credential", url);
        }

        // When account_hint is requested on a form showing a username field or locked account
        // identifier, require an exact verified match before submitting.
        if (accountHint !== undefined) {
          const expected = accountHint.trim().toLowerCase();
          if (
            currentProbe.visibleUsername !== null &&
            currentProbe.visibleUsername.value.trim().toLowerCase() !== expected
          ) {
            return await finishHandoff(primaryTabId, "account_picker_required", url);
          }
          if (
            currentProbe.lockedAccountIdentifier !== null &&
            currentProbe.lockedAccountIdentifier.trim().toLowerCase() !== expected
          ) {
            return await finishHandoff(primaryTabId, "account_picker_required", url);
          }
        }

        if (currentProbe.submitButton === null) {
          return await finishHandoff(primaryTabId, "login_rejected", url);
        }

        await dispatchClick(primaryTabId, currentProbe.submitButton);
        passwordSubmitted = true;
        passwordSubmittedAt = now();
        lastSubmittedUrlKey = formAttemptKey(url);
        autofillUsed = true;
        credentialSource = "native_autofill";
        await sleep(Math.min(POST_ACTION_SETTLE_MS, remainingMs()));
        await waitForTabLoad(primaryTabId, Math.min(4_000, remainingMs()));
        continue;
      }

      // Neither authenticated nor password/username/consent/MFA yet: check explicit rejection or wait
      if (probe.loginRejected) {
        return await finishHandoff(primaryTabId, "login_rejected", url);
      }
      await sleep(Math.min(pollStepMs, remainingMs()));
    }

    const finalTab = await getTab(primaryTabId).catch(() => undefined);
    const finalUrl = finalTab === undefined ? "" : currentTabUrl(finalTab);
    return await finishHandoff(primaryTabId, "login_timeout", finalUrl);
  } finally {
    credential = undefined;
    request.credential = undefined;
    await detachAll();
    await tabFocus.restore().catch(() => undefined);
  }
}
