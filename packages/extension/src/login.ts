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
  AuthorizedLoginHandoffReason,
  AuthorizedLoginOutcome,
  AuthorizedLoginReport,
  RoutineConsentGrant,
} from "./contract.generated.ts";
import { MATERIAL_CONSENT_TERMS } from "./contract.generated.ts";
import {
  clampLoginTimeoutMs,
  containsMaterialConsentTerm,
  isRestrictedUrl,
  isUrlProtected,
  matchesOwnerTabUrl,
  normalizeAuthenticatedUrlPrefix,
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
const FOCUS_RETRY_POLL_MS = 800;
const POLL_STEP_MS = 100;
const POST_ACTION_SETTLE_MS = 150;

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

export interface LoginPageProbe {
  readonly readyState: string;
  readonly anyPasswordInputCount: number;
  readonly opaqueIframeCount: number;
  readonly visiblePassword: PasswordFieldProbe | null;
  readonly visibleUsername: UsernameFieldProbe | null;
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

export interface LoginRunnerDeps {
  readonly api: ChromeApi;
  readonly protectedDomains: readonly string[];
  readonly signal: AbortSignal;
  readonly detachStrict: (tabId: number) => Promise<void>;
  readonly getSpawnedPopupTabs: () => number[];
  readonly closeTab: (tabId: number) => Promise<void>;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly now?: () => number;
  readonly pollStepMs?: number;
  readonly autofillPollMs?: number;
  readonly focusRetryPollMs?: number;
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
): ConsentEvaluation {
  if (currentOrigin !== canonicalAllowedOrigin) {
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
    if (grant.origin !== canonicalAllowedOrigin || grant.origin !== currentOrigin) {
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

const CONSENT_CUE_REGEX_SOURCE = `\\b(${[
  ...GENERAL_CONSENT_CUE_PATTERNS,
  ...MATERIAL_CONSENT_TERMS.map((term) => `${escapeRegExp(term)}s?`),
].join("|")})\\b`;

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
  let visiblePasswordForm = null;
  let visibleUsername = null;
  let submitButton = null;
  let mfaDetected = false;
  let loginRejected = false;
  let modalConsent = null;
  let pageConsent = null;

  const MFA_INPUT_RE = /\\b(otp|2fa|mfa|totp|one[- ]?time[- ]?code|two[- ]?factor|verification[- ]?code|authenticator|security[- ]?key|passkey|webauthn|biometric|touch[- ]?id|face[- ]?id|captcha)\\b/i;
  const MFA_TEXT_RE = /\\b(two[- ]?factor|multi[- ]?factor|one[- ]?time[- ]?(code|passcode|password)|verification[- ]?code|authenticator[- ]?app|enter[- ]+(the[- ]+)?(6[- ]?digit|security)[- ]?code|security[- ]?key|passkey|webauthn|biometric|touch[- ]?id|face[- ]?id|verify[- ]+you[- ]+are[- ]+human|complete[- ]+(the[- ]+)?captcha|i'?m[- ]+not[- ]+a[- ]+robot)\\b/i;
  const CAPTCHA_RE = /recaptcha|hcaptcha|turnstile|arkoselabs|funcaptcha|captcha/i;
  const REJECT_RE = /\\b(invalid (credentials|password|username|email|login)|incorrect (password|username|credentials)|wrong password|authentication failed|login failed|sign[- ]?in failed|account locked|too many attempts)\\b/i;
  const CONSENT_CUE_RE = new RegExp(${JSON.stringify(CONSENT_CUE_REGEX_SOURCE)}, "i");
  const CONSENT_ATTR_RE = /(consent|authoriz|permission|policy|agreement|approval)/i;
  const CONSENT_BUTTON_RE = /\\b(accept|agree|approve|authorize|authorise|grant|allow access|consent|subscribe|buy now|confirm purchase|confirm billing|confirm payment|stay signed in|trust device)\\b/i;
  const SECRET_INPUT_RE = /\\b(pass(word|wd|code|phrase)?|pwd|secret|token|pin|cvv|cvc|ssn|otp|2fa|mfa|totp|security[-_ ]?code)\\b/i;
  const USER_HINT_RE = /user|email|login|account|identifier|handle/i;
  const SUBMIT_LABEL_RE = /\\b(sign[- ]?in|log[- ]?in|next|continue|submit|proceed)\\b/i;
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

  const extractButtons = (container, ox, oy) => {
    const out = [];
    const rawLabels = [];
    const candidates = container.querySelectorAll('button, input[type="submit"], input[type="button"], [role="button"]');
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

    const rootInputs = root.querySelectorAll("input");
    for (const input of rootInputs) {
      if (isPasswordInput(input)) {
        anyPasswordInputCount += 1;
        if (visiblePassword === null && isVisible(input)) {
          const pt = centerOf(input, ox, oy);
          visiblePassword = { autofilled: isAutofilled(input), x: pt.x, y: pt.y };
          visiblePasswordForm = input.form || null;
        }
      }
    }

    for (const input of rootInputs) {
      if (isPasswordInput(input)) continue;
      if (!isVisible(input)) continue;
      const type = String(input.type || "text").toLowerCase();
      if (type === "hidden" || type === "submit" || type === "button" || type === "checkbox" || type === "radio" || type === "file" || type === "reset") {
        continue;
      }
      const ac = String(input.getAttribute("autocomplete") || "").toLowerCase();
      const desc = labelTextFor(input, root);
      if (ac.includes("one-time-code") || MFA_INPUT_RE.test(desc)) {
        mfaDetected = true;
        continue;
      }
      if (visibleUsername === null && !isSecretInput(input, ac)) {
        const matchesUser =
          type === "email" ||
          ac.includes("username") ||
          ac.includes("email") ||
          USER_HINT_RE.test(desc) ||
          (visiblePasswordForm !== null && input.form === visiblePasswordForm && type === "text");
        if (matchesUser) {
          const pt = centerOf(input, ox, oy);
          visibleUsername = { value: String(input.value || ""), x: pt.x, y: pt.y };
        }
      }
    }

    const activeForm = visiblePasswordForm || root.querySelector("form");
    if (submitButton === null && activeForm) {
      const formButtons = activeForm.querySelectorAll('button[type="submit"], input[type="submit"], button:not([type]), button[type="button"]');
      let fallback = null;
      for (const btn of formButtons) {
        if (!isVisible(btn) || btn.disabled) continue;
        const type = String(btn.getAttribute("type") || "").toLowerCase();
        if (type === "submit" || (btn.tagName === "BUTTON" && type === "")) {
          submitButton = centerOf(btn, ox, oy);
          break;
        }
        if (fallback === null && SUBMIT_LABEL_RE.test(buttonLabelOf(btn))) {
          fallback = centerOf(btn, ox, oy);
        }
      }
      if (submitButton === null && fallback !== null) {
        submitButton = fallback;
      }
    }

    for (const heading of root.querySelectorAll('h1, h2, h3, [role="heading"], [role="dialog"], [role="alertdialog"], dialog[open]')) {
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

    if (modalConsent === null) {
      for (const dialog of root.querySelectorAll('[role="dialog"], [role="alertdialog"], dialog[open], [data-consent], [data-testid*="consent" i]')) {
        if (!isVisible(dialog)) continue;
        const extracted = extractButtons(dialog, ox, oy);
        const text = String(dialog.innerText || dialog.textContent || "").replace(/\\s+/g, " ").trim();
        if (extracted.rawCount > 0 && text.length > 0) {
          modalConsent = {
            isModal: true,
            containerText: text.slice(0, 2000),
            buttons: extracted.buttons,
          };
          break;
        }
      }
    }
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
    visibleUsername,
    submitButton,
    mfaDetected,
    consentGate: modalConsent || pageConsent,
    loginRejected,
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

function parsePoint(value: unknown): Point | null {
  return isObject(value) && typeof value.x === "number" && typeof value.y === "number"
    ? { x: value.x, y: value.y }
    : null;
}

function currentTabUrl(tab: ChromeTab): string {
  return tab.url || tab.pendingUrl || "";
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
  const focusRetryPollMs = deps.focusRetryPollMs ?? FOCUS_RETRY_POLL_MS;
  const startedAt = now();

  // 1. Validate origin, login_url, authenticated_url_prefix, account_hint, purpose, grants, timeout.
  const canonicalOrigin = parseAllowedOrigin(request.allowedOrigin, deps.protectedDomains);
  const loginUrl = validateLoginUrl(request.loginUrl, canonicalOrigin, deps.protectedDomains);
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
  );
  const timeoutMs = clampLoginTimeoutMs(request.timeoutMs);
  const deadline = startedAt + timeoutMs;

  const attachedTabs = new Set<number>();
  let autofillUsed = false;
  let consentAccepted = false;
  let recoveredPopup = false;
  let twoStepSubmitted = false;
  let passwordSubmitted = false;
  const handledConsentKeys = new Set<string>();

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

  const getTab = async (tabId: number): Promise<ChromeTab> => {
    checkAbort();
    return withTimeout(
      deps.api.tabs.get(tabId),
      Math.min(COMMAND_TIMEOUT_MS, Math.max(500, remainingMs())),
      "login tab get",
    );
  };

  const assertNotProtected = (url: string): void => {
    if (url !== "" && (isRestrictedUrl(url) || isUrlProtected(url, deps.protectedDomains))) {
      throw new ExtensionError("protected_domain", "blocked on a protected domain or browser page");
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

  const dispatchClick = async (tabId: number, point: Point): Promise<void> => {
    await ensureAttached(tabId);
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
    await withTimeout(
      deps.api.debugger.sendCommand({ tabId }, "Input.dispatchKeyEvent", {
        type: "rawKeyDown",
        key: "Backspace",
        code: "Backspace",
        windowsVirtualKeyCode: 8,
        nativeVirtualKeyCode: 8,
      }),
      COMMAND_TIMEOUT_MS,
      "clear username keydown",
    );
    await withTimeout(
      deps.api.debugger.sendCommand({ tabId }, "Input.dispatchKeyEvent", {
        type: "keyUp",
        key: "Backspace",
        code: "Backspace",
        windowsVirtualKeyCode: 8,
        nativeVirtualKeyCode: 8,
      }),
      COMMAND_TIMEOUT_MS,
      "clear username keyup",
    );
    await withTimeout(
      deps.api.debugger.sendCommand({ tabId }, "Input.insertText", { text: hint }),
      COMMAND_TIMEOUT_MS,
      "insert account hint",
    );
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
    const { finalOrigin, finalPath } = sanitizeFinalUrlMetadata(settledUrl, deps.protectedDomains);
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
    const val = isObject(response) && isObject(response.result) ? response.result.value : undefined;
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
    probe.consentGate === null;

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
    const evalResult = evaluateConsentGate(gate, origin, canonicalOrigin, grants);
    if (evalResult.action === "handoff_material") {
      return {
        status: "handoff",
        result: await finishHandoff(tabId, "material_consent_required", url),
      };
    }
    const key = `${tabId}:${evalResult.grant.scope}:${evalResult.grant.button_label.toLowerCase()}`;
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
    await dispatchClick(tabId, { x: evalResult.button.x, y: evalResult.button.y });
    consentAccepted = true;
    await sleep(Math.min(POST_ACTION_SETTLE_MS, remainingMs()));
    return { status: "clicked" };
  };

  try {
    // 2. Already-Authenticated Fast Path (zero navigation, zero extra POST)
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
          return await finishSuccess(primaryTabId, "already_authenticated", settledInitialUrl);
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
          if (!matchesOwnerTabUrl(popupUrl, canonicalOrigin, undefined, deps.protectedDomains)) {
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

      // 3. Post-navigation origin check
      if (!matchesOwnerTabUrl(url, canonicalOrigin, undefined, deps.protectedDomains)) {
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

      // 4c. Verified Post-Auth Safe Release Gate
      if (isVerifiedSafeAuthenticated(url, probe)) {
        const outcome: "already_authenticated" | "authenticated" =
          !autofillUsed && !consentAccepted && !twoStepSubmitted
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
        return await finishHandoff(primaryTabId, "login_rejected", url);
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
        if (accountHint === undefined) {
          return await finishHandoff(primaryTabId, "no_saved_credential", url);
        }
        if (probe.submitButton === null) {
          return await finishHandoff(primaryTabId, "login_rejected", url);
        }
        await enterUsernameStep1(primaryTabId, probe.visibleUsername, accountHint);
        await dispatchClick(primaryTabId, probe.submitButton);
        twoStepSubmitted = true;
        await sleep(Math.min(POST_ACTION_SETTLE_MS, remainingMs()));
        await waitForTabLoad(primaryTabId, Math.min(3_000, remainingMs()));
        continue;
      }

      // 5b. 1-page or Step-2 password form (visible password input)
      if (probe.visiblePassword !== null) {
        let currentProbe = probe;
        const mismatchFound = (p: LoginPageProbe): boolean => {
          if (accountHint === undefined || p.visibleUsername === null) {
            return false;
          }
          const filled = p.visibleUsername.value.trim();
          return filled.length > 0 && filled.toLowerCase() !== accountHint.trim().toLowerCase();
        };

        if (mismatchFound(currentProbe)) {
          return await finishHandoff(primaryTabId, "account_picker_required", url);
        }

        // Poll boundedly for Chrome native autofill (:-webkit-autofill === true)
        const pollEnd = Math.min(deadline, now() + autofillPollMs);
        while (currentProbe.visiblePassword?.autofilled !== true && now() < pollEnd) {
          await sleep(Math.min(pollStepMs, Math.max(10, pollEnd - now())));
          checkAbort();
          const liveTab = await getTab(primaryTabId);
          const liveUrl = currentTabUrl(liveTab);
          assertNotProtected(liveUrl);
          if (!matchesOwnerTabUrl(liveUrl, canonicalOrigin, undefined, deps.protectedDomains)) {
            return await finishHandoff(primaryTabId, "wrong_origin", liveUrl);
          }
          currentProbe = await probeTab(primaryTabId).catch(() => currentProbe);
          if (currentProbe.mfaDetected) {
            return await finishHandoff(primaryTabId, "user_presence_or_mfa_required", liveUrl);
          }
          if (mismatchFound(currentProbe)) {
            return await finishHandoff(primaryTabId, "account_picker_required", liveUrl);
          }
          if (isVerifiedSafeAuthenticated(liveUrl, currentProbe)) {
            return await finishSuccess(primaryTabId, "already_authenticated", liveUrl);
          }
        }

        // At most one trusted focus click on the password input + bounded wait if still not autofilled
        if (
          currentProbe.visiblePassword !== null &&
          !currentProbe.visiblePassword.autofilled &&
          now() < deadline
        ) {
          await dispatchClick(primaryTabId, {
            x: currentProbe.visiblePassword.x,
            y: currentProbe.visiblePassword.y,
          });
          const focusEnd = Math.min(deadline, now() + focusRetryPollMs);
          while (currentProbe.visiblePassword?.autofilled !== true && now() < focusEnd) {
            await sleep(Math.min(pollStepMs, Math.max(10, focusEnd - now())));
            checkAbort();
            currentProbe = await probeTab(primaryTabId).catch(() => currentProbe);
            if (mismatchFound(currentProbe)) {
              return await finishHandoff(primaryTabId, "account_picker_required", url);
            }
          }
        }

        if (mismatchFound(currentProbe)) {
          return await finishHandoff(primaryTabId, "account_picker_required", url);
        }

        if (currentProbe.visiblePassword?.autofilled !== true) {
          return await finishHandoff(primaryTabId, "no_saved_credential", url);
        }

        // When account_hint is requested on a form showing a username field, require an exact
        // verified username match before submitting (even if Chrome filled password with empty username).
        if (
          accountHint !== undefined &&
          currentProbe.visibleUsername !== null &&
          currentProbe.visibleUsername.value.trim().toLowerCase() !==
            accountHint.trim().toLowerCase()
        ) {
          return await finishHandoff(primaryTabId, "account_picker_required", url);
        }

        if (currentProbe.submitButton === null) {
          return await finishHandoff(primaryTabId, "login_rejected", url);
        }

        await dispatchClick(primaryTabId, currentProbe.submitButton);
        passwordSubmitted = true;
        autofillUsed = true;
        await sleep(Math.min(POST_ACTION_SETTLE_MS, remainingMs()));
        await waitForTabLoad(primaryTabId, Math.min(4_000, remainingMs()));
        continue;
      }

      // Neither authenticated nor password/username/consent/MFA yet: wait boundedly for SPA render
      if (twoStepSubmitted && probe.loginRejected) {
        return await finishHandoff(primaryTabId, "login_rejected", url);
      }
      await sleep(Math.min(pollStepMs, remainingMs()));
    }

    const finalTab = await getTab(primaryTabId).catch(() => undefined);
    const finalUrl = finalTab === undefined ? "" : currentTabUrl(finalTab);
    return await finishHandoff(primaryTabId, "login_timeout", finalUrl);
  } finally {
    await detachAll();
  }
}
