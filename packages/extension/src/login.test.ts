import { describe, expect, test } from "bun:test";
import { runInNewContext } from "node:vm";
import type { RoutineConsentGrant } from "./contract.generated.ts";
import {
  type ActivePasswordFocusProbe,
  buildConsentHitTestExpression,
  type ConsentGateProbe,
  evaluateConsentGate,
  isTabSafePostHandoff,
  type LoginPageProbe,
  NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION,
  NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION,
  NON_SECRET_LOGIN_PROBE_EXPRESSION,
  NON_SECRET_PASSWORD_PRESENCE_EXPRESSION,
  NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION,
  runAuthorizedLogin,
} from "./login.ts";
import type { JsonObject, SessionLoginRequest } from "./protocol.ts";
import { FakeChrome } from "./testing/fake-chrome.ts";

const DIGEST = "a".repeat(64);
const ORIGIN = "https://app.example";

function baseRequest(overrides: Partial<SessionLoginRequest> = {}): SessionLoginRequest {
  return {
    requestId: "req-login-1",
    proof: { sessionId: "s1", generation: "gen-1", reclaimDigest: DIGEST },
    allowedOrigin: ORIGIN,
    allowedAuthOrigins: [],
    loginUrl: `${ORIGIN}/login`,
    authenticatedUrlPrefix: "/dashboard",
    tabId: undefined,
    accountHint: undefined,
    purpose: "Sign in to workspace",
    allowedRoutineConsents: [],
    timeoutMs: 5_000,
    ...overrides,
  };
}

function makeProbe(overrides: Partial<LoginPageProbe> = {}): LoginPageProbe {
  return {
    readyState: "complete",
    anyPasswordInputCount: 0,
    opaqueIframeCount: 0,
    visiblePassword: null,
    visibleUsername: null,
    lockedAccountIdentifier: null,
    lockedAccountConflict: false,
    submitButton: null,
    mfaDetected: false,
    consentGate: null,
    loginRejected: false,
    ...overrides,
  };
}

function consentGrant(overrides: Partial<RoutineConsentGrant> = {}): RoutineConsentGrant {
  return {
    origin: ORIGIN,
    scope: "workspace_session_confirm",
    expected_prompt_text: "Keep this browser session active",
    button_label: "Continue",
    decision: "allow",
    ...overrides,
  };
}

describe("login probe security invariants", () => {
  test("probe and hit-test expressions never read cookies, storage, raw HTML, or password value", () => {
    const expressions = [
      NON_SECRET_LOGIN_PROBE_EXPRESSION,
      NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION,
      NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION,
      NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION,
      NON_SECRET_PASSWORD_PRESENCE_EXPRESSION,
      buildConsentHitTestExpression(100, 200, "Continue"),
    ];
    for (const expr of expressions) {
      for (const forbidden of [
        "document.cookie",
        "localStorage",
        "sessionStorage",
        "innerHTML",
        "outerHTML",
        "Network.enable",
        "Fetch.enable",
        "DOM.enable",
        "Page.captureScreenshot",
        "getCookies",
        "getRequestPostData",
        "Runtime.getProperties",
        "defaultValue",
      ]) {
        expect(expr).not.toContain(forbidden);
      }
    }
    expect(NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION).not.toContain(".value");
    expect(NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION).not.toContain('getAttribute("value")');
    expect(NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION).not.toContain(".value");
    expect(NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION).not.toContain('getAttribute("value")');
    expect(NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION).not.toContain(".value");
    expect(NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION).not.toContain('getAttribute("value")');
    expect(NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION).toContain(":-webkit-autofill");
    expect(NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION).toContain("activeElement");
    expect(NON_SECRET_LOGIN_PROBE_EXPRESSION).toContain(":-webkit-autofill");
    expect(NON_SECRET_LOGIN_PROBE_EXPRESSION).toContain("elementFromPoint");
    expect(buildConsentHitTestExpression(100, 200, "Continue")).toContain("elementFromPoint");
  });
});

describe("evaluateConsentGate", () => {
  const safeGate: ConsentGateProbe = {
    isModal: true,
    containerText: "Workspace session check. Keep this browser session active on this device.",
    buttons: [
      { label: "Continue", x: 120, y: 200 },
      { label: "Cancel", x: 240, y: 200 },
    ],
  };

  test("authorizes click ONLY when origin, prompt text, single button, and zero material terms all hold", () => {
    const decision = evaluateConsentGate(safeGate, ORIGIN, ORIGIN, [consentGrant()]);
    expect(decision.action).toBe("click");
    if (decision.action === "click") {
      expect(decision.button).toEqual({ label: "Continue", x: 120, y: 200 });
    }
  });

  test("fails closed on empty grants, wrong origin, unmatched prompt, or ambiguous buttons", () => {
    expect(evaluateConsentGate(safeGate, ORIGIN, ORIGIN, []).action).toBe("handoff_material");
    expect(
      evaluateConsentGate(safeGate, "https://other.example", ORIGIN, [consentGrant()]).action,
    ).toBe("handoff_material");
    expect(
      evaluateConsentGate(
        { ...safeGate, containerText: "Different prompt altogether" },
        ORIGIN,
        ORIGIN,
        [consentGrant()],
      ).action,
    ).toBe("handoff_material");
    expect(
      evaluateConsentGate(
        {
          ...safeGate,
          buttons: [
            { label: "Continue", x: 100, y: 100 },
            { label: "Continue", x: 200, y: 100 },
          ],
        },
        ORIGIN,
        ORIGIN,
        [consentGrant()],
      ).action,
    ).toBe("handoff_material");
  });

  test("fails closed whenever any material-obligation or permission-elevation term appears", () => {
    for (const phrase of [
      "Confirm monthly billing payment",
      "Accept Terms of Service and Privacy Policy",
      "Grant admin access to your workspace",
      "Permanently delete account",
      "Authorize app with new permission to access your data",
      "Confirm wire transfer fee",
    ]) {
      const gate: ConsentGateProbe = {
        ...safeGate,
        containerText: `${safeGate.containerText} ${phrase}`,
      };
      expect(evaluateConsentGate(gate, ORIGIN, ORIGIN, [consentGrant()]).action).toBe(
        "handoff_material",
      );
    }
  });
});

function setupRunner(chrome: FakeChrome, popups: number[] = []) {
  // Model a foreground fixture unless a test supplied its own selection.
  const first = chrome.liveTabIds()[0];
  if (first !== undefined && ![...chrome.tabs.values()].some((tab) => tab.active)) {
    const tab = chrome.tabs.get(first);
    if (tab !== undefined) tab.active = true;
  }
  const closedTabs: number[] = [];
  const detachedTabs: number[] = [];
  return {
    closedTabs,
    detachedTabs,
    deps: {
      api: chrome.api,
      ownedTabIds: () => chrome.liveTabIds(),
      ownsLiveTab: (tab: { id?: number; pinned?: boolean }) =>
        tab.id !== undefined && !tab.pinned && chrome.tabs.has(tab.id),
      protectedDomains: ["bank.example"],
      signal: new AbortController().signal,
      detachStrict: async (tabId: number) => {
        detachedTabs.push(tabId);
        await chrome.api.debugger.detach({ tabId });
      },
      getSpawnedPopupTabs: () => [...popups],
      closeTab: async (tabId: number) => {
        closedTabs.push(tabId);
        const idx = popups.indexOf(tabId);
        if (idx >= 0) {
          popups.splice(idx, 1);
        }
        await chrome.api.tabs.remove([tabId]).catch(() => undefined);
      },
      sleep: async () => undefined,
      pollStepMs: 1,
      autofillPollMs: 5,
      focusRetryPollMs: 5,
    },
  };
}

describe("runAuthorizedLogin state machine", () => {
  test("takes already_authenticated fast path with zero navigation and strips query secrets", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab(`${ORIGIN}/dashboard/home?token=do-not-leak#frag`);
    chrome.respondToCommand = (method) =>
      method === "Runtime.evaluate" ? { result: { value: makeProbe() } } : {};

    const { deps, detachedTabs } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(
      baseRequest({ accountHint: "synth-alice@corp.example" }),
      tabId,
      false,
      deps,
    );
    expect(report.outcome).toBe("already_authenticated");
    expect(report.autofill_used).toBe(false);
    expect(report.final_origin).toBe(ORIGIN);
    expect(report.final_path).toBe("/dashboard/home");
    expect(JSON.stringify(report)).not.toContain("do-not-leak");
    expect(JSON.stringify(report)).not.toContain("synth-alice");
    expect(chrome.log.filter((entry) => entry.startsWith("navigate:"))).toEqual([]);
    expect(chrome.attached.size).toBe(0);
    expect(detachedTabs).toContain(tabId);
  });

  test("submits natively autofilled 1-page form via trusted mouse click and verifies post-auth gate", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        const tab = chrome.tabs.get(tabId);
        if (tab !== undefined) {
          tab.url = `${ORIGIN}/dashboard?session=secret-cookie-val`;
        }
        return {};
      }
      if (method === "Runtime.evaluate") {
        const url = chrome.tabs.get(tabId)?.url ?? "";
        if (url.includes("/dashboard")) {
          return { result: { value: makeProbe() } };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: true, x: 100, y: 120 },
              visibleUsername: { value: "synth-alice", x: 100, y: 80 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, deps);
    expect(report.outcome).toBe("authenticated");
    expect(report.autofill_used).toBe(true);
    expect(report.final_origin).toBe(ORIGIN);
    expect(report.final_path).toBe("/dashboard");
    expect(JSON.stringify(report)).not.toContain("secret-cookie-val");
    expect(chrome.commands.some((cmd) => cmd.method === "Network.enable")).toBe(false);
    expect(chrome.commands.some((cmd) => cmd.method === "Fetch.enable")).toBe(false);
    expect(chrome.attached.size).toBe(0);
  });

  test("fails closed with account_picker_required on 1-page multi-account mismatch without clicking submit", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    chrome.respondToCommand = (method) => {
      if (method === "Runtime.evaluate") {
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: true, x: 100, y: 120 },
              visibleUsername: { value: "synth-alice", x: 100, y: 80 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const { deps } = setupRunner(chrome);
    const { report, handoffMessage } = await runAuthorizedLogin(
      baseRequest({ accountHint: "synth-bob" }),
      tabId,
      true,
      deps,
    );
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("account_picker_required");
    expect(report.autofill_used).toBe(false);
    expect(handoffMessage).toBeDefined();
    expect(handoffMessage).not.toContain("synth-bob");
    expect(chrome.commands.some((cmd) => cmd.method === "Input.dispatchMouseEvent")).toBe(false);
    expect(chrome.commands.some((cmd) => cmd.method === "Input.insertText")).toBe(false);
    expect(chrome.attached.size).toBe(0);
  });

  test("fails closed with account_picker_required when account_hint is set but autofilled username is empty", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    chrome.respondToCommand = (method) =>
      method === "Runtime.evaluate"
        ? {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: true, x: 100, y: 120 },
                visibleUsername: { value: "", x: 100, y: 80 },
                submitButton: { x: 100, y: 180 },
              }),
            },
          }
        : {};

    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(
      baseRequest({ accountHint: "synth-bob" }),
      tabId,
      true,
      deps,
    );
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("account_picker_required");
    expect(report.autofill_used).toBe(false);
    expect(chrome.commands.some((cmd) => cmd.method === "Input.dispatchMouseEvent")).toBe(false);
  });

  test("hands off when material terms appear after username entry and before submit", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    let entered = false;
    let submits = 0;
    chrome.respondToCommand = (method, params) => {
      if (method === "Input.insertText") entered = true;
      if (
        method === "Input.dispatchMouseEvent" &&
        params.type === "mouseReleased" &&
        params.y === 160
      )
        submits++;
      if (method !== "Runtime.evaluate") return {};
      return {
        result: {
          value: makeProbe({
            visibleUsername: { value: "", x: 100, y: 80 },
            submitButton: entered ? null : { x: 100, y: 160 },
            consentGate: entered ? { isModal: true, containerText: "payment", buttons: [] } : null,
          }),
        },
      };
    };
    const { report } = await runAuthorizedLogin(
      baseRequest({ accountHint: "synthetic" }),
      tabId,
      true,
      setupRunner(chrome).deps,
    );
    expect(entered).toBe(true);
    expect(submits).toBe(0);
    expect(report.handoff_reason).toBe("material_consent_required");
    expect(report.consent_accepted).toBe(false);
  });

  test("completes 2-step username-then-password flow with account_hint and native autofill", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    let step = 1;
    let typedUser = "";
    chrome.respondToCommand = (method, params) => {
      if (method === "Input.insertText") {
        typedUser = String(params.text ?? "");
        return {};
      }
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        if (step === 1 && params.y === 160) {
          step = 2;
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) {
            tab.url = `${ORIGIN}/login/password`;
          }
        } else if (step === 2 && params.y === 200) {
          step = 3;
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) {
            tab.url = `${ORIGIN}/dashboard`;
          }
        }
        return {};
      }
      if (method === "Runtime.evaluate") {
        if (step === 1) {
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 0,
                visibleUsername: { value: "", x: 100, y: 80 },
                submitButton: { x: 100, y: 160 },
              }),
            },
          };
        }
        if (step === 2) {
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: typedUser === "synth-bob", x: 100, y: 120 },
                visibleUsername: { value: typedUser, x: 100, y: 80 },
                submitButton: { x: 100, y: 200 },
              }),
            },
          };
        }
        return { result: { value: makeProbe() } };
      }
      return {};
    };

    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(
      baseRequest({ accountHint: "synth-bob" }),
      tabId,
      true,
      deps,
    );
    expect(typedUser).toBe("synth-bob");
    expect(report.outcome).toBe("authenticated");
    expect(report.autofill_used).toBe(true);
    expect(report.final_path).toBe("/dashboard");
  });

  test("fails closed with no_saved_credential when password is never natively autofilled", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    let nowMs = 1_000;
    chrome.respondToCommand = (method) => {
      if (method === "Runtime.evaluate") {
        nowMs += 200;
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: false, x: 100, y: 120 },
              visibleUsername: { value: "", x: 100, y: 80 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, {
      ...deps,
      now: () => nowMs,
    });
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("no_saved_credential");
    expect(report.autofill_used).toBe(false);
    // At most one focus click on password input, never a submit click at y=180
    const clicks = chrome.commands.filter(
      (cmd) => cmd.method === "Input.dispatchMouseEvent" && cmd.params.type === "mouseReleased",
    );
    expect(clicks.every((cmd) => cmd.params.y !== 180)).toBe(true);
    expect(chrome.attached.size).toBe(0);
  });

  test("fails closed on MFA/OTP prompt, material consent, wrong origin, and password-bearing post-auth page", async () => {
    // 1. MFA
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      chrome.respondToCommand = () => ({
        result: { value: makeProbe({ mfaDetected: true }) },
      });
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, deps);
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("user_presence_or_mfa_required");
    }

    // 2. Material consent -> zero click
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      chrome.respondToCommand = () => ({
        result: {
          value: makeProbe({
            consentGate: {
              isModal: true,
              containerText: "Accept Terms of Service and confirm subscription payment",
              buttons: [{ label: "Continue", x: 100, y: 200 }],
            },
          }),
        },
      });
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({ allowedRoutineConsents: [consentGrant()] }),
        tabId,
        true,
        deps,
      );
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("material_consent_required");
      expect(report.consent_accepted).toBe(false);
      expect(chrome.commands.some((cmd) => cmd.method === "Input.dispatchMouseEvent")).toBe(false);
    }

    // 3. Wrong origin redirect
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      const origUpdate = chrome.api.tabs.update;
      chrome.api.tabs.update = async (id, opts) => {
        await origUpdate(id, { ...opts, url: "https://other-idp.example/login" });
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, deps);
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("wrong_origin");
    }

    // 4. URL matches authenticated_url_prefix BUT still contains a password input -> fails closed!
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      chrome.respondToCommand = (method, params) => {
        if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) {
            tab.url = `${ORIGIN}/dashboard`;
          }
          return {};
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: true, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, deps);
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("login_rejected");
    }
  });

  test("handles explicit routine consent inside a spawned login popup and closes lingering popup on auth", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    const popups: number[] = [];
    let popupId = -1;
    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        // Primary submit opens login popup
        if (params.y === 180 && popupId === -1) {
          popupId = chrome.openUserTab(`${ORIGIN}/popup-consent`);
          popups.push(popupId);
        }
        // Consent click inside popup navigates opener to /dashboard while popup lingers
        if (params.y === 240) {
          const primary = chrome.tabs.get(tabId);
          if (primary !== undefined) {
            primary.url = `${ORIGIN}/dashboard`;
          }
          const popup = chrome.tabs.get(popupId);
          if (popup !== undefined) {
            popup.url = `${ORIGIN}/popup-done`;
          }
        }
        return {};
      }
      if (method === "Runtime.evaluate") {
        if (String(params.expression ?? "").includes("oxi-consent-hit-test")) {
          return { result: { value: { ok: true, reason: "ok", label: "Continue" } } };
        }
        const lastTarget = chrome.commands.at(-1)?.target.tabId;
        const url = chrome.tabs.get(lastTarget ?? tabId)?.url ?? "";
        if (url.includes("/popup-consent")) {
          return {
            result: {
              value: makeProbe({
                consentGate: {
                  isModal: false,
                  containerText: "Keep this browser session active for this workspace",
                  buttons: [{ label: "Continue", x: 120, y: 240 }],
                },
              }),
            },
          };
        }
        if (url.includes("/dashboard")) {
          return { result: { value: makeProbe() } };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: true, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const { deps, closedTabs } = setupRunner(chrome, popups);
    const { report } = await runAuthorizedLogin(
      baseRequest({ allowedRoutineConsents: [consentGrant()] }),
      tabId,
      true,
      deps,
    );
    expect(report.outcome).toBe("authenticated");
    expect(report.autofill_used).toBe(true);
    expect(report.consent_accepted).toBe(true);
    expect(report.recovered_popup).toBe(true);
    expect(report.tab_id).toBe(tabId);
    expect(closedTabs).toContain(popupId);
    expect(chrome.tabs.has(popupId)).toBe(false);
    expect(chrome.attached.size).toBe(0);
  });

  test("rejects protected domain login_url fail-closed", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    const { deps } = setupRunner(chrome);
    let caught: unknown;
    try {
      await runAuthorizedLogin(
        baseRequest({
          allowedOrigin: "https://bank.example",
          loginUrl: "https://bank.example/login",
        }),
        tabId,
        true,
        deps,
      );
    } catch (error) {
      caught = error;
    }
    expect((caught as { code?: string } | undefined)?.code).toBe("protected_domain");
  });

  test("fails closed with login_timeout when deadline expires", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    let nowMs = 1_000;
    chrome.respondToCommand = (method) => {
      if (method === "Runtime.evaluate") {
        nowMs += 400;
        return { result: { value: makeProbe({ readyState: "loading" }) } };
      }
      return {} as JsonObject;
    };
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest({ timeoutMs: 1_000 }), tabId, true, {
      ...deps,
      now: () => nowMs,
    });
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("login_timeout");
    expect(chrome.attached.size).toBe(0);
  });

  test("fails closed on inline non-modal material consent on authenticated_url_prefix (container and button)", async () => {
    for (const gate of [
      {
        isModal: false,
        containerText: "Accept Terms of Service and monthly payment billing to continue",
        buttons: [{ label: "Continue", x: 100, y: 180 }],
      },
      {
        isModal: false,
        containerText: "Confirm workspace setup",
        buttons: [{ label: "Confirm Purchase", x: 100, y: 180 }],
      },
    ]) {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab(`${ORIGIN}/dashboard`);
      chrome.respondToCommand = (method) =>
        method === "Runtime.evaluate"
          ? { result: { value: makeProbe({ consentGate: gate }) } }
          : {};
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({ allowedRoutineConsents: [consentGrant()] }),
        tabId,
        false,
        deps,
      );
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("material_consent_required");
      expect(report.consent_accepted).toBe(false);
      expect(chrome.commands.some((cmd) => cmd.method === "Input.dispatchMouseEvent")).toBe(false);
    }
  });

  test("handles inline non-modal routine consent matching an explicit grant on authenticated_url_prefix", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab(`${ORIGIN}/dashboard`);
    let accepted = false;
    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        accepted = true;
        return {};
      }
      if (method === "Runtime.evaluate") {
        if (String(params.expression ?? "").includes("oxi-consent-hit-test")) {
          return { result: { value: { ok: true, reason: "ok", label: "Continue" } } };
        }
        return {
          result: {
            value: makeProbe({
              consentGate: accepted
                ? null
                : {
                    isModal: false,
                    containerText: "Keep this browser session active for workspace tools",
                    buttons: [{ label: "Continue", x: 100, y: 180 }],
                  },
            }),
          },
        };
      }
      return {};
    };
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(
      baseRequest({ allowedRoutineConsents: [consentGrant()] }),
      tabId,
      false,
      deps,
    );
    expect(report.outcome).toBe("authenticated");
    expect(report.consent_accepted).toBe(true);
    expect(accepted).toBe(true);
  });

  describe("inline routine consent across login origins", () => {
    const idpOrigin = "https://idp.example";
    const idpGrant = consentGrant({ origin: idpOrigin });

    async function runPrompts(secondOrigin: string, allowedRoutineConsents: RoutineConsentGrant[]) {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      const clickedOrigins: string[] = [];
      chrome.respondToCommand = (method, params) => {
        const tab = chrome.tabs.get(tabId);
        if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased" && tab?.url) {
          clickedOrigins.push(new URL(tab.url).origin);
          tab.url = clickedOrigins.length === 1 ? `${secondOrigin}/confirm` : `${ORIGIN}/dashboard`;
        }
        if (method === "Runtime.evaluate") {
          if (String(params.expression ?? "").includes("oxi-consent-hit-test")) {
            return { result: { value: { ok: true, reason: "ok", label: "Continue" } } };
          }
          const consentGate =
            tab?.url === `${ORIGIN}/dashboard`
              ? null
              : {
                  isModal: false,
                  containerText: "Keep this browser session active",
                  buttons: [{ label: "Continue", x: 100, y: 180 }],
                };
          return { result: { value: makeProbe({ consentGate }) } };
        }
        return {};
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          loginUrl: `${idpOrigin}/login`,
          allowedAuthOrigins: [idpOrigin],
          allowedRoutineConsents,
        }),
        tabId,
        true,
        deps,
      );
      return { report, clickedOrigins };
    }

    test("clicks identical prompts once per granted origin in the same tab", async () => {
      const { report, clickedOrigins } = await runPrompts(ORIGIN, [idpGrant, consentGrant()]);
      expect(clickedOrigins).toEqual([idpOrigin, ORIGIN]);
      expect(report.outcome).toBe("authenticated");
      expect(report.consent_accepted).toBe(true);
    });

    test("hands off a repeated prompt on another path of the same origin", async () => {
      const { report, clickedOrigins } = await runPrompts(idpOrigin, [idpGrant]);
      expect(clickedOrigins).toEqual([idpOrigin]);
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("material_consent_required");
    });

    test("never clicks on an allowed login origin with only another origin's grant", async () => {
      const { report, clickedOrigins } = await runPrompts(ORIGIN, [consentGrant()]);
      expect(clickedOrigins).toEqual([]);
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("material_consent_required");
      expect(report.consent_accepted).toBe(false);
    });
  });

  test("fails closed on unmatched inline consent on authenticated_url_prefix even without material keywords", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab(`${ORIGIN}/dashboard`);
    chrome.respondToCommand = (method) =>
      method === "Runtime.evaluate"
        ? {
            result: {
              value: makeProbe({
                consentGate: {
                  isModal: false,
                  containerText: "Review and approve external workspace connector sync",
                  buttons: [{ label: "Approve", x: 100, y: 180 }],
                },
              }),
            },
          }
        : {};
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, false, deps);
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("material_consent_required");
    expect(report.consent_accepted).toBe(false);
    expect(chrome.commands.some((cmd) => cmd.method === "Input.dispatchMouseEvent")).toBe(false);
  });

  test("fails closed without clicking when click-time hit-test detects an overlay covering a granted consent button", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab(`${ORIGIN}/dashboard`);
    chrome.respondToCommand = (method, params) => {
      if (method === "Runtime.evaluate") {
        if (String(params.expression ?? "").includes("oxi-consent-hit-test")) {
          return { result: { value: { ok: false, reason: "transparent_overlay", label: "" } } };
        }
        return {
          result: {
            value: makeProbe({
              consentGate: {
                isModal: true,
                containerText: "Keep this browser session active for workspace tools",
                buttons: [{ label: "Continue", x: 100, y: 180 }],
              },
            }),
          },
        };
      }
      return {};
    };
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(
      baseRequest({ allowedRoutineConsents: [consentGrant()] }),
      tabId,
      false,
      deps,
    );
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("material_consent_required");
    expect(report.consent_accepted).toBe(false);
    expect(chrome.commands.some((cmd) => cmd.method === "Input.dispatchMouseEvent")).toBe(false);
  });

  test("fails closed when authenticated_url_prefix carries an uninspectable opaque/cross-origin iframe", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        const tab = chrome.tabs.get(tabId);
        if (tab !== undefined) {
          tab.url = `${ORIGIN}/dashboard`;
        }
        return {};
      }
      if (method === "Runtime.evaluate") {
        const url = chrome.tabs.get(tabId)?.url ?? "";
        if (url.includes("/dashboard")) {
          return {
            result: {
              value: makeProbe({ anyPasswordInputCount: 0, opaqueIframeCount: 1 }),
            },
          };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: true, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, deps);
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("login_rejected");
    expect(chrome.attached.size).toBe(0);
  });

  for (const scenario of [
    "restore",
    "user tab",
    "user window",
    "switch away",
    "switch away and back",
    "switch windows",
    "activation rejected",
    "prior pinned",
  ]) {
    test(`login focus ownership: ${scenario}`, async () => {
      const chrome = new FakeChrome();
      const primary = chrome.openUserTab("about:blank");
      const prior = chrome.openUserTab("about:blank");
      const later = chrome.openUserTab("about:blank");
      await chrome.api.tabs.update(prior, { active: true });
      if (scenario === "user window") chrome.focusedWindowId = 2;
      const owned = scenario === "user tab" ? [primary] : [primary, prior];
      const { deps } = setupRunner(chrome);
      const update = chrome.api.tabs.update;
      const get = chrome.api.tabs.get;
      const reads: number[] = [];
      chrome.api.tabs.get = async (id) => {
        reads.push(id);
        return get(id);
      };
      const changes: number[] = [];
      const query = chrome.api.tabs.query;
      let globalQueries = 0;
      chrome.api.tabs.query = async (filter) => {
        globalQueries++;
        return query(filter);
      };
      chrome.api.tabs.update = async (id, options) => {
        if (options.active) {
          changes.push(id);
          if (scenario === "activation rejected") throw new Error("activation refused");
        }
        await update(id, options);
      };
      let nowMs = 0;
      chrome.respondToCommand = (method) => {
        if (method !== "Runtime.evaluate") return {};
        nowMs += 5;
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: false, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      };
      const { report } = await runAuthorizedLogin(baseRequest(), primary, false, {
        ...deps,
        now: () => nowMs,
        ownedTabIds: () => owned,
        ownsLiveTab: (tab) => tab.id !== undefined && owned.includes(tab.id) && !tab.pinned,
        detachStrict: async (id) => {
          await deps.detachStrict(id);
          if (scenario.startsWith("switch away")) await update(later, { active: true });
          if (scenario === "switch away and back") await update(primary, { active: true });
          if (scenario === "switch windows") await chrome.api.windows.update(2, { focused: true });
          if (scenario === "prior pinned") await update(prior, { pinned: true });
        },
      });
      expect(report.outcome).toBe("owner_handoff_required");
      expect(globalQueries).toBe(0);
      expect(reads.every((id) => owned.includes(id))).toBe(true);
      const untouched = scenario === "user tab" || scenario === "user window";
      expect(changes).toEqual(
        scenario === "restore" ? [primary, prior] : untouched ? [] : [primary],
      );
      expect(chrome.focusedWindowId).toBe(
        scenario === "user window" || scenario === "switch windows" ? 2 : 1,
      );
      expect(chrome.commands.some((cmd) => cmd.method === "Page.bringToFront")).toBe(false);
      expect(chrome.focusEvents.tabActivated.listenerCount).toBe(0);
      expect(chrome.focusEvents.windowFocusChanged.listenerCount).toBe(0);
    });
  }

  test("selects single saved credential via native Views popup sequence without reading password", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    let nowMs = 1_000;
    let focused = false;
    let popupIndex = -1; // -1 closed, 0 cred#1, 1 "Manage passwords..."
    let committed = false;
    const keySequence: string[] = [];

    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        if (params.y === 120) {
          focused = true;
          popupIndex = -1;
        } else if (params.y === 180 && committed) {
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) {
            tab.url = `${ORIGIN}/dashboard`;
          }
        }
        return {};
      }
      if (method === "Input.dispatchKeyEvent" && params.type === "rawKeyDown") {
        const key = String(params.key ?? "");
        keySequence.push(key);
        if (key === "ArrowDown") {
          popupIndex += 1;
        } else if (key === "ArrowUp") {
          popupIndex -= 1;
        } else if (key === "Enter" && popupIndex === 0 && focused) {
          committed = true;
        } else if (key === "Escape") {
          popupIndex = -1;
        }
        return {};
      }
      if (method === "Runtime.evaluate") {
        nowMs += 20;
        const expr = String(params.expression ?? "");
        const autofilled = committed || popupIndex === 0;
        if (expr.includes("oxi-active-password-focus-probe")) {
          const focusState: ActivePasswordFocusProbe = {
            present: true,
            focused,
            autofilled,
            readyState: "complete",
          };
          return { result: { value: focusState } };
        }
        const url = chrome.tabs.get(tabId)?.url ?? "";
        if (url.includes("/dashboard")) {
          return { result: { value: makeProbe() } };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, {
      ...deps,
      now: () => nowMs,
    });
    expect(keySequence).toEqual(["ArrowDown", "ArrowDown", "ArrowUp", "Enter", "Escape"]);
    expect(report.outcome).toBe("authenticated");
    expect(report.autofill_used).toBe(true);
    expect(report.final_path).toBe("/dashboard");
    expect(chrome.attached.size).toBe(0);
  });

  test("fails closed with account_picker_required when native Views popup has >= 2 saved credentials", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    let nowMs = 1_000;
    let focused = false;
    let popupIndex = -1; // 0 cred#1, 1 cred#2, 2 manage
    const keySequence: string[] = [];

    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        if (params.y === 120) {
          focused = true;
        }
        return {};
      }
      if (method === "Input.dispatchKeyEvent" && params.type === "rawKeyDown") {
        const key = String(params.key ?? "");
        keySequence.push(key);
        if (key === "ArrowDown") {
          popupIndex += 1;
        } else if (key === "Escape") {
          popupIndex = -1;
        }
        return {};
      }
      if (method === "Runtime.evaluate") {
        nowMs += 20;
        const autofilled = popupIndex === 0 || popupIndex === 1;
        if (String(params.expression ?? "").includes("oxi-active-password-focus-probe")) {
          return {
            result: {
              value: { present: true, focused, autofilled, readyState: "complete" },
            },
          };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, {
      ...deps,
      now: () => nowMs,
    });
    expect(keySequence).toEqual(["ArrowDown", "ArrowDown", "Escape"]);
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("account_picker_required");
    expect(report.autofill_used).toBe(false);
    const submitClicks = chrome.commands.filter(
      (cmd) => cmd.method === "Input.dispatchMouseEvent" && cmd.params.y === 180,
    );
    expect(submitClicks).toEqual([]);
  });

  test("fails closed with no_saved_credential and zero Enter when native Views popup has 0 credentials", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    let nowMs = 1_000;
    let focused = false;
    const keySequence: string[] = [];

    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        if (params.y === 120) {
          focused = true;
        }
        return {};
      }
      if (method === "Input.dispatchKeyEvent" && params.type === "rawKeyDown") {
        keySequence.push(String(params.key ?? ""));
        return {};
      }
      if (method === "Runtime.evaluate") {
        nowMs += 20;
        if (String(params.expression ?? "").includes("oxi-active-password-focus-probe")) {
          return {
            result: {
              value: { present: true, focused, autofilled: false, readyState: "complete" },
            },
          };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: false, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, {
      ...deps,
      now: () => nowMs,
    });
    expect(keySequence).toEqual(["ArrowDown", "Escape"]);
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("no_saved_credential");
    expect(report.autofill_used).toBe(false);
  });

  test("fails closed without repeated key events on focus loss at Step A, Step B, Step C, or Step D", async () => {
    // Focus stolen immediately on click (Step A) -> ZERO key events!
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      let nowMs = 1_000;
      const keys: string[] = [];
      chrome.respondToCommand = (method, params) => {
        if (method === "Input.dispatchKeyEvent" && params.type === "rawKeyDown") {
          keys.push(String(params.key ?? ""));
        }
        if (method === "Runtime.evaluate") {
          nowMs += 20;
          if (String(params.expression ?? "").includes("oxi-active-password-focus-probe")) {
            return {
              result: {
                value: { present: true, focused: false, autofilled: false, readyState: "complete" },
              },
            };
          }
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: false, x: 100, y: 120 },
                submitButton: { x: 100, y: 180 },
              }),
            },
          };
        }
        return {};
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, {
        ...deps,
        now: () => nowMs,
      });
      expect(keys).toEqual([]);
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("no_saved_credential");
    }

    // Focus lost after ArrowDown #1 (Step B) -> stops after 1 ArrowDown, zero Enter/ArrowUp
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      let nowMs = 1_000;
      const keys: string[] = [];
      let focusCalls = 0;
      chrome.respondToCommand = (method, params) => {
        if (method === "Input.dispatchKeyEvent" && params.type === "rawKeyDown") {
          keys.push(String(params.key ?? ""));
        }
        if (method === "Runtime.evaluate") {
          nowMs += 20;
          if (String(params.expression ?? "").includes("oxi-active-password-focus-probe")) {
            focusCalls += 1;
            return {
              result: {
                value: {
                  present: true,
                  focused: focusCalls === 1,
                  autofilled: false,
                  readyState: "complete",
                },
              },
            };
          }
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: false, x: 100, y: 120 },
                submitButton: { x: 100, y: 180 },
              }),
            },
          };
        }
        return {};
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, {
        ...deps,
        now: () => nowMs,
      });
      expect(keys).toEqual(["ArrowDown"]);
      expect(report.handoff_reason).toBe("no_saved_credential");
    }

    // Step D ArrowUp returns autofilled=false (uncertain popup) -> sends Escape, NEVER Enter!
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      let nowMs = 1_000;
      const keys: string[] = [];
      let focusCalls = 0;
      chrome.respondToCommand = (method, params) => {
        if (method === "Input.dispatchKeyEvent" && params.type === "rawKeyDown") {
          keys.push(String(params.key ?? ""));
        }
        if (method === "Runtime.evaluate") {
          nowMs += 20;
          if (String(params.expression ?? "").includes("oxi-active-password-focus-probe")) {
            focusCalls += 1;
            // 1: after click (false), 2: after ArrowDown#1 (true), 3: after ArrowDown#2 (false), 4: after ArrowUp (false -> uncertain!)
            return {
              result: {
                value: {
                  present: true,
                  focused: true,
                  autofilled: focusCalls === 2,
                  readyState: "complete",
                },
              },
            };
          }
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: false, x: 100, y: 120 },
                submitButton: { x: 100, y: 180 },
              }),
            },
          };
        }
        return {};
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, {
        ...deps,
        now: () => nowMs,
      });
      expect(keys).toEqual(["ArrowDown", "ArrowDown", "ArrowUp", "Escape"]);
      expect(report.handoff_reason).toBe("account_picker_required");
    }
  });

  test("fails closed with user_presence_or_mfa_required when OS presence cancels autofill after Enter+Escape", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    let nowMs = 1_000;
    let popupIndex = -1;
    const keys: string[] = [];

    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchKeyEvent" && params.type === "rawKeyDown") {
        const key = String(params.key ?? "");
        keys.push(key);
        if (key === "ArrowDown") {
          popupIndex += 1;
        } else if (key === "ArrowUp") {
          popupIndex -= 1;
        } else if (key === "Enter" || key === "Escape") {
          // Simulate OS biometric/keyring cancellation: Enter does NOT commit autofill.
          popupIndex = -1;
        }
        return {};
      }
      if (method === "Runtime.evaluate") {
        nowMs += 20;
        if (String(params.expression ?? "").includes("oxi-active-password-focus-probe")) {
          return {
            result: {
              value: {
                present: true,
                focused: true,
                autofilled: popupIndex === 0,
                readyState: "complete",
              },
            },
          };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: false, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, true, {
      ...deps,
      now: () => nowMs,
    });
    expect(keys).toEqual(["ArrowDown", "ArrowDown", "ArrowUp", "Enter", "Escape"]);
    expect(report.outcome).toBe("owner_handoff_required");
    expect(report.handoff_reason).toBe("user_presence_or_mfa_required");
    expect(report.autofill_used).toBe(false);
    expect(
      chrome.commands.some(
        (cmd) => cmd.method === "Input.dispatchMouseEvent" && cmd.params.y === 180,
      ),
    ).toBe(false);
  });

  test("fails closed with account_picker_required on lockedAccountIdentifier mismatch or conflict before clicking", async () => {
    for (const override of [
      { lockedAccountIdentifier: "synth-alice@corp.example", lockedAccountConflict: false },
      { lockedAccountIdentifier: "synth-bob@corp.example", lockedAccountConflict: true },
    ]) {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      chrome.respondToCommand = (method) =>
        method === "Runtime.evaluate"
          ? {
              result: {
                value: makeProbe({
                  anyPasswordInputCount: 1,
                  visiblePassword: { autofilled: false, x: 100, y: 120 },
                  submitButton: { x: 100, y: 180 },
                  ...override,
                }),
              },
            }
          : {};
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({ accountHint: "synth-bob@corp.example" }),
        tabId,
        true,
        deps,
      );
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("account_picker_required");
      expect(report.autofill_used).toBe(false);
      expect(chrome.commands.some((cmd) => cmd.method === "Input.dispatchMouseEvent")).toBe(false);
      expect(chrome.commands.some((cmd) => cmd.method === "Input.dispatchKeyEvent")).toBe(false);
    }
  });

  test("permits bounded allowed_auth_origins cross-origin reauth and rejects unlisted third-party redirect", async () => {
    const idpOrigin = "https://accounts.example";
    // 1. Valid app -> idp -> app cross-origin reauth
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      const origUpdate = chrome.api.tabs.update;
      chrome.api.tabs.update = async (id, opts) => {
        await origUpdate(id, { ...opts, url: `${idpOrigin}/reauth` });
      };
      chrome.respondToCommand = (method, params) => {
        if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) {
            tab.url = `${ORIGIN}/dashboard`;
          }
          return {};
        }
        if (method === "Runtime.evaluate") {
          const url = chrome.tabs.get(tabId)?.url ?? "";
          if (url.startsWith(`${ORIGIN}/dashboard`)) {
            return { result: { value: makeProbe() } };
          }
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: true, x: 100, y: 120 },
                lockedAccountIdentifier: "synth-bob@corp.example",
                submitButton: { x: 100, y: 180 },
              }),
            },
          };
        }
        return {};
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          allowedAuthOrigins: [idpOrigin],
          accountHint: "synth-bob@corp.example",
        }),
        tabId,
        true,
        deps,
      );
      expect(report.outcome).toBe("authenticated");
      expect(report.final_origin).toBe(ORIGIN);
      expect(report.final_path).toBe("/dashboard");
      expect(report.autofill_used).toBe(true);
    }

    // 2. Unlisted 3rd-party redirect fails closed with wrong_origin even when allowedAuthOrigins is set
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      const origUpdate = chrome.api.tabs.update;
      chrome.api.tabs.update = async (id, opts) => {
        await origUpdate(id, { ...opts, url: "https://unlisted-third-party.example/phish" });
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({ allowedAuthOrigins: [idpOrigin] }),
        tabId,
        true,
        deps,
      );
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("wrong_origin");
    }

    // 3. RoutineConsentGrant bound to idpOrigin works ONLY on idpOrigin, never bleeds to ORIGIN
    const idpGate: ConsentGateProbe = {
      isModal: true,
      containerText: "Keep this browser session active",
      buttons: [{ label: "Continue", x: 100, y: 200 }],
    };
    const idpGrant = consentGrant({ origin: idpOrigin });
    expect(evaluateConsentGate(idpGate, idpOrigin, ORIGIN, [idpGrant], [idpOrigin]).action).toBe(
      "click",
    );
    expect(evaluateConsentGate(idpGate, ORIGIN, ORIGIN, [idpGrant], [idpOrigin]).action).toBe(
      "handoff_material",
    );
  });
});

describe("isTabSafePostHandoff", () => {
  test("requires expected post-auth URL scope, zero passwords, and zero opaque iframes", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab(`${ORIGIN}/login`);
    const scope = {
      canonicalOrigin: ORIGIN,
      normalizedAuthPrefix: `${ORIGIN}/dashboard`,
    };
    const detachStrict = async (id: number) => {
      await chrome.api.debugger.detach({ tabId: id });
    };

    chrome.respondToCommand = () => ({
      result: { value: { readyState: "complete", anyPasswordInputCount: 0, opaqueIframeCount: 0 } },
    });

    // Wrong path (/login instead of /dashboard) -> fails closed even with 0 passwords!
    expect(
      await isTabSafePostHandoff(chrome.api, tabId, ["bank.example"], detachStrict, scope),
    ).toBe(false);

    // Move to /dashboard, but page carries an uninspectable cross-origin/opaque iframe -> fails closed!
    const tab = chrome.tabs.get(tabId);
    if (tab !== undefined) {
      tab.url = `${ORIGIN}/dashboard/home`;
    }
    chrome.respondToCommand = () => ({
      result: { value: { readyState: "complete", anyPasswordInputCount: 0, opaqueIframeCount: 1 } },
    });
    expect(
      await isTabSafePostHandoff(chrome.api, tabId, ["bank.example"], detachStrict, scope),
    ).toBe(false);

    // /dashboard with 0 passwords and 0 opaque iframes -> safe!
    chrome.respondToCommand = () => ({
      result: { value: { readyState: "complete", anyPasswordInputCount: 0, opaqueIframeCount: 0 } },
    });
    expect(
      await isTabSafePostHandoff(chrome.api, tabId, ["bank.example"], detachStrict, scope),
    ).toBe(true);
    expect(chrome.attached.size).toBe(0);
  });
});

interface MockDomInput {
  readonly tagName: "INPUT";
  readonly type: string;
  readonly value: string;
  readonly form: object | null;
  readonly attrs: Record<string, string>;
  readonly autofilled?: boolean;
  readonly ownerDocument: {
    readonly defaultView: {
      getComputedStyle(): { display: string; visibility: string; opacity: string };
    };
  };
  getAttribute(name: string): string | null;
  getBoundingClientRect(): { left: number; top: number; width: number; height: number };
  matches(selector: string): boolean;
  closest(): null;
}

function makeMockDomDocument(
  inputs: readonly {
    type?: string;
    value: string;
    attrs?: Record<string, string>;
    form?: object | null;
    autofilled?: boolean;
  }[],
): object {
  const defaultView = {
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
  };
  const ownerDocument = { defaultView };
  const domInputs: MockDomInput[] = inputs.map((spec, idx) => {
    const attrs = spec.attrs ?? {};
    return {
      tagName: "INPUT",
      type: spec.type ?? "text",
      value: spec.value,
      form: spec.form ?? null,
      attrs,
      ...(spec.autofilled === undefined ? {} : { autofilled: spec.autofilled }),
      ownerDocument,
      getAttribute: (name: string) =>
        attrs[name] ?? (name === "type" ? (spec.type ?? "text") : null),
      getBoundingClientRect: () => ({ left: 10, top: 20 + idx * 40, width: 200, height: 30 }),
      matches: (selector: string) =>
        selector === ":-webkit-autofill" ? spec.autofilled === true : false,
      closest: () => null,
    };
  });
  return {
    readyState: "complete",
    body: { innerText: "" },
    querySelector: () => null,
    querySelectorAll: (selector: string) => (selector === "input" ? domInputs : []),
  };
}

function makeMockHitEl(
  tagName: string,
  opts: {
    text?: string;
    opacity?: string;
    rect?: { left: number; top: number; width: number; height: number };
    attrs?: Record<string, string>;
    parentElement?: object | null;
  } = {},
) {
  const style = { display: "block", visibility: "visible", opacity: opts.opacity ?? "1" };
  const ownerDocument = { defaultView: { getComputedStyle: () => style } };
  const el = {
    nodeType: 1,
    tagName,
    innerText: opts.text ?? "",
    textContent: opts.text ?? "",
    disabled: false,
    parentElement: opts.parentElement ?? null,
    parentNode: opts.parentElement ?? null,
    ownerDocument,
    getAttribute: (name: string) => opts.attrs?.[name] ?? null,
    hasAttribute: (name: string) => opts.attrs?.[name] !== undefined,
    getBoundingClientRect: () => opts.rect ?? { left: 100, top: 200, width: 100, height: 40 },
    contains: (other: unknown) => other === el,
    querySelectorAll: () => [] as object[],
  };
  return el;
}

function runProbeExpression(expression: string, doc: object): Record<string, unknown> {
  return runInNewContext(expression, {
    document: doc,
    CSS: { escape: (s: string) => s },
    URL,
  }) as Record<string, unknown>;
}

function probeLoginContainer(
  modal: boolean,
  text: string,
  { label = "Continue", aria = "", usernameOnly = false, hidden = false, adjacent = false } = {},
) {
  const submit = makeMockHitEl("BUTTON", {
    text: label,
    attrs: { type: "submit", "aria-label": aria },
  });
  const input = {
    ...makeMockHitEl("INPUT"),
    type: usernameOnly ? "email" : "password",
    form: null as object | null,
    matches: (selector: string) => selector === ":-webkit-autofill",
    closest: () => null,
    get value(): never {
      throw new Error("Login value accessed");
    },
  };
  const lockedUsername = {
    ...makeMockHitEl("INPUT", { attrs: { name: "username" } }),
    type: "hidden",
    get value(): never {
      throw new Error("Locked username accessed");
    },
  };
  const hiddenButton = makeMockHitEl("BUTTON", { text: "Accept terms", opacity: "0" });
  const container = {
    ...makeMockHitEl(modal ? "DIALOG" : "FORM", { text }),
    textContent: hidden ? "Accept terms" : text,
    contains: (node: unknown) => node === input || node === submit,
    querySelectorAll: (sel: string) => {
      if (sel === "input") return [input];
      if (!adjacent && sel.includes("button")) return hidden ? [hiddenButton, submit] : [submit];
      return [];
    },
  };
  if (!modal) input.form = container;
  return runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, {
    readyState: "complete",
    body: { innerText: "Unrelated billing information" },
    elementFromPoint: () => submit,
    querySelector: (sel: string) => (sel === "form" ? input.form : null),
    querySelectorAll: (sel: string) => {
      if (sel === "input") return usernameOnly ? [lockedUsername, input] : [input];
      if (modal && sel.includes("dialog[open]")) return [container];
      if (sel.includes('button[type="submit"]')) return [submit];
      return [];
    },
  });
}

describe("non-secret DOM probe expressions", () => {
  test("material login form submit outside the form also blocks submission", () => {
    const probe = probeLoginContainer(false, "Sign in", {
      label: "Continue and grant new permissions",
      adjacent: true,
    });
    expect(probe.consentGate).toEqual({
      isModal: false,
      containerText: "new permission",
      buttons: [],
    });
    expect(probe.submitButton).toBeNull();
  });

  for (const modal of [true, false]) {
    const kind = modal ? "dialog" : "form";
    test(`material login ${kind} text overrides a routine grant without exposing the prompt`, async () => {
      const text = `Keep this browser session active ${".".repeat(2000)} New TERMS_of-Service private-marker`;
      const probe = probeLoginContainer(modal, text);
      expect(probe.consentGate).toEqual({
        isModal: modal,
        containerText: "terms of service",
        buttons: [],
      });
      expect(probe.submitButton).toBeNull();
      expect(JSON.stringify(probe)).not.toContain("private-marker");

      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      chrome.respondToCommand = (method) =>
        method === "Runtime.evaluate" ? { result: { value: probe } } : {};
      const { report } = await runAuthorizedLogin(
        baseRequest({ allowedRoutineConsents: [consentGrant()] }),
        tabId,
        true,
        setupRunner(chrome).deps,
      );
      expect(report.outcome).toBe("owner_handoff_required");
      expect(report.handoff_reason).toBe("material_consent_required");
      expect(report.consent_accepted).toBe(false);
      expect(chrome.commands.some((cmd) => cmd.method.startsWith("Input."))).toBe(false);
    });

    test(`material login ${kind} button blocks even without visible prompt text`, () => {
      for (const button of [
        { aria: "Continue and grant_admin private-marker" },
        { label: "Continue and accept terms private-marker" },
      ]) {
        const probe = probeLoginContainer(modal, "", { usernameOnly: true, ...button });
        expect(probe.consentGate).toMatchObject({ isModal: modal, buttons: [] });
        expect(probe.submitButton).toBeNull();
        expect(JSON.stringify(probe)).not.toContain("private-marker");
      }
    });

    test(`ordinary login ${kind} ignores hidden and unrelated material terms`, () => {
      for (const text of ["", "Sign in to Coffee Feedback. Stay signed in?"]) {
        const probe = probeLoginContainer(modal, text, { hidden: true });
        expect(probe.consentGate).toBeNull();
        expect(probe.submitButton).toEqual({ x: 150, y: 220 });
      }
    });
  }

  test("treats password-toggled autocomplete=current-password/new-password inputs as password inputs and never reads their values", () => {
    const form = { querySelectorAll: () => [] };
    const doc = makeMockDomDocument([
      {
        type: "text",
        value: "ToggledCurrentPass!99",
        attrs: { autocomplete: "current-password", id: "pw-visible" },
        form,
        autofilled: true,
      },
      {
        type: "text",
        value: "ToggledNewPass!88",
        attrs: { autocomplete: "new-password", name: "next_field" },
        form,
      },
    ]);

    const probe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, doc);
    expect(probe.anyPasswordInputCount).toBe(2);
    expect(probe.visibleUsername).toBeNull();
    expect(JSON.stringify(probe)).not.toContain("ToggledCurrentPass!99");
    expect(JSON.stringify(probe)).not.toContain("ToggledNewPass!88");

    const presence = runProbeExpression(NON_SECRET_PASSWORD_PRESENCE_EXPRESSION, doc);
    expect(presence.anyPasswordInputCount).toBe(2);
    expect(JSON.stringify(presence)).not.toContain("ToggledCurrentPass!99");
  });

  test("never reads secret text inputs or generic non-username text inputs outside password forms", () => {
    const form = { querySelectorAll: () => [] };
    const secretInputs = [
      { type: "text", value: "SecretTokenValue1", attrs: { name: "api_token" }, form },
      { type: "text", value: "SecretPwdValue2", attrs: { id: "user_pwd" }, form },
      { type: "text", value: "SecretPinValue3", attrs: { placeholder: "Enter PIN" }, form },
      { type: "text", value: "SecretCvvValue4", attrs: { "aria-label": "CVV code" }, form },
      { type: "text", value: "SecretPassValue5", attrs: { name: "showPasswordBox" }, form },
      { type: "text", value: "GenericSearchValue6", attrs: { name: "search_query" }, form: null },
      { type: "password", value: "HiddenPassValue7", attrs: { id: "pw" }, form, autofilled: true },
    ];
    const probe = runProbeExpression(
      NON_SECRET_LOGIN_PROBE_EXPRESSION,
      makeMockDomDocument(secretInputs),
    );
    expect(probe.anyPasswordInputCount).toBe(1);
    expect(probe.visibleUsername).toBeNull();
    const serialized = JSON.stringify(probe);
    for (const secret of [
      "SecretTokenValue1",
      "SecretPwdValue2",
      "SecretPinValue3",
      "SecretCvvValue4",
      "SecretPassValue5",
      "GenericSearchValue6",
      "HiddenPassValue7",
    ]) {
      expect(serialized).not.toContain(secret);
    }
  });

  test("still reads non-secret text username input preceding password input inside visiblePasswordForm", () => {
    const form = { querySelectorAll: () => [] };
    const probe = runProbeExpression(
      NON_SECRET_LOGIN_PROBE_EXPRESSION,
      makeMockDomDocument([
        { type: "text", value: "synth-bob", attrs: { name: "member_box" }, form },
        { type: "password", value: "RealPass!123", attrs: { id: "pw" }, form, autofilled: true },
      ]),
    );
    expect(probe.anyPasswordInputCount).toBe(1);
    expect(probe.visibleUsername).toMatchObject({ value: "synth-bob" });
    expect(JSON.stringify(probe)).not.toContain("RealPass!123");
  });

  test("counts cross-origin, null-document, and sandboxed iframes as opaqueIframeCount while recursing into same-origin iframes", () => {
    const defaultView = {
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    };
    const ownerDocument = { defaultView };
    const sameOriginDoc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/frame` },
      body: { innerText: "" },
      querySelector: () => null,
      querySelectorAll: (sel: string) =>
        sel === "input"
          ? [
              {
                tagName: "INPUT",
                type: "password",
                value: "IframePass!123",
                form: null,
                ownerDocument,
                getAttribute: (name: string) => (name === "type" ? "password" : null),
                getBoundingClientRect: () => ({ left: 5, top: 5, width: 100, height: 24 }),
                matches: () => false,
                closest: () => null,
              },
            ]
          : [],
    };
    const throwingIframe = {
      tagName: "IFRAME",
      ownerDocument,
      getAttribute: (name: string) => (name === "src" ? "https://idp.other.example/login" : null),
      hasAttribute: () => false,
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 300, height: 200 }),
      get contentDocument(): never {
        throw new Error("SecurityError: cross-origin frame");
      },
    };
    const nullDocIframe = {
      tagName: "IFRAME",
      ownerDocument,
      getAttribute: (name: string) => (name === "src" ? "https://idp2.other.example/embed" : null),
      hasAttribute: () => false,
      getBoundingClientRect: () => ({ left: 0, top: 220, width: 300, height: 200 }),
      contentDocument: null,
    };
    const sandboxedIframe = {
      tagName: "IFRAME",
      ownerDocument,
      getAttribute: (name: string) => (name === "sandbox" ? "allow-scripts" : null),
      hasAttribute: (name: string) => name === "sandbox",
      getBoundingClientRect: () => ({ left: 0, top: 440, width: 300, height: 200 }),
      contentDocument: sameOriginDoc,
    };
    const sameOriginIframe = {
      tagName: "IFRAME",
      ownerDocument,
      getAttribute: (name: string) => (name === "src" ? "/frame" : null),
      hasAttribute: () => false,
      getBoundingClientRect: () => ({ left: 0, top: 660, width: 300, height: 200 }),
      contentDocument: sameOriginDoc,
    };

    const doc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/dashboard` },
      body: { innerText: "" },
      querySelector: () => null,
      querySelectorAll: (sel: string) =>
        sel === "*" ? [throwingIframe, nullDocIframe, sandboxedIframe, sameOriginIframe] : [],
    };

    const probe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, doc);
    expect(probe.opaqueIframeCount).toBe(3);
    expect(probe.anyPasswordInputCount).toBe(1);
    expect(JSON.stringify(probe)).not.toContain("IframePass!123");

    const presence = runProbeExpression(NON_SECRET_PASSWORD_PRESENCE_EXPRESSION, doc);
    expect(presence.opaqueIframeCount).toBe(3);
    expect(presence.anyPasswordInputCount).toBe(1);
  });

  test("excludes consent buttons occluded by opacity:0 overlay, cross-origin iframe, or competing element in probe and click-time hit-test", () => {
    const continueBtn = makeMockHitEl("BUTTON", { text: "Continue" });
    const dialog = {
      ...makeMockHitEl("SECTION", {
        text: "Keep this browser session active for workspace tools. Continue",
        attrs: { role: "dialog" },
      }),
      querySelectorAll: (sel: string) => (sel.includes("button") ? [continueBtn] : []),
    };

    const makeDocWithTopHit = (hitEl: object | null) => ({
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/dashboard` },
      body: { innerText: "" },
      elementFromPoint: () => hitEl,
      querySelector: () => null,
      querySelectorAll: (sel: string) => (sel.includes('[role="dialog"]') ? [dialog] : []),
    });

    // 1. Unobstructed button passes both extractButtons and buildConsentHitTestExpression
    const clearDoc = makeDocWithTopHit(continueBtn);
    const clearProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, clearDoc);
    expect(clearProbe.consentGate).toMatchObject({
      isModal: true,
      buttons: [{ label: "Continue", x: 150, y: 220 }],
    });
    expect(
      runProbeExpression(buildConsentHitTestExpression(150, 220, "Continue"), clearDoc),
    ).toMatchObject({ ok: true, label: "Continue" });

    // 2. Transparent (opacity: 0) overlay covering button -> excluded from buttons and hit-test fails
    const transparentOverlay = makeMockHitEl("DIV", { opacity: "0" });
    const overlayDoc = makeDocWithTopHit(transparentOverlay);
    const overlayProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, overlayDoc);
    expect(overlayProbe.consentGate).toMatchObject({ isModal: true, buttons: [] });
    expect(
      runProbeExpression(buildConsentHitTestExpression(150, 220, "Continue"), overlayDoc),
    ).toMatchObject({ ok: false, reason: "transparent_overlay" });

    // 3. Cross-origin iframe covering button -> excluded from buttons and hit-test fails
    const crossIframe = {
      ...makeMockHitEl("IFRAME", { attrs: { src: "https://evil.example/clickjack" } }),
      contentDocument: null,
    };
    const iframeDoc = makeDocWithTopHit(crossIframe);
    const iframeProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, iframeDoc);
    expect(iframeProbe.consentGate).toMatchObject({ isModal: true, buttons: [] });
    expect(
      runProbeExpression(buildConsentHitTestExpression(150, 220, "Continue"), iframeDoc),
    ).toMatchObject({ ok: false, reason: "opaque_iframe" });

    // 4. Competing visible div covering button -> excluded from buttons and hit-test fails
    const blockerDiv = makeMockHitEl("DIV", { opacity: "1" });
    const blockerDoc = makeDocWithTopHit(blockerDiv);
    const blockerProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, blockerDoc);
    expect(blockerProbe.consentGate).toMatchObject({ isModal: true, buttons: [] });
    expect(
      runProbeExpression(buildConsentHitTestExpression(150, 220, "Continue"), blockerDoc),
    ).toMatchObject({ ok: false, reason: "not_clickable_button" });

    // 5. Button inside an open shadowRoot passes both probe and click-time hit-test
    const shadowBtn = makeMockHitEl("BUTTON", { text: "Continue" });
    const shadowDialog = {
      ...makeMockHitEl("SECTION", {
        text: "Keep this browser session active. Continue",
        attrs: { role: "dialog" },
      }),
      querySelectorAll: (sel: string) => (sel.includes("button") ? [shadowBtn] : []),
    };
    const shadowRoot = {
      elementFromPoint: () => shadowBtn,
      querySelector: () => null,
      querySelectorAll: (sel: string) => (sel.includes('[role="dialog"]') ? [shadowDialog] : []),
    };
    const shadowHost = {
      ...makeMockHitEl("DIV"),
      shadowRoot,
    };
    const shadowDoc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/dashboard` },
      body: { innerText: "" },
      elementFromPoint: () => shadowHost,
      querySelector: () => null,
      querySelectorAll: (sel: string) => (sel === "*" ? [shadowHost] : []),
    };
    const shadowProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, shadowDoc);
    expect(shadowProbe.consentGate).toMatchObject({
      isModal: true,
      buttons: [{ label: "Continue", x: 150, y: 220 }],
    });
    expect(
      runProbeExpression(buildConsentHitTestExpression(150, 220, "Continue"), shadowDoc),
    ).toMatchObject({ ok: true, label: "Continue" });
  });

  test("distinguishes ordinary authenticated CRUD pages from genuine inline consent prompts", () => {
    const defaultView = {
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    };
    const ownerDocument = { defaultView };
    const makeButton = (label: string) => {
      const btn = {
        nodeType: 1,
        tagName: "BUTTON",
        innerText: label,
        textContent: label,
        disabled: false,
        parentElement: null,
        parentNode: null,
        ownerDocument,
        getAttribute: () => null,
        getBoundingClientRect: () => ({ left: 20, top: 40, width: 120, height: 32 }),
        contains: (other: unknown) => other === btn,
      };
      return btn;
    };

    // 1. Ordinary Orders CRUD page with "Save order" MUST NOT false-trigger pageConsent!
    const saveOrderBtn = makeButton("Save order");
    const ordersMain = {
      nodeType: 1,
      tagName: "MAIN",
      innerText: "Orders Customer Save order",
      textContent: "Orders Customer Save order",
      ownerDocument,
      getAttribute: () => null,
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 800, height: 600 }),
      querySelectorAll: (sel: string) => (sel.includes("button") ? [saveOrderBtn] : []),
    };
    const ordersDoc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/dashboard/orders` },
      body: { innerText: "" },
      elementFromPoint: () => saveOrderBtn,
      querySelector: () => null,
      querySelectorAll: (sel: string) => (sel === "main" ? [ordersMain] : []),
    };
    const ordersProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, ordersDoc);
    expect(ordersProbe.consentGate).toBeNull();

    // 2. Genuine inline permission/authorization prompt DOES populate pageConsent!
    const approveBtn = makeButton("Approve");
    const consentSection = {
      nodeType: 1,
      tagName: "SECTION",
      innerText: "Workspace Permission Request. Approve access for External Connector.",
      textContent: "Workspace Permission Request. Approve access for External Connector.",
      ownerDocument,
      getAttribute: () => null,
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 600, height: 300 }),
      querySelectorAll: (sel: string) => (sel.includes("button") ? [approveBtn] : []),
    };
    const consentDoc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/dashboard` },
      body: { innerText: "" },
      elementFromPoint: () => approveBtn,
      querySelector: () => null,
      querySelectorAll: (sel: string) => (sel === "form, section" ? [consentSection] : []),
    };
    const consentProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, consentDoc);
    expect(consentProbe.consentGate).toMatchObject({
      isModal: false,
      buttons: [{ label: "Approve", x: 80, y: 56 }],
    });
  });

  test("extracts non-secret lockedAccountIdentifier from [data-identifier] and hidden username while rejecting secret patterns", () => {
    const defaultView = {
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    };
    const ownerDocument = { defaultView };
    const chip = {
      nodeType: 1,
      tagName: "DIV",
      ownerDocument,
      getAttribute: (name: string) =>
        name === "data-identifier" ? "synth-bob@corp.example" : null,
      getBoundingClientRect: () => ({ left: 10, top: 10, width: 200, height: 24 }),
    };
    const hiddenUser = {
      tagName: "INPUT",
      type: "hidden",
      value: "synth-bob@corp.example",
      form: null,
      ownerDocument,
      getAttribute: (name: string) =>
        name === "name" ? "Email" : name === "type" ? "hidden" : null,
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 0, height: 0 }),
      matches: () => false,
      closest: () => null,
    };
    const pw = {
      tagName: "INPUT",
      type: "password",
      value: "NeverReadSecret!1",
      form: null,
      ownerDocument,
      getAttribute: (name: string) => (name === "type" ? "password" : null),
      getBoundingClientRect: () => ({ left: 10, top: 60, width: 200, height: 30 }),
      matches: () => false,
      closest: () => null,
    };
    const doc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/reauth` },
      body: { innerText: "" },
      querySelector: () => null,
      querySelectorAll: (sel: string) => {
        if (sel === "[data-identifier], [data-email]") return [chip];
        if (sel === "input") return [hiddenUser, pw];
        return [];
      },
    };
    const probe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, doc);
    expect(probe.lockedAccountIdentifier).toBe("synth-bob@corp.example");
    expect(probe.lockedAccountConflict).toBe(false);
    expect(probe.visibleUsername).toBeNull();
    expect(JSON.stringify(probe)).not.toContain("NeverReadSecret!1");

    // Secret-like attribute value in [data-identifier] MUST be dropped!
    const secretChip = {
      ...chip,
      getAttribute: (name: string) => (name === "data-identifier" ? "sk-secret12345" : null),
    };
    const secretDoc = {
      ...doc,
      querySelectorAll: (sel: string) =>
        sel === "[data-identifier], [data-email]" ? [secretChip] : sel === "input" ? [pw] : [],
    };
    const secretProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, secretDoc);
    expect(secretProbe.lockedAccountIdentifier).toBeNull();
    expect(JSON.stringify(secretProbe)).not.toContain("sk-secret12345");
  });

  test("selects localized EN/RU/KK submit buttons (#passwordNext / role=button) while excluding decoys and occluded buttons", () => {
    const forgotRu = makeMockHitEl("BUTTON", {
      text: "Забыли пароль?",
      attrs: { type: "button" },
      rect: { left: 20, top: 120, width: 140, height: 32 },
    });
    const nextRu = makeMockHitEl("BUTTON", {
      text: "Далее",
      attrs: { type: "button" },
      rect: { left: 200, top: 120, width: 100, height: 32 },
    });
    const pw = {
      ...makeMockHitEl("INPUT", {
        attrs: { type: "password", autocomplete: "current-password" },
        rect: { left: 20, top: 60, width: 220, height: 30 },
      }),
      type: "password",
      value: "NeverReadRu!1",
      form: null as object | null,
      matches: () => false,
      closest: () => null,
    };
    const form = {
      querySelectorAll: (sel: string) => (sel.includes("button") ? [forgotRu, nextRu] : []),
    };
    pw.form = form;

    const ruDoc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/reauth` },
      body: { innerText: "" },
      elementFromPoint: (x: number) => (x >= 200 ? nextRu : forgotRu),
      querySelector: (sel: string) => (sel === "form" ? form : null),
      querySelectorAll: (sel: string) => {
        if (sel === "input") return [pw];
        if (sel === "#passwordNext button") return [nextRu];
        return [];
      },
    };
    const ruProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, ruDoc);
    expect(ruProbe.submitButton).toEqual({ x: 250, y: 136 });

    // Kazakh button "Келесі" alongside decoy "Құпия сөзді ұмыттыңыз ба?"
    const decoyKk = makeMockHitEl("BUTTON", {
      text: "Құпия сөзді ұмыттыңыз ба?",
      attrs: { type: "button" },
      rect: { left: 20, top: 120, width: 200, height: 32 },
    });
    const nextKk = makeMockHitEl("DIV", {
      text: "Келесі",
      attrs: { role: "button" },
      rect: { left: 240, top: 120, width: 100, height: 32 },
    });
    const kkForm = {
      querySelectorAll: (sel: string) => (sel.includes("button") ? [decoyKk, nextKk] : []),
    };
    const kkPw = { ...pw, form: kkForm };
    const kkDoc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/reauth` },
      body: { innerText: "" },
      elementFromPoint: (x: number) => (x >= 240 ? nextKk : decoyKk),
      querySelector: (sel: string) => (sel === "form" ? kkForm : null),
      querySelectorAll: (sel: string) => (sel === "input" ? [kkPw] : []),
    };
    const kkProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, kkDoc);
    expect(kkProbe.submitButton).toEqual({ x: 290, y: 136 });

    // Occluded submit button (transparent overlay) -> rejected by deepHitTest
    const cover = makeMockHitEl("DIV", { opacity: "0" });
    const occludedDoc = { ...ruDoc, elementFromPoint: () => cover };
    const occludedProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, occludedDoc);
    expect(occludedProbe.submitButton).toBeNull();
  });

  test("detects localized RU/KK MFA, CAPTCHA, and rejection cues and ignores modal login dialogs as modalConsent", () => {
    for (const mfaPhrase of [
      "Двухэтапная аутентификация",
      "Введите код подтверждения",
      "Используйте ключ доступа",
      "Подтвердите, что вы не робот",
      "Екі факторлы аутентификация",
      "Растау коды",
    ]) {
      const heading = makeMockHitEl("H1", { text: mfaPhrase });
      const doc = {
        readyState: "complete",
        location: { origin: ORIGIN, href: `${ORIGIN}/mfa` },
        body: { innerText: mfaPhrase },
        querySelector: () => null,
        querySelectorAll: (sel: string) => (sel.includes("h1") ? [heading] : []),
      };
      const probe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, doc);
      expect(probe.mfaDetected).toBe(true);
    }

    for (const rejectPhrase of ["Неверный пароль. Повторите попытку", "Қате құпия сөз"]) {
      const alertEl = makeMockHitEl("P", { text: rejectPhrase, attrs: { role: "alert" } });
      const doc = {
        readyState: "complete",
        location: { origin: ORIGIN, href: `${ORIGIN}/login` },
        body: { innerText: rejectPhrase },
        querySelector: () => null,
        querySelectorAll: (sel: string) => (sel.includes('[role="alert"]') ? [alertEl] : []),
      };
      const probe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, doc);
      expect(probe.loginRejected).toBe(true);
    }

    // Modal login dialog containing a visible password input MUST NOT become modalConsent!
    const submitBtn = makeMockHitEl("BUTTON", { text: "Войти" });
    const modalPw = {
      ...makeMockHitEl("INPUT", { attrs: { type: "password" } }),
      type: "password",
      value: "NeverReadModal!1",
      form: null,
      matches: () => false,
      closest: () => null,
    };
    const loginDialog = {
      ...makeMockHitEl("DIV", {
        text: "Вход в аккаунт Войти",
        attrs: { role: "dialog" },
      }),
      contains: (node: unknown) => node === loginDialog || node === modalPw || node === submitBtn,
      querySelectorAll: (sel: string) =>
        sel === "input" ? [modalPw] : sel.includes("button") ? [submitBtn] : [],
    };
    const modalDoc = {
      readyState: "complete",
      location: { origin: ORIGIN, href: `${ORIGIN}/login` },
      body: { innerText: "" },
      elementFromPoint: () => submitBtn,
      querySelector: () => null,
      querySelectorAll: (sel: string) => {
        if (sel === "input") return [modalPw];
        if (sel.includes('[role="dialog"]')) return [loginDialog];
        return [];
      },
    };
    const modalProbe = runProbeExpression(NON_SECRET_LOGIN_PROBE_EXPRESSION, modalDoc);
    expect(modalProbe.anyPasswordInputCount).toBe(1);
    expect(modalProbe.consentGate).toBeNull();
    expect(JSON.stringify(modalProbe)).not.toContain("NeverReadModal!1");
  });

  test("NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION verifies deepActiveElement across shadow DOM without reading value", () => {
    const defaultView = {
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    };
    const ownerDocument = { defaultView };
    let valueGetterTouched = false;
    const shadowPw = {
      nodeType: 1,
      tagName: "INPUT",
      type: "password",
      ownerDocument,
      get value(): string {
        valueGetterTouched = true;
        return "MustNeverRead!";
      },
      getAttribute: (name: string) => (name === "type" ? "password" : null),
      getBoundingClientRect: () => ({ left: 20, top: 40, width: 200, height: 32 }),
      matches: (sel: string) => sel === ":-webkit-autofill",
    };
    const otherInput = {
      nodeType: 1,
      tagName: "INPUT",
      type: "text",
      ownerDocument,
      getAttribute: (name: string) => (name === "type" ? "text" : null),
      getBoundingClientRect: () => ({ left: 20, top: 100, width: 200, height: 32 }),
      matches: () => false,
    };
    const shadowRoot = {
      activeElement: shadowPw as object,
      querySelectorAll: (sel: string) => (sel === "input" ? [shadowPw] : []),
    };
    const host = {
      nodeType: 1,
      tagName: "DIV",
      ownerDocument,
      shadowRoot,
      getAttribute: () => null,
      getBoundingClientRect: () => ({ left: 0, top: 0, width: 400, height: 200 }),
    };
    const doc = {
      readyState: "complete",
      activeElement: host as object,
      querySelectorAll: (sel: string) => (sel === "*" ? [host] : []),
    };

    const focusedRes = runProbeExpression(NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION, doc);
    expect(focusedRes).toEqual({
      present: true,
      focused: true,
      autofilled: true,
      readyState: "complete",
    });
    expect(valueGetterTouched).toBe(false);

    // Focus stolen to another element -> focused: false
    doc.activeElement = otherInput;
    const stolenRes = runProbeExpression(NON_SECRET_ACTIVE_PASSWORD_FOCUS_EXPRESSION, doc);
    expect(stolenRes).toEqual({
      present: true,
      focused: false,
      autofilled: true,
      readyState: "complete",
    });
    expect(valueGetterTouched).toBe(false);
  });

  test("NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION and NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION enforce hit-test occlusion without reading password value", () => {
    const defaultView = {
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
    };
    const ownerDocument = { defaultView };
    let valueGetterTouched = false;
    let pwSelected = false;
    let userSelected = false;

    const pw = {
      nodeType: 1,
      tagName: "INPUT",
      type: "password",
      ownerDocument,
      parentElement: null,
      parentNode: null,
      get value(): string {
        valueGetterTouched = true;
        return "NeverTouchPasswordValue!";
      },
      getAttribute: (name: string) => (name === "type" ? "password" : null),
      getBoundingClientRect: () => ({ left: 20, top: 80, width: 200, height: 32 }),
      contains: (other: unknown) => other === pw,
      select: () => {
        pwSelected = true;
      },
    };
    const user = {
      nodeType: 1,
      tagName: "INPUT",
      type: "email",
      ownerDocument,
      parentElement: null,
      parentNode: null,
      getAttribute: (name: string) => (name === "type" ? "email" : null),
      getBoundingClientRect: () => ({ left: 20, top: 20, width: 200, height: 32 }),
      contains: (other: unknown) => other === user,
      select: () => {
        userSelected = true;
      },
    };
    const overlay = makeMockHitEl("DIV", { opacity: "0" });

    let topHit: object = pw;
    const doc = {
      readyState: "complete",
      activeElement: pw as object,
      elementFromPoint: () => topHit,
      querySelectorAll: (sel: string) => (sel === "input" ? [user, pw] : []),
    };

    expect(runProbeExpression(NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION, doc)).toEqual({
      present: true,
      focused: true,
      readyState: "complete",
    });
    expect(pwSelected).toBe(true);
    expect(valueGetterTouched).toBe(false);

    // Transparent overlay covering password input -> focused: false and select() NOT called
    pwSelected = false;
    topHit = overlay;
    expect(runProbeExpression(NON_SECRET_SELECT_ACTIVE_PASSWORD_EXPRESSION, doc)).toEqual({
      present: true,
      focused: false,
      readyState: "complete",
    });
    expect(pwSelected).toBe(false);
    expect(valueGetterTouched).toBe(false);

    // Username focus probe refuses password input and accepts unoccluded email input
    expect(runProbeExpression(NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION, doc)).toEqual({
      present: false,
      focused: false,
      readyState: "complete",
    });
    doc.activeElement = user;
    topHit = user;
    expect(runProbeExpression(NON_SECRET_ACTIVE_USERNAME_FOCUS_EXPRESSION, doc)).toEqual({
      present: true,
      focused: true,
      readyState: "complete",
    });
    expect(userSelected).toBe(true);
    expect(valueGetterTouched).toBe(false);
  });
});

describe("host-side credential resolver UI fill and same-URL SPA settle guards", () => {
  test("fills and submits 1-page login via CDP Input.insertText without embedding password in Runtime.evaluate and wipes credential", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    const secretPass = "SynthResolverPass!9811";
    const inserted: string[] = [];
    let focusedField: "none" | "user" | "pw" = "none";

    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        if (params.y === 80) {
          focusedField = "user";
        } else if (params.y === 120) {
          focusedField = "pw";
        } else if (params.y === 180) {
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) {
            tab.url = `${ORIGIN}/dashboard?tok=never-leak`;
          }
        }
        return {};
      }
      if (method === "Input.insertText") {
        inserted.push(String(params.text ?? ""));
        return {};
      }
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        expect(expr).not.toContain(secretPass);
        if (expr.includes("oxi-active-username-focus-probe")) {
          return {
            result: {
              value: { present: true, focused: focusedField === "user", readyState: "complete" },
            },
          };
        }
        if (expr.includes("oxi-select-active-password")) {
          return {
            result: {
              value: { present: true, focused: focusedField === "pw", readyState: "complete" },
            },
          };
        }
        if (expr.includes("oxi-active-password-focus-probe")) {
          return {
            result: {
              value: {
                present: true,
                focused: focusedField === "pw",
                autofilled: false,
                readyState: "complete",
              },
            },
          };
        }
        const url = chrome.tabs.get(tabId)?.url ?? "";
        if (url.includes("/dashboard")) {
          return { result: { value: makeProbe() } };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: false, x: 100, y: 120 },
              visibleUsername: { value: "", x: 100, y: 80 },
              submitButton: { x: 100, y: 180 },
            }),
          },
        };
      }
      return {};
    };

    const req = baseRequest({
      credential: {
        matchedOrigin: ORIGIN,
        username: "ops@app.example",
        password: secretPass,
        credentialId: "acct:ops-1",
      },
    });
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(req, tabId, true, deps);

    expect(req.credential).toBeUndefined();
    expect(inserted).toEqual(["ops@app.example", secretPass]);
    expect(report).toMatchObject({
      outcome: "authenticated",
      handoff_reason: null,
      autofill_used: false,
      credential_source: "resolver",
      credential_id: "acct:ops-1",
      final_origin: ORIGIN,
      final_path: "/dashboard",
    });
    expect(JSON.stringify(report)).not.toContain(secretPass);
    expect(JSON.stringify(report)).not.toContain("ops@app.example");
    expect(
      chrome.commands
        .filter((cmd) => cmd.method === "Runtime.evaluate")
        .every((cmd) => !String(cmd.params.expression ?? "").includes(secretPass)),
    ).toBe(true);
    expect(chrome.attached.size).toBe(0);
  });

  test("completes 2-step username -> Next -> password flow across allowed_auth_origins via resolver", async () => {
    const idpOrigin = "https://accounts.example";
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab("about:blank");
    const secretPass = "SynthTwoStepPass!9822";
    const inserted: string[] = [];
    let step = 1;
    let focusedField: "none" | "user" | "pw" = "none";

    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        if (step === 1 && params.y === 80) {
          focusedField = "user";
        } else if (step === 1 && params.y === 160) {
          step = 2;
          focusedField = "none";
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) {
            tab.url = `${idpOrigin}/login/password`;
          }
        } else if (step === 2 && params.y === 120) {
          focusedField = "pw";
        } else if (step === 2 && params.y === 200) {
          step = 3;
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) {
            tab.url = `${ORIGIN}/dashboard`;
          }
        }
        return {};
      }
      if (method === "Input.insertText") {
        inserted.push(String(params.text ?? ""));
        return {};
      }
      if (method === "Runtime.evaluate") {
        const expr = String(params.expression ?? "");
        expect(expr).not.toContain(secretPass);
        if (expr.includes("oxi-active-username-focus-probe")) {
          return {
            result: {
              value: { present: true, focused: focusedField === "user", readyState: "complete" },
            },
          };
        }
        if (expr.includes("oxi-select-active-password")) {
          return {
            result: {
              value: { present: true, focused: focusedField === "pw", readyState: "complete" },
            },
          };
        }
        if (expr.includes("oxi-active-password-focus-probe")) {
          return {
            result: {
              value: {
                present: true,
                focused: focusedField === "pw",
                autofilled: false,
                readyState: "complete",
              },
            },
          };
        }
        if (step === 1) {
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 0,
                visibleUsername: { value: "", x: 100, y: 80 },
                submitButton: { x: 100, y: 160 },
              }),
            },
          };
        }
        if (step === 2) {
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: false, x: 100, y: 120 },
                lockedAccountIdentifier: "ops@app.example",
                submitButton: { x: 100, y: 200 },
              }),
            },
          };
        }
        return { result: { value: makeProbe() } };
      }
      return {};
    };

    const req = baseRequest({
      allowedAuthOrigins: [idpOrigin],
      loginUrl: `${idpOrigin}/login`,
      accountHint: "ops@app.example",
      credential: {
        matchedOrigin: idpOrigin,
        username: "ops@app.example",
        password: secretPass,
        credentialId: "acct:idp-2step",
      },
    });
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(req, tabId, true, deps);

    expect(req.credential).toBeUndefined();
    expect(inserted).toEqual(["ops@app.example", secretPass]);
    expect(report).toMatchObject({
      outcome: "authenticated",
      autofill_used: false,
      credential_source: "resolver",
      credential_id: "acct:idp-2step",
      final_origin: ORIGIN,
      final_path: "/dashboard",
    });
  });

  test("handles password-only reauth, locked identifier mismatch, already_authenticated, wrong_origin, MFA, focus theft, and single-submit anti-loop", async () => {
    // 1. Password-only reauth succeeds when lockedAccountIdentifier matches credential.username
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      let focused = false;
      chrome.respondToCommand = (method, params) => {
        if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
          if (params.y === 120) focused = true;
          if (params.y === 180) {
            const tab = chrome.tabs.get(tabId);
            if (tab !== undefined) tab.url = `${ORIGIN}/dashboard`;
          }
          return {};
        }
        if (method === "Runtime.evaluate") {
          const expr = String(params.expression ?? "");
          if (expr.includes("oxi-select-active-password")) {
            return { result: { value: { present: true, focused, readyState: "complete" } } };
          }
          if (expr.includes("oxi-active-password-focus-probe")) {
            return {
              result: {
                value: { present: true, focused, autofilled: false, readyState: "complete" },
              },
            };
          }
          if ((chrome.tabs.get(tabId)?.url ?? "").includes("/dashboard")) {
            return { result: { value: makeProbe() } };
          }
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: false, x: 100, y: 120 },
                lockedAccountIdentifier: "ops@app.example",
                submitButton: { x: 100, y: 180 },
              }),
            },
          };
        }
        return {};
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          credential: {
            matchedOrigin: ORIGIN,
            username: "ops@app.example",
            password: "ReauthOnlyPass!1",
            credentialId: "acct:reauth",
          },
        }),
        tabId,
        true,
        deps,
      );
      expect(report).toMatchObject({
        outcome: "authenticated",
        credential_source: "resolver",
        credential_id: "acct:reauth",
        autofill_used: false,
      });
    }

    // 2. Locked identifier mismatch fails closed BEFORE typing password
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      chrome.respondToCommand = (method) =>
        method === "Runtime.evaluate"
          ? {
              result: {
                value: makeProbe({
                  anyPasswordInputCount: 1,
                  visiblePassword: { autofilled: false, x: 100, y: 120 },
                  lockedAccountIdentifier: "other@app.example",
                  submitButton: { x: 100, y: 180 },
                }),
              },
            }
          : {};
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          credential: {
            matchedOrigin: ORIGIN,
            username: "ops@app.example",
            password: "MustNeverType!2",
            credentialId: "acct:mismatch",
          },
        }),
        tabId,
        true,
        deps,
      );
      expect(report).toMatchObject({
        outcome: "owner_handoff_required",
        handoff_reason: "account_picker_required",
        credential_source: "none",
      });
      expect(chrome.commands.some((cmd) => cmd.method === "Input.insertText")).toBe(false);
    }

    // 3. already_authenticated skips credential fill and returns credential_source: "none"
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab(`${ORIGIN}/dashboard`);
      chrome.respondToCommand = (method) =>
        method === "Runtime.evaluate" ? { result: { value: makeProbe() } } : {};
      const req = baseRequest({
        credential: {
          matchedOrigin: ORIGIN,
          username: "ops@app.example",
          password: "UnusedAlreadyAuth!3",
          credentialId: "acct:unused",
        },
      });
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(req, tabId, false, deps);
      expect(req.credential).toBeUndefined();
      expect(report).toMatchObject({
        outcome: "already_authenticated",
        autofill_used: false,
        credential_source: "none",
      });
      expect(report.credential_id).toBeUndefined();
      expect(chrome.commands.some((cmd) => cmd.method === "Input.insertText")).toBe(false);
    }

    // 4. Redirect to different allowed hop != credential.matchedOrigin fails closed wrong_origin before fill
    {
      const idpOrigin = "https://accounts.example";
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      const origUpdate = chrome.api.tabs.update;
      chrome.api.tabs.update = async (id, opts) => {
        await origUpdate(id, { ...opts, url: `${idpOrigin}/login` });
      };
      chrome.respondToCommand = (method) =>
        method === "Runtime.evaluate"
          ? {
              result: {
                value: makeProbe({
                  anyPasswordInputCount: 1,
                  visiblePassword: { autofilled: false, x: 100, y: 120 },
                  submitButton: { x: 100, y: 180 },
                }),
              },
            }
          : {};
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          allowedAuthOrigins: [idpOrigin],
          credential: {
            matchedOrigin: ORIGIN, // bound strictly to app origin, NOT idpOrigin!
            username: "ops@app.example",
            password: "WrongOriginPass!4",
            credentialId: "acct:wrong-origin",
          },
        }),
        tabId,
        true,
        deps,
      );
      expect(report).toMatchObject({
        outcome: "owner_handoff_required",
        handoff_reason: "wrong_origin",
        credential_source: "none",
      });
      expect(chrome.commands.some((cmd) => cmd.method === "Input.insertText")).toBe(false);
    }

    // 5. MFA/CAPTCHA detected with valid resolver credential -> fails closed without typing password
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      chrome.respondToCommand = (method) =>
        method === "Runtime.evaluate"
          ? {
              result: {
                value: makeProbe({
                  anyPasswordInputCount: 1,
                  visiblePassword: { autofilled: false, x: 100, y: 120 },
                  submitButton: { x: 100, y: 180 },
                  mfaDetected: true,
                }),
              },
            }
          : {};
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          credential: {
            matchedOrigin: ORIGIN,
            username: "ops@app.example",
            password: "MfaMustNotType!5",
            credentialId: "acct:mfa",
          },
        }),
        tabId,
        true,
        deps,
      );
      expect(report).toMatchObject({
        outcome: "owner_handoff_required",
        handoff_reason: "user_presence_or_mfa_required",
        credential_source: "none",
      });
      expect(chrome.commands.some((cmd) => cmd.method === "Input.insertText")).toBe(false);
    }

    // 6. Focus theft / occlusion on password input -> fails closed without calling Input.insertText
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      chrome.respondToCommand = (method, params) => {
        if (method === "Runtime.evaluate") {
          const expr = String(params.expression ?? "");
          if (expr.includes("oxi-select-active-password")) {
            return { result: { value: { present: true, focused: false, readyState: "complete" } } };
          }
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: false, x: 100, y: 120 },
                submitButton: { x: 100, y: 180 },
              }),
            },
          };
        }
        return {};
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          credential: {
            matchedOrigin: ORIGIN,
            username: undefined,
            password: "OccludedMustNotType!6",
            credentialId: "acct:occluded",
          },
        }),
        tabId,
        true,
        deps,
      );
      expect(report).toMatchObject({
        outcome: "owner_handoff_required",
        handoff_reason: "no_saved_credential",
        credential_source: "none",
      });
      expect(chrome.commands.some((cmd) => cmd.method === "Input.insertText")).toBe(false);
    }

    // 7. Single-submit anti-loop guard: rejected submit stays on login form -> fails closed login_rejected with at most 1 password fill
    {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      let passwordInserts = 0;
      let submitted = false;
      chrome.respondToCommand = (method, params) => {
        if (method === "Input.insertText") {
          passwordInserts += 1;
          return {};
        }
        if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
          if (params.y === 180) submitted = true;
          return {};
        }
        if (method === "Runtime.evaluate") {
          const expr = String(params.expression ?? "");
          if (expr.includes("oxi-select-active-password")) {
            return { result: { value: { present: true, focused: true, readyState: "complete" } } };
          }
          if (expr.includes("oxi-active-password-focus-probe")) {
            return {
              result: {
                value: { present: true, focused: true, autofilled: false, readyState: "complete" },
              },
            };
          }
          return {
            result: {
              value: makeProbe({
                anyPasswordInputCount: 1,
                visiblePassword: { autofilled: false, x: 100, y: 120 },
                submitButton: { x: 100, y: 180 },
                loginRejected: submitted,
              }),
            },
          };
        }
        return {};
      };
      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          credential: {
            matchedOrigin: ORIGIN,
            username: undefined,
            password: "SingleSubmitPass!7",
            credentialId: "acct:single",
          },
        }),
        tabId,
        true,
        deps,
      );
      expect(passwordInserts).toBe(1);
      expect(report).toMatchObject({
        outcome: "owner_handoff_required",
        handoff_reason: "login_rejected",
        credential_source: "none",
      });
    }
  });

  test("same-URL SPA waits for async login-mount (250ms), fills via resolver, and fails closed on async post-submit OTP (202 -> one-time-code)", async () => {
    for (const keepPasswordDuringPost of [false, true]) {
      const responseDelayMs = keepPasswordDuringPost ? 2_000 : 250;
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      let nowMs = 1_000;
      let navTimeMs = 0;
      let submitTimeMs = 0;
      let submitCount = 0;
      let focusedField: "none" | "user" | "pw" = "none";
      const inserted: string[] = [];

      const origUpdate = chrome.api.tabs.update;
      chrome.api.tabs.update = async (id, opts) => {
        await origUpdate(id, opts);
        if (opts.url !== undefined) {
          navTimeMs = nowMs;
        }
      };

      chrome.respondToCommand = (method, params) => {
        if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
          if (params.y === 80) focusedField = "user";
          if (params.y === 120) focusedField = "pw";
          if (params.y === 180) {
            submitCount += 1;
            submitTimeMs = nowMs;
          }
          return {};
        }
        if (method === "Input.insertText") {
          inserted.push(String(params.text ?? ""));
          return {};
        }
        if (method === "Runtime.evaluate") {
          const expr = String(params.expression ?? "");
          if (expr.includes("oxi-active-username-focus-probe")) {
            return {
              result: {
                value: { present: true, focused: focusedField === "user", readyState: "complete" },
              },
            };
          }
          if (expr.includes("oxi-select-active-password")) {
            return {
              result: {
                value: { present: true, focused: focusedField === "pw", readyState: "complete" },
              },
            };
          }
          if (expr.includes("oxi-active-password-focus-probe")) {
            return {
              result: {
                value: {
                  present: true,
                  focused: focusedField === "pw",
                  autofilled: false,
                  readyState: "complete",
                },
              },
            };
          }
          // Before submit: 0..249ms is loading shell (0 inputs); >=250ms mounts login form!
          if (submitTimeMs === 0) {
            if (nowMs - navTimeMs < 250) {
              return { result: { value: makeProbe() } };
            }
            return {
              result: {
                value: makeProbe({
                  anyPasswordInputCount: 1,
                  visiblePassword: { autofilled: false, x: 100, y: 120 },
                  visibleUsername: { value: "", x: 100, y: 80 },
                  submitButton: { x: 100, y: 180 },
                }),
              },
            };
          }
          // The read-only form outlives the 1,200 ms settle window before the OTP mounts.
          if (nowMs - submitTimeMs < responseDelayMs) {
            return {
              result: {
                value: keepPasswordDuringPost
                  ? makeProbe({
                      anyPasswordInputCount: 1,
                      visiblePassword: { autofilled: false, x: 100, y: 120 },
                      submitButton: null,
                    })
                  : makeProbe(),
              },
            };
          }
          return { result: { value: makeProbe({ mfaDetected: true }) } };
        }
        return {};
      };

      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({
          loginUrl: `${ORIGIN}/`,
          authenticatedUrlPrefix: "/",
          timeoutMs: 10_000,
          credential: {
            matchedOrigin: ORIGIN,
            username: "spa-user@app.example",
            password: "SpaStep1Pass!98",
            credentialId: "acct:spa",
          },
        }),
        tabId,
        true,
        {
          ...deps,
          now: () => nowMs,
          sleep: async (ms: number) => {
            nowMs += ms;
          },
          pollStepMs: 100,
          spaSettleMs: 1_200,
        },
      );

      expect(inserted).toEqual(["spa-user@app.example", "SpaStep1Pass!98"]);
      expect(submitCount).toBe(1);
      expect(chrome.attached.size).toBe(0);
      expect(report).toMatchObject({
        outcome: "owner_handoff_required",
        handoff_reason: "user_presence_or_mfa_required",
        credential_source: "none",
        autofill_used: false,
      });
      expect(nowMs - submitTimeMs).toBeGreaterThanOrEqual(responseDelayMs);
      expect(nowMs - submitTimeMs).toBeLessThan(responseDelayMs + 100);
    }
  });

  for (const [scenario, reason, elapsedMs, budgetMs] of [
    ["explicit rejection", "login_rejected", 450, 3_013],
    ["opaque iframe", "login_rejected", 1_550, 3_013],
    ["unresolved password form", "login_timeout", 3_013, 3_013],
    ["late loading shell", "login_timeout", 3_013, 3_013],
    ["remaining host budget", "login_timeout", 503, 503],
  ] as const) {
    test(`same-URL SPA after native submit handles ${scenario} without resubmission`, async () => {
      const chrome = new FakeChrome();
      const tabId = chrome.openUserTab("about:blank");
      let nowMs = 0;
      let submits = 0;
      chrome.respondToCommand = (method, params) => {
        if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
          submits += 1;
          nowMs += 300; // Time already spent when the post-submit wait begins.
        }
        if (method !== "Runtime.evaluate") return {};
        if (scenario === "late loading shell" && nowMs >= 2_500) {
          return { result: { value: makeProbe() } };
        }
        return {
          result: {
            value: makeProbe({
              anyPasswordInputCount: 1,
              visiblePassword: { autofilled: true, x: 100, y: 120 },
              submitButton: { x: 100, y: 180 },
              loginRejected: submits > 0 && scenario === "explicit rejection",
              opaqueIframeCount: submits > 0 && scenario === "opaque iframe" ? 1 : 0,
            }),
          },
        };
      };

      const { deps } = setupRunner(chrome);
      const { report } = await runAuthorizedLogin(
        baseRequest({ authenticatedUrlPrefix: "/", timeoutMs: budgetMs }),
        tabId,
        true,
        {
          ...deps,
          now: () => nowMs,
          sleep: async (ms) => {
            nowMs += ms;
          },
          pollStepMs: 100,
        },
      );
      expect(report).toMatchObject({
        outcome: "owner_handoff_required",
        handoff_reason: reason,
        elapsed_ms: elapsedMs,
      });
      expect(submits).toBe(1);
      expect(chrome.attached.size).toBe(0);
    });
  }

  test("same-URL SPA already authenticated (loading shell 250ms -> dashboard) returns already_authenticated without touching credentials", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab(`${ORIGIN}/`);
    let nowMs = 1_000;
    chrome.respondToCommand = (method) =>
      method === "Runtime.evaluate" ? { result: { value: makeProbe() } } : {};

    const req = baseRequest({
      loginUrl: `${ORIGIN}/`,
      authenticatedUrlPrefix: "/",
      timeoutMs: 10_000,
      credential: {
        matchedOrigin: ORIGIN,
        username: "spa-user@app.example",
        password: "NeverTouchSpaAlreadyAuth!98",
        credentialId: "acct:spa-auth",
      },
    });
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(req, tabId, false, {
      ...deps,
      now: () => nowMs,
      sleep: async (ms: number) => {
        nowMs += ms;
      },
      pollStepMs: 100,
      spaSettleMs: 1_200,
    });

    expect(req.credential).toBeUndefined();
    expect(nowMs - 1_000).toBeGreaterThanOrEqual(1_200);
    expect(report).toMatchObject({
      outcome: "already_authenticated",
      autofill_used: false,
      credential_source: "none",
      final_origin: ORIGIN,
      final_path: "/",
    });
    expect(report.credential_id).toBeUndefined();
    expect(chrome.commands.some((cmd) => cmd.method === "Input.insertText")).toBe(false);
  });
});
