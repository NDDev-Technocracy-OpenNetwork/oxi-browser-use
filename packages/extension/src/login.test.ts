import { describe, expect, test } from "bun:test";
import { runInNewContext } from "node:vm";
import type { RoutineConsentGrant } from "./contract.generated.ts";
import {
  type ConsentGateProbe,
  evaluateConsentGate,
  type LoginPageProbe,
  NON_SECRET_LOGIN_PROBE_EXPRESSION,
  NON_SECRET_PASSWORD_PRESENCE_EXPRESSION,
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
    visiblePassword: null,
    visibleUsername: null,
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
  test("probe expression never reads cookies, storage, raw HTML, or password value", () => {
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
    ]) {
      expect(NON_SECRET_LOGIN_PROBE_EXPRESSION).not.toContain(forbidden);
    }
    expect(NON_SECRET_LOGIN_PROBE_EXPRESSION).toContain(":-webkit-autofill");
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
  const closedTabs: number[] = [];
  const detachedTabs: number[] = [];
  return {
    closedTabs,
    detachedTabs,
    deps: {
      api: chrome.api,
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

  test("allows benign non-modal container on authenticated_url_prefix with zero material terms and no matching grant", async () => {
    const chrome = new FakeChrome();
    const tabId = chrome.openUserTab(`${ORIGIN}/dashboard`);
    chrome.respondToCommand = (method) =>
      method === "Runtime.evaluate"
        ? {
            result: {
              value: makeProbe({
                consentGate: {
                  isModal: false,
                  containerText: "Confirm display preferences for dashboard layout",
                  buttons: [{ label: "Save", x: 100, y: 180 }],
                },
              }),
            },
          }
        : {};
    const { deps } = setupRunner(chrome);
    const { report } = await runAuthorizedLogin(baseRequest(), tabId, false, deps);
    expect(report.outcome).toBe("already_authenticated");
    expect(report.consent_accepted).toBe(false);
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

function runProbeExpression(expression: string, doc: object): Record<string, unknown> {
  return runInNewContext(expression, {
    document: doc,
    CSS: { escape: (s: string) => s },
  }) as Record<string, unknown>;
}

describe("non-secret DOM probe expressions", () => {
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
});
