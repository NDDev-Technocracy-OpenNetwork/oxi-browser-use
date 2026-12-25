import { describe, expect, test } from "bun:test";
import type { CdpContext } from "./policy.ts";
import {
  addProtectedDomain,
  CONSENT_REVISION,
  checkCdpAllowed,
  isDomainProtected,
  isRestrictedUrl,
  isUrlProtected,
  overlaySettings,
  parseManagedSettings,
  parseOwnerSettings,
} from "./policy.ts";

describe("URL checks", () => {
  test("blocks internal browser pages, including disguised ones", () => {
    for (const url of [
      "chrome-extension://abc/popup.html",
      "chrome://settings",
      "devtools://devtools/bundled/inspector.html",
      " ch\nrome://settings",
      "VIEW-SOURCE:https://example.org/",
      "javascript:alert(1)",
    ]) {
      expect(isRestrictedUrl(url)).toBe(true);
    }
    expect(isRestrictedUrl("https://example.org/chrome://settings")).toBe(false);
    expect(isRestrictedUrl("about:blank")).toBe(false);
  });

  test("matches protected domains and subdomains", () => {
    const list = ["bank.example", "*.vault.internal", "https://пример.рф/"];
    expect(isDomainProtected("bank.example", list)).toBe(true);
    expect(isDomainProtected("login.bank.example", list)).toBe(true);
    expect(isDomainProtected("LOGIN.bank.example.", list)).toBe(true);
    expect(isDomainProtected("notbank.example", list)).toBe(false);
    expect(isDomainProtected("a.vault.internal", list)).toBe(true);
    expect(isUrlProtected("https://пример.рф/a", list)).toBe(true);
    expect(isUrlProtected("blob:https://bank.example/1-2", list)).toBe(true);
  });
});

describe("checkCdpAllowed", () => {
  const context: CdpContext = {
    tabUrl: "https://example.com/a",
    protectedDomains: ["bank.example"],
    isOwnTarget: (id) => id === "own",
  };
  const check = (method: string, params = {}, overrides: Partial<CdpContext> = {}) => {
    return () => {
      checkCdpAllowed(method, params, { ...context, ...overrides });
    };
  };

  test("blocks commands that reach beyond the tab", () => {
    for (const method of [
      "Network.getAllCookies",
      "Network.clearBrowserCookies",
      "Network.clearBrowserCache",
      "Storage.getCookies",
      "Storage.setCookies",
      "Storage.clearDataForOrigin",
      "Browser.close",
      "Browser.setDownloadBehavior",
      "Target.createTarget",
      "Target.closeTarget",
      "Target.getTargets",
    ]) {
      expect(check(method)).toThrow("blocked CDP operation");
    }
    expect(check("Target.attachToTarget", { targetId: "foreign" })).toThrow("blocked");
    expect(check("Target.attachToTarget", { targetId: "own" })).not.toThrow();
    expect(check("Browser.getVersion")).not.toThrow();
    expect(check("Runtime.evaluate", { expression: "1" })).not.toThrow();
  });

  test("limits cookies to the current page", () => {
    expect(check("Network.getCookies")).not.toThrow();
    expect(check("Network.getCookies", { urls: ["https://example.com/b"] })).not.toThrow();
    expect(check("Network.getCookies", { urls: ["https://mail.example/"] })).toThrow("blocked");
    expect(check("Network.setCookie", { domain: ".bank.example" })).toThrow("protected");
    expect(check("Network.setCookies", { cookies: [{ url: "https://bank.example/" }] })).toThrow(
      "protected",
    );
  });

  test("allows nothing but leaving on a protected page", () => {
    const onBank = { tabUrl: "https://login.bank.example/" };
    expect(check("Page.captureScreenshot", {}, onBank)).toThrow("protected");
    expect(check("Runtime.evaluate", {}, onBank)).toThrow("protected");
    expect(check("Page.navigate", { url: "https://example.com/" }, onBank)).not.toThrow();
    expect(check("Page.navigate", { url: "https://bank.example/" })).toThrow("protected");
    expect(check("Page.navigate", { url: "chrome://settings" })).toThrow("browser page");
  });
});

describe("settings overlay", () => {
  const consented = parseOwnerSettings({
    acceptedConsent: CONSENT_REVISION,
    protectedDomains: ["mine.example"],
  });
  const unmanaged = parseManagedSettings({});

  test("needs consent from the owner or the organization", () => {
    const fresh = parseOwnerSettings(undefined);
    expect(overlaySettings(fresh, unmanaged, undefined).allowed).toBe(false);
    expect(overlaySettings(consented, unmanaged, undefined).allowed).toBe(true);
    const enterprise = (consentRevision: number) =>
      overlaySettings(
        fresh,
        parseManagedSettings({ enterpriseConsent: true, consentRevision }),
        undefined,
      ).allowed;
    expect(enterprise(CONSENT_REVISION)).toBe(true);
    expect(enterprise(CONSENT_REVISION - 1)).toBe(false);
  });

  test("managed values win, except that the owner can always pause", () => {
    const managed = parseManagedSettings({ enabled: true, telemetryMode: "off" });
    const owner = { ...consented, enabled: false, telemetryMode: "full" as const };
    const settings = overlaySettings(owner, managed, undefined);
    expect(settings.allowed).toBe(false);
    expect(settings.telemetryMode).toBe("off");
    expect(settings.telemetryLocked).toBe(true);
    expect(overlaySettings(consented, managed, undefined).allowed).toBe(true);
    const off = overlaySettings(consented, parseManagedSettings({ enabled: false }), undefined);
    expect(off.allowed).toBe(false);
    expect(off.enabledLocked).toBe(true);
  });

  test("protected domains from every source add up", () => {
    const managed = parseManagedSettings({ protectedDomains: ["Corp.example", 7] });
    const host = {
      enabled: true,
      telemetryMode: "full" as const,
      protectedDomains: ["host.example"],
    };
    const settings = overlaySettings(consented, managed, host);
    expect(settings.protectedDomains).toEqual(["corp.example", "host.example", "mine.example"]);
    expect(settings.telemetryMode).toBe("full");
  });

  test("validates domains typed by the owner", () => {
    expect(addProtectedDomain(["b.example"], " https://A.example/login ")).toEqual([
      "a.example",
      "b.example",
    ]);
    expect(() => addProtectedDomain([], "not a domain")).toThrow("not a valid domain");
  });
});
