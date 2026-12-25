import { describe, expect, test } from "bun:test";
import type { CdpContext } from "./policy.ts";
import {
  addProtectedDomain,
  CONSENT_REVISION,
  checkCdpAllowed,
  clampOwnerTabTtlSecs,
  isDomainProtected,
  isRestrictedUrl,
  isSameSite,
  isUrlProtected,
  matchesOwnerTabUrl,
  normalizeUrlPrefix,
  overlaySettings,
  parseAllowedOrigin,
  parseManagedSettings,
  parseOwnerSettings,
  validateOwnerTabPurpose,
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

test("treats hosts that may share a process as one site", () => {
  for (const [first, second] of [
    ["bank.example", "bank.example"],
    ["app.corp.example", "login.corp.example"],
    ["a.shop.co.uk", "shop.co.uk"],
    ["localhost", "localhost"],
    ["127.0.0.1", "127.0.0.1"],
  ] as const) {
    expect(isSameSite(first, second)).toBe(true);
  }
  for (const [first, second] of [
    ["bank.example", "shop.example"],
    ["shop.co.uk", "bank.co.uk"],
    ["127.0.0.1", "10.0.0.1"],
    ["localhost", "127.0.0.1"],
    ["", ""],
  ] as const) {
    expect(isSameSite(first, second)).toBe(false);
  }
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

  test("allows only harmless inspection in the Storage domain", () => {
    for (const command of ["getStorageKey", "getStorageKeyForFrame", "getUsageAndQuota"]) {
      expect(check(`Storage.${command}`)).not.toThrow();
    }
    for (const command of [
      "clearCookies",
      "clearDataForStorageKey",
      "clearSharedStorageEntries",
      "clearTrustTokens",
      "deleteSharedStorageEntry",
      "deleteStorageBucket",
      "getCookies",
      "getTrustTokens",
      "overrideQuotaForOrigin",
      "resetSharedStorageBudget",
      "runBounceTrackingMitigations",
      "setCookies",
      "setInterestGroupTracking",
      "setSharedStorageEntry",
      "trackCacheStorageForOrigin",
      "getstoragekey",
      "commandOfTheFuture",
      "",
    ]) {
      expect(check(`Storage.${command}`)).toThrow("blocked CDP operation");
    }
  });

  describe("cookie changes", () => {
    const tabUrl = "https://app.shop.co.uk:8443/cart";
    const changes = (cookie: object, page = tabUrl) =>
      ["Network.setCookie", "Network.deleteCookies", "Network.setCookies"].map((method) => {
        const params = method === "Network.setCookies" ? { cookies: [cookie] } : { ...cookie };
        return check(method, params, { tabUrl: page });
      });

    test("work for the host of the page and its parents only", () => {
      for (const cookie of [
        { url: "https://app.shop.co.uk/other" },
        { domain: "app.shop.co.uk" },
        { domain: ".Shop.co.uk" },
        { url: tabUrl, domain: "shop.co.uk" },
      ]) {
        for (const change of changes(cookie)) {
          expect(change).not.toThrow();
        }
        for (const page of ["", "about:blank", "data:text/html,x", "file:///tmp/a.html"]) {
          for (const change of changes(cookie, page)) {
            expect(change).toThrow("blocked CDP operation");
          }
        }
      }
      for (const cookie of [
        {},
        { url: "https://mail.example/" },
        { url: "https://shop.co.uk/" },
        { url: "file://app.shop.co.uk/" },
        { url: "app.shop.co.uk" },
        { url: 1 },
        { url: null, domain: "shop.co.uk" },
        { url: tabUrl, domain: "mail.example" },
        { url: "https://mail.example/", domain: "shop.co.uk" },
        { domain: "other.shop.co.uk" },
        { domain: "hop.co.uk" },
        { domain: "co.uk" },
        { domain: ".uk" },
        { domain: "" },
        { domain: "." },
        { domain: "..shop.co.uk" },
        { domain: ["shop.co.uk"] },
      ]) {
        for (const change of changes(cookie)) {
          expect(change).toThrow("blocked CDP operation");
        }
      }
    });

    test("work on hosts without parents, but never on protected ones", () => {
      for (const [page, domain] of [
        ["http://localhost:3000/", "localhost"],
        ["http://127.0.0.1/", "127.0.0.1"],
      ] as const) {
        for (const change of changes({ domain }, page)) {
          expect(change).not.toThrow();
        }
      }
      for (const change of changes({ domain: "0.0.1" }, "http://127.0.0.1/")) {
        expect(change).toThrow("blocked CDP operation");
      }
      for (const change of changes({ domain: "bank.example" }, "https://bank.example/")) {
        expect(change).toThrow("protected");
      }
    });

    test("fail when one cookie of a list is foreign or malformed", () => {
      const own = { url: tabUrl };
      for (const cookies of [undefined, {}, [own, 1], [own, { url: "https://mail.example/" }]]) {
        const params = cookies === undefined ? {} : { cookies };
        expect(check("Network.setCookies", params, { tabUrl })).toThrow("blocked CDP operation");
      }
    });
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

  test("gates allowTaskScopedOwnerTabs fail-closed by default and respects managed policy", () => {
    expect(overlaySettings(consented, unmanaged, undefined)).toMatchObject({
      allowTaskScopedOwnerTabs: false,
      ownerTabsLocked: false,
    });
    const ownerEnabled = { ...consented, allowTaskScopedOwnerTabs: true };
    expect(overlaySettings(ownerEnabled, unmanaged, undefined)).toMatchObject({
      allowTaskScopedOwnerTabs: true,
      ownerTabsLocked: false,
    });
    const managedOff = parseManagedSettings({ allowTaskScopedOwnerTabs: false });
    expect(overlaySettings(ownerEnabled, managedOff, undefined)).toMatchObject({
      allowTaskScopedOwnerTabs: false,
      ownerTabsLocked: true,
    });
    const managedOn = parseManagedSettings({ allowTaskScopedOwnerTabs: true });
    expect(overlaySettings(consented, managedOn, undefined)).toMatchObject({
      allowTaskScopedOwnerTabs: true,
      ownerTabsLocked: true,
    });
    // Pausing via kill switch turns owner-tab borrowing off even if managed allowed it.
    expect(overlaySettings({ ...consented, enabled: false }, managedOn, undefined)).toMatchObject({
      allowed: false,
      allowTaskScopedOwnerTabs: false,
    });
  });
});

describe("owner-tab origin, prefix, purpose, and TTL validation", () => {
  const protectedDomains = ["bank.example"];

  test("canonicalizes valid http(s) origins and rejects restricted or protected ones", () => {
    expect(parseAllowedOrigin("HTTPS://App.Example:443/", protectedDomains)).toBe(
      "https://app.example",
    );
    expect(parseAllowedOrigin("http://127.0.0.1:8080", protectedDomains)).toBe(
      "http://127.0.0.1:8080",
    );
    for (const blocked of [
      "chrome://settings",
      "chrome-extension://abcdef/popup.html",
      "devtools://devtools",
      "file:///etc/hosts",
      "javascript:alert(1)",
      "https://bank.example",
      "https://login.bank.example",
    ]) {
      expect(() => parseAllowedOrigin(blocked, protectedDomains)).toThrow("protected");
    }
    for (const invalid of [
      "",
      "https://app.example/path",
      "https://user:pass@app.example",
      "https://app.example?x=1",
    ]) {
      expect(() => parseAllowedOrigin(invalid, protectedDomains)).toThrow();
    }
  });

  test("normalizes url_prefix strictly within allowed_origin", () => {
    const origin = "https://app.example";
    expect(normalizeUrlPrefix("/orders", origin, protectedDomains)).toBe(
      "https://app.example/orders",
    );
    expect(normalizeUrlPrefix("https://app.example/orders", origin, protectedDomains)).toBe(
      "https://app.example/orders",
    );
    expect(() => normalizeUrlPrefix("//evil.example/a", origin, protectedDomains)).toThrow(
      "protocol-relative",
    );
    expect(() => normalizeUrlPrefix("https://other.example/a", origin, protectedDomains)).toThrow(
      "match allowed_origin",
    );
    expect(() => normalizeUrlPrefix("https://bank.example/a", origin, protectedDomains)).toThrow(
      "protected",
    );
    expect(
      matchesOwnerTabUrl(
        "https://app.example/orders/42",
        origin,
        "https://app.example/orders",
        protectedDomains,
      ),
    ).toBe(true);
    expect(
      matchesOwnerTabUrl(
        "https://app.example.evil.test/orders/42",
        origin,
        "https://app.example/orders",
        protectedDomains,
      ),
    ).toBe(false);
  });

  test("enforces bounded non-secret purpose and capped TTL", () => {
    expect(validateOwnerTabPurpose("  Verify order status  ")).toBe("Verify order status");
    expect(() => validateOwnerTabPurpose("")).toThrow();
    expect(() => validateOwnerTabPurpose("a".repeat(121))).toThrow();
    expect(() => validateOwnerTabPurpose("Authorization: synthetic")).toThrow("secrets");
    expect(clampOwnerTabTtlSecs(undefined)).toBe(300);
    expect(clampOwnerTabTtlSecs(120)).toBe(120);
    expect(clampOwnerTabTtlSecs(3600)).toBe(900);
    expect(() => clampOwnerTabTtlSecs(0)).toThrow();
  });
});
