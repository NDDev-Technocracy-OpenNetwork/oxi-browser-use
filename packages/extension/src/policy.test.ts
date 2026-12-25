import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import type { CdpContext } from "./policy.ts";
import {
  addProtectedDomain,
  assertUrlAllowed,
  CONSENT_REVISION,
  checkCdpAllowed,
  clampLoginTimeoutMs,
  clampOwnerTabTtlSecs,
  containsMaterialConsentTerm,
  isDomainProtected,
  isRestrictedUrl,
  isSameSite,
  isUrlProtected,
  matchesAnyAllowedOrigin,
  matchesOwnerTabUrl,
  normalizeAuthenticatedUrlPrefix,
  normalizeUrlPrefix,
  overlaySettings,
  parseAllowedAuthOrigins,
  parseAllowedOrigin,
  parseManagedSettings,
  parseOwnerSettings,
  sanitizeFinalUrlMetadata,
  validateAccountHint,
  validateLoginUrl,
  validateOwnerTabPurpose,
  validateRoutineConsentGrants,
} from "./policy.ts";
import { ExtensionError, type JsonObject } from "./protocol.ts";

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
    ["a.example.com", "b.example.com"],
    ["app.corp.example", "login.corp.example"],
    ["a.shop.co.uk", "shop.co.uk"],
    ["a.app.ne.jp", "b.app.ne.jp"],
    ["a.com.ca", "b.com.ca"],
    ["a.com.de", "b.com.de"],
    ["a.com.fr", "b.com.fr"],
    ["A.COM.CA.", "b.com.ca"],
    ["a.github.io", "b.github.io"],
    ["a.pages.dev", "b.pages.dev"],
    ["a.eu.org", "b.eu.org"],
    ["localhost", "localhost"],
    ["127.0.0.1", "127.0.0.1"],
    ["[::1]", "[::1]"],
  ] as const) {
    expect(isSameSite(first, second)).toBe(true);
  }
  for (const [first, second] of [
    ["bank.example", "shop.example"],
    ["shop.co.uk", "bank.co.uk"],
    ["a.co.uk", "b.co.uk"],
    ["a.ne.jp", "b.ne.jp"],
    ["a.or.jp", "b.or.jp"],
    ["a.com.kz", "b.com.kz"],
    ["a.com.au", "b.com.au"],
    ["127.0.0.1", "10.0.0.1"],
    ["[::1]", "[::2]"],
    ["localhost", "127.0.0.1"],
    ["", ""],
    [".", "."],
    [" ", " "],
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
    expect(check("Network.getCookies", { urls: ["https://example.com/b"] })).toThrow("blocked");
    expect(check("Network.getCookies", { urls: ["https://mail.example/"] })).toThrow("blocked");
    expect(check("Network.getCookies", { urls: ["https://bank.example/"] })).toThrow("protected");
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

    test("blocks verified ccTLD and shared public suffixes while allowing real parents", () => {
      for (const [page, domain] of [
        ["https://x.ne.jp/", "ne.jp"],
        ["https://x.ne.jp/", ".ne.jp"],
        ["https://x.ne.jp./", "ne.jp."],
        ["https://x.or.jp/", "or.jp"],
        ["https://x.or.jp/", ".or.jp"],
        ["https://x.go.jp/", "go.jp"],
        ["https://x.ed.jp/", "ed.jp"],
        ["https://x.gr.jp/", "gr.jp"],
        ["https://x.lg.jp/", "lg.jp"],
        ["https://x.com.kz/", "com.kz"],
        ["https://x.org.kz/", "org.kz"],
        ["https://x.eu.org/", "eu.org"],
        ["https://x.github.io/", "github.io"],
        ["https://x.github.io/", ".github.io"],
        ["https://x.gitlab.io/", "gitlab.io"],
        ["https://x.pages.dev/", "pages.dev"],
        ["https://x.pages.dev/", ".pages.dev"],
        ["https://x.workers.dev/", "workers.dev"],
        ["https://x.vercel.app/", "vercel.app"],
        ["https://x.netlify.app/", "netlify.app"],
        ["https://x.herokuapp.com/", "herokuapp.com"],
        ["https://x.appspot.com/", "appspot.com"],
        ["https://x.cloudfront.net/", "cloudfront.net"],
        ["https://x.amazonaws.com/", "amazonaws.com"],
        ["https://bucket.s3.amazonaws.com/", "s3.amazonaws.com"],
        ["https://bucket.s3.amazonaws.com/", ".s3.amazonaws.com"],
        ["https://bucket.s3.amazonaws.com/", "amazonaws.com"],
        ["https://x.azurewebsites.net/", "azurewebsites.net"],
        ["https://x.web.app/", "web.app"],
        ["https://x.firebaseapp.com/", "firebaseapp.com"],
        ["https://x.fly.dev/", "fly.dev"],
        ["https://x.onrender.com/", "onrender.com"],
        ["https://x.blogspot.com/", "blogspot.com"],
        ["https://x.wordpress.com/", "wordpress.com"],
        ["https://app.uk./", "uk."],
      ] as const) {
        for (const change of changes({ domain }, page)) {
          expect(change).toThrow("blocked CDP operation");
        }
      }
      for (const [page, domain] of [
        ["https://app.example.com/", "example.com"],
        ["https://app.example.com/", ".example.com"],
        ["https://app.com.ca/", "com.ca"],
        ["https://app.com.ca/", ".com.ca"],
        ["https://app.com.fr/", "com.fr"],
        ["https://sub.app.ne.jp/", "app.ne.jp"],
        ["https://sub.app.github.io/", "app.github.io"],
        ["https://bucket.s3.amazonaws.com/", "bucket.s3.amazonaws.com"],
        ["https://sub.bucket.s3.amazonaws.com/", "bucket.s3.amazonaws.com"],
      ] as const) {
        for (const change of changes({ domain }, page)) {
          expect(change).not.toThrow();
        }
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
    expect(check("Page.stopLoading", {}, onBank)).not.toThrow();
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

  test("defaults useTabGroups to false and lets managed policy lock it", () => {
    expect(overlaySettings(consented, unmanaged, undefined)).toMatchObject({
      useTabGroups: false,
      useTabGroupsLocked: false,
    });
    const ownerGrouped = parseOwnerSettings({
      acceptedConsent: CONSENT_REVISION,
      useTabGroups: true,
    });
    expect(overlaySettings(ownerGrouped, unmanaged, undefined)).toMatchObject({
      useTabGroups: true,
      useTabGroupsLocked: false,
    });
    const managedOff = parseManagedSettings({ useTabGroups: false });
    expect(overlaySettings(ownerGrouped, managedOff, undefined)).toMatchObject({
      useTabGroups: false,
      useTabGroupsLocked: true,
    });
    const managedOn = parseManagedSettings({ useTabGroups: true });
    expect(overlaySettings(consented, managedOn, undefined)).toMatchObject({
      useTabGroups: true,
      useTabGroupsLocked: true,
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

describe("authorized login policy validation", () => {
  const protectedDomains = ["bank.example"];
  const origin = "https://app.example";

  test("validates login_url, authenticated_url_prefix, account_hint, and timeout clamping", () => {
    expect(validateLoginUrl("https://app.example/login", origin, protectedDomains)).toBe(
      "https://app.example/login",
    );
    expect(() => validateLoginUrl("https://evil.example/login", origin, protectedDomains)).toThrow(
      "match allowed_origin",
    );
    expect(() =>
      validateLoginUrl("https://user:pass@app.example/login", origin, protectedDomains),
    ).toThrow("credentials");
    expect(() => validateLoginUrl("https://bank.example/login", origin, protectedDomains)).toThrow(
      "protected",
    );

    expect(normalizeAuthenticatedUrlPrefix("/dashboard", origin, protectedDomains)).toBe(
      "https://app.example/dashboard",
    );
    expect(() =>
      normalizeAuthenticatedUrlPrefix("/\\evil.example", origin, protectedDomains),
    ).toThrow();

    expect(validateAccountHint("  synth-bob@corp.example  ")).toBe("synth-bob@corp.example");
    expect(() => validateAccountHint("")).toThrow();
    expect(() => validateAccountHint("password=secret")).toThrow("secret");
    expect(() => validateAccountHint("a".repeat(129))).toThrow();

    expect(clampLoginTimeoutMs(undefined)).toBe(15_000);
    expect(clampLoginTimeoutMs(500)).toBe(1_000);
    expect(clampLoginTimeoutMs(120_000)).toBe(60_000);
    expect(() => clampLoginTimeoutMs(0)).toThrow();
  });

  test("rejects material-obligation consent terms and sanitizes final URL metadata", () => {
    expect(containsMaterialConsentTerm("Confirm monthly fee")).toBe(true);
    expect(containsMaterialConsentTerm("Grant_Admin")).toBe(true);
    expect(containsMaterialConsentTerm("Accept Terms of Service")).toBe(true);
    expect(containsMaterialConsentTerm("Confirm coffee feedback")).toBe(false);

    expect(
      validateRoutineConsentGrants(
        [
          {
            origin,
            scope: "workspace_session_confirm",
            expected_prompt_text: "Keep this browser session active",
            button_label: "Continue",
            decision: "allow",
          },
        ],
        origin,
        protectedDomains,
      ),
    ).toHaveLength(1);

    expect(() =>
      validateRoutineConsentGrants(
        [
          {
            origin,
            scope: "payment_confirm",
            expected_prompt_text: "Confirm session",
            button_label: "Continue",
            decision: "allow",
          },
        ],
        origin,
        protectedDomains,
      ),
    ).toThrow("material obligations");

    expect(
      sanitizeFinalUrlMetadata("https://app.example/dashboard?token=secret#hash", protectedDomains),
    ).toEqual({
      finalOrigin: "https://app.example",
      finalPath: "/dashboard",
    });
    expect(sanitizeFinalUrlMetadata("https://bank.example/secret", protectedDomains)).toEqual({
      finalOrigin: "",
      finalPath: "",
    });
  });

  test("validates bounded allowed_auth_origins (max 4, no wildcards/duplicates/protected, strict prefix)", () => {
    const hops = parseAllowedAuthOrigins(
      ["HTTPS://Accounts.Example:443/", "https://sso.example"],
      origin,
      protectedDomains,
    );
    expect(hops).toEqual(["https://accounts.example", "https://sso.example"]);

    // 4 hops allowed; 5 hops rejected
    expect(
      parseAllowedAuthOrigins(
        [
          "https://idp1.example",
          "https://idp2.example",
          "https://idp3.example",
          "https://idp4.example",
        ],
        origin,
        protectedDomains,
      ),
    ).toHaveLength(4);
    expect(() =>
      parseAllowedAuthOrigins(
        [
          "https://idp1.example",
          "https://idp2.example",
          "https://idp3.example",
          "https://idp4.example",
          "https://idp5.example",
        ],
        origin,
        protectedDomains,
      ),
    ).toThrow("exceeds maximum");

    // Wildcards, duplicates, allowed_origin duplicate, userinfo, paths, and protected domains fail closed
    expect(() =>
      parseAllowedAuthOrigins(["https://*.accounts.example"], origin, protectedDomains),
    ).toThrow("wildcards");
    expect(() => parseAllowedOrigin("https://*.app.example", protectedDomains)).toThrow(
      "wildcards",
    );
    expect(() => parseAllowedAuthOrigins([origin], origin, protectedDomains)).toThrow(
      "duplicate allowed_origin",
    );
    expect(() =>
      parseAllowedAuthOrigins(
        ["https://accounts.example", "https://ACCOUNTS.EXAMPLE:443"],
        origin,
        protectedDomains,
      ),
    ).toThrow("duplicate");
    expect(() =>
      parseAllowedAuthOrigins(["https://login.bank.example"], origin, protectedDomains),
    ).toThrow("protected");
    expect(() =>
      parseAllowedAuthOrigins(["https://accounts.example/reauth"], origin, protectedDomains),
    ).toThrow();
    expect(() =>
      parseAllowedAuthOrigins(["https://user:pass@accounts.example"], origin, protectedDomains),
    ).toThrow();

    // login_url permitted on hop, authenticated_url_prefix strictly bound to allowed_origin
    expect(
      validateLoginUrl("https://accounts.example/reauth", origin, protectedDomains, hops),
    ).toBe("https://accounts.example/reauth");
    expect(() =>
      validateLoginUrl("https://unlisted.example/reauth", origin, protectedDomains, hops),
    ).toThrow("match allowed_origin or allowed_auth_origins");
    expect(() =>
      normalizeAuthenticatedUrlPrefix(
        "https://accounts.example/dashboard",
        origin,
        protectedDomains,
      ),
    ).toThrow("match allowed_origin");

    // Routine consent grant may bind strictly to an explicit approved hop origin, never unlisted
    expect(
      validateRoutineConsentGrants(
        [
          {
            origin: "https://accounts.example",
            scope: "idp_session_confirm",
            expected_prompt_text: "Keep this browser session active",
            button_label: "Continue",
            decision: "allow",
          },
        ],
        origin,
        protectedDomains,
        hops,
      ),
    ).toHaveLength(1);
    expect(() =>
      validateRoutineConsentGrants(
        [
          {
            origin: "https://unlisted.example",
            scope: "idp_session_confirm",
            expected_prompt_text: "Keep this browser session active",
            button_label: "Continue",
            decision: "allow",
          },
        ],
        origin,
        protectedDomains,
        hops,
      ),
    ).toThrow("match allowed_origin or allowed_auth_origins");

    // matchesAnyAllowedOrigin permits only allowed_origin + explicit hops
    expect(
      matchesAnyAllowedOrigin("https://app.example/start", origin, hops, protectedDomains),
    ).toBe(true);
    expect(
      matchesAnyAllowedOrigin("https://accounts.example/reauth", origin, hops, protectedDomains),
    ).toBe(true);
    expect(
      matchesAnyAllowedOrigin("https://evil.example/reauth", origin, hops, protectedDomains),
    ).toBe(false);
    expect(
      matchesAnyAllowedOrigin("https://bank.example/reauth", origin, hops, protectedDomains),
    ).toBe(false);
  });
});

interface GoldenConformanceSuite {
  readonly restricted_urls: readonly { readonly url: string; readonly restricted: boolean }[];
  readonly protected_domains: readonly {
    readonly protected: readonly string[];
    readonly host?: string;
    readonly url?: string;
    readonly expected: boolean;
  }[];
  readonly same_site: readonly {
    readonly first: string;
    readonly second: string;
    readonly expected: boolean;
  }[];
  readonly cookie_domain_checks: readonly {
    readonly page_url: string;
    readonly domain: string;
    readonly protected_domains: readonly string[];
    readonly allowed: boolean;
  }[];
  readonly cdp_commands: readonly {
    readonly method: string;
    readonly params: JsonObject;
    readonly tab_url: string;
    readonly protected_domains: readonly string[];
    readonly expected: "allow" | "protected_domain" | "cookie_policy_blocked";
  }[];
  readonly material_consent_terms: readonly {
    readonly text: string;
    readonly expected: boolean;
  }[];
}

describe("shared golden policy conformance suite", () => {
  const goldenUrl = new URL("../../../tests/golden/policy-conformance.json", import.meta.url);
  const suite = JSON.parse(readFileSync(goldenUrl, "utf8")) as GoldenConformanceSuite;

  test("restricted URLs match Rust SSOT", () => {
    for (const entry of suite.restricted_urls) {
      expect(isRestrictedUrl(entry.url)).toBe(entry.restricted);
      if (entry.restricted) {
        expect(() => assertUrlAllowed(entry.url, [])).toThrow("protected");
      } else {
        expect(() => assertUrlAllowed(entry.url, [])).not.toThrow();
      }
    }
  });

  test("protected domains (including URLs and IDN/punycode) match Rust SSOT", () => {
    for (const entry of suite.protected_domains) {
      if (entry.host !== undefined) {
        expect(isDomainProtected(entry.host, entry.protected)).toBe(entry.expected);
      }
      if (entry.url !== undefined) {
        expect(isUrlProtected(entry.url, entry.protected)).toBe(entry.expected);
      }
    }
  });

  test("isSameSite matches Rust SSOT", () => {
    for (const entry of suite.same_site) {
      expect(isSameSite(entry.first, entry.second)).toBe(entry.expected);
    }
  });

  test("cookie parent-domain checks match Rust SSOT", () => {
    for (const entry of suite.cookie_domain_checks) {
      const ctx: CdpContext = {
        tabUrl: entry.page_url,
        protectedDomains: entry.protected_domains,
        isOwnTarget: () => true,
      };
      for (const method of ["Network.setCookie", "Network.deleteCookies", "Network.setCookies"]) {
        const params: JsonObject =
          method === "Network.setCookies"
            ? { cookies: [{ domain: entry.domain }] }
            : { domain: entry.domain };
        if (entry.allowed) {
          expect(() => checkCdpAllowed(method, params, ctx)).not.toThrow();
        } else {
          expect(() => checkCdpAllowed(method, params, ctx)).toThrow();
        }
      }
    }
  });

  test("CDP command checks match Rust SSOT", () => {
    for (const entry of suite.cdp_commands) {
      const ctx: CdpContext = {
        tabUrl: entry.tab_url,
        protectedDomains: entry.protected_domains,
        isOwnTarget: () => true,
      };
      let actual: "allow" | "protected_domain" | "cookie_policy_blocked" | string = "allow";
      try {
        checkCdpAllowed(entry.method, entry.params, ctx);
      } catch (err) {
        actual = err instanceof ExtensionError ? err.code : String(err);
      }
      expect(actual).toBe(entry.expected);
    }
  });

  test("material consent term normalization matches Rust SSOT", () => {
    for (const entry of suite.material_consent_terms) {
      expect(containsMaterialConsentTerm(entry.text)).toBe(entry.expected);
    }
  });
});
