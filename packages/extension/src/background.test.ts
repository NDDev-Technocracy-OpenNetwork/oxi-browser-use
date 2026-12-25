import { describe, expect, test } from "bun:test";
import { isDomainProtected, isRestrictedUrl } from "./background.ts";
import { formatPopupStatus } from "./popup.ts";

describe("extension security predicates", () => {
  test("blocks restricted internal browser schemes", () => {
    expect(isRestrictedUrl("chrome-extension://abc/popup.html")).toBe(true);
    expect(isRestrictedUrl("chrome://settings")).toBe(true);
    expect(isRestrictedUrl("devtools://devtools/bundled/inspector.html")).toBe(true);
    expect(isRestrictedUrl("https://example.org/")).toBe(false);
  });

  test("matches protected domains and subdomains", () => {
    const protectedDomains = ["bank.example", "vault.internal"];
    expect(isDomainProtected("bank.example", protectedDomains)).toBe(true);
    expect(isDomainProtected("login.bank.example", protectedDomains)).toBe(true);
    expect(isDomainProtected("notbank.example", protectedDomains)).toBe(false);
  });

  test("formats popup status clearly", () => {
    expect(
      formatPopupStatus({
        enabled: true,
        activeSessions: 2,
        ownerReviewGroups: 1,
        telemetryMode: "standard",
      }),
    ).toBe("ready (2 active, 1 owner review)");
  });
});
