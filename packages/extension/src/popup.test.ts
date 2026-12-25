import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { inflateSync } from "node:zlib";
import { renderIcon } from "./icons.ts";
import type { PopupState } from "./popup.ts";
import { popupView, scrollWithArrows } from "./popup.ts";

const ROOT = join(import.meta.dir, "..");

function messages(locale: string): Record<string, { message: string }> {
  return JSON.parse(readFileSync(join(ROOT, "_locales", locale, "messages.json"), "utf8"));
}

const READY: PopupState = {
  connection: "ready",
  enabled: true,
  enabledLocked: false,
  consented: true,
  telemetryMode: "standard",
  telemetryLocked: false,
  sessions: [],
  ownerReviewGroups: 0,
  tabShared: false,
  shareWaiting: false,
  ownerDomains: [],
  enforcedDomains: [],
  allowTaskScopedOwnerTabs: false,
  ownerTabsLocked: false,
  useTabGroups: false,
  useTabGroupsLocked: false,
  borrowedTabs: [],
  ownerTabAudit: [],
};

describe("popup view", () => {
  test("shows only the consent text until it is accepted", () => {
    const view = popupView({ ...READY, consented: false, connection: "consent_required" });
    expect(view.showConsent).toBe(true);
    expect(view.showControls).toBe(false);
    expect(view.statusKey).toBe("statusConsent");
  });

  test("offers revoking in every state, but sharing only when connected", () => {
    expect(popupView(READY)).toMatchObject({ shareKey: "shareTab", shareDisabled: false });
    expect(popupView({ ...READY, connection: "paused" }).shareDisabled).toBe(true);
    const shared = popupView({ ...READY, connection: "host_unavailable", tabShared: true });
    expect(shared).toMatchObject({ shareKey: "revokeTab", shareDisabled: false });
  });

  test("asks which session gets the tab only when there are several", () => {
    const one = [{ id: "a", title: "A" }];
    const two = [...one, { id: "b", title: "B" }];
    expect(popupView({ ...READY, sessions: one }).showSessionChoice).toBe(false);
    expect(popupView({ ...READY, sessions: two }).showSessionChoice).toBe(true);
    expect(popupView({ ...READY, sessions: two, tabShared: true }).showSessionChoice).toBe(false);
  });

  test("shows groups to review and which domains can be removed", () => {
    const view = popupView({
      ...READY,
      ownerReviewGroups: 2,
      ownerDomains: ["mine.example"],
      enforcedDomains: ["corp.example"],
    });
    expect(view.showReview).toBe(true);
    expect(view.domains).toEqual([
      { name: "corp.example", removable: false },
      { name: "mine.example", removable: true },
    ]);
  });

  test("shows borrowed owner tabs and audit sections only when entries exist", () => {
    expect(popupView(READY)).toMatchObject({ showBorrowed: false, showAudit: false });
    const withBorrowed = popupView({
      ...READY,
      allowTaskScopedOwnerTabs: true,
      borrowedTabs: [
        {
          leaseId: "lease-1",
          tabId: 42,
          taskId: "task-1",
          agentId: "agent-1",
          origin: "https://app.example",
          purpose: "Verify order",
          grantedAt: 1_000,
          expiresAt: 301_000,
        },
      ],
      ownerTabAudit: [
        {
          lease_id: "lease-1",
          task_id: "task-1",
          agent_id: "agent-1",
          origin: "https://app.example",
          purpose: "Verify order",
          granted_at: 1_000,
          detached_at: null,
          reason: "active",
        },
      ],
    });
    expect(withBorrowed).toMatchObject({ showBorrowed: true, showAudit: true });
  });
});

describe("consent scrolling", () => {
  test("arrow keys scroll within the text and other keys pass through", () => {
    const region = { scrollTop: 0, scrollHeight: 290, clientHeight: 240 };
    expect(scrollWithArrows("ArrowUp", region)).toBe(true);
    expect(region.scrollTop).toBe(0);
    scrollWithArrows("ArrowDown", region);
    expect(region.scrollTop).toBe(40);
    scrollWithArrows("ArrowDown", region);
    expect(region.scrollTop).toBe(50);
    expect(scrollWithArrows("Tab", region)).toBe(false);
    expect(region.scrollTop).toBe(50);
  });

  test("the consent region is focusable and named", () => {
    const html = readFileSync(join(ROOT, "popup.html"), "utf8");
    const region = /<div\s[^>]*id="consent-text"[^>]*>/.exec(html)?.[0] ?? "";
    expect(region).toContain('role="region"');
    expect(region).toContain('tabindex="0"');
    expect(region).toContain("aria-labelledby=");
  });

  test("the popup stays inside Chrome's height limit", () => {
    expect(readFileSync(join(ROOT, "popup.css"), "utf8")).toContain("max-height: 600px");
  });

  test("popup exposes opt-in tab grouping toggle with caveat and managed schema key", () => {
    const html = readFileSync(join(ROOT, "popup.html"), "utf8");
    expect(html).toContain('id="use-tab-groups"');
    expect(html).toContain('id="use-tab-groups-caveat"');
    expect(html).toContain('data-i18n="useTabGroupsLabel"');
    expect(html).toContain('data-i18n="useTabGroupsCaveat"');
    const schema = JSON.parse(readFileSync(join(ROOT, "managed_schema.json"), "utf8")) as {
      properties?: Record<string, { type?: string }>;
    };
    expect(schema.properties?.useTabGroups?.type).toBe("boolean");
  });
});

describe("translations", () => {
  const english = messages("en");

  test("every locale has the same non-empty messages", () => {
    expect(readdirSync(join(ROOT, "_locales")).toSorted()).toEqual(["en", "kk", "ru"]);
    for (const locale of ["ru", "kk"]) {
      const translated = messages(locale);
      expect(Object.keys(translated)).toEqual(Object.keys(english));
      expect(Object.values(translated).every(({ message }) => message.length > 0)).toBe(true);
    }
  });

  test("every key used by the code and the pages exists", () => {
    const files = [
      "popup.html",
      "manifest.json",
      "src/background.ts",
      "src/groups.ts",
      "src/handoff.ts",
      "src/popup.ts",
    ];
    const sources = files.map((file) => readFileSync(join(ROOT, file), "utf8")).join("\n");
    const pattern = /__MSG_(\w+)__|data-i18n="(\w+)"|(?:getMessage|translate)\("(\w+)"/g;
    const used = [...sources.matchAll(pattern)].map((match) => match[1] ?? match[2] ?? match[3]);
    expect(used.length).toBeGreaterThan(30);
    expect(used.filter((key) => key === undefined || !(key in english))).toEqual([]);
  });

  test("every connection state has a status text", () => {
    const states = [
      "starting",
      "consent_required",
      "paused",
      "policy_unreadable",
      "host_unavailable",
      "version_mismatch",
      "host_disabled",
      "ready",
    ] as const;
    for (const connection of states) {
      expect(english).toHaveProperty(popupView({ ...READY, connection }).statusKey);
    }
    expect(english).toHaveProperty(popupView({ ...READY, enabledLocked: true }).statusKey);
  });
});

test("icons are valid PNG files of the requested size", () => {
  const png = renderIcon(48);
  expect(png.subarray(1, 4).toString("latin1")).toBe("PNG");
  expect(png.readUInt32BE(16)).toBe(48);
  const length = png.readUInt32BE(33);
  expect(inflateSync(png.subarray(41, 41 + length))).toHaveLength(48 * (1 + 48 * 4));
});
