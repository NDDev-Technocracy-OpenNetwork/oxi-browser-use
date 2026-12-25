import { beforeEach, describe, expect, test } from "bun:test";
import {
  GroupRegistry,
  OWNER_LEASE_ALARM,
  OwnerBorrowedRegistry,
  sha256Hex,
  TOMBSTONE_TTL_MS,
} from "./groups.ts";
import type { OwnershipProof } from "./protocol.ts";
import { ExtensionError } from "./protocol.ts";
import { FakeChrome, settle } from "./testing/fake-chrome.ts";

const noDetach = async (): Promise<void> => undefined;

async function proofFor(
  sessionId: string,
  generation = `gen-${sessionId}`,
): Promise<OwnershipProof> {
  return { sessionId, generation, reclaimDigest: await sha256Hex(generation) };
}

async function orderAttachRequest(id: string) {
  return {
    leaseId: `lease-${id}`,
    proof: await proofFor(id),
    taskId: "t1",
    agentId: "a1",
    allowedOrigin: "https://app.example",
    urlPrefix: "/orders",
    tabId: undefined,
    purpose: "Inspect orders",
    leaseTtlSecs: 60,
  };
}

describe("tab ownership", () => {
  let chrome: FakeChrome;
  let released: number[];
  let adopted: number[];
  let registry: GroupRegistry;
  let now: number;

  function createRegistry(): GroupRegistry {
    return new GroupRegistry(
      chrome.api,
      {
        onAdopted: (_session, tab) => adopted.push(tab.id ?? -1),
        onReleased: (_session, tabId) => released.push(tabId),
        onReplaced: () => undefined,
      },
      () => now,
    );
  }

  beforeEach(async () => {
    now = 0;
    chrome = new FakeChrome();
    released = [];
    adopted = [];
    registry = createRegistry();
    await registry.load();
  });

  test("owns only tabs it created and leaves the owner's tabs alone", async () => {
    const userTab = chrome.openUserTab("https://mail.example/");
    const proof = await proofFor("s1");
    const { groupId } = await registry.open(proof, "Checkout test", "green");
    const [agentTab = -1] = registry.tabIds("s1");

    expect(registry.owns("s1", agentTab)).toBe(true);
    expect(registry.owns("s1", userTab)).toBe(false);
    expect(registry.owns("s2", agentTab)).toBe(false);
    expect(chrome.groups.get(groupId)?.title).toStartWith("Checkout test · ");
    expect(chrome.tabs.get(agentTab)?.active).toBe(false);

    const report = await registry.close(proof, false, noDetach);
    expect(report.closed_tabs).toEqual([agentTab]);
    expect(report.surviving_tabs).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([userTab]);
  });

  test("never stores the raw generation", async () => {
    await registry.open(await proofFor("s1", "top-secret-generation"), "t", "blue");
    const stored = JSON.stringify([chrome.session.data, chrome.local.data]);
    expect(stored).not.toContain("top-secret-generation");
  });

  test("ungroups before it removes, so no saved group is left behind", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const second = await registry.createTab("s1", "https://example.com/");
    const ids = registry.tabIds("s1");
    chrome.log.length = 0;
    await registry.close(proof, false, noDetach);
    expect(chrome.log).toEqual([
      ...ids.map((id) => `ungroup:${id}`),
      ...ids.map((id) => `remove:${id}`),
    ]);
    expect(ids).toContain(second.id ?? -1);
    expect(chrome.ghosts).toEqual([]);
  });

  test("ungroups every single tab before it removes it", async () => {
    await registry.open(await proofFor("s1"), "t", "blue");
    const [first = -1] = registry.tabIds("s1");
    const { id: second = -1 } = await registry.createTab("s1", "https://example.com/");
    chrome.log.length = 0;
    expect(await registry.closeTab("s1", second)).toBe(true);
    expect(await registry.closeTab("s1", first)).toBe(true);
    expect(chrome.log).toEqual([
      `ungroup:${second}`,
      `remove:${second}`,
      `ungroup:${first}`,
      `remove:${first}`,
    ]);
    expect(chrome.ghosts).toEqual([]);
  });

  test("leaves no ghost when the other tab vanishes while one is being closed", async () => {
    await registry.open(await proofFor("s1"), "t", "blue");
    const [first = -1] = registry.tabIds("s1");
    const { id: second = -1 } = await registry.createTab("s1", "https://example.com/");
    const { remove } = chrome.api.tabs;
    chrome.api.tabs.remove = async (ids) => {
      // The owner drags the other tab out of the group at the last moment.
      chrome.api.tabs.remove = remove;
      await chrome.api.tabs.ungroup([first]);
      await remove(ids);
    };
    expect(await registry.closeTab("s1", second)).toBe(true);
    expect(chrome.ghosts).toEqual([]);
  });

  test("keeps a tab that Chrome does not ungroup instead of leaving a ghost", async () => {
    await registry.open(await proofFor("s1"), "t", "blue");
    const [tab = -1] = registry.tabIds("s1");
    chrome.ungroupFailures = 5;
    expect(registry.closeTab("s1", tab)).rejects.toThrow("dragging");
    await settle(600);
    expect(chrome.liveTabIds()).toEqual([tab]);
    expect(registry.owns("s1", tab)).toBe(true);
  });

  test("a closing session refuses commands before its tabs are released", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const [tab = -1] = registry.tabIds("s1");
    const owned: boolean[] = [];
    await registry.close(proof, false, async () => {
      owned.push(registry.owns("s1", tab));
    });
    expect(owned).toEqual([false]);
  });

  test("closes popups that Chrome reports during or after the end of their session", async () => {
    const proof = await proofFor("s1");
    const { groupId } = await registry.open(proof, "t", "blue");
    const [source = -1] = registry.tabIds("s1");
    const userTab = chrome.openUserTab("https://mail.example/");
    const during = chrome.openUserTab("https://example.com/during");
    let adoption: Promise<void> | undefined;
    await registry.close(proof, false, async () => {
      adoption = registry.adopt(source, during);
    });
    await adoption;
    expect(registry.activeCount).toBe(0);

    // Chrome puts a tab into the group of its opener.
    chrome.groups.set(groupId, { id: groupId, windowId: 1, title: "", color: "blue" });
    const after = chrome.openUserTab("https://example.com/after", groupId);
    now = TOMBSTONE_TTL_MS - 1;
    await registry.adopt(source, after);
    // A popup of the popup is no safer.
    const nested = chrome.openUserTab("https://example.com/nested");
    await registry.adopt(after, nested);
    expect(chrome.liveTabIds()).toEqual([userTab]);
    expect(chrome.ghosts).toEqual([]);
    expect(adopted).toEqual([]);
  });

  test("closes popups while a stuck tab keeps its session closing", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const [stuck = -1] = registry.tabIds("s1");
    chrome.stuckTabs.add(stuck);
    await registry.close(proof, false, noDetach);
    now = TOMBSTONE_TTL_MS * 2;
    await registry.adopt(stuck, chrome.openUserTab("https://example.com/popup"));
    expect(chrome.liveTabIds()).toEqual([stuck]);
  });

  test("leaves popups alone after the tombstone expired or the tabs went to the owner", async () => {
    const closed = await proofFor("s1");
    await registry.open(closed, "t", "blue");
    const [first = -1] = registry.tabIds("s1");
    await registry.close(closed, false, noDetach);
    now = TOMBSTONE_TTL_MS;
    const late = chrome.openUserTab("https://example.com/late");
    await registry.adopt(first, late);

    const kept = await proofFor("s2");
    await registry.open(kept, "t", "blue");
    const [second = -1] = registry.tabIds("s2");
    await registry.close(kept, true, noDetach);
    const own = chrome.openUserTab("https://example.com/own");
    await registry.adopt(second, own);
    expect(chrome.liveTabIds()).toEqual([late, second, own]);
  });

  test("reports tabs that Chrome did not close and lets a retry finish", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const [stuck = -1] = registry.tabIds("s1");
    const { id: other = -1 } = await registry.createTab("s1", "https://example.com/");
    chrome.stuckTabs.add(stuck);
    const report = await registry.close(proof, false, noDetach);
    expect(report.closed_tabs).toEqual([other]);
    expect(report.surviving_tabs).toEqual([stuck]);

    chrome.stuckTabs.clear();
    const retry = await registry.close(proof, false, noDetach);
    expect(retry.surviving_tabs).toEqual([]);
    expect(registry.activeCount).toBe(0);
  });

  test("retries while the owner drags a tab, then keeps the tabs instead of leaving a ghost", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const ids = registry.tabIds("s1");
    chrome.ungroupFailures = 5;
    expect((await registry.close(proof, false, noDetach)).surviving_tabs).toEqual(ids);
    expect(chrome.liveTabIds()).toEqual(ids);

    chrome.ungroupFailures = 2;
    expect((await registry.close(proof, false, noDetach)).surviving_tabs).toEqual([]);
    expect(chrome.ghosts).toEqual([]);
  });

  test("keep_tabs releases the tabs to the owner", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const ids = registry.tabIds("s1");
    const report = await registry.close(proof, true, noDetach);
    expect(report.closed_tabs).toEqual([]);
    expect(report.surviving_tabs).toEqual([]);
    expect(chrome.liveTabIds()).toEqual(ids);
    expect(chrome.groups.size).toBe(0);
    expect(registry.activeCount).toBe(0);
  });

  test("refuses to close or open without a matching generation", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const ids = registry.tabIds("s1");
    const other = await proofFor("s1", "guess");
    const detached: number[] = [];
    for (const forged of [other, { ...other, reclaimDigest: proof.reclaimDigest }]) {
      const report = await registry.close(forged, false, async (tabs) => {
        detached.push(...tabs);
      });
      expect(report.closed_tabs).toEqual([]);
      expect(report.surviving_tabs).toEqual(ids);
    }
    expect(detached).toEqual([]);
    expect(chrome.liveTabIds()).toEqual(ids);

    const inconsistent = { ...(await proofFor("s2")), generation: "x" };
    expect(registry.open(inconsistent, "t", "blue")).rejects.toThrow("generation");
  });

  test("reclaim verification accepts the digest alone and changes nothing", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const before = [...chrome.log];
    const report = await registry.verify({ ...proof, generation: "" });
    expect(report.surviving_tabs).toEqual(registry.tabIds("s1"));
    expect(chrome.log).toEqual(before);
    expect(registry.activeCount).toBe(1);
  });

  test("ownership survives a service worker restart", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const ids = registry.tabIds("s1");
    // Pre-upgrade session records may omit the `closing` flag.
    const stored = chrome.session.data.ownedGroups as Record<string, unknown>[];
    if (stored[0] !== undefined) {
      delete stored[0].closing;
    }
    registry = createRegistry();
    await registry.load();
    expect(registry.tabIds("s1")).toEqual(ids);
    expect(registry.owns("s1", ids[0] ?? -1)).toBe(true);
    expect(registry.reviewCount).toBe(0);
    expect((await registry.close(proof, false, noDetach)).closed_tabs).toEqual(ids);
  });

  test("quarantines groups restored after a browser restart and never deletes them", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const userGroup = await chrome.api.tabs.group({
      tabIds: [chrome.openUserTab("https://a.test/")],
    });
    await chrome.api.tabGroups.update(userGroup, { title: "Holiday", color: "red" });
    chrome.restart();
    registry = createRegistry();
    await registry.load();

    expect(registry.reviewCount).toBe(1);
    expect(registry.activeCount).toBe(0);
    const tabs = chrome.liveTabIds();
    const report = await registry.close(proof, false, noDetach);
    expect(report.closed_tabs).toEqual([]);
    expect(report.owner_review_groups).toHaveLength(1);
    expect(report.owner_review_groups[0]?.tab_count).toBe(1);
    expect(chrome.liveTabIds()).toEqual(tabs);

    await registry.dismissReview();
    registry = createRegistry();
    await registry.load();
    expect(registry.reviewCount).toBe(0);
    expect(chrome.liveTabIds()).toEqual(tabs);
  });

  test("quarantines a group that Chrome restores later", async () => {
    await registry.open(await proofFor("s1"), "t", "blue");
    const title = [...chrome.groups.values()][0]?.title ?? "";
    chrome.session.data = {};
    chrome.tabs.clear();
    chrome.groups.clear();
    registry = createRegistry();
    await registry.load();
    expect(registry.reviewCount).toBe(0);
    await registry.groupSeen({ id: 900, windowId: 1, title, color: "blue" });
    expect(registry.reviewCount).toBe(1);
    await registry.groupRemoved(900);
    expect(registry.reviewCount).toBe(0);
  });

  test("adopts tabs opened by an owned page, but not by the owner's pages", async () => {
    await registry.open(await proofFor("s1"), "t", "blue");
    const [agentTab = -1] = registry.tabIds("s1");
    const userTab = chrome.openUserTab("https://mail.example/");
    const popup = chrome.openUserTab("https://example.com/popup");
    const userPopup = chrome.openUserTab("https://mail.example/popup");
    await registry.adopt(agentTab, popup);
    await registry.adopt(userTab, userPopup);
    expect(registry.owns("s1", popup)).toBe(true);
    expect(chrome.tabs.get(popup)?.groupId).toBe(chrome.tabs.get(agentTab)?.groupId ?? 0);
    expect(registry.sessionOf(userPopup)).toBeUndefined();
    expect(adopted).toEqual([popup]);
  });

  test("releases a tab the owner drags out and ignores tabs the owner drags in", async () => {
    const proof = await proofFor("s1");
    const { groupId } = await registry.open(proof, "t", "blue");
    const [first = -1] = registry.tabIds("s1");
    const { id: taken = -1 } = await registry.createTab("s1", "https://example.com/");
    const guest = chrome.openUserTab("https://mail.example/", groupId);
    await chrome.api.tabs.ungroup([taken]);
    await registry.regrouped(taken);
    expect(released).toEqual([taken]);
    expect(registry.owns("s1", taken)).toBe(false);
    expect(registry.owns("s1", guest)).toBe(false);

    const report = await registry.close(proof, false, noDetach);
    expect(report.closed_tabs).toEqual([first]);
    expect(chrome.liveTabIds()).toEqual([taken, guest]);
  });

  test("closes the tab again when the group cannot be created", async () => {
    chrome.api.tabs.group = async () => {
      throw new Error("boom");
    };
    expect(registry.open(await proofFor("s1"), "t", "blue")).rejects.toThrow("boom");
    await settle();
    expect(chrome.liveTabIds()).toEqual([]);
    expect(registry.activeCount).toBe(0);
    expect(chrome.ghosts).toEqual([]);
  });

  test("persists grouped ownership before tabGroups.update and tolerates non-fatal update errors", async () => {
    let savedBeforeUpdate: unknown;
    chrome.api.tabGroups.update = async () => {
      savedBeforeUpdate = structuredClone(chrome.session.data.ownedGroups);
      throw new Error("tab strip busy");
    };
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const [tabId = -1] = registry.tabIds("s1");
    expect(savedBeforeUpdate).toMatchObject([
      { sessionId: "s1", tabs: [{ id: tabId, grouped: true }] },
    ]);
    expect(registry.owns("s1", tabId)).toBe(true);

    chrome.log.length = 0;
    const report = await registry.close(proof, false, noDetach);
    expect(report.closed_tabs).toEqual([tabId]);
    expect(report.surviving_tabs).toEqual([]);
    expect(chrome.log).toEqual([`ungroup:${tabId}`, `remove:${tabId}`]);
    expect(chrome.ghosts).toEqual([]);
  });

  test("per-tab ungroup continues closing remaining tabs when one tab vanished or cannot ungroup", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const [first = -1] = registry.tabIds("s1");
    const { id: second = -1 } = await registry.createTab("s1", "https://example.com/2");
    const { id: third = -1 } = await registry.createTab("s1", "https://example.com/3");

    // First tab vanishes right as ungroup starts; second refuses to ungroup; third succeeds.
    const realUngroup = chrome.api.tabs.ungroup;
    chrome.api.tabs.ungroup = async (tabIds) => {
      const [id] = tabIds;
      if (id === first) {
        chrome.tabs.delete(first);
        throw new Error(`No tab with id: ${first}.`);
      }
      if (id === second) {
        throw new Error("Tabs cannot be edited right now");
      }
      await realUngroup(tabIds);
    };

    const report = await registry.close(proof, false, noDetach);
    expect(report.surviving_tabs).toEqual([second]);
    expect(report.closed_tabs).toEqual([first, third]);
    expect(chrome.liveTabIds()).toEqual([second]);
    expect(chrome.ghosts).toEqual([]);

    // Once Chrome allows ungrouping the surviving tab, a retry finishes cleanly.
    chrome.api.tabs.ungroup = realUngroup;
    const retry = await registry.close(proof, false, noDetach);
    expect(retry.surviving_tabs).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([]);
    expect(chrome.ghosts).toEqual([]);
  });

  test("persists closing=true to storage.session before beforeClose across SW restarts", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const [tabId = -1] = registry.tabIds("s1");
    let reloadedOwns: boolean | undefined;
    let storedClosing: boolean | undefined;

    await registry.close(proof, false, async () => {
      const stored = chrome.session.data.ownedGroups as { sessionId: string; closing?: boolean }[];
      storedClosing = stored.find((entry) => entry.sessionId === "s1")?.closing;
      const restarted = createRegistry();
      await restarted.load();
      reloadedOwns = restarted.owns("s1", tabId);
    });

    expect(storedClosing).toBe(true);
    expect(reloadedOwns).toBe(false);

    // Same guarantee for closeOrphanSessions / closeAllOwned.
    await registry.open(await proofFor("s2"), "t2", "blue");
    let orphanClosingStored: boolean | undefined;
    await registry.closeOrphanSessions(["s2"], async () => {
      const stored = chrome.session.data.ownedGroups as { sessionId: string; closing?: boolean }[];
      orphanClosingStored = stored.find((entry) => entry.sessionId === "s2")?.closing;
    });
    expect(orphanClosingStored).toBe(true);
  });

  test("persists tombstones across SW restart and refreshes TTL after removal confirms", async () => {
    now = 1_000;
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue");
    const [source = -1] = registry.tabIds("s1");

    // Advance the clock during removal confirmation to simulate slow tab removal retries.
    const realRemove = chrome.api.tabs.remove;
    chrome.api.tabs.remove = async (ids) => {
      now = 10_000;
      await realRemove(ids);
    };
    await registry.close(proof, false, noDetach);
    chrome.api.tabs.remove = realRemove;

    // Simulate MV3 service worker restart after original start+TTL (16_000) but before confirm+TTL (25_000).
    now = 24_000;
    registry = createRegistry();
    await registry.load();
    const delayed = chrome.openUserTab("https://example.com/delayed-after-sw-restart");
    await registry.adopt(source, delayed);
    expect(chrome.liveTabIds()).toEqual([]);

    // Past confirm+TTL (25_000), load() prunes the expired `source` tombstone (while `delayed`'s
    // fresh tombstone lives until 24_000 + 15_000 = 39_000) and leaves new popups of `source` alone.
    now = 25_000;
    registry = createRegistry();
    await registry.load();
    expect(chrome.session.data.closedTabTombstones).toEqual([
      { tabId: delayed, expiresAt: 24_000 + TOMBSTONE_TTL_MS },
    ]);
    const unrelated = chrome.openUserTab("https://example.com/after-expiry");
    await registry.adopt(source, unrelated);
    expect(chrome.liveTabIds()).toEqual([unrelated]);

    // Once `delayed`'s tombstone also expires (39_000), load() prunes all tombstones.
    now = 24_000 + TOMBSTONE_TTL_MS;
    registry = createRegistry();
    await registry.load();
    expect(chrome.session.data.closedTabTombstones).toEqual([]);
  });

  test("discard never creates saved-group ghosts and tracks surviving popups on closing sessions", async () => {
    const proof = await proofFor("s1");
    const { groupId } = await registry.open(proof, "t", "blue");
    const [stuck = -1] = registry.tabIds("s1");
    chrome.stuckTabs.add(stuck);
    await registry.close(proof, false, noDetach);

    // 1. Grouped popup whose ungroup fails must NOT be removed (zero ghosts) and stays tracked.
    chrome.groups.set(groupId, { id: groupId, windowId: 1, title: "t", color: "blue" });
    const groupedPopup = chrome.openUserTab("https://example.com/grouped-popup", groupId);
    chrome.ungroupFailures = 5;
    await registry.adopt(stuck, groupedPopup);
    expect(chrome.ghosts).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([stuck, groupedPopup]);
    expect((await registry.verify(proof)).surviving_tabs).toEqual([stuck, groupedPopup]);

    // 2. Un-grouped popup that fails removeTabs is also tracked on the closing session.
    const stuckPopup = chrome.openUserTab("https://example.com/stuck-popup");
    chrome.stuckTabs.add(stuckPopup);
    await registry.adopt(stuck, stuckPopup);
    expect((await registry.verify(proof)).surviving_tabs).toEqual([
      stuck,
      groupedPopup,
      stuckPopup,
    ]);

    // Once Chrome allows ungrouping and closing, retrying close removes every survivor cleanly.
    chrome.stuckTabs.clear();
    const retry = await registry.close(proof, false, noDetach);
    expect(retry.surviving_tabs).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([]);
    expect(chrome.ghosts).toEqual([]);
  });

  test("closeOrphanSessions and closeAllOwned close only verified sessions and preserve owner_review", async () => {
    await registry.open(await proofFor("review-old"), "old", "blue");
    chrome.restart();
    registry = createRegistry();
    await registry.load();
    expect(registry.reviewCount).toBe(1);
    const reviewTabs = chrome.liveTabIds();

    await registry.open(await proofFor("s1"), "one", "blue");
    await registry.open(await proofFor("s2"), "two", "green");
    const s1Tabs = registry.tabIds("s1");
    const s2Tabs = registry.tabIds("s2");
    expect(registry.sessionIds().toSorted()).toEqual(["s1", "s2"]);

    const partial = await registry.closeOrphanSessions(["s1", "nonexistent"], noDetach);
    expect(partial).toEqual([{ sessionId: "s1", closedTabs: s1Tabs, survivingTabs: [] }]);
    expect(registry.sessionIds()).toEqual(["s2"]);
    expect(chrome.liveTabIds()).toEqual([...reviewTabs, ...s2Tabs]);

    const all = await registry.closeAllOwned(noDetach);
    expect(all).toEqual([{ sessionId: "s2", closedTabs: s2Tabs, survivingTabs: [] }]);
    expect(registry.sessionIds()).toEqual([]);
    expect(registry.reviewCount).toBe(1);
    expect(chrome.liveTabIds()).toEqual(reviewTabs);
  });
});

describe("task-scoped owner-borrowed tabs", () => {
  test("performs least-data matching, never groups or removes tabs, and expires leases", async () => {
    let now = 10_000;
    const chrome = new FakeChrome();
    const detached: { leaseId: string; reason: string; tabPreserved: boolean }[] = [];
    const borrowed = new OwnerBorrowedRegistry(
      chrome.api,
      {
        onDetached: async (lease, reason, tabPreserved) => {
          detached.push({ leaseId: lease.leaseId, reason, tabPreserved });
        },
      },
      () => now,
    );
    await borrowed.load();

    const privateTab = chrome.openUserTab("https://private.example/secret");
    const bankTab = chrome.openUserTab("https://bank.example/account");
    const agentTab = chrome.openUserTab("https://app.example/orders");
    const ownerTab = chrome.openUserTab("https://app.example/orders/123");

    // Zero matches returns target_not_found without disclosing any open tabs.
    const missProof = await proofFor("miss");
    await expect(
      borrowed.attach(
        {
          leaseId: "lease-miss",
          proof: missProof,
          taskId: "t1",
          agentId: "a1",
          allowedOrigin: "https://missing.example",
          urlPrefix: undefined,
          tabId: undefined,
          purpose: "Check page",
          leaseTtlSecs: 60,
        },
        {
          protectedDomains: ["bank.example"],
          isExcludedTab: (id) => id === agentTab,
          totalActiveSessions: 1,
        },
      ),
    ).rejects.toThrow("no matching owner tab found");

    // Matches only the non-excluded owner tab matching origin + prefix.
    const proof = await proofFor("borrow-1");
    const { lease, tab } = await borrowed.attach(
      {
        leaseId: "lease-1",
        proof,
        taskId: "t1",
        agentId: "a1",
        allowedOrigin: "https://app.example",
        urlPrefix: "/orders",
        tabId: undefined,
        purpose: "Check order state",
        leaseTtlSecs: 3600, // capped to 900s
      },
      {
        protectedDomains: ["bank.example"],
        isExcludedTab: (id) => id === agentTab,
        totalActiveSessions: 1,
      },
    );
    expect(tab.id).toBe(ownerTab);
    expect(lease.expiresAt - lease.grantedAt).toBe(900_000);
    expect(chrome.groups.size).toBe(0);
    expect(chrome.alarms.has(OWNER_LEASE_ALARM)).toBe(true);
    expect(chrome.badges.get(ownerTab)).toBe("ON");

    // Audit records metadata only (no full path or unrelated tab info).
    expect(borrowed.auditEntries()).toEqual([
      {
        lease_id: "lease-1",
        task_id: "t1",
        agent_id: "a1",
        origin: "https://app.example",
        purpose: "Check order state",
        granted_at: 10_000,
        detached_at: null,
        reason: "active",
      },
    ]);

    // Wrong digest cannot detach.
    await expect(
      borrowed.detach("lease-1", "normal", await proofFor("borrow-1", "wrong-gen")),
    ).rejects.toThrow("recovery digest mismatch");

    // Lease expiry detaches without EVER calling chrome.tabs.remove.
    now = lease.expiresAt + 1;
    await borrowed.sweepExpired();
    expect(detached).toEqual([{ leaseId: "lease-1", reason: "lease_expired", tabPreserved: true }]);
    expect(borrowed.activeCount).toBe(0);
    expect(chrome.liveTabIds()).toEqual([privateTab, bankTab, agentTab, ownerTab]);
    expect(chrome.log.filter((entry) => entry.startsWith("remove:"))).toEqual([]);
    expect(borrowed.auditEntries()[0]).toMatchObject({
      lease_id: "lease-1",
      detached_at: lease.expiresAt + 1,
      reason: "lease_expired",
    });
  });

  test("rejects tabs with loading status or off-origin/disallowed pendingUrl during attach", async () => {
    const chrome = new FakeChrome();
    const borrowed = new OwnerBorrowedRegistry(chrome.api, {
      onDetached: async () => undefined,
    });
    await borrowed.load();

    const loadingTab = chrome.openUserTab("https://app.example/orders/1");
    const loadingEntry = chrome.tabs.get(loadingTab);
    if (loadingEntry !== undefined) {
      loadingEntry.active = true;
      loadingEntry.status = "loading";
    }
    const offOriginPending = chrome.openUserTab("https://app.example/orders/2");
    const offOriginEntry = chrome.tabs.get(offOriginPending);
    if (offOriginEntry !== undefined) {
      offOriginEntry.status = "complete";
      offOriginEntry.pendingUrl = "https://other.example/redirected";
    }
    const protectedPending = chrome.openUserTab("https://app.example/orders/3");
    const protectedEntry = chrome.tabs.get(protectedPending);
    if (protectedEntry !== undefined) {
      protectedEntry.pendingUrl = "https://bank.example/vault";
    }
    const wrongPrefixPending = chrome.openUserTab("https://app.example/orders/4");
    const wrongPrefixEntry = chrome.tabs.get(wrongPrefixPending);
    if (wrongPrefixEntry !== undefined) {
      wrongPrefixEntry.pendingUrl = "https://app.example/settings";
    }

    const opts = {
      protectedDomains: ["bank.example"],
      isExcludedTab: () => false,
      totalActiveSessions: 0,
    };

    // Every candidate has an in-flight/off-origin/out-of-prefix navigation -> rejected fail-closed.
    await expect(borrowed.attach(await orderAttachRequest("none"), opts)).rejects.toThrow(
      "no matching owner tab found",
    );

    // Adding a complete matching tab (with matching same-origin/prefix pendingUrl) selects ONLY it,
    // skipping the active loading tab.
    const readyTab = chrome.openUserTab("https://app.example/orders/5");
    const readyEntry = chrome.tabs.get(readyTab);
    if (readyEntry !== undefined) {
      readyEntry.status = "complete";
      readyEntry.pendingUrl = "https://app.example/orders/5#details";
    }
    const { tab } = await borrowed.attach(await orderAttachRequest("ready"), opts);
    expect(tab.id).toBe(readyTab);
  });

  test("enforces strictIsolate confirmation across expiry, detachByTab, and detachAll while skipping tab_closed", async () => {
    let now = 5_000;
    const chrome = new FakeChrome();
    const detached: { leaseId: string; reason: string; tabPreserved: boolean }[] = [];
    const failingTabs = new Set<number>();
    const isolateCalls: number[] = [];
    const borrowed = new OwnerBorrowedRegistry(
      chrome.api,
      {
        strictIsolate: async (tabId) => {
          isolateCalls.push(tabId);
          if (failingTabs.has(tabId)) {
            throw new ExtensionError("cleanup_unconfirmed", "debugger detach timed out");
          }
        },
        onDetached: async (lease, reason, tabPreserved) => {
          detached.push({ leaseId: lease.leaseId, reason, tabPreserved });
        },
      },
      () => now,
    );
    await borrowed.load();

    const tab1 = chrome.openUserTab("https://app.example/one");
    const tab2 = chrome.openUserTab("https://app.example/two");
    const tab3 = chrome.openUserTab("https://app.example/three");
    const opts = {
      protectedDomains: [] as string[],
      isExcludedTab: () => false,
      totalActiveSessions: 0,
    };
    const attachTab = async (id: string, tabId: number, ttl = 10) =>
      borrowed.attach(
        {
          leaseId: `lease-${id}`,
          proof: await proofFor(id),
          taskId: "t1",
          agentId: "a1",
          allowedOrigin: "https://app.example",
          urlPrefix: undefined,
          tabId,
          purpose: "Verify strict detach",
          leaseTtlSecs: ttl,
        },
        opts,
      );

    // 1. Expiry while strictIsolate throws cleanup_unconfirmed keeps lease unconfirmed with null detached_at.
    const { lease: l1 } = await attachTab("exp", tab1, 10);
    failingTabs.add(tab1);
    now = l1.expiresAt + 1;
    await borrowed.sweepExpired();
    expect(borrowed.activeCount).toBe(1);
    expect(borrowed.isPendingDetach(tab1)).toBe(true);
    expect(chrome.badges.get(tab1)).toBe("");
    expect(detached).toEqual([]);
    expect(borrowed.auditEntries()[0]).toMatchObject({
      lease_id: "lease-exp",
      detached_at: null,
      reason: "active",
    });

    // Confirming via confirmDetachedByTab (simulating chrome.debugger.onDetach) finalizes with
    // original pending reason ("lease_expired") even while strictIsolate would still fail.
    expect(await borrowed.confirmDetachedByTab(tab1, "target_closed")).toBe(true);
    expect(borrowed.activeCount).toBe(0);
    expect(detached).toEqual([
      { leaseId: "lease-exp", reason: "lease_expired", tabPreserved: true },
    ]);
    expect(borrowed.auditEntries()[0]).toMatchObject({
      lease_id: "lease-exp",
      detached_at: l1.expiresAt + 1,
      reason: "lease_expired",
    });

    // 2. detachByTab fails closed on cleanup_unconfirmed for normal reasons, but skips strictIsolate for tab_closed.
    failingTabs.clear();
    await attachTab("bytab", tab2, 60);
    failingTabs.add(tab2);
    await expect(borrowed.detachByTab(tab2, "close_requested")).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });
    expect(borrowed.isPendingDetach(tab2)).toBe(true);
    expect(borrowed.activeCount).toBe(1);

    isolateCalls.length = 0;
    expect(await borrowed.detachByTab(tab2, "tab_closed")).toBe(true);
    expect(isolateCalls).toEqual([]);
    expect(borrowed.activeCount).toBe(0);
    expect(detached.at(-1)).toEqual({
      leaseId: "lease-bytab",
      reason: "tab_closed",
      tabPreserved: false,
    });

    // 3. detachAll detaches healthy leases while retaining any unconfirmed lease for later retry.
    failingTabs.clear();
    await attachTab("all-fail", tab1, 60);
    await attachTab("all-ok", tab3, 60);
    failingTabs.add(tab1);
    await borrowed.detachAll("kill_switch");
    expect(borrowed.hasTab(tab3)).toBe(false);
    expect(borrowed.hasTab(tab1)).toBe(true);
    expect(borrowed.isPendingDetach(tab1)).toBe(true);
    expect(detached.at(-1)).toEqual({
      leaseId: "lease-all-ok",
      reason: "kill_switch",
      tabPreserved: true,
    });
    expect(borrowed.auditEntries().find((e) => e.lease_id === "lease-all-fail")?.detached_at).toBe(
      null,
    );

    // Recovering strictIsolate lets sweepExpired retry and confirm the pending lease cleanly.
    failingTabs.delete(tab1);
    await borrowed.sweepExpired();
    expect(borrowed.activeCount).toBe(0);
    expect(detached.at(-1)).toEqual({
      leaseId: "lease-all-fail",
      reason: "kill_switch",
      tabPreserved: true,
    });
  });
});
