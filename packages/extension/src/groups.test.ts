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
import { DebuggerSupervisor } from "./restore.ts";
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

  test("defaults to ungrouped ephemeral background tabs with zero tab-group calls or local anchors", async () => {
    const userTab = chrome.openUserTab("https://mail.example/");
    const proof = await proofFor("s1");
    const { groupId } = await registry.open(proof, "Checkout test", "green");
    const [agentTab = -1] = registry.tabIds("s1");
    const { id: secondTab = -1 } = await registry.createTab("s1", "https://example.com/");

    expect(groupId).toBe(-1);
    expect(chrome.groupCalls).toBe(0);
    expect(chrome.groupUpdateCalls).toBe(0);
    expect(chrome.groups.size).toBe(0);
    expect("groupAnchors" in chrome.local.data).toBe(false);
    expect(registry.owns("s1", agentTab)).toBe(true);
    expect(registry.owns("s1", secondTab)).toBe(true);
    expect(registry.owns("s1", userTab)).toBe(false);
    expect(registry.owns("s2", agentTab)).toBe(false);
    expect(chrome.tabs.get(agentTab)?.active).toBe(false);
    expect(chrome.tabs.get(agentTab)?.groupId).toBe(-1);
    expect(chrome.tabs.get(secondTab)?.active).toBe(false);
    expect(chrome.tabs.get(secondTab)?.groupId).toBe(-1);

    chrome.log.length = 0;
    const report = await registry.close(proof, false, noDetach);
    expect(report.closed_tabs.toSorted()).toEqual([agentTab, secondTab].toSorted());
    expect(report.surviving_tabs).toEqual([]);
    expect(chrome.log).toEqual([`remove:${agentTab}`, `remove:${secondTab}`]);
    expect(chrome.groupCalls).toBe(0);
    expect(chrome.groupUpdateCalls).toBe(0);
    expect(chrome.ghosts).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([userTab]);
  });

  test("releases an ungrouped agent tab immediately when pinned or moved into a personal group and re-verifies right before remove", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "Ungrouped", "blue");
    const [pinnedTab = -1] = registry.tabIds("s1");
    const { id: groupedTab = -1 } = await registry.createTab("s1", "https://example.com/group");
    const { id: racePinnedTab = -1 } = await registry.createTab("s1", "https://example.com/race");
    const { id: closedTab = -1 } = await registry.createTab("s1", "https://example.com/close");

    // 1. Owner pins `pinnedTab`: immediately released, closeTab refuses, never closed or unpinned.
    await chrome.api.tabs.update(pinnedTab, { pinned: true });
    await registry.tabPinned(pinnedTab);
    expect(registry.owns("s1", pinnedTab)).toBe(false);
    expect(released).toContain(pinnedTab);
    await expect(registry.closeTab("s1", pinnedTab)).rejects.toThrow(
      "tab does not belong to this session",
    );

    // 2. Owner drags `groupedTab` into a personal tab group: immediately released, never closed or ungrouped.
    const ownerAnchor = chrome.openUserTab("https://owner.example/");
    const ownerGroupId = await chrome.api.tabs.group({ tabIds: [ownerAnchor, groupedTab] });
    await registry.regrouped(groupedTab);
    expect(registry.owns("s1", groupedTab)).toBe(false);
    expect(released).toContain(groupedTab);
    await expect(registry.closeTab("s1", groupedTab)).rejects.toThrow(
      "tab does not belong to this session",
    );

    // 3. Concurrent pin race right before `chrome.tabs.remove([racePinnedTab])` during close:
    //    `racePinnedTab` is pinned right as `tabs.get` runs inside `removeTabs` (after `save()`).
    let getCount = 0;
    const realGet = chrome.api.tabs.get;
    chrome.api.tabs.get = async (id) => {
      if (id === racePinnedTab) {
        getCount += 1;
        if (getCount === 2) {
          const entry = chrome.tabs.get(racePinnedTab);
          if (entry !== undefined) {
            entry.pinned = true;
          }
        }
      }
      return realGet(id);
    };

    chrome.log.length = 0;
    const report = await registry.close(proof, false, noDetach);
    chrome.api.tabs.get = realGet;

    expect(report.closed_tabs).toEqual([closedTab]);
    expect(report.surviving_tabs).toEqual([]);
    expect(chrome.log).toEqual([`remove:${closedTab}`]);
    expect(chrome.liveTabIds().toSorted()).toEqual(
      [ownerAnchor, pinnedTab, groupedTab, racePinnedTab].toSorted(),
    );
    expect(chrome.tabs.get(pinnedTab)?.pinned).toBe(true);
    expect(chrome.tabs.get(racePinnedTab)?.pinned).toBe(true);
    expect(chrome.tabs.get(groupedTab)?.groupId).toBe(ownerGroupId);
    expect(released).toContain(racePinnedTab);
    // Race-released tab must NOT be tombstoned so its future popups are never discarded.
    const ownerChild = chrome.openUserTab("https://example.com/owner-child");
    await registry.adopt(racePinnedTab, ownerChild);
    expect(chrome.liveTabIds()).toContain(ownerChild);
  });

  test("preserves ungrouped tabs untouched on keep_tabs handoff and adopts page popups without grouping", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "Popup ungrouped", "blue");
    const [agentTab = -1] = registry.tabIds("s1");
    const popup = chrome.openUserTab("https://example.com/popup", -1, agentTab);
    const blankPopup = chrome.openUserTab("", -1, agentTab);
    const newTab = chrome.openUserTab("", -1, agentTab);
    const loadingBlankNewTab = chrome.openUserTab("", -1, agentTab);
    const pinnedNew = chrome.openUserTab("", -1, agentTab, true);
    const newTabEntry = chrome.tabs.get(newTab);
    if (newTabEntry !== undefined) {
      newTabEntry.pendingUrl = "chrome://newtab/";
      await registry.adoptFromCreated(agentTab, { ...newTabEntry });
    }
    const loadingBlankEntry = chrome.tabs.get(loadingBlankNewTab);
    if (loadingBlankEntry !== undefined) {
      loadingBlankEntry.status = "loading";
      loadingBlankEntry.pendingUrl = "about:blank";
      await registry.adoptFromCreated(agentTab, { ...loadingBlankEntry });
    }
    const crossWindowLoadingBlank = chrome.openUserTab("", -1, agentTab);
    const crossWindowLoadingEntry = chrome.tabs.get(crossWindowLoadingBlank);
    if (crossWindowLoadingEntry !== undefined) {
      crossWindowLoadingEntry.windowId = 2;
      crossWindowLoadingEntry.status = "loading";
      crossWindowLoadingEntry.pendingUrl = "about:blank";
      await registry.adoptFromCreated(agentTab, { ...crossWindowLoadingEntry });
    }
    const pinnedEntry = chrome.tabs.get(pinnedNew);
    if (pinnedEntry !== undefined) {
      await registry.adoptFromCreated(agentTab, { ...pinnedEntry });
    }
    const blankEntry = chrome.tabs.get(blankPopup);
    if (blankEntry !== undefined) {
      await registry.adoptFromCreated(agentTab, { ...blankEntry });
    }
    await registry.adopt(agentTab, popup);

    expect(chrome.groupCalls).toBe(0);
    expect(chrome.groupUpdateCalls).toBe(0);
    expect(registry.owns("s1", popup)).toBe(true);
    expect(registry.owns("s1", blankPopup)).toBe(true);
    expect(registry.owns("s1", newTab)).toBe(false);
    expect(registry.owns("s1", loadingBlankNewTab)).toBe(false);
    expect(registry.owns("s1", crossWindowLoadingBlank)).toBe(false);
    expect(registry.owns("s1", pinnedNew)).toBe(false);

    const closed = await registry.close(proof, false, noDetach);
    expect(closed.closed_tabs.toSorted()).toEqual([agentTab, popup, blankPopup].toSorted());
    expect(closed.surviving_tabs).toEqual([]);
    expect(chrome.liveTabIds().toSorted()).toEqual(
      [newTab, loadingBlankNewTab, crossWindowLoadingBlank, pinnedNew].toSorted(),
    );

    // Tombstone path also refuses browser-created loading about:blank tabs.
    const lateLoadingBlank = chrome.openUserTab("", -1, agentTab);
    const lateLoadingEntry = chrome.tabs.get(lateLoadingBlank);
    if (lateLoadingEntry !== undefined) {
      lateLoadingEntry.status = "loading";
      lateLoadingEntry.pendingUrl = "about:blank";
      await registry.adoptFromCreated(agentTab, { ...lateLoadingEntry });
    }
    expect(chrome.liveTabIds()).toContain(lateLoadingBlank);

    // Explicit keep_tabs handoff releases ungrouped tabs untouched.
    const keepProof = await proofFor("s2");
    await registry.open(keepProof, "Keep ungrouped", "blue");
    const [keptTab = -1] = registry.tabIds("s2");
    chrome.log.length = 0;
    const keptReport = await registry.close(keepProof, true, noDetach);
    expect(keptReport.closed_tabs).toEqual([]);
    expect(keptReport.surviving_tabs).toEqual([]);
    expect(chrome.log).toEqual([]);
    expect(chrome.liveTabIds()).toContain(keptTab);
    expect(registry.activeCount).toBe(0);
  });

  test("browser restart while an ungrouped session is open clears proof, leaves zero review groups, and never closes restored tabs", async () => {
    const proof = await proofFor("s-restart");
    await registry.open(proof, "Ungrouped restart", "blue");
    chrome.restart();
    const restoredIds = chrome.liveTabIds();
    registry = createRegistry();
    await registry.load();

    expect(registry.activeCount).toBe(0);
    expect(registry.reviewCount).toBe(0);
    expect("groupAnchors" in chrome.local.data).toBe(false);
    const report = await registry.close(proof, false, noDetach);
    expect(report.closed_tabs).toEqual([]);
    expect(report.owner_review_groups).toEqual([]);
    expect(await registry.closeAllOwned(noDetach)).toEqual([]);
    expect(chrome.liveTabIds()).toEqual(restoredIds);
  });

  test("opt-in useTabGroups owns only tabs it created, groups them, and leaves the owner's tabs alone", async () => {
    const userTab = chrome.openUserTab("https://mail.example/");
    const proof = await proofFor("s1");
    const { groupId } = await registry.open(proof, "Checkout test", "green", {
      useTabGroups: true,
    });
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
    await registry.open(await proofFor("s1", "top-secret-generation"), "t", "blue", {
      useTabGroups: true,
    });
    const stored = JSON.stringify([chrome.session.data, chrome.local.data]);
    expect(stored).not.toContain("top-secret-generation");
  });

  test("ungroups before it removes, so no saved group is left behind", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    await registry.open(await proofFor("s1"), "t", "blue", { useTabGroups: true });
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
    await registry.open(await proofFor("s1"), "t", "blue", { useTabGroups: true });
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
    await registry.open(await proofFor("s1"), "t", "blue", { useTabGroups: true });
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
    const { groupId } = await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    // Pre-upgrade session records may omit the `closing` and `useTabGroups` flags.
    const stored = chrome.session.data.ownedGroups as Record<string, unknown>[];
    if (stored[0] !== undefined) {
      delete stored[0].closing;
      delete stored[0].useTabGroups;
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
    await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    await registry.open(await proofFor("s1"), "t", "blue", { useTabGroups: true });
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
    await registry.open(await proofFor("s1"), "t", "blue", { useTabGroups: true });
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
    const { groupId } = await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    expect(
      registry.open(await proofFor("s1"), "t", "blue", { useTabGroups: true }),
    ).rejects.toThrow("boom");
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
    await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    const { groupId } = await registry.open(proof, "t", "blue", { useTabGroups: true });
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
    await registry.open(await proofFor("review-old"), "old", "blue", { useTabGroups: true });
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

  test("never adopts browser-internal/new-tab URLs or unrelated same-window tabs from ungrouped agent popups while adopting real blank and cross-window popups", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue", { useTabGroups: true });
    const [agentTab = -1] = registry.tabIds("s1");

    // Simulate an ungrouped agent popup window (`grouped: false`, `windowId: 2`, `groupId: -1`).
    const popupOpener = chrome.openUserTab("https://example.com/agent-popup", -1, agentTab);
    const popupOpenerTab = chrome.tabs.get(popupOpener);
    if (popupOpenerTab !== undefined) {
      popupOpenerTab.windowId = 2;
    }
    const realGroup = chrome.api.tabs.group;
    chrome.api.tabs.group = async (options) => {
      if (options.tabIds.includes(popupOpener)) {
        throw new Error("Popup windows cannot hold tab groups");
      }
      return realGroup(options);
    };
    if (popupOpenerTab !== undefined) {
      await registry.adoptFromCreated(agentTab, { ...popupOpenerTab });
    }
    chrome.api.tabs.group = realGroup;
    expect(registry.owns("s1", popupOpener)).toBe(true);
    expect(chrome.tabs.get(popupOpener)?.groupId).toBe(-1);

    // Unrelated owner group in window 2.
    const ownerBaseTab = chrome.openUserTab("https://owner.example/");
    const ownerGroupId = await chrome.api.tabs.group({ tabIds: [ownerBaseTab] });

    // 1. Browser-internal/new-tab URLs (both `pendingUrl` and `url`, mixed case/whitespace,
    //    same window and cross window) must NEVER be adopted from an ungrouped opener.
    const internalCases: { url: string; pendingUrl?: string; windowId: number }[] = [
      { url: "", pendingUrl: "chrome://newtab/", windowId: 2 },
      { url: "", pendingUrl: "  CHROME://settings/ ", windowId: 2 },
      { url: "chrome-extension://other/popup.html", windowId: 2 },
      { url: "", pendingUrl: "chrome-search://local-ntp/local-ntp.html", windowId: 2 },
      { url: "", pendingUrl: "chrome-untrusted://new-tab-page/", windowId: 2 },
      { url: "devtools://devtools/bundled/inspector.html", windowId: 3 },
      { url: "", pendingUrl: "edge://newtab/", windowId: 2 },
      { url: "", pendingUrl: "brave://newtab/", windowId: 2 },
      { url: "", pendingUrl: "  About:NewTab ", windowId: 2 },
      { url: "about:newtab", windowId: 3 },
    ];
    const ignoredTabIds: number[] = [ownerBaseTab];
    for (const entry of internalCases) {
      const id = chrome.openUserTab(entry.url, -1, popupOpener);
      const tab = chrome.tabs.get(id);
      if (tab !== undefined) {
        tab.windowId = entry.windowId;
        if (entry.pendingUrl !== undefined) {
          tab.pendingUrl = entry.pendingUrl;
        }
        await registry.adoptFromCreated(popupOpener, { ...tab });
      }
      expect(registry.owns("s1", id)).toBe(false);
      ignoredTabIds.push(id);
    }

    // 2. Unrelated ungrouped same-window navigated browser tabs & tabs in an owner group must
    //    NOT be adopted via `tabs.onCreated` when the opener is ungrouped.
    const sameWindowNav = chrome.openUserTab("https://mail.example/", -1, popupOpener);
    const sameWindowPending = chrome.openUserTab("", -1, popupOpener);
    const inOwnerGroup = chrome.openUserTab("", ownerGroupId, popupOpener);
    for (const [id, pendingUrl] of [
      [sameWindowNav, undefined],
      [sameWindowPending, "https://mail.example/inbox"],
      [inOwnerGroup, "about:blank"],
    ] as const) {
      const tab = chrome.tabs.get(id);
      if (tab !== undefined) {
        tab.windowId = 2;
        if (pendingUrl !== undefined) {
          tab.pendingUrl = pendingUrl;
        }
        await registry.adoptFromCreated(popupOpener, { ...tab });
      }
      expect(registry.owns("s1", id)).toBe(false);
      ignoredTabIds.push(id);
    }

    // 3. Genuine blank popup (`""` / `about:blank`), cross-window popup window, and
    //    `webNavigation`-reported page popups from the ungrouped opener ARE adopted and closed.
    const blankSameWin = chrome.openUserTab("", -1, popupOpener);
    const blankSameWinTab = chrome.tabs.get(blankSameWin);
    if (blankSameWinTab !== undefined) {
      blankSameWinTab.windowId = 2;
      blankSameWinTab.pendingUrl = "about:blank";
      await registry.adoptFromCreated(popupOpener, { ...blankSameWinTab });
    }
    expect(registry.owns("s1", blankSameWin)).toBe(true);

    const crossWindowPopup = chrome.openUserTab("", -1, popupOpener);
    const crossWindowTab = chrome.tabs.get(crossWindowPopup);
    if (crossWindowTab !== undefined) {
      crossWindowTab.windowId = 3;
      crossWindowTab.pendingUrl = "https://example.com/sub-popup";
      await registry.adoptFromCreated(popupOpener, { ...crossWindowTab });
    }
    expect(registry.owns("s1", crossWindowPopup)).toBe(true);

    const navPopup = chrome.openUserTab("https://example.com/target-blank", -1, popupOpener);
    const navPopupTab = chrome.tabs.get(navPopup);
    if (navPopupTab !== undefined) {
      navPopupTab.windowId = 2;
    }
    await registry.adopt(popupOpener, navPopup);
    expect(registry.owns("s1", navPopup)).toBe(true);

    const report = await registry.close(proof, false, noDetach);
    expect(report.surviving_tabs).toEqual([]);
    expect(report.closed_tabs.toSorted()).toEqual(
      [agentTab, popupOpener, blankSameWin, crossWindowPopup, navPopup].toSorted(),
    );
    expect(chrome.liveTabIds().toSorted()).toEqual(ignoredTabIds.toSorted());

    // 4. Tombstone path also refuses browser-internal/new-tab URLs and owner-group tabs, while
    //    still discarding genuine late blank popups.
    const lateChromeNewTab = chrome.openUserTab("", -1, agentTab);
    const lateAboutNewTab = chrome.openUserTab("about:newtab", -1, agentTab);
    const lateOwnerGrouped = chrome.openUserTab("", ownerGroupId, agentTab);
    const lateBlankPopup = chrome.openUserTab("", -1, agentTab);
    const lateChromeTab = chrome.tabs.get(lateChromeNewTab);
    if (lateChromeTab !== undefined) {
      lateChromeTab.pendingUrl = "chrome://newtab/";
      await registry.adoptFromCreated(agentTab, { ...lateChromeTab });
    }
    const lateAboutTab = chrome.tabs.get(lateAboutNewTab);
    if (lateAboutTab !== undefined) {
      await registry.adoptFromCreated(agentTab, { ...lateAboutTab });
    }
    const lateOwnerTab = chrome.tabs.get(lateOwnerGrouped);
    if (lateOwnerTab !== undefined) {
      await registry.adoptFromCreated(agentTab, { ...lateOwnerTab });
    }
    const lateBlankTab = chrome.tabs.get(lateBlankPopup);
    if (lateBlankTab !== undefined) {
      await registry.adoptFromCreated(agentTab, { ...lateBlankTab });
    }
    expect(chrome.liveTabIds().toSorted()).toEqual(
      [...ignoredTabIds, lateChromeNewTab, lateAboutNewTab, lateOwnerGrouped].toSorted(),
    );
    expect(chrome.liveTabIds()).not.toContain(lateBlankPopup);
  });

  test("never ungroups or closes a grouped tab the owner dragged out to NO_GROUP or another group during cleanup", async () => {
    const proof = await proofFor("s1");
    await registry.open(proof, "t", "blue", { useTabGroups: true });
    const [first = -1] = registry.tabIds("s1");
    const { id: draggedToNone = -1 } = await registry.createTab("s1", "https://example.com/2");
    const { id: draggedToOther = -1 } = await registry.createTab("s1", "https://example.com/3");
    const { id: draggedOnThrow = -1 } = await registry.createTab("s1", "https://example.com/4");

    const ownerAnchor = chrome.openUserTab("https://owner.example/");
    const ownerGroupId = await chrome.api.tabs.group({ tabIds: [ownerAnchor] });
    chrome.log.length = 0;

    // Simulate owner drag-outs occurring AFTER `liveTabs(session)` already snapshotted all 4 tabs:
    // - While `first` is ungrouped, the owner drags `draggedToNone` to NO_GROUP and
    //   `draggedToOther` into `ownerGroupId`.
    // - Right as `tabs.ungroup([draggedOnThrow])` executes, the owner drags `draggedOnThrow`
    //   into `ownerGroupId` and Chrome rejects the ungroup call.
    const realUngroup = chrome.api.tabs.ungroup;
    chrome.api.tabs.ungroup = async (tabIds) => {
      const [id] = tabIds;
      if (id === first) {
        await realUngroup(tabIds);
        const tabNone = chrome.tabs.get(draggedToNone);
        if (tabNone !== undefined) {
          tabNone.groupId = -1;
        }
        const tabOther = chrome.tabs.get(draggedToOther);
        if (tabOther !== undefined) {
          tabOther.groupId = ownerGroupId;
        }
        return;
      }
      if (id === draggedOnThrow) {
        const tabThrow = chrome.tabs.get(draggedOnThrow);
        if (tabThrow !== undefined) {
          tabThrow.groupId = ownerGroupId;
        }
        throw new Error("Tabs cannot be edited right now");
      }
      await realUngroup(tabIds);
    };

    const report = await registry.close(proof, false, noDetach);
    chrome.api.tabs.ungroup = realUngroup;

    expect(report.closed_tabs).toEqual([first]);
    expect(report.surviving_tabs).toEqual([]);
    expect(registry.activeCount).toBe(0);
    expect(chrome.ghosts).toEqual([]);
    expect(chrome.liveTabIds().toSorted()).toEqual(
      [ownerAnchor, draggedToNone, draggedToOther, draggedOnThrow].toSorted(),
    );
    expect(chrome.tabs.get(draggedToNone)?.groupId).toBe(-1);
    expect(chrome.tabs.get(draggedToOther)?.groupId).toBe(ownerGroupId);
    expect(chrome.tabs.get(draggedOnThrow)?.groupId).toBe(ownerGroupId);
    expect(chrome.log).toEqual([`ungroup:${first}`, `remove:${first}`]);
    expect(released.toSorted()).toEqual([draggedToNone, draggedToOther, draggedOnThrow].toSorted());

    // Tombstone `discard` also refuses to ungroup or close a popup that belongs to an owner group.
    const ownerGroupedPopup = chrome.openUserTab("https://example.com/in-owner", ownerGroupId);
    await registry.adopt(first, ownerGroupedPopup);
    expect(chrome.liveTabIds()).toContain(ownerGroupedPopup);
    expect(chrome.tabs.get(ownerGroupedPopup)?.groupId).toBe(ownerGroupId);

    // Single-tab `closeTab` also refuses to ungroup or close a tab the owner dragged out during close.
    const proof2 = await proofFor("s2");
    await registry.open(proof2, "t2", "green", { useTabGroups: true });
    const [tabToDrag = -1] = registry.tabIds("s2");
    const realGet = chrome.api.tabs.get;
    let moved = false;
    chrome.api.tabs.get = async (id) => {
      if (id === tabToDrag && !moved) {
        moved = true;
        const entry = chrome.tabs.get(tabToDrag);
        if (entry !== undefined) {
          entry.groupId = ownerGroupId;
        }
      }
      return realGet(id);
    };
    await expect(registry.closeTab("s2", tabToDrag)).rejects.toThrow(
      "tab does not belong to this session",
    );
    chrome.api.tabs.get = realGet;
    expect(chrome.liveTabIds()).toContain(tabToDrag);
    expect(chrome.tabs.get(tabToDrag)?.groupId).toBe(ownerGroupId);
    expect(registry.owns("s2", tabToDrag)).toBe(false);
  });

  test("persists tombstone-discard survivors strictly in storage.session, retries with closing sessions, and clears on browser restart", async () => {
    const proof1 = await proofFor("s1");
    const { groupId: s1GroupId } = await registry.open(proof1, "one", "blue", {
      useTabGroups: true,
    });
    const [s1Tab = -1] = registry.tabIds("s1");
    const proof2 = await proofFor("s2");
    await registry.open(proof2, "two", "green");
    const [s2Tab = -1] = registry.tabIds("s2");

    await registry.close(proof1, false, noDetach);
    expect(registry.hasCleanupBacklog()).toBe(false);

    // 1. Late ungrouped popup fails `removeTabs` and late grouped popup (inheriting closed s1's
    //    group) fails `ungroup`: both persist in `storage.session` and NEVER in `storage.local`.
    let backlogNotifications = 0;
    const realCreate = (): GroupRegistry =>
      new GroupRegistry(
        chrome.api,
        {
          onAdopted: (_session, tab) => adopted.push(tab.id ?? -1),
          onReleased: (_session, tabId) => released.push(tabId),
          onReplaced: () => undefined,
          onCleanupBacklog: () => {
            backlogNotifications += 1;
          },
        },
        () => now,
      );
    registry = realCreate();
    await registry.load();

    const stuckLate = chrome.openUserTab("https://example.com/late-stuck");
    chrome.stuckTabs.add(stuckLate);
    await registry.adopt(s1Tab, stuckLate);

    chrome.groups.set(s1GroupId, { id: s1GroupId, windowId: 1, title: "", color: "blue" });
    const groupedLate = chrome.openUserTab("https://example.com/late-grouped", s1GroupId);
    chrome.ungroupFailures = 5;
    await registry.adopt(s1Tab, groupedLate);

    expect(backlogNotifications).toBe(2);
    expect(registry.hasCleanupBacklog()).toBe(true);
    expect(chrome.ghosts).toEqual([]);
    expect(chrome.session.data.pendingDiscardTabs).toEqual([
      { tabId: stuckLate, groupId: -1 },
      { tabId: groupedLate, groupId: s1GroupId },
    ]);
    expect("pendingDiscardTabs" in chrome.local.data).toBe(false);
    expect(JSON.stringify(chrome.local.data)).not.toContain(String(stuckLate));
    expect(JSON.stringify(chrome.local.data)).not.toContain(String(groupedLate));

    // 2. Survives MV3 service worker restart (storage.session preserved).
    registry = realCreate();
    await registry.load();
    expect(registry.hasCleanupBacklog()).toBe(true);

    // 3. First retry closes `groupedLate` (ungroup now works), keeps `stuckLate`, leaves open `s2` alone.
    const firstRetry = await registry.retryPendingCleanup(noDetach);
    expect(firstRetry).toEqual({ closedTabs: [groupedLate], survivingTabs: [stuckLate] });
    expect(registry.hasCleanupBacklog()).toBe(true);
    expect(registry.owns("s2", s2Tab)).toBe(true);
    expect(chrome.liveTabIds().toSorted()).toEqual([s2Tab, stuckLate].toSorted());

    // 4. Second retry after unsticking clears `stuckLate` and empties the cleanup backlog.
    chrome.stuckTabs.clear();
    const secondRetry = await registry.retryPendingCleanup(noDetach);
    expect(secondRetry).toEqual({ closedTabs: [stuckLate], survivingTabs: [] });
    expect(registry.hasCleanupBacklog()).toBe(false);
    expect(chrome.session.data.pendingDiscardTabs).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([s2Tab]);
    expect(chrome.ghosts).toEqual([]);

    // 5. Moving a pending-discard tab into an owner group releases it on retry instead of closing it.
    const claimedLate = chrome.openUserTab("https://example.com/late-claimed");
    chrome.stuckTabs.add(claimedLate);
    await registry.adopt(s1Tab, claimedLate);
    expect(registry.hasCleanupBacklog()).toBe(true);
    chrome.stuckTabs.clear();
    const ownerGroupId = await chrome.api.tabs.group({ tabIds: [claimedLate] });
    const afterClaim = await registry.retryPendingCleanup(noDetach);
    expect(afterClaim).toEqual({ closedTabs: [], survivingTabs: [] });
    expect(registry.hasCleanupBacklog()).toBe(false);
    expect(chrome.liveTabIds().toSorted()).toEqual([s2Tab, claimedLate].toSorted());
    expect(chrome.tabs.get(claimedLate)?.groupId).toBe(ownerGroupId);

    // 6. Full browser restart clears `storage.session`, so pending discards never touch restored tabs.
    const preRestartLate = chrome.openUserTab("https://example.com/pre-restart");
    chrome.stuckTabs.add(preRestartLate);
    await registry.adopt(s1Tab, preRestartLate);
    expect(registry.hasCleanupBacklog()).toBe(true);
    chrome.stuckTabs.clear();
    chrome.restart();
    const restoredTabs = chrome.liveTabIds();
    registry = realCreate();
    await registry.load();
    expect(registry.hasCleanupBacklog()).toBe(false);
    expect(await registry.retryPendingCleanup(noDetach)).toEqual({
      closedTabs: [],
      survivingTabs: [],
    });
    expect(chrome.liveTabIds()).toEqual(restoredTabs);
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

  test("rejects tabs with loading status or any non-empty pendingUrl during attach", async () => {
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
    // Even a same-origin/same-prefix pendingUrl on a complete tab MUST be rejected fail-closed.
    const sameOriginPending = chrome.openUserTab("https://app.example/orders/5");
    const sameOriginEntry = chrome.tabs.get(sameOriginPending);
    if (sameOriginEntry !== undefined) {
      sameOriginEntry.status = "complete";
      sameOriginEntry.pendingUrl = "https://app.example/orders/redirect";
    }

    const opts = {
      protectedDomains: ["bank.example"],
      isExcludedTab: () => false,
      totalActiveSessions: 0,
    };

    // Every candidate has loading status or a non-empty pendingUrl -> rejected fail-closed.
    await expect(borrowed.attach(await orderAttachRequest("none"), opts)).rejects.toMatchObject({
      code: "target_not_found",
    });

    // Explicit page tab with matching same-origin pendingUrl is also rejected fail-closed.
    const pageTab = chrome.openUserTab("https://app.example/page");
    const pageEntry = chrome.tabs.get(pageTab);
    if (pageEntry !== undefined) {
      pageEntry.status = "complete";
      pageEntry.pendingUrl = "https://app.example/redirect";
    }
    await expect(
      borrowed.attach(
        {
          leaseId: "lease-page-pending",
          proof: await proofFor("page-pending"),
          taskId: "t1",
          agentId: "a1",
          allowedOrigin: "https://app.example",
          urlPrefix: undefined,
          tabId: pageTab,
          purpose: "Inspect page",
          leaseTtlSecs: 60,
        },
        opts,
      ),
    ).rejects.toMatchObject({ code: "target_not_found" });

    // Empty pendingUrl ("") or omitted pendingUrl on the complete tab attaches cleanly.
    if (pageEntry !== undefined) {
      pageEntry.pendingUrl = "";
    }
    const { tab: attachedEmpty } = await borrowed.attach(
      {
        leaseId: "lease-page-empty",
        proof: await proofFor("page-empty"),
        taskId: "t1",
        agentId: "a1",
        allowedOrigin: "https://app.example",
        urlPrefix: undefined,
        tabId: pageTab,
        purpose: "Inspect page",
        leaseTtlSecs: 60,
      },
      opts,
    );
    expect(attachedEmpty.id).toBe(pageTab);

    if (sameOriginEntry !== undefined) {
      delete sameOriginEntry.pendingUrl;
    }
    const { tab } = await borrowed.attach(await orderAttachRequest("ready"), opts);
    expect(tab.id).toBe(sameOriginPending);
  });

  test("enforces strictIsolate confirmation across expiry, detach, detachByTab, and detachAll while skipping only confirmed closed tabs", async () => {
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

    // 2. Caller-supplied or unverified reason="tab_closed" on an OPEN tab NEVER skips strictIsolate
    //    and NEVER forces tabPreserved=false; only a confirmed-absent tab skips strictIsolate.
    failingTabs.clear();
    await attachTab("bytab", tab2, 60);
    failingTabs.add(tab2);
    await expect(borrowed.detachByTab(tab2, "close_requested")).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });
    expect(borrowed.isPendingDetach(tab2)).toBe(true);
    expect(borrowed.activeCount).toBe(1);

    // Even passing reason="tab_closed" via detach() or detachByTab() while tab2 is still open
    // MUST still invoke strictIsolate and fail closed with cleanup_unconfirmed.
    isolateCalls.length = 0;
    await expect(borrowed.detach("lease-bytab", "tab_closed")).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });
    expect(isolateCalls).toEqual([tab2]);
    isolateCalls.length = 0;
    await expect(borrowed.detachByTab(tab2, "tab_closed")).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });
    expect(isolateCalls).toEqual([tab2]);
    isolateCalls.length = 0;
    await expect(borrowed.detachByTab(tab2, "tab_closed", true)).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });
    expect(isolateCalls).toEqual([tab2]);
    expect(borrowed.activeCount).toBe(1);

    // When detach succeeds on an open tab with reason="tab_closed", tabPreserved stays true!
    failingTabs.delete(tab2);
    const openDetached = await borrowed.detach("lease-bytab", "tab_closed");
    expect(openDetached?.tabPreserved).toBe(true);
    expect(detached.at(-1)).toEqual({
      leaseId: "lease-bytab",
      reason: "tab_closed",
      tabPreserved: true,
    });

    // Genuine tab closure (tab removed from Chrome) skips strictIsolate cleanly and sets tabPreserved=false.
    await attachTab("bytab-gone", tab2, 60);
    failingTabs.add(tab2);
    await chrome.api.tabs.remove([tab2]);
    isolateCalls.length = 0;
    expect(await borrowed.detachByTab(tab2, "tab_closed", true)).toBe(true);
    expect(isolateCalls).toEqual([]);
    expect(borrowed.activeCount).toBe(0);
    expect(detached.at(-1)).toEqual({
      leaseId: "lease-bytab-gone",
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

  test("post-SW-restart load() requires real chrome.debugger.detach confirmation for persisted pendingDetachReason", async () => {
    let now = 20_000;
    const chrome = new FakeChrome();
    const detached: { leaseId: string; reason: string; tabPreserved: boolean }[] = [];

    const createStack = () => {
      const supervisor = new DebuggerSupervisor(
        chrome.api,
        {
          isAgentTab: () => false,
          isBorrowedTab: (tabId) => borrowed.hasTab(tabId),
          mayReattach: () => false,
          onLost: () => undefined,
        },
        () => now,
        25,
      );
      const borrowed = new OwnerBorrowedRegistry(
        chrome.api,
        {
          strictIsolate: (tabId) => supervisor.isolateStrict(tabId),
          onDetached: async (lease, reason, tabPreserved) => {
            detached.push({ leaseId: lease.leaseId, reason, tabPreserved });
          },
        },
        () => now,
      );
      return { supervisor, borrowed };
    };

    const tabId = chrome.openUserTab("https://app.example/orders/99");
    const first = createStack();
    await first.borrowed.load();
    await first.borrowed.attach(await orderAttachRequest("sw-restart"), {
      protectedDomains: [],
      isExcludedTab: () => false,
      totalActiveSessions: 0,
    });
    await first.supervisor.attach(tabId);
    expect(chrome.attached.has(tabId)).toBe(true);

    // Initial detach times out -> persists pendingDetachReason="origin_changed" in storage.session.
    const realDetach = chrome.api.debugger.detach;
    chrome.api.debugger.detach = () => new Promise(() => undefined);
    await expect(first.borrowed.detach("lease-sw-restart", "origin_changed")).rejects.toMatchObject(
      { code: "cleanup_unconfirmed" },
    );
    expect(first.borrowed.isPendingDetach(tabId)).toBe(true);
    expect(chrome.attached.has(tabId)).toBe(true);

    // Simulate MV3 SW restart (fresh DebuggerSupervisor with empty attachments + fresh registry)
    // while chrome.debugger.detach still hangs -> load() MUST keep lease pending!
    let restartDetachCalls = 0;
    chrome.api.debugger.detach = () => {
      restartDetachCalls += 1;
      return new Promise(() => undefined);
    };
    const restarted = createStack();
    await restarted.borrowed.load();
    expect(restartDetachCalls).toBe(1);
    expect(restarted.borrowed.activeCount).toBe(1);
    expect(restarted.borrowed.isPendingDetach(tabId)).toBe(true);
    expect(chrome.alarms.has(OWNER_LEASE_ALARM)).toBe(true);
    expect(chrome.attached.has(tabId)).toBe(true);
    expect(detached).toEqual([]);
    expect(restarted.borrowed.auditEntries()[0]).toMatchObject({
      lease_id: "lease-sw-restart",
      detached_at: null,
      reason: "active",
    });

    // Once chrome.debugger.detach recovers, a subsequent SW restart load() detaches the surviving
    // pre-restart Chrome debugger session and finalizes the lease with original pending reason.
    now = 25_000;
    chrome.api.debugger.detach = realDetach;
    const recovered = createStack();
    await recovered.borrowed.load();
    expect(chrome.attached.has(tabId)).toBe(false);
    expect(recovered.borrowed.activeCount).toBe(0);
    expect(detached).toEqual([
      { leaseId: "lease-sw-restart", reason: "origin_changed", tabPreserved: true },
    ]);
    expect(recovered.borrowed.auditEntries()[0]).toMatchObject({
      lease_id: "lease-sw-restart",
      detached_at: 25_000,
      reason: "origin_changed",
    });
  });
});
