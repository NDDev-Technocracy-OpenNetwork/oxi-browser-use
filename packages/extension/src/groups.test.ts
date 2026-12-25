import { beforeEach, describe, expect, test } from "bun:test";
import { GroupRegistry, sha256Hex } from "./groups.ts";
import type { OwnershipProof } from "./protocol.ts";
import { FakeChrome, settle } from "./testing/fake-chrome.ts";

const noDetach = async (): Promise<void> => undefined;

async function proofFor(
  sessionId: string,
  generation = `gen-${sessionId}`,
): Promise<OwnershipProof> {
  return { sessionId, generation, reclaimDigest: await sha256Hex(generation) };
}

describe("tab ownership", () => {
  let chrome: FakeChrome;
  let released: number[];
  let adopted: number[];
  let registry: GroupRegistry;

  function createRegistry(): GroupRegistry {
    return new GroupRegistry(chrome.api, {
      onAdopted: (_session, tab) => adopted.push(tab.id ?? -1),
      onReleased: (_session, tabId) => released.push(tabId),
      onReplaced: () => undefined,
    });
  }

  beforeEach(async () => {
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
    expect(chrome.log[0]).toBe(`ungroup:${ids.join(",")}`);
    expect(chrome.log.slice(1)).toEqual(ids.map((id) => `remove:${id}`));
    expect(ids).toContain(second.id ?? -1);
    expect(chrome.ghosts).toEqual([]);
  });

  test("closing single tabs ungroups only the last one", async () => {
    await registry.open(await proofFor("s1"), "t", "blue");
    const [first = -1] = registry.tabIds("s1");
    const { id: second = -1 } = await registry.createTab("s1", "https://example.com/");
    chrome.log.length = 0;
    expect(await registry.closeTab("s1", second)).toBe(true);
    expect(await registry.closeTab("s1", first)).toBe(true);
    expect(chrome.log).toEqual([`remove:${second}`, `ungroup:${first}`, `remove:${first}`]);
    expect(chrome.ghosts).toEqual([]);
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
    registry = createRegistry();
    await registry.load();
    expect(registry.tabIds("s1")).toEqual(ids);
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
    chrome.api.tabGroups.update = async () => {
      throw new Error("boom");
    };
    expect(registry.open(await proofFor("s1"), "t", "blue")).rejects.toThrow("boom");
    await settle();
    expect(chrome.liveTabIds()).toEqual([]);
    expect(registry.activeCount).toBe(0);
    expect(chrome.ghosts).toEqual([]);
  });
});
