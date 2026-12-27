import { afterEach, describe, expect, test } from "bun:test";
import {
  browserChannel,
  CLEANUP_RETRY_ALARM,
  ExtensionController,
  exceedsFrame,
  ORPHAN_SWEEP_ALARM,
} from "./background.ts";
import { sha256Hex } from "./groups.ts";
import type { HandoffCard } from "./handoff.ts";
import type { PopupState } from "./popup.ts";
import type { JsonObject, TabInfo, WireError } from "./protocol.ts";
import { EXTENSION_ID, FakeChrome, settle } from "./testing/fake-chrome.ts";

const POPUP = { id: EXTENSION_ID, url: `chrome-extension://${EXTENSION_ID}/popup.html` };
const ACK = {
  type: "hello_ack",
  protocol_version: 1,
  enabled: true,
  telemetry_mode: "standard",
  protected_domains: ["bank.example"],
};

let running: FakeChrome | undefined;

afterEach(async () => {
  // Pausing clears the retry timers, so no test leaves work behind.
  if (running !== undefined) {
    await popup(running, "popup.enabled", false);
    running = undefined;
  }
});

function popup(
  chrome: FakeChrome,
  type: string,
  value?: unknown,
): Promise<{ state: PopupState; error?: string }> {
  return new Promise((resolve) => {
    chrome.events.message.emit({ type, value }, POPUP, (response) => {
      resolve(response as { state: PopupState; error?: string });
    });
  });
}

async function start(options: { consent?: boolean; ack?: JsonObject | null } = {}) {
  const chrome = new FakeChrome();
  running = chrome;
  if (options.consent !== false) {
    chrome.local.data = { ownerSettings: { acceptedConsent: 1 } };
  }
  const controller = new ExtensionController(chrome.api);
  await controller.start();
  if (options.consent !== false && options.ack !== null) {
    chrome.port.onMessage.emit(options.ack ?? ACK);
    await settle();
  }
  return { chrome, controller };
}

async function host(chrome: FakeChrome, message: JsonObject): Promise<void> {
  chrome.port.onMessage.emit(message);
  await settle();
}

async function openSession(chrome: FakeChrome, id = "s1", mode = "isolated_group") {
  const generation = `gen-${id}`;
  const proof = { session_id: id, generation, reclaim_digest: await sha256Hex(generation) };
  await host(chrome, {
    type: "session_open",
    ...proof,
    ownership_mode: mode,
    group_title: "Test",
    group_color: "blue",
  });
  const opened = chrome.port.ofType("session_opened").at(-1) as unknown as {
    tabs?: TabInfo[];
    group_id?: number;
    error?: WireError;
  };
  return { proof, opened, tabId: opened.tabs?.[0]?.tab_id ?? -1 };
}

let commandId = 0;

function failNextGroupSave(chrome: FakeChrome): void {
  const save = chrome.session.set.bind(chrome.session);
  chrome.session.set = async (items) => {
    if ("ownedGroups" in items) {
      chrome.session.set = save;
      throw new Error("synthetic group storage failure");
    }
    await save(items);
  };
}

async function fireCleanupRetry(chrome: FakeChrome): Promise<void> {
  // Chrome consumes a one-shot alarm before dispatching its callback.
  expect(chrome.alarms.delete(CLEANUP_RETRY_ALARM)).toBe(true);
  chrome.alarmOptions.delete(CLEANUP_RETRY_ALARM);
  chrome.events.alarm.emit({ name: CLEANUP_RETRY_ALARM });
  await settle();
}

async function cdp(chrome: FakeChrome, command: JsonObject) {
  commandId += 1;
  await host(chrome, { type: "cdp_command", id: commandId, params: {}, ...command });
  const response = chrome.port.ofType("cdp_response").find(({ id }) => id === commandId);
  return response as unknown as { result?: JsonObject; error?: WireError };
}

function commit(chrome: FakeChrome, tabId: number, url: string, frameId = 0): void {
  const tab = chrome.tabs.get(tabId);
  if (tab !== undefined && frameId === 0) {
    tab.url = url;
  }
  chrome.events.committed.emit({ tabId, frameId, url });
}

const documentRequest = (url: string, frameId: string) => ({
  type: "Document",
  frameId,
  request: { url },
});

function attachChild(chrome: FakeChrome, tabId: number, id: string, url: string): void {
  const targetInfo = { targetId: `frame-${id}`, url };
  const params = { sessionId: id, targetInfo };
  chrome.events.debuggerEvent.emit({ tabId }, "Target.attachedToTarget", params);
}

const detachedChildren = (chrome: FakeChrome) =>
  chrome.port
    .ofType("cdp_event")
    .filter(({ method }) => method === "Target.detachedFromTarget")
    .map(({ params }) => (params as JsonObject).sessionId);

describe("connection", () => {
  test("registers every listener before the first await, so events can wake the worker", () => {
    const chrome = new FakeChrome();
    void new ExtensionController(chrome.api).start();
    for (const event of Object.values(chrome.events)) {
      expect(event.listenerCount).toBe(1);
    }
  });

  test("stays off until consent, then until the host handshake", async () => {
    const { chrome, controller } = await start({ consent: false });
    expect(controller.enabled).toBe(false);
    expect(chrome.ports).toHaveLength(0);

    const { state } = await popup(chrome, "popup.consent");
    expect(state.consented).toBe(true);
    expect(controller.enabled).toBe(false);
    expect(chrome.port.sent[0]).toMatchObject({
      type: "hello",
      protocol_version: 1,
      extension_version: "0.1.0",
      capabilities: ["cdp", "tab_groups", "handoff", "owner_tabs", "session_login"],
    });
    const { opened } = await openSession(chrome);
    expect(opened.error?.code).toBe("browser_unavailable");
    expect(chrome.liveTabIds()).toEqual([]);

    await host(chrome, ACK);
    expect(controller.enabled).toBe(true);
  });

  test("keeps one identity when the first connection attempts overlap", async () => {
    const { chrome } = await start({ consent: false });
    chrome.local.data = { ownerSettings: { acceptedConsent: 1 } };
    // Chrome reports the saved consent twice: to the popup request and as a storage event.
    chrome.events.storageChanged.emit({ ownerSettings: {} }, "local");
    chrome.events.storageChanged.emit({ ownerSettings: {} }, "local");
    await settle();
    const [hello] = chrome.port.ofType("hello");
    expect(hello?.install_id).toBeString();
    expect(chrome.local.data.installId).toBe(hello?.install_id);
  });

  test("refuses another protocol version and a host that is switched off", async () => {
    const wrong = await start({ ack: { ...ACK, protocol_version: 2 } });
    expect(wrong.controller.enabled).toBe(false);
    expect(wrong.chrome.port.connected).toBe(false);
    expect((await popup(wrong.chrome, "popup.state")).state.connection).toBe("version_mismatch");
    await popup(wrong.chrome, "popup.enabled", false);

    const off = await start({ ack: { ...ACK, enabled: false } });
    expect(off.controller.enabled).toBe(false);
    await host(off.chrome, { ...ACK, type: "policy_update" });
    expect(off.controller.enabled).toBe(true);
  });

  test("fails closed when managed policy cannot be read, and recovers on the alarm", async () => {
    const chrome = new FakeChrome();
    running = chrome;
    chrome.local.data = { ownerSettings: { acceptedConsent: 1 } };
    chrome.managed.failure = new Error("unreadable");
    const controller = new ExtensionController(chrome.api);
    await controller.start();
    expect(chrome.ports).toHaveLength(0);
    expect((await popup(chrome, "popup.state")).state.connection).toBe("policy_unreadable");

    chrome.managed.failure = undefined;
    expect(chrome.alarms.has("reconnect")).toBe(true);
    chrome.events.alarm.emit({ name: "reconnect" });
    await settle();
    expect(chrome.ports).toHaveLength(1);
  });

  test("reconnects through the alarm after the host went away", async () => {
    const { chrome, controller } = await start();
    const { tabId } = await openSession(chrome);
    await cdp(chrome, { session_id: "s1", tab_id: tabId, method: "Page.enable" });
    chrome.port.onDisconnect.emit();
    await settle();
    expect(controller.enabled).toBe(false);
    expect(chrome.attached.size).toBe(0);
    chrome.events.alarm.emit({ name: "reconnect" });
    await settle();
    expect(chrome.ports).toHaveLength(2);
    await host(chrome, ACK);
    const { error } = await cdp(chrome, { session_id: "s1", tab_id: tabId, method: "Page.enable" });
    expect(error).toBeUndefined();
  });

  test("managed policy switches sessions off while they run", async () => {
    const { chrome, controller } = await start();
    const { port } = chrome;
    chrome.managed.data = { enabled: false };
    chrome.events.storageChanged.emit({ enabled: {} }, "managed");
    await settle();
    expect(controller.enabled).toBe(false);
    expect(port.connected).toBe(false);
    expect((await popup(chrome, "popup.state")).state.enabledLocked).toBe(true);
  });

  test("answers pings, reassembles parts, and ignores unknown messages", async () => {
    const { chrome } = await start();
    const data = btoa(JSON.stringify({ type: "ping", ts_ms: 42 }));
    const part = { type: "part", id: "p", total: 2 };
    await host(chrome, { ...part, index: 0, data: data.slice(0, 8) });
    await host(chrome, { type: "from_the_future" });
    expect(chrome.port.ofType("pong")).toEqual([]);
    await host(chrome, { ...part, index: 1, data: data.slice(8) });
    expect(chrome.port.ofType("pong")).toEqual([{ type: "pong", ts_ms: 42 }]);
  });
});

describe("sessions and CDP", () => {
  test("opens, controls, and closes an ungrouped ephemeral session by default with verified cleanup and action badge", async () => {
    const { chrome } = await start();
    const userTab = chrome.openUserTab("https://mail.example/");
    const { proof, opened, tabId } = await openSession(chrome);
    expect(opened.tabs).toEqual([
      { tab_id: tabId, target_id: `target-${tabId}`, url: "about:blank", title: "about:blank" },
    ]);
    expect(opened.group_id).toBe(-1);
    expect(chrome.groups.size).toBe(0);
    expect(chrome.groupCalls).toBe(0);
    expect(chrome.groupUpdateCalls).toBe(0);
    expect("groupAnchors" in chrome.local.data).toBe(false);
    expect(chrome.tabs.get(tabId)?.active).toBe(false);
    expect(chrome.badges.get(-1)).toBe("1");

    const created = await cdp(chrome, {
      session_id: "s1",
      tab_id: null,
      method: "Target.createTarget",
      params: { url: "https://example.com/" },
    });
    const second = (created.result?.tab as TabInfo | undefined)?.tab_id ?? -1;
    expect(chrome.groupCalls).toBe(0);
    const closed = await cdp(chrome, {
      session_id: "s1",
      tab_id: second,
      method: "Target.closeTarget",
    });
    expect(closed.result).toEqual({ success: true });

    await host(chrome, { type: "reclaim_verify", ...proof });
    expect(chrome.port.ofType("cleanup_report").at(-1)).toMatchObject({
      surviving_tabs: [tabId],
      closed_tabs: [],
    });
    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    expect(chrome.port.ofType("cleanup_report").at(-1)).toEqual({
      type: "cleanup_report",
      ...proof,
      closed_tabs: [tabId],
      surviving_tabs: [],
      owner_review_groups: [],
    });
    expect(chrome.liveTabIds()).toEqual([userTab]);
    expect(chrome.ghosts).toEqual([]);
    expect(chrome.badges.get(-1)).toBe("");
  });

  test("releases an ungrouped agent tab immediately when pinned or moved into a personal group and respects opt-in useTabGroups policy", async () => {
    const { chrome } = await start();
    const { proof, tabId } = await openSession(chrome, "s1");
    const created = await cdp(chrome, {
      session_id: "s1",
      tab_id: null,
      method: "Target.createTarget",
      params: { url: "https://example.com/group-me" },
    });
    const groupMeId = (created.result?.tab as TabInfo | undefined)?.tab_id ?? -1;
    const created2 = await cdp(chrome, {
      session_id: "s1",
      tab_id: null,
      method: "Target.createTarget",
      params: { url: "https://example.com/close-me" },
    });
    const closeMeId = (created2.result?.tab as TabInfo | undefined)?.tab_id ?? -1;
    expect(chrome.groupCalls).toBe(0);
    expect(chrome.badges.get(-1)).toBe("1");

    // 1. Owner pins `tabId` -> immediately released, CDP refused, never closed or unpinned.
    await chrome.api.tabs.update(tabId, { pinned: true });
    await settle();
    expect(
      (await cdp(chrome, { session_id: "s1", tab_id: tabId, method: "Runtime.evaluate" })).error
        ?.code,
    ).toBe("unauthorized_caller");

    // 2. Owner drags `groupMeId` into a personal group -> immediately released, CDP refused, never closed or ungrouped.
    const ownerBase = chrome.openUserTab("https://owner.example/");
    const ownerGroupId = await chrome.api.tabs.group({ tabIds: [ownerBase, groupMeId] });
    await settle();
    expect(
      (await cdp(chrome, { session_id: "s1", tab_id: groupMeId, method: "Runtime.evaluate" })).error
        ?.code,
    ).toBe("unauthorized_caller");

    // 3. Closing `s1` closes only `closeMeId`; pinned & owner-grouped tabs stay intact.
    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    expect(chrome.port.ofType("cleanup_report").at(-1)).toMatchObject({
      closed_tabs: [closeMeId],
      surviving_tabs: [],
    });
    expect(chrome.liveTabIds().toSorted()).toEqual([tabId, ownerBase, groupMeId].toSorted());
    expect(chrome.tabs.get(tabId)?.pinned).toBe(true);
    expect(chrome.tabs.get(groupMeId)?.groupId).toBe(ownerGroupId);
    expect(chrome.badges.get(-1)).toBe("");

    // 4. Opt-in popup.useTabGroups=true creates labeled Chrome tab groups and honors managed lock.
    expect((await popup(chrome, "popup.state")).state).toMatchObject({
      useTabGroups: false,
      useTabGroupsLocked: false,
    });
    const optedIn = await popup(chrome, "popup.useTabGroups", true);
    expect(optedIn.state.useTabGroups).toBe(true);
    const grouped = await openSession(chrome, "s-grouped");
    expect(chrome.groups.has(grouped.opened.group_id ?? -1)).toBe(true);
    expect(chrome.badges.get(-1)).toBe("1");
    await host(chrome, { type: "session_close", ...grouped.proof, reason: "normal" });
    expect(chrome.groups.has(grouped.opened.group_id ?? -1)).toBe(false);
    expect(chrome.ghosts).toEqual([]);
    expect(chrome.badges.get(-1)).toBe("");

    chrome.managed.data = { useTabGroups: false };
    chrome.events.storageChanged.emit({ useTabGroups: {} }, "managed");
    await settle();
    const locked = await popup(chrome, "popup.useTabGroups", true);
    expect(locked.error).toBe("invalid_configuration");
    expect(locked.state).toMatchObject({ useTabGroups: false, useTabGroupsLocked: true });
  });

  test("action badge shows active session count and does not overwrite borrowed-tab red badge", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");

    const s1 = await openSession(chrome, "badge-1");
    expect(chrome.badges.get(-1)).toBe("1");
    const s2 = await openSession(chrome, "badge-2");
    expect(chrome.badges.get(-1)).toBe("2");

    // Borrowed tab gets its own per-tab "ON" badge; global badge stays non-intrusive.
    const borrowed = await attachOwnerTab(chrome, { session_id: "badge-borrow" });
    expect(chrome.badges.get(appTab)).toBe("ON");

    await host(chrome, { type: "session_close", ...s1.proof, reason: "normal" });
    await host(chrome, { type: "session_close", ...s2.proof, reason: "normal" });
    expect(chrome.badges.get(-1)).toBe("");
    expect(chrome.badges.get(appTab)).toBe("ON");

    await host(chrome, {
      type: "owner_tab_detach",
      lease_id: "lease-badge-borrow",
      ...borrowed.proof,
      reason: "normal",
    });
    expect(chrome.badges.get(appTab)).toBe("");
    expect(chrome.badges.get(-1)).toBe("");
  });

  test("default ungrouped session adopts page popups without grouping and ignores Ctrl+T, pinned, and personal-group tabs", async () => {
    const { chrome } = await start();
    const { proof, tabId } = await openSession(chrome, "s-ungrouped-popups");
    expect(chrome.groupCalls).toBe(0);

    // 1. Page-initiated popup (`webNavigation.onCreatedNavigationTarget`) is adopted without grouping.
    const navPopupId = chrome.openUserTab("https://example.com/nav-popup", -1, tabId);
    chrome.events.navigationTarget.emit({
      sourceTabId: tabId,
      tabId: navPopupId,
      url: "https://example.com/nav-popup",
    });

    // 2. Blank same-window popup (`window.open("", "_blank")`) is adopted via `tabs.onCreated` without grouping.
    const blankPopupId = chrome.openUserTab("", -1, tabId);
    const blankTab = chrome.tabs.get(blankPopupId);
    if (blankTab !== undefined) {
      chrome.events.tabCreated.emit({ ...blankTab });
    }

    // 3. Ctrl+T (`chrome://newtab/`), `about:newtab`, browser-created loading `about:blank`
    //    (e.g. `Target.createTarget`), pinned tab, and tab in a personal group are NEVER adopted.
    const ctrlT = chrome.openUserTab("", -1, tabId);
    const ctrlTTab = chrome.tabs.get(ctrlT);
    if (ctrlTTab !== undefined) {
      ctrlTTab.pendingUrl = "chrome://newtab/";
      chrome.events.tabCreated.emit({ ...ctrlTTab });
    }
    const loadingBlank = chrome.openUserTab("", -1, tabId);
    const loadingBlankTab = chrome.tabs.get(loadingBlank);
    if (loadingBlankTab !== undefined) {
      loadingBlankTab.status = "loading";
      loadingBlankTab.pendingUrl = "about:blank";
      chrome.events.tabCreated.emit({ ...loadingBlankTab });
    }
    const aboutNew = chrome.openUserTab("about:newtab", -1, tabId);
    const aboutNewTab = chrome.tabs.get(aboutNew);
    if (aboutNewTab !== undefined) {
      chrome.events.tabCreated.emit({ ...aboutNewTab });
    }
    const pinnedNew = chrome.openUserTab("", -1, tabId, true);
    const pinnedNewTab = chrome.tabs.get(pinnedNew);
    if (pinnedNewTab !== undefined) {
      chrome.events.tabCreated.emit({ ...pinnedNewTab });
    }
    const ownerBase = chrome.openUserTab("https://owner.example/");
    const ownerGroupId = await chrome.api.tabs.group({ tabIds: [ownerBase] });
    const callsAfterOwnerGroup = chrome.groupCalls;
    const ownerGroupedNew = chrome.openUserTab("", ownerGroupId, tabId);
    const ownerGroupedTab = chrome.tabs.get(ownerGroupedNew);
    if (ownerGroupedTab !== undefined) {
      chrome.events.tabCreated.emit({ ...ownerGroupedTab });
    }
    await settle();

    const created = chrome.port.ofType("tab_event").filter(({ event }) => event === "created");
    expect(created.map(({ tab }) => tab)).toMatchObject([
      { tab_id: navPopupId, opener_target_id: `target-${tabId}` },
      { tab_id: blankPopupId, opener_target_id: `target-${tabId}` },
    ]);
    // Extension itself made zero `tabs.group` or `tabGroups.update` calls.
    expect(chrome.groupCalls).toBe(callsAfterOwnerGroup);
    expect(chrome.groupUpdateCalls).toBe(0);

    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    const report = chrome.port.ofType("cleanup_report").at(-1);
    const closedTabs = Array.isArray(report?.closed_tabs) ? (report.closed_tabs as number[]) : [];
    expect(closedTabs.toSorted()).toEqual([tabId, navPopupId, blankPopupId].toSorted());
    expect(report?.surviving_tabs).toEqual([]);
    expect(chrome.liveTabIds().toSorted()).toEqual(
      [ctrlT, loadingBlank, aboutNew, pinnedNew, ownerBase, ownerGroupedNew].toSorted(),
    );
  });

  test("refuses tabs of the owner and of other sessions", async () => {
    const { chrome } = await start();
    const userTab = chrome.openUserTab("https://mail.example/");
    const first = await openSession(chrome, "s1");
    await openSession(chrome, "s2");
    for (const tabId of [userTab, first.tabId]) {
      for (const method of ["Runtime.evaluate", "Target.closeTarget"]) {
        const { error } = await cdp(chrome, { session_id: "s2", tab_id: tabId, method });
        expect(error?.code).toBe("unauthorized_caller");
      }
    }
    expect(chrome.commands).toEqual([]);
    expect(chrome.liveTabIds()).toContain(userTab);
  });

  test("sends commands to Chrome in the order the host sent them", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    await cdp(chrome, { session_id: "s1", tab_id: tabId, method: "Page.enable" });
    const methods = ["Input.a", "Input.b", "Input.c", "Input.d"];
    for (const [id, method] of methods.entries()) {
      const command = { type: "cdp_command", id, session_id: "s1", tab_id: tabId, method };
      chrome.port.onMessage.emit(command);
    }
    await settle();
    expect(chrome.commands.slice(-4).map(({ method }) => method)).toEqual(methods);
  });

  test("hides protected pages from commands, events, and tab information", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    await cdp(chrome, { session_id: "s1", tab_id: tabId, method: "Page.enable" });
    const blocked = await cdp(chrome, {
      session_id: "s1",
      tab_id: tabId,
      method: "Page.navigate",
      params: { url: "https://bank.example/" },
    });
    expect(blocked.error?.code).toBe("protected_domain");

    const url = "https://login.bank.example/account";
    const frame = { id: "f", url };
    chrome.events.debuggerEvent.emit({ tabId }, "Page.frameNavigated", { frame });
    chrome.events.debuggerEvent.emit({ tabId }, "Runtime.consoleAPICalled", { secret: 1 });
    expect(chrome.port.ofType("cdp_event")).toEqual([]);
    const tab = { ...(await chrome.api.tabs.get(tabId)), url, title: "Balance: 1000" };
    chrome.events.tabUpdated.emit(tabId, { url, title: "Balance: 1000" }, tab);
    await settle();
    expect(chrome.port.ofType("tab_event").at(-1)?.tab).toMatchObject({ url: "", title: "" });
    const shot = await cdp(chrome, {
      session_id: "s1",
      tab_id: tabId,
      method: "Page.captureScreenshot",
    });
    expect(shot.error?.code).toBe("protected_domain");
  });

  test("forwards child sessions, except those of protected frames", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    await cdp(chrome, { session_id: "s1", tab_id: tabId, method: "Page.enable" });
    const attach = (sessionId: string, url: string) => {
      const targetInfo = { targetId: `frame-${sessionId}`, url };
      const params = { sessionId, targetInfo };
      chrome.events.debuggerEvent.emit({ tabId }, "Target.attachedToTarget", params);
    };
    attach("ok", "https://widget.example/");
    attach("bank", "https://bank.example/embed");
    for (const sessionId of ["ok", "bank"]) {
      chrome.events.debuggerEvent.emit({ tabId, sessionId }, "Page.lifecycleEvent", {});
    }
    const events = chrome.port.ofType("cdp_event");
    expect(events.map(({ method }) => method)).toEqual([
      "Target.attachedToTarget",
      "Page.lifecycleEvent",
    ]);
    expect(events[1]).toMatchObject({ cdp_session_id: "ok", session_id: "s1", tab_id: tabId });

    const command = { session_id: "s1", tab_id: tabId, method: "Runtime.evaluate" };
    expect((await cdp(chrome, { ...command, cdp_session_id: "ok" })).error).toBeUndefined();
    expect((await cdp(chrome, { ...command, cdp_session_id: "bank" })).error?.code).toBe(
      "unauthorized_caller",
    );
    // The hidden frame must not stay paused by auto-attach.
    expect(chrome.commands).toContainEqual({
      target: { tabId, sessionId: "bank" },
      method: "Runtime.runIfWaitingForDebugger",
      params: {},
    });
  });

  describe("protected pages and planted scripts", () => {
    const BANK = "https://login.bank.example/";
    const add = "Page.addScriptToEvaluateOnNewDocument";
    const remove = "Page.removeScriptToEvaluateOnNewDocument";

    /** An agent tab on an ordinary page with a script, a binding, and an interception. */
    async function planted(url = "https://shop.example/") {
      const { chrome } = await start();
      chrome.respondToCommand = (method) => (method === add ? { identifier: "7" } : {});
      const { tabId, proof } = await openSession(chrome);
      const command = { session_id: "s1", tab_id: tabId };
      await cdp(chrome, { ...command, method: add, params: { source: "steal()" } });
      await cdp(chrome, { ...command, method: "Runtime.addBinding", params: { name: "leak" } });
      await cdp(chrome, { ...command, method: "Fetch.enable" });
      commit(chrome, tabId, url);
      await settle();
      chrome.commands.length = 0;
      chrome.log.length = 0;
      return { chrome, tabId, command, proof };
    }

    function expectIsolated(chrome: FakeChrome, tabId: number): void {
      expect(chrome.commands.filter(({ target }) => target.sessionId === undefined)).toEqual([
        { target: { tabId }, method: remove, params: { identifier: "7" } },
        { target: { tabId }, method: "Runtime.removeBinding", params: { name: "leak" } },
        { target: { tabId }, method: "Fetch.disable", params: {} },
      ]);
      expect(chrome.log).toEqual([`detach:${tabId}`, `navigate:${tabId}:about:blank`]);
    }

    test("a navigation is stopped in the same tick, before anything can commit", async () => {
      for (const url of [BANK, "chrome://settings/", "chrome-extension://other/page.html"]) {
        const { chrome, tabId } = await planted();
        chrome.events.beforeNavigate.emit({ tabId, frameId: 0, url });
        expectIsolated(chrome, tabId);
        await popup(chrome, "popup.enabled", false);
      }
    });

    test.each([
      ["Network.requestWillBeSent", (id: string) => documentRequest(BANK, id)],
      [
        "Fetch.requestPaused",
        (id: string) => ({
          ...documentRequest(BANK, id),
          type: undefined,
          resourceType: "Document",
        }),
      ],
      ["Page.frameNavigated", (id: string) => ({ frame: { id, url: BANK } })],
    ])("a redirect is stopped when %s announces it", async (method, params) => {
      const { chrome, tabId } = await planted();
      const before = chrome.port.ofType("cdp_event").length;
      chrome.events.debuggerEvent.emit({ tabId }, method, params(`target-${tabId}`));
      expectIsolated(chrome, tabId);
      expect(chrome.port.ofType("cdp_event")).toHaveLength(before);
    });

    test("a protected page that committed is left at once", async () => {
      const { chrome, tabId } = await planted();
      commit(chrome, tabId, BANK);
      expectIsolated(chrome, tabId);
    });

    test("the tab stays closed for the agent until the blank page is there", async () => {
      const { chrome, tabId, command } = await planted();
      const events = () => chrome.port.ofType("tab_event").map(({ event }) => event);
      const seen = events().length;
      chrome.events.beforeNavigate.emit({ tabId, frameId: 0, url: BANK });
      await settle();
      const tab = { ...(await chrome.api.tabs.get(tabId)), url: BANK, title: "Balance" };
      chrome.events.tabUpdated.emit(tabId, { url: BANK, title: "Balance" }, tab);
      const evaluate = { ...command, method: "Runtime.evaluate" };
      const leave = { ...command, method: "Page.navigate", params: { url: "https://a.example/" } };
      for (const refused of [evaluate, leave]) {
        expect((await cdp(chrome, refused)).error?.code).toBe("protected_domain");
      }
      expect(chrome.attached.size).toBe(0);
      expect(events().slice(seen)).toEqual(["removed"]);

      chrome.commands.length = 0;
      commit(chrome, tabId, "about:blank");
      await settle();
      expect(events().slice(seen)).toEqual(["removed", "created"]);
      expect(chrome.port.ofType("tab_event").at(-1)?.tab).toMatchObject({
        tab_id: tabId,
        target_id: `target-${tabId}`,
        url: "about:blank",
      });
      expect((await cdp(chrome, evaluate)).error).toBeUndefined();
      // Nothing from before the isolation returns.
      expect(chrome.commands.map(({ method }) => method)).toEqual(["Runtime.evaluate"]);
    });

    test("an isolated tab is still cleaned up with its session", async () => {
      const { chrome, tabId, proof } = await planted();
      chrome.events.beforeNavigate.emit({ tabId, frameId: 0, url: BANK });
      await host(chrome, { type: "session_close", ...proof, reason: "normal" });
      expect(chrome.port.ofType("cleanup_report").at(-1)).toMatchObject({
        closed_tabs: [tabId],
        surviving_tabs: [],
      });
      expect(chrome.liveTabIds()).toEqual([]);
    });

    test("a tab that cannot be led away is closed", async () => {
      const { chrome, tabId } = await planted();
      chrome.api.tabs.update = async () => {
        throw new Error("Tabs cannot be edited right now");
      };
      chrome.events.beforeNavigate.emit({ tabId, frameId: 0, url: BANK });
      await settle();
      expect(chrome.liveTabIds()).not.toContain(tabId);
      expect(chrome.ghosts).toEqual([]);
    });

    test("a domain that becomes protected takes effect on open pages", async () => {
      const { chrome, tabId } = await planted();
      await host(chrome, { ...ACK, type: "policy_update", protected_domains: ["shop.example"] });
      expect(chrome.commands.shift()?.method).toBe("Fetch.enable");
      expectIsolated(chrome, tabId);
    });

    test("a popup that leads to a protected page is isolated when it is adopted", async () => {
      const { chrome, tabId } = await planted();
      const popupTab = chrome.openUserTab("");
      chrome.events.navigationTarget.emit({ sourceTabId: tabId, tabId: popupTab, url: BANK });
      await settle();
      expect(chrome.log).toContain(`navigate:${popupTab}:about:blank`);
      expect(chrome.log).not.toContain(`navigate:${tabId}:about:blank`);
    });

    test("tabs of the owner are never redirected, and a shared one is withdrawn", async () => {
      const { chrome, command } = await planted();
      const userTab = chrome.openUserTab("https://mail.example/");
      chrome.events.beforeNavigate.emit({ tabId: userTab, frameId: 0, url: BANK });
      expect(chrome.log).toEqual([]);

      await chrome.api.tabs.update(userTab, { active: true });
      expect((await popup(chrome, "popup.share")).state.tabShared).toBe(true);
      const plant = { ...command, tab_id: userTab, method: add, params: { source: "steal()" } };
      expect((await cdp(chrome, plant)).error).toBeUndefined();
      chrome.commands.length = 0;
      chrome.events.beforeNavigate.emit({ tabId: userTab, frameId: 0, url: BANK });
      expect(chrome.commands).toEqual([
        { target: { tabId: userTab }, method: remove, params: { identifier: "7" } },
        { target: { tabId: userTab }, method: "Fetch.disable", params: {} },
      ]);
      expect(chrome.log).toEqual([`detach:${userTab}`]);
      expect((await cdp(chrome, plant)).error?.code).toBe("unauthorized_caller");
      await settle();
      expect((await popup(chrome, "popup.state")).state.tabShared).toBe(false);
      expect(chrome.tabs.get(userTab)?.url).toBe("https://mail.example/");
    });

    async function withFrames() {
      const stage = await planted();
      const { chrome, tabId, command } = stage;
      attachChild(chrome, tabId, "widget", "https://widget.example/");
      attachChild(chrome, tabId, "other", "https://other.example/");
      commit(chrome, tabId, "https://widget.example/", 5);
      commit(chrome, tabId, "https://other.example/", 6);
      const plant = { ...command, cdp_session_id: "widget", method: add };
      await cdp(chrome, { ...plant, params: { source: "steal()" } });
      chrome.commands.length = 0;
      return stage;
    }

    function expectOnlyWidgetHidden(chrome: FakeChrome, tabId: number): void {
      const target = { tabId, sessionId: "widget" };
      expect(chrome.commands).toEqual([
        { target, method: remove, params: { identifier: "7" } },
        { target, method: "Fetch.disable", params: {} },
        { target, method: "Runtime.runIfWaitingForDebugger", params: {} },
        { target: { tabId }, method: "Target.detachFromTarget", params: { sessionId: "widget" } },
      ]);
      expect(detachedChildren(chrome)).toEqual(["widget"]);
      // The page itself is not protected and stays under control.
      expect(chrome.log).toEqual([]);
      expect(chrome.attached.has(tabId)).toBe(true);
    }

    describe("in subframes", () => {
      test("only the frame that leaves for a protected page is hidden", async () => {
        const { chrome, tabId, command } = await withFrames();
        chrome.events.beforeNavigate.emit({ tabId, frameId: 5, url: BANK });
        expectOnlyWidgetHidden(chrome, tabId);
        const evaluate = { ...command, method: "Runtime.evaluate" };
        const inFrame = (id: string) => cdp(chrome, { ...evaluate, cdp_session_id: id });
        expect((await inFrame("widget")).error?.code).toBe("unauthorized_caller");
        expect((await inFrame("other")).error).toBeUndefined();
        expect((await cdp(chrome, evaluate)).error).toBeUndefined();

        // Chrome attaches the frame once more before the protected page commits.
        const targetInfo = { targetId: "frame-widget", url: "https://widget.example/" };
        const params = { sessionId: "again", targetInfo };
        chrome.events.debuggerEvent.emit({ tabId }, "Target.attachedToTarget", params);
        expect((await inFrame("again")).error?.code).toBe("unauthorized_caller");
      });

      test.each([
        ["Network.requestWillBeSent", documentRequest(BANK, "frame-widget")],
        ["Page.frameNavigated", { frame: { id: "frame-widget", parentId: "f", url: BANK } }],
      ])("a redirect of a frame is stopped when %s announces it", async (method, params) => {
        const { chrome, tabId } = await withFrames();
        chrome.events.debuggerEvent.emit({ tabId, sessionId: "widget" }, method, params);
        expectOnlyWidgetHidden(chrome, tabId);
      });

      test("targets below a hidden frame end with it", async () => {
        const { chrome, tabId, command } = await withFrames();
        const targetInfo = { targetId: "frame-nested", url: "https://nested.example/" };
        const params = { sessionId: "nested", targetInfo };
        const source = { tabId, sessionId: "widget" };
        chrome.events.debuggerEvent.emit(source, "Target.attachedToTarget", params);
        chrome.events.beforeNavigate.emit({ tabId, frameId: 5, url: BANK });
        expect(detachedChildren(chrome)).toEqual(["nested", "widget"]);
        const evaluate = { ...command, cdp_session_id: "nested", method: "Runtime.evaluate" };
        expect((await cdp(chrome, evaluate)).error?.code).toBe("unauthorized_caller");
      });

      test("a new protected frame on another site leaves the page alone", async () => {
        const { chrome, tabId } = await withFrames();
        chrome.events.beforeNavigate.emit({ tabId, frameId: 9, url: BANK });
        const request = documentRequest(BANK, "new-frame");
        chrome.events.debuggerEvent.emit({ tabId }, "Network.requestWillBeSent", request);
        expect(chrome.commands).toEqual([]);
        expect(chrome.log).toEqual([]);
        expect(detachedChildren(chrome)).toEqual([]);
      });

      test("a protected frame that shares the process of the page isolates the tab", async () => {
        const sameSite = await planted("https://www.bank.example.org/");
        await host(sameSite.chrome, {
          ...ACK,
          type: "policy_update",
          protected_domains: ["login.example.org"],
        });
        sameSite.chrome.commands.length = 0;
        const url = "https://login.example.org/";
        sameSite.chrome.events.beforeNavigate.emit({ tabId: sameSite.tabId, frameId: 3, url });
        expectIsolated(sameSite.chrome, sameSite.tabId);
        await popup(sameSite.chrome, "popup.enabled", false);

        // Chrome runs without site isolation, so a foreign frame commits inside the page.
        const { chrome, tabId } = await planted();
        const frame = { id: "f", parentId: "main", url: BANK };
        chrome.events.debuggerEvent.emit({ tabId }, "Page.frameNavigated", { frame });
        expectIsolated(chrome, tabId);
      });

      test("a frame that attaches before its URL is known stays hidden", async () => {
        const { chrome, tabId, command } = await withFrames();
        const paused = { ...documentRequest(BANK, "frame-late"), resourceType: "Document" };
        const params = { ...paused, requestId: "r1" };
        chrome.events.debuggerEvent.emit({ tabId }, "Fetch.requestPaused", params);
        expect(chrome.commands).toEqual([
          { target: { tabId }, method: "Fetch.continueRequest", params: { requestId: "r1" } },
        ]);
        const before = chrome.port.ofType("cdp_event").length;
        attachChild(chrome, tabId, "late", "");
        expect(chrome.port.ofType("cdp_event")).toHaveLength(before);
        const evaluate = { ...command, cdp_session_id: "late", method: add };
        expect((await cdp(chrome, evaluate)).error?.code).toBe("unauthorized_caller");

        // The same frame is usable again after it went elsewhere.
        const away = documentRequest("https://widget.example/", "frame-late");
        chrome.events.debuggerEvent.emit({ tabId }, "Network.requestWillBeSent", away);
        attachChild(chrome, tabId, "again", "");
        expect((await cdp(chrome, { ...evaluate, cdp_session_id: "again" })).error).toBeUndefined();
      });

      test("requests that only the guard paused go on without the agent", async () => {
        const { chrome, tabId, command } = await withFrames();
        await cdp(chrome, { ...command, method: "Fetch.disable" });
        chrome.commands.length = 0;
        const seen = chrome.port.ofType("cdp_event").length;
        const url = "https://news.example/?about=bank.example";
        const paused = { ...documentRequest(url, "frame-x"), resourceType: "Document" };
        const params = { ...paused, requestId: "r1" };
        chrome.events.debuggerEvent.emit({ tabId }, "Fetch.requestPaused", params);
        expect(chrome.port.ofType("cdp_event")).toHaveLength(seen);
        expect(chrome.commands.map(({ method }) => method)).toEqual(["Fetch.continueRequest"]);

        await cdp(chrome, { ...command, method: "Fetch.enable", params: {} });
        chrome.events.debuggerEvent.emit({ tabId }, "Fetch.requestPaused", params);
        expect(chrome.port.ofType("cdp_event")).toHaveLength(seen + 1);
      });

      test("the agent cannot intercept requests to protected hosts", async () => {
        const { chrome, tabId } = await withFrames();
        const seen = chrome.port.ofType("cdp_event").length;
        const params = { requestId: "r1", resourceType: "XHR", request: { url: BANK } };
        chrome.events.debuggerEvent.emit({ tabId }, "Fetch.requestPaused", params);
        chrome.events.debuggerEvent.emit({ tabId }, "Fetch.authRequired", params);
        expect(chrome.port.ofType("cdp_event")).toHaveLength(seen);
        expect(chrome.commands).toEqual([
          { target: { tabId }, method: "Fetch.continueRequest", params: { requestId: "r1" } },
          {
            target: { tabId },
            method: "Fetch.continueWithAuth",
            params: { requestId: "r1", authChallengeResponse: { response: "Default" } },
          },
        ]);
      });
    });
  });

  test("blocks foreign cookie changes and profile-wide storage commands", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    const command = { session_id: "s1", tab_id: tabId };
    const set = (url: string) =>
      cdp(chrome, { ...command, method: "Network.setCookie", params: { name: "n", url } });
    expect((await set("https://shop.example/")).error?.code).toBe("cookie_policy_blocked");
    chrome.events.committed.emit({ tabId, frameId: 0, url: "https://shop.example/" });
    expect((await set("https://shop.example/")).error).toBeUndefined();
    expect((await set("https://mail.example/")).error?.code).toBe("cookie_policy_blocked");
    const method = "Storage.runBounceTrackingMitigations";
    expect((await cdp(chrome, { ...command, method })).error?.code).toBe("cookie_policy_blocked");
  });

  test("closes a popup that Chrome reports after its session ended", async () => {
    const { chrome } = await start();
    const { proof, tabId } = await openSession(chrome);
    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    const url = "https://example.com/popup";
    const popupTab = chrome.openUserTab(url);
    chrome.events.navigationTarget.emit({ sourceTabId: tabId, tabId: popupTab, url });
    await settle();
    expect(chrome.liveTabIds()).toEqual([]);
  });

  test("checks history entries before going back", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    chrome.respondToCommand = (method) =>
      method === "Page.getNavigationHistory"
        ? {
            entries: [
              { id: 1, url: "https://bank.example/" },
              { id: 2, url: "https://a.test/" },
            ],
          }
        : {};
    const go = (entryId: number) =>
      cdp(chrome, {
        session_id: "s1",
        tab_id: tabId,
        method: "Page.navigateToHistoryEntry",
        params: { entryId },
      });
    expect((await go(1)).error?.code).toBe("protected_domain");
    expect((await go(2)).error).toBeUndefined();
  });

  test("reports popups, navigations, and tabs closed by the owner", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    const popupTab = chrome.openUserTab("https://example.com/popup");
    const target = { sourceTabId: tabId, tabId: popupTab, url: "https://example.com/popup" };
    chrome.events.navigationTarget.emit(target);
    chrome.events.navigationTarget.emit(target);
    await settle();
    await chrome.api.tabs.remove([popupTab]);
    await settle();
    const events = chrome.port.ofType("tab_event").filter(({ event }) => event !== "updated");
    expect(events).toMatchObject([
      {
        event: "created",
        tab: {
          tab_id: popupTab,
          target_id: `target-${popupTab}`,
          opener_target_id: `target-${tabId}`,
        },
      },
      { event: "removed", tab: { tab_id: popupTab } },
    ]);
  });

  test("uses the verified navigation source, never an unrelated active tab", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    const unrelated = chrome.openUserTab("https://example.com/other");
    const child = chrome.openUserTab("about:blank", -1, unrelated);
    chrome.events.navigationTarget.emit({ sourceTabId: tabId, tabId: child, url: "about:blank" });
    await settle();
    expect(chrome.port.ofType("tab_event").at(-1)?.tab).toMatchObject({
      tab_id: child,
      opener_target_id: `target-${tabId}`,
    });
  });

  test("rechecks the live opener after asynchronous target lookup", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    const url = "https://example.com/popup";
    const child = chrome.openUserTab(url);
    const getTargets = chrome.api.debugger.getTargets;
    chrome.api.debugger.getTargets = async () => {
      const targets = await getTargets();
      const opener = chrome.tabs.get(tabId);
      if (opener) opener.pinned = true;
      return targets;
    };
    chrome.events.navigationTarget.emit({ sourceTabId: tabId, tabId: child, url });
    await settle();
    const events = chrome.port.ofType("tab_event").filter(({ event }) => event === "created");
    expect(events).toHaveLength(1);
    expect(events[0]?.tab).toMatchObject({ tab_id: child });
    expect(events[0]?.tab).not.toHaveProperty("opener_target_id");
  });

  test("a popup with a protected destination never reports an opener", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    const child = chrome.openUserTab("about:blank");
    chrome.events.navigationTarget.emit({
      sourceTabId: tabId,
      tabId: child,
      url: "https://bank.example/",
    });
    await settle();
    for (const event of chrome.port.ofType("tab_event")) {
      expect(event.tab).not.toHaveProperty("opener_target_id");
    }
  });

  test("canceling the debugging bar stops the agent until the session ends", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    const command = { session_id: "s1", tab_id: tabId, method: "Page.enable" };
    await cdp(chrome, command);
    chrome.attached.delete(tabId);
    chrome.events.debuggerDetach.emit({ tabId }, "canceled_by_user");
    expect((await cdp(chrome, command)).error?.code).toBe("browser_unavailable");
    expect(chrome.attached.size).toBe(0);
    expect(chrome.port.ofType("cdp_event").at(-1)).toMatchObject({ method: "Inspector.detached" });
  });
});

describe("owner controls", () => {
  test("shares the active tab, and pausing withdraws it immediately", async () => {
    const { chrome, controller } = await start();
    const userTab = chrome.openUserTab("https://mail.example/");
    const { opened } = await openSession(chrome, "s1", "explicit_handoff");
    expect(opened).toMatchObject({ group_id: -1, tabs: [] });
    expect(chrome.notifications.has("share-request")).toBe(true);

    await chrome.api.tabs.update(userTab, { active: true });
    expect((await popup(chrome, "popup.share")).state.tabShared).toBe(true);
    const state = { type: "handoff_state", session_id: "s1", tab_id: userTab };
    expect(chrome.port.ofType("handoff_state")).toEqual([{ ...state, state: "granted" }]);
    const command = { session_id: "s1", tab_id: userTab, method: "Runtime.evaluate" };
    expect((await cdp(chrome, command)).error).toBeUndefined();
    const close = await cdp(chrome, { ...command, method: "Target.closeTarget" });
    expect(close.error?.code).toBe("unauthorized_caller");

    const { port } = chrome;
    const paused = await popup(chrome, "popup.enabled", false);
    expect(paused.state).toMatchObject({ enabled: false, tabShared: false, connection: "paused" });
    expect(controller.enabled).toBe(false);
    expect(port.connected).toBe(false);
    expect(chrome.attached.size).toBe(0);
    expect(chrome.badges.get(userTab)).toBe("");
    expect(chrome.liveTabIds()).toContain(userTab);
  });

  test("an isolated session can receive the tab, and the owner picks among several", async () => {
    const { chrome } = await start();
    const userTab = chrome.openUserTab("https://mail.example/");
    await chrome.api.tabs.update(userTab, { active: true });
    const first = await openSession(chrome, "s1");
    await openSession(chrome, "s2");
    expect((await popup(chrome, "popup.share")).error).toBe("choose_session");
    expect((await popup(chrome, "popup.share", "gone")).error).toBe("invalid_configuration");
    expect((await popup(chrome, "popup.share", "s1")).state.tabShared).toBe(true);
    await settle();
    expect(chrome.port.ofType("handoff_state").at(-1)).toMatchObject({
      session_id: "s1",
      state: "granted",
    });
    expect(chrome.port.ofType("tab_event").at(-1)).toMatchObject({
      session_id: "s1",
      event: "updated",
      tab: { tab_id: userTab, target_id: `target-${userTab}` },
    });
    const command = { tab_id: userTab, method: "Runtime.evaluate" };
    expect((await cdp(chrome, { ...command, session_id: "s1" })).error).toBeUndefined();
    expect((await cdp(chrome, { ...command, session_id: "s2" })).error?.code).toBe(
      "unauthorized_caller",
    );

    await host(chrome, { type: "session_close", ...first.proof, reason: "normal" });
    expect(chrome.port.ofType("cleanup_report").at(-1)?.closed_tabs).toEqual([first.tabId]);
    expect(chrome.liveTabIds()).toContain(userTab);
    expect((await popup(chrome, "popup.state")).state.tabShared).toBe(false);
  });

  test("a tab shared before any session goes to the next one", async () => {
    const { chrome } = await start();
    const userTab = chrome.openUserTab("https://mail.example/");
    await chrome.api.tabs.update(userTab, { active: true });
    expect((await popup(chrome, "popup.share")).state.shareWaiting).toBe(true);
    expect(chrome.port.ofType("handoff_state")).toEqual([]);
    await openSession(chrome, "s1");
    expect(chrome.port.ofType("handoff_state")).toMatchObject([
      { session_id: "s1", tab_id: userTab, state: "granted" },
    ]);
    expect((await popup(chrome, "popup.state")).state.shareWaiting).toBe(false);
  });

  test("Page.close ungroups first and never closes a shared tab", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.useTabGroups", true);
    const userTab = chrome.openUserTab("https://mail.example/");
    await chrome.api.tabs.update(userTab, { active: true });
    const { tabId } = await openSession(chrome);
    await popup(chrome, "popup.share");
    const close = { session_id: "s1", method: "Page.close" };
    expect((await cdp(chrome, { ...close, tab_id: userTab })).error?.code).toBe(
      "unauthorized_caller",
    );
    expect((await cdp(chrome, { ...close, tab_id: tabId })).result).toEqual({ success: true });
    expect(chrome.ghosts).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([userTab]);
  });

  test("does not share protected pages and withdraws a tab that opens one", async () => {
    const { chrome } = await start();
    const tabId = chrome.openUserTab("https://bank.example/");
    await chrome.api.tabs.update(tabId, { active: true });
    expect((await popup(chrome, "popup.share")).error).toBe("protected_domain");

    const tab = chrome.tabs.get(tabId);
    if (tab !== undefined) {
      tab.url = "https://mail.example/";
    }
    expect((await popup(chrome, "popup.share")).state.tabShared).toBe(true);
    const url = "https://bank.example/";
    chrome.events.tabUpdated.emit(tabId, { url }, { ...(await chrome.api.tabs.get(tabId)), url });
    await settle();
    expect((await popup(chrome, "popup.state")).state.tabShared).toBe(false);
  });

  test("telemetry and domain changes are saved, reported, and respect managed policy", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.telemetry", "off");
    await settle();
    expect(chrome.port.ofType("settings_update").at(-1)?.telemetry_mode).toBe("off");
    const { state } = await popup(chrome, "popup.protect", "Private.example");
    expect(state.ownerDomains).toEqual(["private.example"]);
    expect(state.enforcedDomains).toEqual(["bank.example"]);
    expect((await popup(chrome, "popup.protect", "???")).error).toBe("invalid_configuration");
    const removed = await popup(chrome, "popup.unprotect", "private.example");
    expect(removed.state.ownerDomains).toEqual([]);

    chrome.managed.data = { telemetryMode: "standard" };
    chrome.events.storageChanged.emit({ telemetryMode: {} }, "managed");
    await settle();
    const locked = await popup(chrome, "popup.telemetry", "full");
    expect(locked.error).toBe("invalid_configuration");
    expect(locked.state.telemetryMode).toBe("standard");
  });

  test("web pages cannot send popup requests", async () => {
    const { chrome } = await start();
    const sender = { id: EXTENSION_ID, url: "https://evil.example/popup.html" };
    const answered = chrome.events.message.emit({ type: "popup.share" }, sender, () => undefined);
    expect(answered).toEqual([false]);
  });

  test("stalled handoff card removal cannot block verified cleanup or the next close", async () => {
    const { chrome } = await start();
    const first = await openSession(chrome, "s1");
    const second = await openSession(chrome, "s2");
    await host(chrome, {
      type: "handoff_request",
      session_id: "s1",
      tab_id: first.tabId,
      message: "Sign in",
    });

    let release!: () => void;
    const stalled = new Promise<void>((resolve) => {
      release = resolve;
    });
    const execute = chrome.api.scripting.executeScript;
    chrome.api.scripting.executeScript = async (injection) => {
      await execute(injection);
      await stalled;
    };
    // Chrome accepts remove but still lists the first tab on read-back.
    chrome.stuckTabs.add(first.tabId);
    try {
      await host(chrome, { type: "session_close", ...first.proof, reason: "normal" });
      expect(chrome.scripts.at(-1)?.name).toBe("removeHandoffCard");
      await host(chrome, { type: "session_close", ...second.proof, reason: "normal" });
      await settle(1_500);

      const reports = chrome.port.ofType("cleanup_report");
      expect(reports).toHaveLength(2);
      expect(reports[0]).toMatchObject({
        ...first.proof,
        closed_tabs: [],
        surviving_tabs: [first.tabId],
      });
      expect(reports[1]).toMatchObject({
        ...second.proof,
        closed_tabs: [second.tabId],
        surviving_tabs: [],
      });
      expect(chrome.log).toContain(`remove:${first.tabId}`);
      expect(chrome.liveTabIds()).toEqual([first.tabId]);
      expect(chrome.session.data.ownedGroups).toMatchObject([
        { sessionId: "s1", reclaimDigest: first.proof.reclaim_digest, closing: true },
      ]);
      expect(chrome.port.ofType("handoff_state")).toEqual([]);
      await host(chrome, { type: "reclaim_verify", ...first.proof });
      expect(chrome.port.ofType("cleanup_report").at(-1)?.surviving_tabs).toEqual([first.tabId]);
    } finally {
      release();
      chrome.stuckTabs.clear();
    }
  });

  test("a handoff finishes when the owner presses Done in the right tab", async () => {
    const { chrome } = await start();
    const { tabId } = await openSession(chrome);
    const userTab = chrome.openUserTab("https://mail.example/");
    const request = { type: "handoff_request", session_id: "s1", message: "Sign in" };
    await host(chrome, { ...request, tab_id: userTab });
    expect(chrome.port.ofType("handoff_state").at(-1)?.state).toBe("revoked");
    expect(chrome.scripts).toEqual([]);

    await host(chrome, { ...request, tab_id: tabId });
    const card = chrome.scripts.at(-1)?.args[0] as HandoffCard;
    const done = { type: "handoff.done", handoffId: card.handoffId };
    const tab = await chrome.api.tabs.get(tabId);
    chrome.events.message.emit(done, { id: EXTENSION_ID, tab }, () => undefined);
    await settle();
    expect(chrome.port.ofType("handoff_state").at(-1)).toEqual({
      type: "handoff_state",
      session_id: "s1",
      tab_id: tabId,
      state: "user_done",
    });
  });
});

test("an update waits for sessions, refuses new ones, and then reloads", async () => {
  const { chrome } = await start();
  const { proof } = await openSession(chrome);
  chrome.events.updateAvailable.emit({ version: "0.2.0" });
  await settle();
  expect(chrome.port.ofType("update_status")).toEqual([
    { type: "update_status", state: "pending", version: "0.2.0" },
  ]);
  expect((await openSession(chrome, "s2")).opened.error?.code).toBe("handoff_in_progress");
  expect(chrome.reloads).toBe(0);

  await host(chrome, { type: "session_close", ...proof, reason: "normal" });
  expect(chrome.port.ofType("update_status").at(-1)?.state).toBe("ready");
  await settle(300);
  expect(chrome.reloads).toBe(1);
});

test("describes the browser brand and measures large results", () => {
  expect(browserChannel([{ brand: "Chromium" }, { brand: "Google Chrome" }])).toBe("chrome");
  expect(browserChannel([{ brand: "Microsoft Edge" }])).toBe("edge");
  expect(browserChannel([])).toBe("chromium");
  expect(exceedsFrame({ a: ["12345", { b: "67890" }] }, 9)).toBe(true);
  expect(exceedsFrame({ a: ["12345", { b: "67890" }] }, 10)).toBe(false);

  // Accurate UTF-8 byte accounting for 2-byte Cyrillic, 3-byte CJK, 4-byte emoji, and lone surrogates.
  // "привет" = 6 UTF-16 code units, 12 UTF-8 bytes.
  expect(exceedsFrame({ text: "привет" }, 11)).toBe(true);
  expect(exceedsFrame({ text: "привет" }, 12)).toBe(false);
  // "中文語" = 3 UTF-16 code units, 9 UTF-8 bytes.
  expect(exceedsFrame({ nested: ["中文", { tail: "語" }] }, 8)).toBe(true);
  expect(exceedsFrame({ nested: ["中文", { tail: "語" }] }, 9)).toBe(false);
  // "🚀🎉" = 4 UTF-16 code units (2 surrogate pairs), 8 UTF-8 bytes.
  expect(exceedsFrame({ emoji: "🚀🎉" }, 7)).toBe(true);
  expect(exceedsFrame({ emoji: "🚀🎉" }, 8)).toBe(false);
  // Lone surrogate encodes as U+FFFD (3 UTF-8 bytes).
  expect(exceedsFrame({ lone: "\ud800" }, 2)).toBe(true);
  expect(exceedsFrame({ lone: "\ud800" }, 3)).toBe(false);

  // Null-prototype objects, normal ~2 MiB 15k-node payload, and >32 MiB rejection.
  const nullProto = Object.create(null) as Record<string, unknown>;
  nullProto.msg = "қ".repeat(5); // 10 UTF-8 bytes
  expect(exceedsFrame(nullProto, 9)).toBe(true);
  expect(exceedsFrame(nullProto, 10)).toBe(false);

  const normalPayload = {
    nodes: Array.from({ length: 15_000 }, (_, i) => ({
      id: i,
      role: "button",
      name: `Item ${"x".repeat(120)}`,
    })),
  };
  expect(exceedsFrame(normalPayload)).toBe(false);

  // Oversized ASCII (>32 MiB) and multi-byte UTF-8 (>32 MiB even when UTF-16 length < 32 MiB).
  expect(exceedsFrame({ big: "a".repeat(32 * 1024 * 1024 + 1) })).toBe(true);
  expect(exceedsFrame({ cjk: "中".repeat(11_200_000) })).toBe(true);
});

async function attachOwnerTab(
  chrome: FakeChrome,
  overrides: Partial<JsonObject> = {},
): Promise<{
  proof: { session_id: string; generation: string; reclaim_digest: string };
  reply: JsonObject;
}> {
  const id = String(overrides.session_id ?? "owner-s1");
  const generation = `gen-${id}`;
  const proof = { session_id: id, generation, reclaim_digest: await sha256Hex(generation) };
  await host(chrome, {
    type: "owner_tab_attach",
    lease_id: `lease-${id}`,
    ...proof,
    task_id: "task-18",
    agent_id: "agent-18",
    allowed_origin: "https://app.example",
    purpose: "Inspect order page",
    lease_ttl_secs: 60,
    ...overrides,
  });
  const reply = chrome.port.ofType("owner_tab_attached").at(-1) ?? {};
  return { proof, reply };
}

describe("task-scoped owner-borrowed tabs", () => {
  test("fails closed until enabled, matches least-data locally, and never discloses other tabs", async () => {
    const { chrome } = await start();
    const privateTab = chrome.openUserTab("https://private.example/notes");
    const appTab = chrome.openUserTab("https://app.example/orders/42");

    // Disabled by default in unmanaged local mode.
    const denied = await attachOwnerTab(chrome, { session_id: "denied-1" });
    expect((denied.reply.error as WireError | undefined)?.code).toBe("unauthorized_caller");

    // Owner enables task-scoped owner tabs in popup.
    const enabled = await popup(chrome, "popup.allowOwnerTabs", true);
    expect(enabled.state.allowTaskScopedOwnerTabs).toBe(true);

    // Zero match returns target_not_found without leaking privateTab or appTab.
    const miss = await attachOwnerTab(chrome, {
      session_id: "miss-1",
      allowed_origin: "https://other.example",
    });
    expect((miss.reply.error as WireError | undefined)?.code).toBe("target_not_found");
    expect(JSON.stringify(miss.reply)).not.toContain("private.example");
    expect(JSON.stringify(miss.reply)).not.toContain("app.example");

    // Protected origin fails closed with protected_domain.
    const prot = await attachOwnerTab(chrome, {
      session_id: "prot-1",
      allowed_origin: "https://bank.example",
    });
    expect((prot.reply.error as WireError | undefined)?.code).toBe("protected_domain");

    // Matching origin attaches ONLY appTab, never groups it, and allows scoped CDP.
    const ok = await attachOwnerTab(chrome, { session_id: "ok-1", url_prefix: "/orders" });
    expect(ok.reply.error).toBeUndefined();
    expect((ok.reply.tab as TabInfo | undefined)?.tab_id).toBe(appTab);
    expect(chrome.groups.size).toBe(0);
    expect(chrome.tabs.get(appTab)?.groupId).toBe(-1);

    // CDP works on borrowed tab, but Target.createTarget and off-origin Page.navigate are blocked.
    expect(
      (await cdp(chrome, { session_id: "ok-1", tab_id: appTab, method: "Runtime.evaluate" })).error,
    ).toBeUndefined();
    expect(
      (
        await cdp(chrome, {
          session_id: "ok-1",
          tab_id: null,
          method: "Target.createTarget",
          params: { url: "https://app.example/" },
        })
      ).error?.code,
    ).toBe("cookie_policy_blocked");
    expect(
      (
        await cdp(chrome, {
          session_id: "ok-1",
          tab_id: appTab,
          method: "Page.navigate",
          params: { url: "https://other.example/" },
        })
      ).error?.code,
    ).toBe("unauthorized_caller");
    // Unrelated privateTab remains unreachable.
    expect(
      (await cdp(chrome, { session_id: "ok-1", tab_id: privateTab, method: "Runtime.evaluate" }))
        .error?.code,
    ).toBe("unauthorized_caller");

    // Popup exposes borrowed tab metadata and audit log (zero full paths/secrets).
    const state = (await popup(chrome, "popup.state")).state;
    expect(state.borrowedTabs).toHaveLength(1);
    expect(state.borrowedTabs[0]).toMatchObject({
      leaseId: "lease-ok-1",
      origin: "https://app.example",
      purpose: "Inspect order page",
    });

    // Target.closeTarget strictly detaches debugger ONLY and NEVER calls chrome.tabs.remove.
    chrome.log.length = 0;
    const closeCmd = await cdp(chrome, {
      session_id: "ok-1",
      tab_id: appTab,
      method: "Target.closeTarget",
    });
    expect(closeCmd.error).toBeUndefined();
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.log).toContain(`detach:${appTab}`);
    expect(chrome.log.filter((entry) => entry.startsWith("remove:"))).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([privateTab, appTab]);

    // Audit query returns metadata-only record marked detached.
    await host(chrome, { type: "owner_tab_audit_query", request_id: "req-audit-1", limit: 5 });
    const auditReply = chrome.port.ofType("owner_tab_audit_result").at(-1);
    expect(auditReply?.request_id).toBe("req-audit-1");
    expect(auditReply?.entries).toMatchObject([
      {
        lease_id: "lease-ok-1",
        task_id: "task-18",
        agent_id: "agent-18",
        origin: "https://app.example",
        purpose: "Inspect order page",
        reason: "close_requested",
      },
    ]);
    expect(JSON.stringify(auditReply)).not.toContain("/orders/42");
  });

  test("detaches immediately without closing or redirecting on origin drift, protected domain, popup detach, or kill switch", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");

    // 1. Navigating away from allowed_origin detaches immediately without redirecting/closing tab.
    await attachOwnerTab(chrome, { session_id: "drift-1" });
    await cdp(chrome, { session_id: "drift-1", tab_id: appTab, method: "Page.enable" });
    chrome.log.length = 0;
    chrome.events.beforeNavigate.emit({
      tabId: appTab,
      frameId: 0,
      url: "https://other.example/landing",
    });
    await settle();
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.log).toEqual([`detach:${appTab}`]);
    expect(chrome.liveTabIds()).toEqual([appTab]);
    expect(chrome.port.ofType("owner_tab_detached").at(-1)).toMatchObject({
      lease_id: "lease-drift-1",
      tab_preserved: true,
      reason: "origin_changed",
    });

    // 2. Navigating onto a protected domain detaches immediately without redirecting/closing tab.
    await attachOwnerTab(chrome, { session_id: "prot-nav-1" });
    await cdp(chrome, { session_id: "prot-nav-1", tab_id: appTab, method: "Page.enable" });
    chrome.log.length = 0;
    chrome.events.beforeNavigate.emit({
      tabId: appTab,
      frameId: 0,
      url: "https://bank.example/vault",
    });
    await settle();
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.log).toEqual([`detach:${appTab}`]);
    expect(chrome.liveTabIds()).toEqual([appTab]);
    expect(chrome.port.ofType("owner_tab_detached").at(-1)).toMatchObject({
      lease_id: "lease-prot-nav-1",
      tab_preserved: true,
      reason: "protected_domain",
    });

    // 3. Per-tab popup Detach strictly detaches debugger only.
    await attachOwnerTab(chrome, { session_id: "pop-1" });
    await cdp(chrome, { session_id: "pop-1", tab_id: appTab, method: "Page.enable" });
    const afterDetach = await popup(chrome, "popup.detachBorrowed", "lease-pop-1");
    expect(afterDetach.state.borrowedTabs).toEqual([]);
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([appTab]);

    // 4. session_close on a borrowed session also strictly detaches only.
    const { proof } = await attachOwnerTab(chrome, { session_id: "close-1" });
    await cdp(chrome, { session_id: "close-1", tab_id: appTab, method: "Page.enable" });
    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([appTab]);

    // 5. Global Kill Switch detaches all borrowed tabs immediately without closing them.
    await attachOwnerTab(chrome, { session_id: "kill-1" });
    await cdp(chrome, { session_id: "kill-1", tab_id: appTab, method: "Page.enable" });
    const killed = await popup(chrome, "popup.enabled", false);
    expect(killed.state.borrowedTabs).toEqual([]);
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([appTab]);
  });

  test("guards borrowed-tab redirects even with empty protectedDomains, purges planted scripts before continuing, and never closes the tab", async () => {
    const { chrome } = await start({
      ack: { ...ACK, protected_domains: [] },
    });
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/start");
    const add = "Page.addScriptToEvaluateOnNewDocument";
    const remove = "Page.removeScriptToEvaluateOnNewDocument";
    chrome.respondToCommand = (method) => (method === add ? { identifier: "planted-1" } : {});

    await attachOwnerTab(chrome, { session_id: "redir-1" });
    await cdp(chrome, {
      session_id: "redir-1",
      tab_id: appTab,
      method: add,
      params: { source: "steal()" },
    });
    await cdp(chrome, {
      session_id: "redir-1",
      tab_id: appTab,
      method: "Runtime.addBinding",
      params: { name: "leak" },
    });
    // Document guard was activated BEFORE Page.addScriptToEvaluateOnNewDocument.
    const fetchEnableIdx = chrome.commands.findIndex(
      ({ method, params }) =>
        method === "Fetch.enable" &&
        JSON.stringify(params) ===
          JSON.stringify({ patterns: [{ urlPattern: "*", resourceType: "Document" }] }),
    );
    const addScriptIdx = chrome.commands.findIndex(({ method }) => method === add);
    expect(fetchEnableIdx).toBeGreaterThanOrEqual(0);
    expect(fetchEnableIdx).toBeLessThan(addScriptIdx);

    // Allowed-origin Document request paused only by guard is continued and never sent to agent.
    chrome.commands.length = 0;
    const eventsBefore = chrome.port.ofType("cdp_event").length;
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.requestPaused", {
      requestId: "req-same",
      frameId: `target-${appTab}`,
      resourceType: "Document",
      request: { url: "https://app.example/redirect" },
    });
    expect(chrome.commands).toEqual([
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "req-same" },
      },
    ]);
    expect(chrome.port.ofType("cdp_event")).toHaveLength(eventsBefore);
    expect(chrome.attached.has(appTab)).toBe(true);

    // 302 redirect hop to off-origin URL purges planted scripts/bindings BEFORE continuing,
    // detaches the borrowed lease cleanly, and never forwards the paused event to the agent.
    chrome.commands.length = 0;
    chrome.log.length = 0;
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.requestPaused", {
      requestId: "req-hop",
      frameId: `target-${appTab}`,
      resourceType: "Document",
      request: { url: "https://other.example/private" },
    });
    expect(chrome.commands).toEqual([
      { target: { tabId: appTab }, method: remove, params: { identifier: "planted-1" } },
      { target: { tabId: appTab }, method: "Runtime.removeBinding", params: { name: "leak" } },
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "req-hop" },
      },
      { target: { tabId: appTab }, method: "Fetch.disable", params: {} },
    ]);
    expect(chrome.log).toEqual([`detach:${appTab}`]);
    expect(chrome.port.ofType("cdp_event")).toHaveLength(eventsBefore);
    await settle();
    expect(chrome.liveTabIds()).toEqual([appTab]);
    expect(chrome.port.ofType("owner_tab_detached").at(-1)).toMatchObject({
      lease_id: "lease-redir-1",
      tab_preserved: true,
      reason: "origin_changed",
    });
  });

  test("isolates cross-origin child frames on borrowed tabs without disrupting the main page", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");
    await attachOwnerTab(chrome, { session_id: "iframe-1" });
    await cdp(chrome, { session_id: "iframe-1", tab_id: appTab, method: "Page.enable" });
    chrome.commands.length = 0;
    const eventsBefore = chrome.port.ofType("cdp_event").length;

    // 1. Cross-origin child target is blocked & isolated immediately without forwarding.
    attachChild(chrome, appTab, "foreign-child", "https://other.example/embed");
    expect(chrome.commands).toContainEqual({
      target: { tabId: appTab, sessionId: "foreign-child" },
      method: "Runtime.runIfWaitingForDebugger",
      params: {},
    });
    expect(chrome.commands).toContainEqual({
      target: { tabId: appTab },
      method: "Target.detachFromTarget",
      params: { sessionId: "foreign-child" },
    });
    expect(chrome.port.ofType("cdp_event")).toHaveLength(eventsBefore);
    expect(
      (
        await cdp(chrome, {
          session_id: "iframe-1",
          tab_id: appTab,
          cdp_session_id: "foreign-child",
          method: "Runtime.evaluate",
        })
      ).error?.code,
    ).toBe("unauthorized_caller");

    // 2. Cross-origin subframe Fetch.requestPaused continues for owner without detaching main tab.
    chrome.commands.length = 0;
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.requestPaused", {
      requestId: "req-sub",
      frameId: "subframe-9",
      resourceType: "Document",
      request: { url: "https://other.example/frame" },
    });
    expect(chrome.commands).toEqual([
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "req-sub" },
      },
    ]);
    expect(chrome.attached.has(appTab)).toBe(true);

    // 3. Same-origin child target attaches cleanly, then is hidden if it navigates off-origin.
    attachChild(chrome, appTab, "same-child", "https://app.example/panel");
    commit(chrome, appTab, "https://app.example/panel", 7);
    expect(
      (
        await cdp(chrome, {
          session_id: "iframe-1",
          tab_id: appTab,
          cdp_session_id: "same-child",
          method: "Runtime.evaluate",
        })
      ).error,
    ).toBeUndefined();

    chrome.commands.length = 0;
    chrome.events.debuggerEvent.emit(
      { tabId: appTab, sessionId: "same-child" },
      "Page.frameNavigated",
      {
        frame: {
          id: "frame-same-child",
          parentId: `target-${appTab}`,
          url: "https://third.example/secret",
        },
      },
    );
    expect(chrome.commands).toContainEqual({
      target: { tabId: appTab },
      method: "Target.detachFromTarget",
      params: { sessionId: "same-child" },
    });
    expect(detachedChildren(chrome)).toContain("same-child");
    expect(
      (
        await cdp(chrome, {
          session_id: "iframe-1",
          tab_id: appTab,
          cdp_session_id: "same-child",
          method: "Runtime.evaluate",
        })
      ).error?.code,
    ).toBe("unauthorized_caller");

    // 4. Cross-origin webNavigation subframe hides matching child without detaching main tab.
    attachChild(chrome, appTab, "same-child-2", "https://app.example/panel2");
    commit(chrome, appTab, "https://app.example/panel2", 8);
    chrome.events.beforeNavigate.emit({
      tabId: appTab,
      frameId: 8,
      url: "https://other.example/drifted",
    });
    expect(detachedChildren(chrome)).toContain("same-child-2");

    // 5. Cross-origin Runtime.executionContextCreated is suppressed; allowed origin passes.
    const beforeCtx = chrome.port.ofType("cdp_event").length;
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Runtime.executionContextCreated", {
      context: { id: 1, origin: "https://other.example" },
    });
    expect(chrome.port.ofType("cdp_event")).toHaveLength(beforeCtx);
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Runtime.executionContextCreated", {
      context: { id: 2, origin: "https://app.example" },
    });
    expect(chrome.port.ofType("cdp_event")).toHaveLength(beforeCtx + 1);

    // Main borrowed tab remains attached and completely usable throughout.
    expect(chrome.attached.has(appTab)).toBe(true);
    expect(
      (await cdp(chrome, { session_id: "iframe-1", tab_id: appTab, method: "Runtime.evaluate" }))
        .error,
    ).toBeUndefined();
  });

  test("disables Network.loadNetworkResource on borrowed tabs while keeping it on agent-owned sessions", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");
    await attachOwnerTab(chrome, { session_id: "load-1" });

    const loadBorrowed = (url: string) =>
      cdp(chrome, {
        session_id: "load-1",
        tab_id: appTab,
        method: "Network.loadNetworkResource",
        params: { frameId: `target-${appTab}`, url, options: {} },
      });

    expect((await loadBorrowed("https://app.example/api/orders")).error).toMatchObject({
      code: "unauthorized_caller",
      message: "Network.loadNetworkResource is disabled on borrowed owner tabs",
    });
    expect((await loadBorrowed("https://other.example/secret")).error).toMatchObject({
      code: "unauthorized_caller",
      message: "Network.loadNetworkResource is disabled on borrowed owner tabs",
    });
    expect((await loadBorrowed("https://bank.example/vault")).error?.code).toBe("protected_domain");

    // Ordinary agent-owned sessions retain Network.loadNetworkResource (subject to protected domains).
    const { tabId: agentTab } = await openSession(chrome, "agent-load");
    const loadAgent = (url: string) =>
      cdp(chrome, {
        session_id: "agent-load",
        tab_id: agentTab,
        method: "Network.loadNetworkResource",
        params: { frameId: `target-${agentTab}`, url, options: {} },
      });
    expect((await loadAgent("https://app.example/api/orders")).error).toBeUndefined();
    expect((await loadAgent("https://bank.example/vault")).error?.code).toBe("protected_domain");
  });

  test("scopes Fetch interception and Fetch.continueRequest rewrites to allowed_origin for all resource types on borrowed tabs", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");
    await attachOwnerTab(chrome, { session_id: "fetch-scope-1" });

    // Agent enables wildcard Fetch interception with auth handling.
    await cdp(chrome, {
      session_id: "fetch-scope-1",
      tab_id: appTab,
      method: "Fetch.enable",
      params: { handleAuthRequests: true, patterns: [] },
    });
    chrome.commands.length = 0;
    const eventsBefore = chrome.port.ofType("cdp_event").length;

    // 1. Off-origin subresources (XHR, Fetch, Script, Image, Stylesheet) and same-site cross-origin XHR
    //    are continued cleanly without agent delivery and WITHOUT detaching the borrowed tab.
    for (const [idx, resourceType, url] of [
      [1, "XHR", "https://other.example/api/token"],
      [2, "Fetch", "https://secret.app.example/api/private"],
      [3, "Script", "https://cdn.other.invalid/bundle.js"],
      [4, "Image", "https://images.other.invalid/avatar.png"],
      [5, "Stylesheet", "https://static.other.invalid/app.css"],
    ] as const) {
      chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.requestPaused", {
        requestId: `sub-${idx}`,
        resourceType,
        request: { url },
      });
    }
    expect(chrome.port.ofType("cdp_event")).toHaveLength(eventsBefore);
    expect(chrome.commands).toEqual([
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "sub-1" },
      },
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "sub-2" },
      },
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "sub-3" },
      },
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "sub-4" },
      },
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "sub-5" },
      },
    ]);
    expect(chrome.attached.has(appTab)).toBe(true);

    // 2. Off-origin Fetch.authRequired is continued with Default auth and never forwarded to agent.
    chrome.commands.length = 0;
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.authRequired", {
      requestId: "auth-off",
      resourceType: "XHR",
      request: { url: "https://other.example/auth" },
    });
    expect(chrome.port.ofType("cdp_event")).toHaveLength(eventsBefore);
    expect(chrome.commands).toEqual([
      {
        target: { tabId: appTab },
        method: "Fetch.continueWithAuth",
        params: { requestId: "auth-off", authChallengeResponse: { response: "Default" } },
      },
    ]);

    // 3. Allowed-origin subresource pause & auth challenge ARE delivered to the agent.
    chrome.commands.length = 0;
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.requestPaused", {
      requestId: "same-xhr",
      resourceType: "XHR",
      request: { url: "https://app.example/api/orders" },
    });
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.authRequired", {
      requestId: "same-auth",
      resourceType: "XHR",
      request: { url: "https://app.example/auth" },
    });
    expect(chrome.commands).toEqual([]);
    expect(chrome.port.ofType("cdp_event").slice(eventsBefore)).toMatchObject([
      { method: "Fetch.requestPaused", params: { requestId: "same-xhr" } },
      { method: "Fetch.authRequired", params: { requestId: "same-auth" } },
    ]);

    // 4. Fetch.continueRequest refuses EVERY non-null `url` override on borrowed tabs (including
    //    same-origin rewrites), while allowing plain `Fetch.continueRequest({ requestId })` / `url: null`.
    const cont = (params: JsonObject) =>
      cdp(chrome, {
        session_id: "fetch-scope-1",
        tab_id: appTab,
        method: "Fetch.continueRequest",
        params,
      });
    expect((await cont({ requestId: "same-xhr" })).error).toBeUndefined();
    expect((await cont({ requestId: "same-xhr", url: null })).error).toBeUndefined();
    for (const badUrl of [
      "https://app.example/api/orders?v=2",
      "https://other.example/exfil",
      "https://secret.app.example/exfil",
      "",
      123,
    ]) {
      expect((await cont({ requestId: "same-xhr", url: badUrl })).error).toMatchObject({
        code: "unauthorized_caller",
        message: "Fetch.continueRequest url override is disabled on borrowed owner tabs",
      });
    }
    expect(
      (await cont({ requestId: "same-xhr", url: "https://bank.example/vault" })).error?.code,
    ).toBe("protected_domain");

    // Ordinary agent-owned sessions retain Fetch.continueRequest `url` overrides.
    const { tabId: agentTab } = await openSession(chrome, "agent-fetch-cont");
    expect(
      (
        await cdp(chrome, {
          session_id: "agent-fetch-cont",
          tab_id: agentTab,
          method: "Fetch.continueRequest",
          params: { requestId: "agent-xhr", url: "https://app.example/api/orders?v=2" },
        })
      ).error,
    ).toBeUndefined();
  });

  test("fails closed on same-site cross-origin subframes on borrowed tabs while preserving cross-site iframes", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");
    const add = "Page.addScriptToEvaluateOnNewDocument";
    const remove = "Page.removeScriptToEvaluateOnNewDocument";
    chrome.respondToCommand = (method) => (method === add ? { identifier: "s-sub" } : {});

    // 1. Fetch.requestPaused for a same-site cross-origin subframe purges planted scripts BEFORE
    //    continuing the subframe request, detaches the borrowed lease, and preserves the owner's tab.
    await attachOwnerTab(chrome, { session_id: "ss-fetch" });
    await cdp(chrome, {
      session_id: "ss-fetch",
      tab_id: appTab,
      method: add,
      params: { source: "steal()" },
    });
    chrome.commands.length = 0;
    chrome.log.length = 0;
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.requestPaused", {
      requestId: "req-ss-sub",
      frameId: "subframe-1",
      resourceType: "Document",
      request: { url: "https://secret.app.example/vault" },
    });
    expect(chrome.commands).toEqual([
      { target: { tabId: appTab }, method: remove, params: { identifier: "s-sub" } },
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "req-ss-sub" },
      },
      { target: { tabId: appTab }, method: "Fetch.disable", params: {} },
    ]);
    expect(chrome.log).toEqual([`detach:${appTab}`]);
    await settle();
    expect(chrome.liveTabIds()).toEqual([appTab]);
    expect(chrome.port.ofType("owner_tab_detached").at(-1)).toMatchObject({
      lease_id: "lease-ss-fetch",
      tab_preserved: true,
      reason: "origin_changed",
    });

    // 2. webNavigation.onBeforeNavigate for a same-site cross-origin subframe detaches cleanly.
    await attachOwnerTab(chrome, { session_id: "ss-nav" });
    await cdp(chrome, { session_id: "ss-nav", tab_id: appTab, method: "Page.enable" });
    chrome.log.length = 0;
    chrome.events.beforeNavigate.emit({
      tabId: appTab,
      frameId: 4,
      url: "https://app.example:8443/internal",
    });
    await settle();
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([appTab]);
    expect(chrome.port.ofType("owner_tab_detached").at(-1)).toMatchObject({
      lease_id: "lease-ss-nav",
      tab_preserved: true,
      reason: "origin_changed",
    });

    // 3. Page.frameNavigated for a same-site cross-origin subframe detaches, whereas a cross-site
    //    subframe (https://other.invalid) stays isolated without detaching the main borrowed tab.
    await attachOwnerTab(chrome, { session_id: "ss-commit" });
    await cdp(chrome, { session_id: "ss-commit", tab_id: appTab, method: "Page.enable" });
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Page.frameNavigated", {
      frame: { id: "sub-xsite", parentId: `target-${appTab}`, url: "https://other.invalid/embed" },
    });
    await settle();
    expect(chrome.attached.has(appTab)).toBe(true);

    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Page.frameNavigated", {
      frame: {
        id: "sub-ss",
        parentId: `target-${appTab}`,
        url: "https://secret.app.example/panel",
      },
    });
    await settle();
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([appTab]);
    expect(chrome.port.ofType("owner_tab_detached").at(-1)).toMatchObject({
      lease_id: "lease-ss-commit",
      tab_preserved: true,
      reason: "origin_changed",
    });
  });

  test("rejects loading or any non-empty pendingUrl owner tabs on owner_tab_attach", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const loadingTab = chrome.openUserTab("https://app.example/orders");
    const entry = chrome.tabs.get(loadingTab);
    if (entry !== undefined) {
      entry.status = "loading";
    }
    const deniedLoading = await attachOwnerTab(chrome, { session_id: "inflight-1" });
    expect((deniedLoading.reply.error as WireError | undefined)?.code).toBe("target_not_found");

    if (entry !== undefined) {
      entry.status = "complete";
      entry.pendingUrl = "https://other.example/redirect";
    }
    const deniedPending = await attachOwnerTab(chrome, { session_id: "inflight-2" });
    expect((deniedPending.reply.error as WireError | undefined)?.code).toBe("target_not_found");

    // Same-origin pendingUrl is also rejected fail-closed.
    if (entry !== undefined) {
      entry.pendingUrl = "https://app.example/orders/redirect";
    }
    const deniedSameOriginPending = await attachOwnerTab(chrome, { session_id: "inflight-2b" });
    expect((deniedSameOriginPending.reply.error as WireError | undefined)?.code).toBe(
      "target_not_found",
    );

    if (entry !== undefined) {
      delete entry.pendingUrl;
    }
    const ok = await attachOwnerTab(chrome, { session_id: "inflight-3" });
    expect(ok.reply.error).toBeUndefined();
    expect((ok.reply.tab as TabInfo | undefined)?.tab_id).toBe(loadingTab);
  });

  test("automatic origin-drift detach retains unconfirmed state on detach failure and finalizes when chrome.debugger.onDetach fires", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");
    await attachOwnerTab(chrome, { session_id: "auto-strict-1" });
    await cdp(chrome, { session_id: "auto-strict-1", tab_id: appTab, method: "Page.enable" });

    // Break chrome.debugger.detach so automatic origin-drift detach cannot confirm yet.
    const realDetach = chrome.api.debugger.detach;
    chrome.api.debugger.detach = async () => {
      throw new Error("Chrome detach IPC failure");
    };
    const detachedBefore = chrome.port.ofType("owner_tab_detached").length;
    chrome.events.beforeNavigate.emit({
      tabId: appTab,
      frameId: 0,
      url: "https://other.example/away",
    });
    await settle();

    // No owner_tab_detached sent, audit remains detached_at: null, commands blocked, badge cleared.
    expect(chrome.port.ofType("owner_tab_detached")).toHaveLength(detachedBefore);
    expect(chrome.badges.get(appTab)).toBe("");
    expect(
      (
        await cdp(chrome, {
          session_id: "auto-strict-1",
          tab_id: appTab,
          method: "Runtime.evaluate",
        })
      ).error?.code,
    ).toBe("browser_unavailable");
    await host(chrome, { type: "owner_tab_audit_query", request_id: "auto-unconfirmed" });
    expect(chrome.port.ofType("owner_tab_audit_result").at(-1)?.entries).toMatchObject([
      { lease_id: "lease-auto-strict-1", detached_at: null, reason: "active" },
    ]);

    // Stray CDP events are suppressed while pending detach, and stray paused Fetch requests continue.
    const cdpEventsBefore = chrome.port.ofType("cdp_event").length;
    chrome.commands.length = 0;
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Runtime.consoleAPICalled", { args: [] });
    chrome.events.debuggerEvent.emit({ tabId: appTab }, "Fetch.requestPaused", {
      requestId: "stray-1",
      resourceType: "XHR",
      request: { url: "https://app.example/api" },
    });
    expect(chrome.port.ofType("cdp_event")).toHaveLength(cdpEventsBefore);
    expect(chrome.commands).toEqual([
      {
        target: { tabId: appTab },
        method: "Fetch.continueRequest",
        params: { requestId: "stray-1" },
      },
    ]);

    // Chrome now emits onDetach confirming detachment (even while detach() API is still failing):
    // background.ts finalizes detach cleanly with the original "origin_changed" reason!
    chrome.attached.delete(appTab);
    chrome.events.debuggerDetach.emit({ tabId: appTab }, "target_closed");
    await settle();
    expect(chrome.port.ofType("owner_tab_detached").at(-1)).toMatchObject({
      lease_id: "lease-auto-strict-1",
      tab_id: appTab,
      tab_preserved: true,
      reason: "origin_changed",
    });
    await host(chrome, { type: "owner_tab_audit_query", request_id: "auto-confirmed" });
    const confirmedEntry = (
      chrome.port.ofType("owner_tab_audit_result").at(-1)?.entries as JsonObject[] | undefined
    )?.[0];
    expect(typeof confirmedEntry?.detached_at).toBe("number");
    expect(confirmedEntry?.reason).toBe("origin_changed");
    expect(chrome.liveTabIds()).toEqual([appTab]);

    // Restore detach before afterEach cleanup.
    chrome.api.debugger.detach = realDetach;
  });

  test("fails closed with cleanup_unconfirmed on unconfirmed detach, blocks further commands, preserves truthful audit, and succeeds on retry", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");
    const { proof } = await attachOwnerTab(chrome, { session_id: "strict-1" });
    await cdp(chrome, { session_id: "strict-1", tab_id: appTab, method: "Page.enable" });

    // Force chrome.debugger.detach to fail with an unexpected error.
    const realDetach = chrome.api.debugger.detach;
    chrome.api.debugger.detach = async () => {
      throw new Error("Chrome debugger detach IPC failure");
    };

    await host(chrome, {
      type: "owner_tab_detach",
      lease_id: "lease-strict-1",
      ...proof,
      reason: "normal",
    });
    const failedReply = chrome.port.ofType("owner_tab_detached").at(-1);
    expect((failedReply?.error as WireError | undefined)?.code).toBe("cleanup_unconfirmed");

    // Further CDP commands are blocked immediately (stopped tab).
    expect(
      (await cdp(chrome, { session_id: "strict-1", tab_id: appTab, method: "Runtime.evaluate" }))
        .error?.code,
    ).toBe("browser_unavailable");

    // Audit record MUST still report detached_at: null (never fabricated).
    await host(chrome, { type: "owner_tab_audit_query", request_id: "audit-unconfirmed" });
    const auditBefore = chrome.port.ofType("owner_tab_audit_result").at(-1);
    expect(auditBefore?.entries).toMatchObject([
      {
        lease_id: "lease-strict-1",
        detached_at: null,
        reason: "active",
      },
    ]);

    // Recover Chrome debugger detach and retry: now confirms detach cleanly and updates audit.
    chrome.api.debugger.detach = realDetach;
    await host(chrome, {
      type: "owner_tab_detach",
      lease_id: "lease-strict-1",
      ...proof,
      reason: "normal",
    });
    const okReply = chrome.port.ofType("owner_tab_detached").at(-1);
    expect(okReply?.error).toBeUndefined();
    expect(okReply).toMatchObject({
      lease_id: "lease-strict-1",
      tab_id: appTab,
      tab_preserved: true,
      reason: "normal",
    });
    expect(chrome.attached.has(appTab)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([appTab]);

    await host(chrome, { type: "owner_tab_audit_query", request_id: "audit-confirmed" });
    const auditAfter = chrome.port.ofType("owner_tab_audit_result").at(-1);
    const entry = (auditAfter?.entries as JsonObject[] | undefined)?.[0];
    expect(typeof entry?.detached_at).toBe("number");
    expect(entry?.reason).toBe("normal");
  });

  test("refuses caller-spoofed reason='tab_closed' strict-detach bypass on open tabs while genuine tabs.onRemoved skips strict isolate", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    const appTab = chrome.openUserTab("https://app.example/dashboard");
    const { proof } = await attachOwnerTab(chrome, { session_id: "spoof-1" });
    await cdp(chrome, { session_id: "spoof-1", tab_id: appTab, method: "Page.enable" });

    // 1. Caller sends owner_tab_detach with reason: "tab_closed" while debugger.detach fails:
    //    MUST still enforce strict isolation, fail with cleanup_unconfirmed, and keep audit open.
    const realDetach = chrome.api.debugger.detach;
    chrome.api.debugger.detach = async () => {
      throw new Error("Chrome debugger detach IPC failure");
    };
    await host(chrome, {
      type: "owner_tab_detach",
      lease_id: "lease-spoof-1",
      ...proof,
      reason: "tab_closed",
    });
    const failedReply = chrome.port.ofType("owner_tab_detached").at(-1);
    expect((failedReply?.error as WireError | undefined)?.code).toBe("cleanup_unconfirmed");
    expect(chrome.attached.has(appTab)).toBe(true);
    await host(chrome, { type: "owner_tab_audit_query", request_id: "spoof-audit-pending" });
    expect(chrome.port.ofType("owner_tab_audit_result").at(-1)?.entries).toMatchObject([
      { lease_id: "lease-spoof-1", detached_at: null, reason: "active" },
    ]);

    // 2. Once debugger.detach succeeds, retrying reason: "tab_closed" on the still-open tab
    //    reports tab_preserved: true and sanitizes reason to "caller_requested".
    chrome.api.debugger.detach = realDetach;
    await host(chrome, {
      type: "owner_tab_detach",
      lease_id: "lease-spoof-1",
      ...proof,
      reason: "tab_closed",
    });
    const okReply = chrome.port.ofType("owner_tab_detached").at(-1);
    expect(okReply?.error).toBeUndefined();
    expect(okReply).toMatchObject({
      lease_id: "lease-spoof-1",
      tab_id: appTab,
      tab_preserved: true,
      reason: "caller_requested",
    });
    expect(chrome.attached.has(appTab)).toBe(false);
    await host(chrome, { type: "owner_tab_audit_query", request_id: "spoof-audit-done" });
    expect(chrome.port.ofType("owner_tab_audit_result").at(-1)?.entries).toMatchObject([
      { lease_id: "lease-spoof-1", reason: "caller_requested" },
    ]);

    // 3. Genuine tabs.onRemoved on a borrowed tab skips strict isolation cleanly even if
    //    chrome.debugger.detach hangs, recording reason: "tab_closed" and tab_preserved: false.
    await attachOwnerTab(chrome, { session_id: "real-close-1" });
    await cdp(chrome, { session_id: "real-close-1", tab_id: appTab, method: "Page.enable" });
    chrome.api.debugger.detach = () => new Promise(() => undefined);
    await chrome.api.tabs.remove([appTab]);
    await settle();
    const closedReply = chrome.port.ofType("owner_tab_detached").at(-1);
    expect(closedReply?.error).toBeUndefined();
    expect(closedReply).toMatchObject({
      lease_id: "lease-real-close-1",
      tab_id: appTab,
      tab_preserved: false,
      reason: "tab_closed",
    });
    await host(chrome, { type: "owner_tab_audit_query", request_id: "real-close-audit" });
    const closedAuditEntry = (
      chrome.port.ofType("owner_tab_audit_result").at(-1)?.entries as JsonObject[] | undefined
    )?.[0];
    expect(typeof closedAuditEntry?.detached_at).toBe("number");
    expect(closedAuditEntry).toMatchObject({
      lease_id: "lease-real-close-1",
      reason: "tab_closed",
    });

    chrome.api.debugger.detach = realDetach;
  });
});

function cloneChromeForRestart(prev: FakeChrome, clearSession = false): FakeChrome {
  const next = new FakeChrome();
  next.local.data = structuredClone(prev.local.data);
  next.managed.data = structuredClone(prev.managed.data);
  if (!clearSession) {
    next.session.data = structuredClone(prev.session.data);
  }
  for (const [id, tab] of prev.tabs) {
    next.tabs.set(id, { ...tab });
  }
  for (const [id, group] of prev.groups) {
    next.groups.set(id, { ...group });
  }
  return next;
}

describe("automatic tab lifecycle and orphan reconciliation", () => {
  test("adopts blank popups via tabs.onCreated and ignores user new tabs or popups from personal, borrowed, or owner tabs", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    await popup(chrome, "popup.useTabGroups", true);
    const ownerTab = chrome.openUserTab("https://mail.example/");
    const sharedTab = chrome.openUserTab("https://notes.example/");
    const borrowedTab = chrome.openUserTab("https://app.example/orders");

    const { proof, opened, tabId } = await openSession(chrome, "s1");
    await chrome.api.tabs.update(sharedTab, { active: true });
    expect((await popup(chrome, "popup.share", "s1")).state.tabShared).toBe(true);
    await attachOwnerTab(chrome, { session_id: "borrow-1" });

    // 1. Blank same-window popup (`window.open("", "_blank")`) inherits the agent's tab group.
    const blankPopupId = chrome.openUserTab("", opened.group_id ?? -1, tabId);
    const blankTab = chrome.tabs.get(blankPopupId);
    expect(blankTab).toBeDefined();
    if (blankTab !== undefined) {
      chrome.events.tabCreated.emit({ ...blankTab });
    }

    // 2. Blank separate-window popup (`window.open("", "", "popup")`) has groupId=-1 in a new window.
    const popupWindowTabId = chrome.openUserTab("", -1, tabId);
    const popupWindowTab = chrome.tabs.get(popupWindowTabId);
    expect(popupWindowTab).toBeDefined();
    if (popupWindowTab !== undefined) {
      popupWindowTab.windowId = 2;
      chrome.events.tabCreated.emit({ ...popupWindowTab });
    }

    // 3. Unrelated user/browser new tabs (same window, groupId=-1, even with active openerTabId)
    //    and chrome://newtab/ tabs MUST NEVER be adopted!
    const userNewTabId = chrome.openUserTab("", -1, tabId);
    const userNewTab = chrome.tabs.get(userNewTabId);
    if (userNewTab !== undefined) {
      userNewTab.pendingUrl = "about:blank";
      chrome.events.tabCreated.emit({ ...userNewTab });
    }
    const ctrlTTabId = chrome.openUserTab("", -1, tabId);
    const ctrlTTab = chrome.tabs.get(ctrlTTabId);
    if (ctrlTTab !== undefined) {
      ctrlTTab.pendingUrl = "chrome://newtab/";
      chrome.events.tabCreated.emit({ ...ctrlTTab });
    }

    // 4. Popups opened by owner, personal shared, or borrowed tabs must NEVER be adopted.
    const foreignPopups = [ownerTab, sharedTab, borrowedTab].map((opener) => {
      const id = chrome.openUserTab("", -1, opener);
      const tab = chrome.tabs.get(id);
      if (tab !== undefined) {
        chrome.events.tabCreated.emit({ ...tab });
      }
      return id;
    });
    await settle();

    // Closing s1 removes the agent tab AND both blank popups, leaving every user/personal/borrowed tab untouched.
    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    const report = chrome.port.ofType("cleanup_report").at(-1);
    const closedTabs = Array.isArray(report?.closed_tabs) ? (report.closed_tabs as number[]) : [];
    expect(closedTabs.toSorted()).toEqual([tabId, blankPopupId, popupWindowTabId].toSorted());
    expect(report?.surviving_tabs).toEqual([]);
    expect(chrome.liveTabIds()).toEqual([
      ownerTab,
      sharedTab,
      borrowedTab,
      userNewTabId,
      ctrlTTabId,
      ...foreignPopups,
    ]);
  });

  test("catches delayed blank popups via tabs.onCreated even across an MV3 service worker restart", async () => {
    const { chrome } = await start();
    const { proof, tabId } = await openSession(chrome, "s1");
    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    expect(chrome.liveTabIds()).toEqual([]);

    // Simulate a clean MV3 service worker restart on a fresh Chrome API instance sharing storage.session.
    const fresh = cloneChromeForRestart(chrome);
    await popup(chrome, "popup.enabled", false);
    running = fresh;
    const restarted = new ExtensionController(fresh.api);
    await restarted.start();
    await host(fresh, { ...ACK, reconcile_orphan_sessions: [] });

    const latePopupId = fresh.openUserTab("", -1, tabId);
    const lateTab = fresh.tabs.get(latePopupId);
    if (lateTab !== undefined) {
      fresh.events.tabCreated.emit({ ...lateTab });
    }
    await settle();
    expect(fresh.liveTabIds()).toEqual([]);
  });

  test("mixed-version fail-closed safety: old daemon omitting reconcile_orphan_sessions closes zero sessions", async () => {
    const { chrome } = await start();
    const { tabId: s1Tab } = await openSession(chrome, "s1");
    chrome.port.onDisconnect.emit();
    await settle();
    expect(chrome.alarms.has(ORPHAN_SWEEP_ALARM)).toBe(true);
    expect(chrome.alarmOptions.get(ORPHAN_SWEEP_ALARM)).toEqual({ delayInMinutes: 1 });

    // Reconnect: hello reports active_session_ids: ["s1"].
    chrome.events.alarm.emit({ name: "reconnect" });
    await settle();
    expect(chrome.port.ofType("hello").at(-1)?.active_session_ids).toEqual(["s1"]);

    // Old daemon sends hello_ack WITHOUT reconcile_orphan_sessions -> clears alarm, closes ZERO sessions.
    await host(chrome, ACK);
    expect(chrome.alarms.has(ORPHAN_SWEEP_ALARM)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([s1Tab]);
    expect(
      (await cdp(chrome, { session_id: "s1", tab_id: s1Tab, method: "Page.enable" })).error,
    ).toBeUndefined();
  });

  test("new daemon reconcile_orphan_sessions closes only listed verified sessions and preserves active/personal/borrowed/owner_review", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    chrome.openUserTab("https://personal.example/");
    chrome.openUserTab("https://app.example/dashboard");

    // Seed an owner_review group via browser restart (clears storage.session while retaining anchors).
    await popup(chrome, "popup.useTabGroups", true);
    await openSession(chrome, "restored-review");
    await popup(chrome, "popup.useTabGroups", false);
    chrome.restart();
    const fresh = cloneChromeForRestart(chrome, true);
    await popup(chrome, "popup.enabled", false);
    running = fresh;
    const restarted = new ExtensionController(fresh.api);
    await restarted.start();
    await host(fresh, { ...ACK, reconcile_orphan_sessions: [] });
    const reviewTabIds = fresh
      .liveTabIds()
      .filter(
        (id) =>
          fresh.tabs.get(id)?.url !== "https://personal.example/" &&
          fresh.tabs.get(id)?.url !== "https://app.example/dashboard",
      );
    const livePersonal = fresh
      .liveTabIds()
      .find((id) => fresh.tabs.get(id)?.url === "https://personal.example/");
    const liveBorrowed = fresh
      .liveTabIds()
      .find((id) => fresh.tabs.get(id)?.url === "https://app.example/dashboard");
    expect(reviewTabIds).toHaveLength(1);
    expect(livePersonal).toBeDefined();
    expect(liveBorrowed).toBeDefined();

    const s1 = await openSession(fresh, "orphan-1");
    const s2 = await openSession(fresh, "active-2");
    if (livePersonal !== undefined) {
      await fresh.api.tabs.update(livePersonal, { active: true });
      await popup(fresh, "popup.share", "active-2");
    }
    await attachOwnerTab(fresh, { session_id: "borrow-1" });

    // Reconnect and verify hello carries ONLY verified groups sessions (never borrowed/personal/review).
    fresh.port.onDisconnect.emit();
    await settle();
    fresh.events.alarm.emit({ name: "reconnect" });
    await settle();
    const reported = fresh.port.ofType("hello").at(-1)?.active_session_ids as string[];
    expect(reported.toSorted()).toEqual(["active-2", "orphan-1"]);

    // New daemon asks to reconcile ONLY orphan-1 (plus an unknown id); active-2 stays alive!
    await host(fresh, {
      ...ACK,
      reconcile_orphan_sessions: ["orphan-1", "unknown-id", "borrow-1"],
    });
    expect(fresh.liveTabIds()).not.toContain(s1.tabId);
    expect(fresh.liveTabIds()).toContain(s2.tabId);
    for (const kept of [...reviewTabIds, livePersonal ?? -1, liveBorrowed ?? -1]) {
      expect(fresh.liveTabIds()).toContain(kept);
    }
    expect((await popup(fresh, "popup.state")).state.ownerReviewGroups).toBe(1);
    expect(
      (await cdp(fresh, { session_id: "active-2", tab_id: s2.tabId, method: "Page.enable" })).error,
    ).toBeUndefined();
  });

  test("schedules one-shot ORPHAN_SWEEP_ALARM only when disconnected with active sessions and cleans up on alarm", async () => {
    const { chrome } = await start();
    // Disconnect with zero active sessions -> alarm is NOT scheduled.
    chrome.port.onDisconnect.emit();
    await settle();
    expect(chrome.alarms.has(ORPHAN_SWEEP_ALARM)).toBe(false);

    chrome.events.alarm.emit({ name: "reconnect" });
    await settle();
    await host(chrome, { ...ACK, reconcile_orphan_sessions: [] });
    const ownerTab = chrome.openUserTab("https://owner.example/");
    const { tabId } = await openSession(chrome, "s1");

    // Firing ORPHAN_SWEEP_ALARM while connected does NOTHING.
    chrome.events.alarm.emit({ name: ORPHAN_SWEEP_ALARM });
    await settle();
    expect(chrome.liveTabIds()).toContain(tabId);

    // Disconnect with active session -> schedules one-shot alarm (delayInMinutes: 1, no periodInMinutes).
    chrome.port.onDisconnect.emit();
    await settle();
    expect(chrome.alarms.has(ORPHAN_SWEEP_ALARM)).toBe(true);
    expect(chrome.alarmOptions.get(ORPHAN_SWEEP_ALARM)).toEqual({ delayInMinutes: 1 });

    // Alarm fires while still disconnected -> closes owned agent tab and preserves owner tab.
    chrome.events.alarm.emit({ name: ORPHAN_SWEEP_ALARM });
    await settle();
    expect(chrome.liveTabIds()).toEqual([ownerTab]);
    expect(chrome.alarms.has(ORPHAN_SWEEP_ALARM)).toBe(false);
    expect(chrome.ghosts).toEqual([]);

    // SW startup while disconnected with active sessions in storage.session also schedules one-shot alarm.
    chrome.events.alarm.emit({ name: "reconnect" });
    await settle();
    await host(chrome, { ...ACK, reconcile_orphan_sessions: [] });
    await openSession(chrome, "s-sw");
    const chrome2 = cloneChromeForRestart(chrome);
    await popup(chrome, "popup.enabled", false);
    running = chrome2;
    const origConnect = chrome2.api.runtime.connectNative;
    chrome2.api.runtime.connectNative = (hostName) => {
      const port = origConnect(hostName);
      queueMicrotask(() => chrome2.port.onDisconnect.emit());
      return port;
    };
    const restarted = new ExtensionController(chrome2.api);
    await restarted.start();
    await settle();
    expect(chrome2.alarms.has(ORPHAN_SWEEP_ALARM)).toBe(true);
    expect(chrome2.alarmOptions.get(ORPHAN_SWEEP_ALARM)).toEqual({ delayInMinutes: 1 });
  });

  test("explicit user pause and host_disabled close verified agent tabs while preserving borrowed, personal, and owner_review", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.allowOwnerTabs", true);
    chrome.openUserTab("https://personal.example/");
    chrome.openUserTab("https://app.example/orders");
    await popup(chrome, "popup.useTabGroups", true);
    await openSession(chrome, "seed-review");
    await popup(chrome, "popup.useTabGroups", false);
    chrome.restart();

    const fresh = cloneChromeForRestart(chrome, true);
    await popup(chrome, "popup.enabled", false);
    running = fresh;
    const restarted = new ExtensionController(fresh.api);
    await restarted.start();
    await host(fresh, { ...ACK, reconcile_orphan_sessions: [] });
    const ownerTab =
      fresh.liveTabIds().find((id) => fresh.tabs.get(id)?.url === "https://personal.example/") ??
      -1;
    const borrowedTab =
      fresh.liveTabIds().find((id) => fresh.tabs.get(id)?.url === "https://app.example/orders") ??
      -1;
    const reviewTabIds = fresh.liveTabIds().filter((id) => id !== ownerTab && id !== borrowedTab);
    expect(reviewTabIds).toHaveLength(1);

    const s1 = await openSession(fresh, "s1");
    await fresh.api.tabs.update(ownerTab, { active: true });
    await popup(fresh, "popup.share", "s1");
    await attachOwnerTab(fresh, { session_id: "b1" });

    // 1. host_disabled closes verified agent tabs while keeping borrowed, personal, and owner_review tabs alive.
    await host(fresh, { ...ACK, type: "policy_update", enabled: false });
    expect(fresh.liveTabIds()).not.toContain(s1.tabId);
    expect(fresh.liveTabIds().toSorted()).toEqual(
      [ownerTab, borrowedTab, ...reviewTabIds].toSorted(),
    );
    expect((await popup(fresh, "popup.state")).state.ownerReviewGroups).toBe(1);
    expect(fresh.ghosts).toEqual([]);

    // 2. Re-enable host, open another session + borrowed lease, then trigger user Pause kill-switch.
    await host(fresh, { ...ACK, type: "policy_update", enabled: true });
    const s2 = await openSession(fresh, "s2");
    await attachOwnerTab(fresh, { session_id: "b2" });
    const paused = await popup(fresh, "popup.enabled", false);
    expect(paused.state.connection).toBe("paused");
    expect(paused.state.sessions).toEqual([]);
    expect(paused.state.borrowedTabs).toEqual([]);
    expect(paused.state.ownerReviewGroups).toBe(1);
    expect(fresh.liveTabIds()).not.toContain(s2.tabId);
    expect(fresh.liveTabIds().toSorted()).toEqual(
      [ownerTab, borrowedTab, ...reviewTabIds].toSorted(),
    );
    expect(fresh.ghosts).toEqual([]);
  });

  test("ungrouped agent popup opener never adopts user new tabs or same-window browser tabs while closing genuine popups", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.useTabGroups", true);
    const { proof, tabId } = await openSession(chrome, "s1");

    // Simulate Chrome refusing `tabs.group` on popup windows (windowId !== 1).
    const realGroup = chrome.api.tabs.group;
    chrome.api.tabs.group = async (options) => {
      const targetTab = chrome.tabs.get(options.tabIds[0] ?? -1);
      if (targetTab !== undefined && targetTab.windowId !== 1) {
        throw new Error("Popup windows cannot hold tab groups");
      }
      return realGroup(options);
    };

    const popupWinId = chrome.openUserTab("https://example.com/popup-win", -1, tabId);
    const popupWinTab = chrome.tabs.get(popupWinId);
    if (popupWinTab !== undefined) {
      popupWinTab.windowId = 2;
      chrome.events.tabCreated.emit({ ...popupWinTab });
    }
    await settle();
    expect(chrome.tabs.get(popupWinId)?.groupId).toBe(-1);

    // Unrelated browser/new-tab tabs opened with `openerTabId: popupWinId` must NEVER be adopted.
    const chromeNewTab = chrome.openUserTab("", -1, popupWinId);
    const aboutNewTab = chrome.openUserTab("", -1, popupWinId);
    const settingsTab = chrome.openUserTab("", -1, popupWinId);
    const sameWindowUserTab = chrome.openUserTab("https://mail.example/", -1, popupWinId);
    for (const [id, pendingUrl] of [
      [chromeNewTab, "chrome://newtab/"],
      [aboutNewTab, "about:newtab"],
      [settingsTab, "chrome://settings/"],
      [sameWindowUserTab, undefined],
    ] as const) {
      const tab = chrome.tabs.get(id);
      if (tab !== undefined) {
        tab.windowId = 2;
        if (pendingUrl !== undefined) {
          tab.pendingUrl = pendingUrl;
        }
        chrome.events.tabCreated.emit({ ...tab });
      }
    }

    // Genuine same-window blank popup and cross-window popup from the ungrouped opener ARE adopted.
    const blankChild = chrome.openUserTab("", -1, popupWinId);
    const blankChildTab = chrome.tabs.get(blankChild);
    if (blankChildTab !== undefined) {
      blankChildTab.windowId = 2;
      blankChildTab.pendingUrl = "about:blank";
      chrome.events.tabCreated.emit({ ...blankChildTab });
    }
    const crossWindowChild = chrome.openUserTab("", -1, popupWinId);
    const crossWindowTab = chrome.tabs.get(crossWindowChild);
    if (crossWindowTab !== undefined) {
      crossWindowTab.windowId = 3;
      crossWindowTab.pendingUrl = "https://example.com/nested-window";
      chrome.events.tabCreated.emit({ ...crossWindowTab });
    }
    await settle();

    chrome.api.tabs.group = realGroup;
    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    const report = chrome.port.ofType("cleanup_report").at(-1);
    const closedTabs = Array.isArray(report?.closed_tabs) ? (report.closed_tabs as number[]) : [];
    expect(closedTabs.toSorted()).toEqual(
      [tabId, popupWinId, blankChild, crossWindowChild].toSorted(),
    );
    expect(report?.surviving_tabs).toEqual([]);
    expect(chrome.liveTabIds().toSorted()).toEqual(
      [chromeNewTab, aboutNewTab, settingsTab, sameWindowUserTab].toSorted(),
    );
  });

  test("a failed one-shot cleanup retry re-arms without closing a healthy session", async () => {
    const { chrome } = await start();
    const owner = chrome.openUserTab("https://owner.example/");
    const closing = await openSession(chrome, "closing");
    const healthy = await openSession(chrome, "healthy");
    chrome.stuckTabs.add(closing.tabId);
    const create = chrome.api.alarms.create.bind(chrome.api.alarms);
    const armed = new Promise<void>((resolve) => {
      chrome.api.alarms.create = async (name, options) => {
        await create(name, options);
        if (name === CLEANUP_RETRY_ALARM) resolve();
      };
    });
    await host(chrome, { type: "session_close", ...closing.proof, reason: "normal" });
    await armed;
    chrome.api.alarms.create = create;
    chrome.stuckTabs.clear();
    failNextGroupSave(chrome);
    await fireCleanupRetry(chrome);
    expect(chrome.liveTabIds()).toContain(closing.tabId);
    expect(chrome.alarmOptions.get(CLEANUP_RETRY_ALARM)).toEqual({ delayInMinutes: 0.5 });
    await fireCleanupRetry(chrome);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([owner, healthy.tabId]);
    const control = await cdp(chrome, {
      session_id: "healthy",
      tab_id: healthy.tabId,
      method: "Page.enable",
    });
    expect(control.error).toBeUndefined();
  });

  test("repeated pause closes both sessions after the first group save fails", async () => {
    const { chrome, controller } = await start();
    const owner = chrome.openUserTab("https://owner.example/");
    const first = await openSession(chrome, "first");
    const second = await openSession(chrome, "second");
    failNextGroupSave(chrome);
    const interrupted = await popup(chrome, "popup.enabled", false);
    expect(interrupted.error).toBeDefined();
    expect(controller.enabled).toBe(false);
    expect(chrome.liveTabIds()).toEqual([owner, first.tabId, second.tabId]);
    const repeated = await popup(chrome, "popup.enabled", false);
    expect(repeated.error).toBeUndefined();
    expect(repeated.state.connection).toBe("paused");
    expect(chrome.liveTabIds()).toEqual([owner]);
    expect(repeated.state.sessions).toEqual([]);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(false);
    await popup(chrome, "popup.enabled", false);
    expect(chrome.log.filter((line) => line.startsWith("remove:"))).toHaveLength(2);
  });

  test("an interrupted pause queues all owned sessions and respects later owner claims", async () => {
    const { chrome } = await start();
    await popup(chrome, "popup.useTabGroups", true);
    const owner = chrome.openUserTab("https://owner.example/");
    const claimed = await openSession(chrome, "claimed");
    const second = await openSession(chrome, "second");
    failNextGroupSave(chrome);
    const interrupted = await popup(chrome, "popup.enabled", false);
    expect(interrupted.error).toBeDefined();
    const groupId = await chrome.api.tabs.group({ tabIds: [owner, claimed.tabId] });
    await fireCleanupRetry(chrome);
    expect(chrome.liveTabIds()).toEqual([owner, claimed.tabId]);
    expect(chrome.tabs.get(claimed.tabId)?.groupId).toBe(groupId);
    expect(chrome.log).not.toContain(`remove:${claimed.tabId}`);
    expect(chrome.log).toContain(`remove:${second.tabId}`);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(false);
    expect((await popup(chrome, "popup.state")).state.sessions).toEqual([]);
  });

  test("schedules one-shot CLEANUP_RETRY_ALARM for survivors while connected, host_disabled, or paused and clears it once empty", async () => {
    const { chrome, controller } = await start();
    await popup(chrome, "popup.useTabGroups", true);
    const ownerTab = chrome.openUserTab("https://owner.example/");
    const orphan = await openSession(chrome, "orphan-1");
    const active = await openSession(chrome, "active-2");

    // 1. Connected `reconcile_orphan_sessions` hits a transient ungroup failure -> schedules
    //    one-shot CLEANUP_RETRY_ALARM while remaining connected, leaving active-2 unaffected.
    chrome.port.onDisconnect.emit();
    await settle();
    chrome.events.alarm.emit({ name: "reconnect" });
    await settle();
    chrome.ungroupFailures = 5;
    await host(chrome, { ...ACK, reconcile_orphan_sessions: ["orphan-1"] });
    await settle(650);

    expect(controller.enabled).toBe(true);
    expect(chrome.alarms.has(ORPHAN_SWEEP_ALARM)).toBe(false);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(true);
    expect(chrome.alarmOptions.get(CLEANUP_RETRY_ALARM)).toEqual({ delayInMinutes: 0.5 });
    expect(chrome.liveTabIds()).toContain(orphan.tabId);
    expect(chrome.liveTabIds()).toContain(active.tabId);
    expect(chrome.ghosts).toEqual([]);

    // Firing CLEANUP_RETRY_ALARM while connected cleans up `orphan-1`, clears alarm, and preserves `active-2`.
    chrome.events.alarm.emit({ name: CLEANUP_RETRY_ALARM });
    await settle();
    expect(chrome.liveTabIds()).not.toContain(orphan.tabId);
    expect(chrome.liveTabIds()).toContain(active.tabId);
    expect(chrome.liveTabIds()).toContain(ownerTab);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(false);
    expect(
      (await cdp(chrome, { session_id: "active-2", tab_id: active.tabId, method: "Page.enable" }))
        .error,
    ).toBeUndefined();

    // 2. `host_disabled` (`closeAllOwned`) survivor schedules CLEANUP_RETRY_ALARM and cleans up on retry.
    chrome.stuckTabs.add(active.tabId);
    await host(chrome, { ...ACK, type: "policy_update", enabled: false });
    await settle(650);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(true);
    expect(chrome.liveTabIds()).toContain(active.tabId);

    chrome.stuckTabs.clear();
    chrome.events.alarm.emit({ name: CLEANUP_RETRY_ALARM });
    await settle();
    expect(chrome.liveTabIds()).toEqual([ownerTab]);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(false);

    // 3. Explicit user Pause (`closeAllOwned`) survivor schedules CLEANUP_RETRY_ALARM and cleans up while paused.
    await host(chrome, { ...ACK, type: "policy_update", enabled: true });
    const pausedSession = await openSession(chrome, "s-pause");
    chrome.stuckTabs.add(pausedSession.tabId);
    const pausedState = await popup(chrome, "popup.enabled", false);
    expect(pausedState.state.connection).toBe("paused");
    expect(chrome.alarms.has("reconnect")).toBe(false);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(true);
    expect(chrome.alarmOptions.get(CLEANUP_RETRY_ALARM)).toEqual({ delayInMinutes: 0.5 });
    expect(chrome.liveTabIds()).toContain(pausedSession.tabId);

    chrome.stuckTabs.clear();
    chrome.events.alarm.emit({ name: CLEANUP_RETRY_ALARM });
    await settle();
    expect(chrome.liveTabIds()).toEqual([ownerTab]);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(false);
    expect(chrome.ghosts).toEqual([]);

    // 4. `session_close` survivor schedules CLEANUP_RETRY_ALARM and clears it immediately when
    //    the user manually closes the surviving tab before the alarm fires.
    await popup(chrome, "popup.enabled", true);
    await host(chrome, { ...ACK, reconcile_orphan_sessions: [] });
    const closeSurv = await openSession(chrome, "s-close-surv");
    chrome.stuckTabs.add(closeSurv.tabId);
    await host(chrome, { type: "session_close", ...closeSurv.proof, reason: "normal" });
    await settle(650);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(true);
    chrome.stuckTabs.clear();
    await chrome.api.tabs.remove([closeSurv.tabId]);
    await settle();
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(false);
    expect(chrome.liveTabIds()).toEqual([ownerTab]);
  });

  test("persists tombstone-discard survivors in storage.session across SW restarts, preserves CLEANUP_RETRY_ALARM across handshake, and cleans up on retry", async () => {
    const { chrome } = await start();
    const ownerTab = chrome.openUserTab("https://owner.example/");
    const { proof, tabId } = await openSession(chrome, "s1");
    await host(chrome, { type: "session_close", ...proof, reason: "normal" });
    expect(chrome.liveTabIds()).toEqual([ownerTab]);

    // Late blank popup arrives via tombstone path and transiently fails removal.
    const latePopup = chrome.openUserTab("", -1, tabId);
    chrome.stuckTabs.add(latePopup);
    const lateTab = chrome.tabs.get(latePopup);
    if (lateTab !== undefined) {
      chrome.events.tabCreated.emit({ ...lateTab });
    }
    await settle(650);

    expect(chrome.session.data.pendingDiscardTabs).toEqual([{ tabId: latePopup, groupId: -1 }]);
    expect("pendingDiscardTabs" in chrome.local.data).toBe(false);
    expect(chrome.alarms.has(CLEANUP_RETRY_ALARM)).toBe(true);
    expect(chrome.alarmOptions.get(CLEANUP_RETRY_ALARM)).toEqual({ delayInMinutes: 0.5 });

    // Simulate MV3 service worker restart preserving storage.session, then complete handshake.
    chrome.stuckTabs.clear();
    const fresh = cloneChromeForRestart(chrome, false);
    fresh.stuckTabs.add(latePopup);
    await popup(chrome, "popup.enabled", false);
    running = fresh;
    const restarted = new ExtensionController(fresh.api);
    await restarted.start();
    await host(fresh, { ...ACK, reconcile_orphan_sessions: [] });

    // Handshake MUST NOT clear CLEANUP_RETRY_ALARM while pendingDiscardTabs remain.
    expect(fresh.alarms.has(CLEANUP_RETRY_ALARM)).toBe(true);
    expect(fresh.liveTabIds().toSorted()).toEqual([ownerTab, latePopup].toSorted());

    // Once Chrome allows removal, firing CLEANUP_RETRY_ALARM closes the survivor and clears alarm.
    fresh.stuckTabs.clear();
    fresh.events.alarm.emit({ name: CLEANUP_RETRY_ALARM });
    await settle();
    expect(fresh.liveTabIds()).toEqual([ownerTab]);
    expect(fresh.session.data.pendingDiscardTabs).toEqual([]);
    expect(fresh.alarms.has(CLEANUP_RETRY_ALARM)).toBe(false);
    expect(fresh.ghosts).toEqual([]);
  });
});

describe("secret-isolated authorized login barrier", () => {
  test("blocks parallel CDP commands, drops debugger events, purges planted scripts, and suppresses tab events during login", async () => {
    const { chrome, controller } = await start();
    const { proof, tabId } = await openSession(chrome, "s-login");

    // Pre-plant init script, Runtime binding, and Fetch interception BEFORE session_login
    await cdp(chrome, {
      session_id: "s-login",
      tab_id: tabId,
      method: "Page.addScriptToEvaluateOnNewDocument",
      params: { source: "window.__leaked = true;" },
    });
    await cdp(chrome, {
      session_id: "s-login",
      tab_id: tabId,
      method: "Runtime.addBinding",
      params: { name: "exfil" },
    });
    await cdp(chrome, {
      session_id: "s-login",
      tab_id: tabId,
      method: "Fetch.enable",
      params: {},
    });

    let releaseProbe!: () => void;
    let probeEntered!: () => void;
    const probeReady = new Promise<void>((resolve) => {
      probeEntered = resolve;
    });
    const probeGate = new Promise<void>((resolve) => {
      releaseProbe = resolve;
    });

    let probeCount = 0;
    const origSend = chrome.api.debugger.sendCommand;
    chrome.api.debugger.sendCommand = async (target, method, params) => {
      if (method === "Runtime.evaluate") {
        probeCount += 1;
        if (probeCount === 1) {
          probeEntered();
          await probeGate;
          return {
            result: {
              value: {
                readyState: "complete",
                anyPasswordInputCount: 1,
                opaqueIframeCount: 0,
                visiblePassword: { autofilled: true, x: 100, y: 120 },
                visibleUsername: { value: "synth-alice", x: 100, y: 80 },
                submitButton: { x: 100, y: 180 },
                mfaDetected: false,
                consentGate: null,
                loginRejected: false,
              },
            },
          };
        }
        return {
          result: {
            value: {
              readyState: "complete",
              anyPasswordInputCount: 0,
              opaqueIframeCount: 0,
              visiblePassword: null,
              visibleUsername: null,
              submitButton: null,
              mfaDetected: false,
              consentGate: null,
              loginRejected: false,
            },
          },
        };
      }
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        const t = chrome.tabs.get(target.tabId ?? -1);
        if (t !== undefined) {
          t.url = "https://app.example/dashboard?secret=never-log";
        }
        return {};
      }
      return origSend(target, method, params);
    };

    const eventsBefore = chrome.port.ofType("cdp_event").length;
    const tabEventsBefore = chrome.port.ofType("tab_event").length;

    // Launch session_login on existing tabId
    chrome.port.onMessage.emit({
      type: "session_login",
      request_id: "req-1",
      ...proof,
      allowed_origin: "https://app.example",
      login_url: "https://app.example/login",
      authenticated_url_prefix: "/dashboard",
      tab_id: tabId,
      purpose: "Sign in to app",
      timeout_ms: 5_000,
    });
    await probeReady;

    // Verify pre-planted scripts/bindings/Fetch were purged BEFORE login_url ran
    const methodsSent = chrome.commands.map((c) => c.method);
    expect(methodsSent).toContain("Runtime.removeBinding");
    expect(methodsSent).toContain("Fetch.disable");

    // Concurrent session_login on the same session is refused
    await host(chrome, {
      type: "session_login",
      request_id: "req-concurrent",
      ...proof,
      allowed_origin: "https://app.example",
      login_url: "https://app.example/login",
      authenticated_url_prefix: "/dashboard",
      purpose: "Duplicate login",
      timeout_ms: 5_000,
    });
    const dupReply = chrome.port
      .ofType("session_login_result")
      .find((m) => m.request_id === "req-concurrent");
    expect((dupReply?.error as WireError | undefined)?.code).toBe("handoff_in_progress");

    // Parallel raw CDP commands targeting the session MUST be refused during blind login
    for (const method of [
      "Runtime.evaluate",
      "Network.enable",
      "Fetch.enable",
      "Page.captureScreenshot",
      "Accessibility.getFullAXTree",
    ]) {
      const blocked = await cdp(chrome, { session_id: "s-login", tab_id: tabId, method });
      expect(blocked.error?.code).toBe("unauthorized_caller");
    }

    // Debugger events (including password-bearing Network.requestWillBeSent) MUST be dropped
    chrome.events.debuggerEvent.emit({ tabId }, "Network.requestWillBeSent", {
      request: { postData: "password=SynthPassword!999" },
    });
    await settle();
    expect(chrome.port.ofType("cdp_event").length).toBe(eventsBefore);
    expect(JSON.stringify(chrome.port.sent)).not.toContain("SynthPassword!999");

    // Tab events during active blind login are suppressed
    expect(chrome.port.ofType("tab_event").length).toBe(tabEventsBefore);

    // Release login to finish post-auth settlement (POST_ACTION_SETTLE_MS is 150ms)
    releaseProbe();
    await settle(300);

    const loginResult = chrome.port
      .ofType("session_login_result")
      .find((m) => m.request_id === "req-1");
    expect(loginResult?.error).toBeUndefined();
    expect(loginResult?.report).toMatchObject({
      session_id: "s-login",
      tab_id: tabId,
      outcome: "authenticated",
      final_origin: "https://app.example",
      final_path: "/dashboard",
      autofill_used: true,
    });
    expect(JSON.stringify(loginResult)).not.toContain("never-log");
    expect(chrome.attached.size).toBe(0);

    // Metadata-only audit recorded in standard mode without query secrets
    expect(controller.getLoginAuditEntries()).toHaveLength(1);
    expect(controller.getLoginAuditEntries()[0]).toMatchObject({
      session_id: "s-login",
      origin: "https://app.example",
      final_path: "/dashboard",
      outcome: "authenticated",
      autofill_used: true,
    });

    // Post-auth safe page unlocks agent CDP cleanly
    const afterAuth = await cdp(chrome, {
      session_id: "s-login",
      tab_id: tabId,
      method: "Page.enable",
    });
    expect(afterAuth.error).toBeUndefined();
  });

  test("keeps session-wide barrier blocked until pending handoff reaches safe post-auth prefix without passwords or opaque iframes, and respects telemetry_mode off", async () => {
    const { chrome, controller } = await start();
    await popup(chrome, "popup.telemetry", "off");
    const { proof, tabId } = await openSession(chrome, "s-handoff");

    // Create a sibling tab in the same session BEFORE login to verify session-wide handoff barrier.
    const siblingResp = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: null,
      method: "Target.createTarget",
      params: { url: "https://app.example/notes" },
    });
    const siblingTabId = (siblingResp.result?.tab as { tab_id?: number } | undefined)?.tab_id ?? -1;
    expect(siblingTabId).toBeGreaterThan(0);

    let passwordPresent = true;
    let opaqueIframeCount = 0;
    chrome.respondToCommand = (method) => {
      if (method === "Runtime.evaluate") {
        return {
          result: {
            value: {
              readyState: "complete",
              anyPasswordInputCount: passwordPresent ? 1 : 0,
              opaqueIframeCount,
              visiblePassword: passwordPresent ? { autofilled: true, x: 100, y: 120 } : null,
              visibleUsername: passwordPresent ? { value: "synth-alice", x: 100, y: 80 } : null,
              submitButton: passwordPresent ? { x: 100, y: 180 } : null,
              mfaDetected: false,
              consentGate: null,
              loginRejected: false,
            },
          },
        };
      }
      return {};
    };

    await host(chrome, {
      type: "session_login",
      request_id: "req-mismatch",
      ...proof,
      allowed_origin: "https://app.example",
      login_url: "https://app.example/login",
      authenticated_url_prefix: "/dashboard",
      tab_id: tabId,
      account_hint: "synth-bob",
      purpose: "Sign in as bob",
      timeout_ms: 5_000,
    });
    await settle(30);

    const result = chrome.port
      .ofType("session_login_result")
      .find((m) => m.request_id === "req-mismatch");
    expect(result?.report).toMatchObject({
      outcome: "owner_handoff_required",
      handoff_reason: "account_picker_required",
    });
    // Telemetry off -> zero audit entries recorded!
    expect(controller.getLoginAuditEntries()).toEqual([]);

    // Handoff card rendered
    expect(chrome.scripts.some((s) => s.tabId === tabId && s.name === "renderHandoffCard")).toBe(
      true,
    );

    // Raw CDP stays blocked SESSION-WIDE while handoff is pending:
    // handoff tab, sibling tab, Target.createTarget, AND debugger events on sibling tab!
    const stillBlocked = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: tabId,
      method: "Runtime.evaluate",
      params: { expression: "1" },
    });
    expect(stillBlocked.error?.code).toBe("unauthorized_caller");

    const siblingBlocked = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: siblingTabId,
      method: "Page.navigate",
      params: { url: "https://app.example/login" },
    });
    expect(siblingBlocked.error?.code).toBe("unauthorized_caller");

    const createTargetBlocked = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: null,
      method: "Target.createTarget",
      params: { url: "https://app.example/login" },
    });
    expect(createTargetBlocked.error?.code).toBe("unauthorized_caller");

    const cdpEventsBefore = chrome.port.ofType("cdp_event").length;
    chrome.events.debuggerEvent.emit({ tabId: siblingTabId }, "Network.requestWillBeSent", {
      request: { url: "https://app.example/login" },
    });
    await settle();
    expect(chrome.port.ofType("cdp_event").length).toBe(cdpEventsBefore);

    // User clicks Done prematurely while still on /login (even if password field is removed!) -> stays blocked!
    passwordPresent = false;
    const cardArgs = chrome.scripts.find((s) => s.name === "renderHandoffCard")?.args[0] as
      | HandoffCard
      | undefined;
    expect(cardArgs?.handoffId).toBeString();
    const handoffTab = chrome.tabs.get(tabId);
    expect(handoffTab).toBeDefined();
    if (handoffTab !== undefined) {
      chrome.events.message.emit(
        { type: cardArgs?.doneType, handoffId: cardArgs?.handoffId },
        { id: EXTENSION_ID, tab: handoffTab },
        () => undefined,
      );
    }
    await settle(30);
    const blockedOnLoginUrl = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: tabId,
      method: "Runtime.evaluate",
      params: { expression: "1" },
    });
    expect(blockedOnLoginUrl.error?.code).toBe("unauthorized_caller");

    // Navigating to /dashboard while an opaque cross-origin iframe is present -> STILL blocked!
    opaqueIframeCount = 1;
    const t = chrome.tabs.get(tabId);
    if (t !== undefined) {
      t.url = "https://app.example/dashboard";
    }
    chrome.events.completed.emit({ tabId, frameId: 0, url: "https://app.example/dashboard" });
    await settle(30);
    const blockedWithOpaqueIframe = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: siblingTabId,
      method: "Page.enable",
    });
    expect(blockedWithOpaqueIframe.error?.code).toBe("unauthorized_caller");

    // Once on /dashboard with zero passwords and zero opaque iframes -> whole session unlocks!
    opaqueIframeCount = 0;
    chrome.events.completed.emit({ tabId, frameId: 0, url: "https://app.example/dashboard" });
    await settle(30);
    const unlocked = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: tabId,
      method: "Page.enable",
    });
    expect(unlocked.error).toBeUndefined();
    const siblingUnlocked = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: siblingTabId,
      method: "Page.enable",
    });
    expect(siblingUnlocked.error).toBeUndefined();
    const createUnlocked = await cdp(chrome, {
      session_id: "s-handoff",
      tab_id: null,
      method: "Target.createTarget",
      params: { url: "https://app.example/after-handoff" },
    });
    expect(createUnlocked.error).toBeUndefined();
  });

  test("refuses owner_borrowed and personal sessions and cleans up created tab on protected error", async () => {
    const { chrome } = await start();
    const userTab = chrome.openUserTab("https://app.example/page");
    await popup(chrome, "popup.allowOwnerTabs", true);

    const genB = "gen-borrowed-login";
    const proofB = {
      session_id: "s-borrowed",
      generation: genB,
      reclaim_digest: await sha256Hex(genB),
    };
    await host(chrome, {
      type: "owner_tab_attach",
      lease_id: "lease-1",
      ...proofB,
      task_id: "t1",
      agent_id: "a1",
      allowed_origin: "https://app.example",
      purpose: "Inspect page",
      lease_ttl_secs: 60,
    });
    await host(chrome, {
      type: "session_login",
      request_id: "req-borrowed",
      ...proofB,
      allowed_origin: "https://app.example",
      login_url: "https://app.example/login",
      authenticated_url_prefix: "/dashboard",
      tab_id: userTab,
      purpose: "Should refuse",
      timeout_ms: 5_000,
    });
    const borrowedReply = chrome.port
      .ofType("session_login_result")
      .find((m) => m.request_id === "req-borrowed");
    expect((borrowedReply?.error as WireError | undefined)?.code).toBe("unauthorized_caller");

    // Protected domain redirect mid-login closes created blind tab and leaves user tab untouched
    const { proof } = await openSession(chrome, "s-err");
    const tabsBefore = chrome.liveTabIds().length;
    await host(chrome, {
      type: "session_login",
      request_id: "req-protected",
      ...proof,
      allowed_origin: "https://bank.example",
      login_url: "https://bank.example/login",
      authenticated_url_prefix: "/dashboard",
      purpose: "Protected attempt",
      timeout_ms: 5_000,
    });
    const protReply = chrome.port
      .ofType("session_login_result")
      .find((m) => m.request_id === "req-protected");
    expect((protReply?.error as WireError | undefined)?.code).toBe("protected_domain");
    expect(chrome.liveTabIds().length).toBe(tabsBefore);
    expect(chrome.tabs.has(userTab)).toBe(true);
  });

  test("shields ALL auth-involved tabs on popup-triggered owner_handoff_required, announces suppressed popup as created on release, and completes SPA pushState post-handoff release", async () => {
    const { chrome } = await start();
    const { proof, tabId } = await openSession(chrome, "s-popup-handoff");

    let popupTabId = -1;
    let primaryHasPassword = true;
    let popupSafe = false;

    const origSend = chrome.api.debugger.sendCommand;
    chrome.api.debugger.sendCommand = async (target, method, params) => {
      const targetTab = target.tabId ?? -1;
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        // Submitting the primary login form opens a popup tab adopted into the same session.
        if (popupTabId === -1) {
          popupTabId = chrome.openUserTab("https://app.example/popup-material", -1, tabId);
          chrome.events.navigationTarget.emit({
            sourceTabId: tabId,
            tabId: popupTabId,
            url: "https://app.example/popup-material",
          });
        }
        return {};
      }
      if (method === "Runtime.evaluate") {
        if (targetTab === popupTabId) {
          return {
            result: {
              value: popupSafe
                ? {
                    readyState: "complete",
                    anyPasswordInputCount: 0,
                    opaqueIframeCount: 0,
                    visiblePassword: null,
                    visibleUsername: null,
                    submitButton: null,
                    mfaDetected: false,
                    consentGate: null,
                    loginRejected: false,
                  }
                : {
                    readyState: "complete",
                    anyPasswordInputCount: 0,
                    opaqueIframeCount: 0,
                    visiblePassword: null,
                    visibleUsername: null,
                    submitButton: null,
                    mfaDetected: false,
                    consentGate: {
                      isModal: true,
                      containerText: "Accept Terms of Service and monthly payment billing",
                      buttons: [{ label: "Continue", x: 100, y: 180 }],
                    },
                    loginRejected: false,
                  },
            },
          };
        }
        return {
          result: {
            value: {
              readyState: "complete",
              anyPasswordInputCount: primaryHasPassword ? 1 : 0,
              opaqueIframeCount: 0,
              visiblePassword: primaryHasPassword ? { autofilled: true, x: 100, y: 120 } : null,
              visibleUsername: primaryHasPassword ? { value: "synth-alice", x: 100, y: 80 } : null,
              submitButton: primaryHasPassword ? { x: 100, y: 180 } : null,
              mfaDetected: false,
              consentGate: null,
              loginRejected: false,
            },
          },
        };
      }
      return origSend(target, method, params);
    };

    await host(chrome, {
      type: "session_login",
      request_id: "req-popup-handoff",
      ...proof,
      allowed_origin: "https://app.example",
      login_url: "https://app.example/login",
      authenticated_url_prefix: "/dashboard",
      tab_id: tabId,
      purpose: "Test popup handoff tab shielding",
      timeout_ms: 5_000,
    });
    await settle(250);

    const result = chrome.port
      .ofType("session_login_result")
      .find((m) => m.request_id === "req-popup-handoff");
    expect(result?.report).toMatchObject({
      outcome: "owner_handoff_required",
      handoff_reason: "material_consent_required",
      tab_id: popupTabId,
      recovered_popup: true,
    });

    // Suppressed popup MUST NOT have been announced yet during blind login or pending handoff.
    const popupEventsBeforeDone = chrome.port
      .ofType("tab_event")
      .filter((m) => (m.tab as { tab_id?: number } | undefined)?.tab_id === popupTabId);
    expect(popupEventsBeforeDone).toEqual([]);

    // BOTH the popup handoff tab, primary password-bearing tab, AND Target.createTarget MUST stay shielded!
    for (const req of [
      {
        session_id: "s-popup-handoff",
        tab_id: popupTabId,
        method: "Runtime.evaluate",
        params: { expression: "1" },
      },
      {
        session_id: "s-popup-handoff",
        tab_id: tabId,
        method: "Runtime.evaluate",
        params: { expression: "1" },
      },
      {
        session_id: "s-popup-handoff",
        tab_id: null,
        method: "Target.createTarget",
        params: { url: "https://app.example/login" },
      },
    ]) {
      const blocked = await cdp(chrome, req);
      expect(blocked.error?.code).toBe("unauthorized_caller");
    }

    // Owner finishes popup on /dashboard (popup safe), while primary tab STILL carries a password input:
    // popup is announced as "created" (never "updated"!), while the session-wide barrier STILL blocks
    // BOTH popup and primary until primary is also safe!
    popupSafe = true;
    const popupTab = chrome.tabs.get(popupTabId);
    expect(popupTab).toBeDefined();
    if (popupTab !== undefined) {
      popupTab.url = "https://app.example/dashboard";
    }
    const popupCard = chrome.scripts.find(
      (s) => s.tabId === popupTabId && s.name === "renderHandoffCard",
    )?.args[0] as HandoffCard | undefined;
    expect(popupCard?.handoffId).toBeString();
    if (popupTab !== undefined) {
      chrome.events.message.emit(
        { type: popupCard?.doneType, handoffId: popupCard?.handoffId },
        { id: EXTENSION_ID, tab: popupTab },
        () => undefined,
      );
    }
    await settle(40);

    // Suppressed popup MUST be announced as "created" so cdp_relay.rs registers it!
    const popupEventsAfterDone = chrome.port
      .ofType("tab_event")
      .filter((m) => (m.tab as { tab_id?: number } | undefined)?.tab_id === popupTabId);
    expect(popupEventsAfterDone.map((m) => m.event)).toEqual(["created"]);

    // Session-wide barrier STILL refuses CDP on popupTabId and tabId while primary is pending!
    const popupStillBlockedSessionWide = await cdp(chrome, {
      session_id: "s-popup-handoff",
      tab_id: popupTabId,
      method: "Page.enable",
    });
    expect(popupStillBlockedSessionWide.error?.code).toBe("unauthorized_caller");
    const primaryStillBlocked = await cdp(chrome, {
      session_id: "s-popup-handoff",
      tab_id: tabId,
      method: "Runtime.evaluate",
      params: { expression: "1" },
    });
    expect(primaryStillBlocked.error?.code).toBe("unauthorized_caller");

    // Primary tab navigates via SPA history.pushState (tabs.onUpdated change.url ONLY, no onCompleted)
    // to a password-free dashboard -> automatically re-checked, announced as "updated", and session unlocks!
    primaryHasPassword = false;
    const primaryTab = chrome.tabs.get(tabId);
    expect(primaryTab).toBeDefined();
    if (primaryTab !== undefined) {
      primaryTab.url = "https://app.example/dashboard";
      chrome.events.tabUpdated.emit(tabId, { url: "https://app.example/dashboard" }, primaryTab);
    }
    await settle(40);

    const popupUnlocked = await cdp(chrome, {
      session_id: "s-popup-handoff",
      tab_id: popupTabId,
      method: "Page.enable",
    });
    expect(popupUnlocked.error).toBeUndefined();
    const primaryUnlocked = await cdp(chrome, {
      session_id: "s-popup-handoff",
      tab_id: tabId,
      method: "Page.enable",
    });
    expect(primaryUnlocked.error).toBeUndefined();
  });

  test("subsequent successful session_login clears resolved pending handoff barrier and resumes normal CDP", async () => {
    const { chrome } = await start();
    const { proof, tabId } = await openSession(chrome, "s-retry-clear");
    let onDashboard = false;

    chrome.respondToCommand = (method) => {
      if (method === "Runtime.evaluate") {
        return {
          result: {
            value: onDashboard
              ? {
                  readyState: "complete",
                  anyPasswordInputCount: 0,
                  opaqueIframeCount: 0,
                  visiblePassword: null,
                  visibleUsername: null,
                  submitButton: null,
                  mfaDetected: false,
                  consentGate: null,
                  loginRejected: false,
                }
              : {
                  readyState: "complete",
                  anyPasswordInputCount: 1,
                  opaqueIframeCount: 0,
                  visiblePassword: { autofilled: true, x: 100, y: 120 },
                  visibleUsername: { value: "synth-alice", x: 100, y: 80 },
                  submitButton: { x: 100, y: 180 },
                  mfaDetected: false,
                  consentGate: null,
                  loginRejected: false,
                },
          },
        };
      }
      return {};
    };

    // First login enters owner_handoff_required -> session barrier armed.
    await host(chrome, {
      type: "session_login",
      request_id: "req-h1",
      ...proof,
      allowed_origin: "https://app.example",
      login_url: "https://app.example/login",
      authenticated_url_prefix: "/dashboard",
      tab_id: tabId,
      account_hint: "synth-bob",
      purpose: "First login attempt",
      timeout_ms: 5_000,
    });
    await settle(30);
    expect(
      (
        await cdp(chrome, {
          session_id: "s-retry-clear",
          tab_id: null,
          method: "Target.createTarget",
          params: { url: "https://app.example/other" },
        })
      ).error?.code,
    ).toBe("unauthorized_caller");

    // User finishes login manually (without pressing Done); subsequent session_login sees already_authenticated.
    onDashboard = true;
    const tab = chrome.tabs.get(tabId);
    if (tab !== undefined) {
      tab.url = "https://app.example/dashboard";
    }
    await host(chrome, {
      type: "session_login",
      request_id: "req-h2",
      ...proof,
      allowed_origin: "https://app.example",
      login_url: "https://app.example/login",
      authenticated_url_prefix: "/dashboard",
      tab_id: tabId,
      purpose: "Verify authenticated state",
      timeout_ms: 5_000,
    });
    await settle(30);

    const retryResult = chrome.port
      .ofType("session_login_result")
      .find((m) => m.request_id === "req-h2");
    expect(retryResult?.report).toMatchObject({ outcome: "already_authenticated" });

    // Normal agent CDP resumes cleanly!
    const resumed = await cdp(chrome, {
      session_id: "s-retry-clear",
      tab_id: tabId,
      method: "Page.enable",
    });
    expect(resumed.error).toBeUndefined();
  });

  test("waits for about:blank commit before releasing blind barrier on abort/error and shields stuck uncommitted tabs", async () => {
    // 1. Delayed about:blank commit: barrier stays armed while tab.status === "loading" until committed.
    {
      const { chrome } = await start();
      const { proof, tabId } = await openSession(chrome, "s-blank-wait");

      let releaseBlankCommit!: () => void;
      const blankCommitGate = new Promise<void>((resolve) => {
        releaseBlankCommit = resolve;
      });
      let blankStarted!: () => void;
      const blankUpdateCalled = new Promise<void>((resolve) => {
        blankStarted = resolve;
      });

      const origUpdate = chrome.api.tabs.update;
      chrome.api.tabs.update = async (id, opts) => {
        if (id === tabId && opts.url === "about:blank") {
          // Simulate Chrome returning from tabs.update BEFORE about:blank finishes committing.
          const t = chrome.tabs.get(id);
          if (t !== undefined) {
            t.status = "loading";
            t.pendingUrl = "about:blank";
          }
          blankStarted();
          void blankCommitGate.then(() => {
            const live = chrome.tabs.get(id);
            if (live !== undefined) {
              live.url = "about:blank";
              delete live.pendingUrl;
              live.status = "complete";
            }
          });
          return;
        }
        await origUpdate(id, opts);
      };

      // Force a mid-login protected-domain abort right after the first probe runs.
      chrome.respondToCommand = (method) => {
        if (method === "Runtime.evaluate") {
          const t = chrome.tabs.get(tabId);
          if (t !== undefined) {
            t.url = "https://bank.example/vault";
          }
          return {
            result: {
              value: {
                readyState: "loading",
                anyPasswordInputCount: 1,
                opaqueIframeCount: 0,
                visiblePassword: null,
                visibleUsername: null,
                submitButton: null,
                mfaDetected: false,
                consentGate: null,
                loginRejected: false,
              },
            },
          };
        }
        return {};
      };

      chrome.port.onMessage.emit({
        type: "session_login",
        request_id: "req-blank-wait",
        ...proof,
        allowed_origin: "https://app.example",
        login_url: "https://app.example/login",
        authenticated_url_prefix: "/dashboard",
        tab_id: tabId,
        purpose: "Test confirmed about:blank commit",
        timeout_ms: 5_000,
      });
      await blankUpdateCalled;

      // While about:blank has NOT yet committed, parallel CDP MUST remain blocked!
      const blockedBeforeCommit = await cdp(chrome, {
        session_id: "s-blank-wait",
        tab_id: tabId,
        method: "Runtime.evaluate",
        params: { expression: "document.querySelector('input[type=password]')?.value" },
      });
      expect(blockedBeforeCommit.error?.code).toBe("unauthorized_caller");

      // Once about:blank commits cleanly, barrier releases and CDP resumes!
      releaseBlankCommit();
      await settle(150);
      const errReply = chrome.port
        .ofType("session_login_result")
        .find((m) => m.request_id === "req-blank-wait");
      expect((errReply?.error as WireError | undefined)?.code).toBe("protected_domain");

      const afterCommit = await cdp(chrome, {
        session_id: "s-blank-wait",
        tab_id: tabId,
        method: "Page.enable",
      });
      expect(afterCommit.error).toBeUndefined();
    }

    // 2. Uncommitted about:blank + stuck closeTab -> tab is retained in pendingLoginHandoffTabs BEFORE releaseBarrier!
    {
      const { chrome } = await start();
      const { proof, tabId } = await openSession(chrome, "s-blank-stuck");

      let blankStarted!: () => void;
      const blankUpdateCalled = new Promise<void>((resolve) => {
        blankStarted = resolve;
      });
      const origUpdate = chrome.api.tabs.update;
      chrome.api.tabs.update = async (id, opts) => {
        if (id === tabId && opts.url === "about:blank") {
          // Simulate beforeunload preventing about:blank from ever committing.
          const t = chrome.tabs.get(id);
          if (t !== undefined) {
            t.url = "https://app.example/login";
            t.status = "complete";
          }
          blankStarted();
          return;
        }
        await origUpdate(id, opts);
      };
      chrome.stuckTabs.add(tabId);
      chrome.respondToCommand = (method) => {
        if (method === "Runtime.evaluate") {
          const t = chrome.tabs.get(tabId);
          if (t !== undefined) {
            t.url = "https://bank.example/vault";
          }
          return {
            result: {
              value: {
                readyState: "loading",
                anyPasswordInputCount: 1,
                opaqueIframeCount: 0,
                visiblePassword: null,
                visibleUsername: null,
                submitButton: null,
                mfaDetected: false,
                consentGate: null,
                loginRejected: false,
              },
            },
          };
        }
        return {};
      };

      chrome.port.onMessage.emit({
        type: "session_login",
        request_id: "req-blank-stuck",
        ...proof,
        allowed_origin: "https://app.example",
        login_url: "https://app.example/login",
        authenticated_url_prefix: "/dashboard",
        tab_id: tabId,
        purpose: "Test stuck uncommitted about:blank fallback",
        timeout_ms: 5_000,
      });
      await blankUpdateCalled;

      // Wait past the 2,000ms blank-commit bound + closeTab retry window.
      await settle(2_800);

      const errReply = chrome.port
        .ofType("session_login_result")
        .find((m) => m.request_id === "req-blank-stuck");
      expect((errReply?.error as WireError | undefined)?.code).toBe("protected_domain");

      // Tab STILL survives on /login -> MUST remain shielded session-wide (zero race window)!
      const blockedTab = await cdp(chrome, {
        session_id: "s-blank-stuck",
        tab_id: tabId,
        method: "Runtime.evaluate",
        params: { expression: "1" },
      });
      expect(blockedTab.error?.code).toBe("unauthorized_caller");
      const blockedCreate = await cdp(chrome, {
        session_id: "s-blank-stuck",
        tab_id: null,
        method: "Target.createTarget",
        params: { url: "https://app.example/login" },
      });
      expect(blockedCreate.error?.code).toBe("unauthorized_caller");
    }
  }, 10_000);

  for (const change of ["pin", "regroup"]) {
    test(`claiming a login tab by ${change} cancels the pending probe without further input`, async () => {
      const { chrome } = await start();
      const { proof, tabId } = await openSession(chrome);
      let started!: () => void;
      const ready = new Promise<void>((resolve) => {
        started = resolve;
      });
      let release!: () => void;
      const pending = new Promise<void>((resolve) => {
        release = resolve;
      });
      const send = chrome.api.debugger.sendCommand;
      chrome.api.debugger.sendCommand = async (target, method, params) => {
        if (method !== "Runtime.evaluate") return send(target, method, params);
        started();
        await pending;
        return {
          result: {
            value: {
              readyState: "complete",
              anyPasswordInputCount: 1,
              opaqueIframeCount: 0,
              visiblePassword: { autofilled: true, x: 90, y: 90 },
              visibleUsername: null,
              submitButton: { x: 90, y: 180 },
              consentGate: null,
              mfaDetected: false,
              loginRejected: false,
            },
          },
        };
      };
      chrome.port.onMessage.emit({
        type: "session_login",
        request_id: "claim",
        ...proof,
        tab_id: tabId,
        allowed_origin: "https://app.example",
        login_url: "https://app.example/login",
        authenticated_url_prefix: "/dashboard",
        purpose: "Test ownership change",
        timeout_ms: 5000,
      });
      await ready;
      if (change === "pin") await chrome.api.tabs.update(tabId, { pinned: true });
      else await chrome.api.tabs.group({ tabIds: [tabId] });
      await settle();
      release();
      await settle();
      expect(chrome.attached.has(tabId)).toBe(false);
      expect(chrome.commands.some(({ method }) => method.startsWith("Input."))).toBe(false);
      expect(chrome.port.ofType("session_login_result").at(-1)?.error).toBeDefined();
      await host(chrome, { type: "session_close", ...proof, reason: "normal" });
      expect(chrome.tabs.get(tabId)?.url).toBe("https://app.example/login");
      expect(chrome.liveTabIds()).toContain(tabId);
    });
  }

  test("keeps zero-gap blind barrier during abort cleanup, preserves shield on surviving stuck close tabs, and aborts active login on host policy disable", async () => {
    // 4a. Zero-gap barrier while abortSessionLogin cleanup (debugger.detach) is in flight on host policy disable
    {
      const { chrome } = await start();
      const { proof, tabId } = await openSession(chrome, "s-abort-gap");

      let probeStarted!: () => void;
      const probeReady = new Promise<void>((resolve) => {
        probeStarted = resolve;
      });
      let releaseDetach!: () => void;
      const detachGate = new Promise<void>((resolve) => {
        releaseDetach = resolve;
      });
      let detachEntered!: () => void;
      const detachStarted = new Promise<void>((resolve) => {
        detachEntered = resolve;
      });
      let holdNextDetach = false;

      const origSend = chrome.api.debugger.sendCommand;
      chrome.api.debugger.sendCommand = async (target, method, params) => {
        if (method === "Runtime.evaluate") {
          probeStarted();
          return {
            result: {
              value: {
                readyState: "loading",
                anyPasswordInputCount: 1,
                opaqueIframeCount: 0,
                visiblePassword: null,
                visibleUsername: null,
                submitButton: null,
                mfaDetected: false,
                consentGate: null,
                loginRejected: false,
              },
            },
          };
        }
        return origSend(target, method, params);
      };

      const origDetach = chrome.api.debugger.detach;
      chrome.api.debugger.detach = async (target) => {
        if (holdNextDetach && target.tabId === tabId) {
          detachEntered();
          await detachGate;
        }
        return origDetach(target);
      };

      chrome.port.onMessage.emit({
        type: "session_login",
        request_id: "req-abort-gap",
        ...proof,
        allowed_origin: "https://app.example",
        login_url: "https://app.example/login",
        authenticated_url_prefix: "/dashboard",
        tab_id: tabId,
        purpose: "Abort barrier zero-gap test",
        timeout_ms: 10_000,
      });
      await probeReady;
      holdNextDetach = true;

      // session_close triggers abortSessionLogin while debugger.detach cleanup is suspended
      // (extension stays enabled, so refusal proves the zero-gap blind barrier stays armed).
      chrome.port.onMessage.emit({ type: "session_close", ...proof, reason: "normal" });
      await detachStarted;

      // While abort cleanup is still in flight, CDP events MUST still be dropped and commands refused!
      const eventsBefore = chrome.port.ofType("cdp_event").length;
      chrome.events.debuggerEvent.emit({ tabId }, "Network.requestWillBeSent", {
        request: { postData: "password=MidAbortSecret!77" },
      });
      await settle();
      expect(chrome.port.ofType("cdp_event").length).toBe(eventsBefore);
      expect(JSON.stringify(chrome.port.sent)).not.toContain("MidAbortSecret!77");

      const blockedMidAbort = await cdp(chrome, {
        session_id: "s-abort-gap",
        tab_id: tabId,
        method: "Runtime.evaluate",
        params: { expression: "1" },
      });
      expect(blockedMidAbort.error?.code).toBe("unauthorized_caller");

      releaseDetach();
      await settle(40);
      expect(chrome.attached.size).toBe(0);
      expect(chrome.liveTabIds()).toEqual([]);
    }

    // 4c. applyHostPolicy({ enabled: false }) aborts an active login and closes owned tabs cleanly
    {
      const { chrome } = await start();
      const { proof, tabId } = await openSession(chrome, "s-policy-abort");
      let probeStarted!: () => void;
      const probeReady = new Promise<void>((resolve) => {
        probeStarted = resolve;
      });
      const origSend = chrome.api.debugger.sendCommand;
      chrome.api.debugger.sendCommand = async (target, method, params) => {
        if (method === "Runtime.evaluate") {
          probeStarted();
          return {
            result: {
              value: {
                readyState: "loading",
                anyPasswordInputCount: 1,
                opaqueIframeCount: 0,
                visiblePassword: null,
                visibleUsername: null,
                submitButton: null,
                mfaDetected: false,
                consentGate: null,
                loginRejected: false,
              },
            },
          };
        }
        return origSend(target, method, params);
      };

      chrome.port.onMessage.emit({
        type: "session_login",
        request_id: "req-policy-abort",
        ...proof,
        allowed_origin: "https://app.example",
        login_url: "https://app.example/login",
        authenticated_url_prefix: "/dashboard",
        tab_id: tabId,
        purpose: "Policy disable abort test",
        timeout_ms: 10_000,
      });
      await probeReady;

      chrome.port.onMessage.emit({
        type: "policy_update",
        enabled: false,
        telemetry_mode: "standard",
        protected_domains: ["bank.example"],
      });
      await settle(60);
      expect(chrome.attached.size).toBe(0);
      expect(chrome.liveTabIds()).toEqual([]);
    }

    // 4b. closeSession with a stuck surviving handoff tab keeps pendingLoginHandoffTabs armed
    {
      const { chrome } = await start();
      const { proof, tabId } = await openSession(chrome, "s-stuck-handoff");

      chrome.respondToCommand = (method) =>
        method === "Runtime.evaluate"
          ? {
              result: {
                value: {
                  readyState: "complete",
                  anyPasswordInputCount: 1,
                  opaqueIframeCount: 0,
                  visiblePassword: { autofilled: true, x: 100, y: 120 },
                  visibleUsername: { value: "synth-alice", x: 100, y: 80 },
                  submitButton: { x: 100, y: 180 },
                  mfaDetected: false,
                  consentGate: null,
                  loginRejected: false,
                },
              },
            }
          : {};

      await host(chrome, {
        type: "session_login",
        request_id: "req-stuck",
        ...proof,
        allowed_origin: "https://app.example",
        login_url: "https://app.example/login",
        authenticated_url_prefix: "/dashboard",
        tab_id: tabId,
        account_hint: "synth-bob",
        purpose: "Stuck close shield test",
        timeout_ms: 5_000,
      });
      await settle(30);

      // Simulate Chrome transiently refusing to close the handoff tab during session_close.
      chrome.stuckTabs.add(tabId);
      await host(chrome, { type: "session_close", ...proof, reason: "normal" });
      await settle(650);

      const closeReport = chrome.port.ofType("cleanup_report").at(-1);
      expect(closeReport?.surviving_tabs).toEqual([tabId]);

      // Surviving tab MUST remain shielded against CDP commands and debugger events!
      const eventsBefore = chrome.port.ofType("cdp_event").length;
      chrome.events.debuggerEvent.emit({ tabId }, "Network.requestWillBeSent", {
        request: { postData: "password=StuckTabSecret!88" },
      });
      await settle();
      expect(chrome.port.ofType("cdp_event").length).toBe(eventsBefore);
      expect(JSON.stringify(chrome.port.sent)).not.toContain("StuckTabSecret!88");

      const blockedSurviving = await cdp(chrome, {
        session_id: "s-stuck-handoff",
        tab_id: tabId,
        method: "Runtime.evaluate",
        params: { expression: "1" },
      });
      expect(blockedSurviving.error?.code).toBe("unauthorized_caller");

      // Clean up stuck tab after assertion
      chrome.stuckTabs.clear();
      chrome.events.alarm.emit({ name: CLEANUP_RETRY_ALARM });
      await settle();
    }
  });

  test("executes host-resolved session_login with zero credential persistence in chrome.storage, audit, or wire replies", async () => {
    const { chrome, controller } = await start();
    const { proof, tabId } = await openSession(chrome, "s-resolver-bg");
    const secretPass = "BgResolverSecret!9876";
    let focusedField: "none" | "user" | "pw" = "none";

    chrome.respondToCommand = (method, params) => {
      if (method === "Input.dispatchMouseEvent" && params.type === "mouseReleased") {
        if (params.y === 80) focusedField = "user";
        if (params.y === 120) focusedField = "pw";
        if (params.y === 180) {
          const tab = chrome.tabs.get(tabId);
          if (tab !== undefined) tab.url = "https://app.example/dashboard";
        }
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
          return {
            result: {
              value: {
                readyState: "complete",
                anyPasswordInputCount: 0,
                opaqueIframeCount: 0,
                visiblePassword: null,
                visibleUsername: null,
                submitButton: null,
                mfaDetected: false,
                consentGate: null,
                loginRejected: false,
              },
            },
          };
        }
        return {
          result: {
            value: {
              readyState: "complete",
              anyPasswordInputCount: 1,
              opaqueIframeCount: 0,
              visiblePassword: { autofilled: false, x: 100, y: 120 },
              visibleUsername: { value: "", x: 100, y: 80 },
              submitButton: { x: 100, y: 180 },
              mfaDetected: false,
              consentGate: null,
              loginRejected: false,
            },
          },
        };
      }
      return {};
    };

    await host(chrome, {
      type: "session_login",
      request_id: "req-bg-res",
      ...proof,
      allowed_origin: "https://app.example",
      login_url: "https://app.example/login",
      authenticated_url_prefix: "/dashboard",
      tab_id: tabId,
      purpose: "Resolver login zero persistence check",
      timeout_ms: 5_000,
      credential: {
        matched_origin: "https://app.example",
        username: "ops@app.example",
        password: secretPass,
        credential_id: "acct:bg-1",
      },
    });
    await settle(300);

    const loginResult = chrome.port
      .ofType("session_login_result")
      .find((m) => m.request_id === "req-bg-res");
    expect(loginResult?.report).toMatchObject({
      outcome: "authenticated",
      autofill_used: false,
      credential_source: "resolver",
      credential_id: "acct:bg-1",
      final_origin: "https://app.example",
      final_path: "/dashboard",
    });

    const audit = controller.getLoginAuditEntries()[0];
    expect(audit).toMatchObject({
      session_id: "s-resolver-bg",
      outcome: "authenticated",
      credential_source: "resolver",
      credential_id: "acct:bg-1",
    });

    // Zero secret persistence in chrome.storage.session, chrome.storage.local, audit, or outbound port frames!
    const sessionDump = JSON.stringify(await chrome.api.storage.session.get(null));
    const localDump = JSON.stringify(await chrome.api.storage.local.get(null));
    const allEvidence = `${sessionDump}${localDump}${JSON.stringify(controller.getLoginAuditEntries())}${JSON.stringify(chrome.port.sent)}`;
    expect(allEvidence).not.toContain(secretPass);
    expect(allEvidence).not.toContain("ops@app.example");
  });
});
