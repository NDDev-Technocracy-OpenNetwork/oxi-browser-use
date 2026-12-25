import { beforeEach, describe, expect, test } from "bun:test";
import {
  DebuggerSupervisor,
  MAX_REATTACHES,
  MAX_REPLAY_BYTES,
  MAX_REPLAY_COMMANDS,
  REATTACH_WINDOW_MS,
  ReattachLimiter,
  removeForeignExtensionFrames,
  SetupJournal,
  withTimeout,
} from "./restore.ts";
import { FakeChrome, settle } from "./testing/fake-chrome.ts";

const AUTO_ATTACH = { autoAttach: true, waitForDebuggerOnStart: true, flatten: true };

describe("withTimeout", () => {
  test("rejects a call that never settles", async () => {
    const never = new Promise<void>(() => undefined);
    expect(withTimeout(never, 5, "storage read")).rejects.toThrow("storage read timed out");
    expect(await withTimeout(Promise.resolve(7), 5, "x")).toBe(7);
  });
});

describe("SetupJournal", () => {
  test("keeps only commands that shape the page and coalesces repeated ones", () => {
    const journal = new SetupJournal();
    journal.record("Runtime.enable", {}, {});
    journal.record("Runtime.evaluate", { expression: "1" }, {});
    journal.record("Emulation.setDeviceMetricsOverride", { width: 1 }, {});
    journal.record("Emulation.setDeviceMetricsOverride", { width: 2 }, {});
    journal.record("Page.addScriptToEvaluateOnNewDocument", { source: "a" }, { identifier: "1" });
    journal.record("Page.addScriptToEvaluateOnNewDocument", { source: "b" }, { identifier: "2" });
    journal.record("Page.removeScriptToEvaluateOnNewDocument", { identifier: "1" }, {});
    journal.record("Network.enable", {}, {});
    journal.record("Network.disable", {}, {});
    expect(journal.entries.map(({ method, params }) => [method, params])).toEqual([
      ["Runtime.enable", {}],
      ["Emulation.setDeviceMetricsOverride", { width: 2 }],
      ["Page.addScriptToEvaluateOnNewDocument", { source: "b" }],
    ]);
  });

  test("refuses to replay after exceeding the command or byte limit", () => {
    const many = new SetupJournal();
    for (let index = 0; index < MAX_REPLAY_COMMANDS; index += 1) {
      many.record("Runtime.addBinding", { name: `b${index}` }, {});
    }
    expect(many.complete).toBe(true);
    many.record("Runtime.addBinding", { name: "one too many" }, {});
    expect(many.complete).toBe(false);
    expect(many.entries).toHaveLength(MAX_REPLAY_COMMANDS);

    const large = new SetupJournal();
    const source = "x".repeat(MAX_REPLAY_BYTES);
    large.record("Page.addScriptToEvaluateOnNewDocument", { source }, { identifier: "1" });
    expect(large.complete).toBe(false);
  });
});

describe("ReattachLimiter", () => {
  test("allows five attempts per window", () => {
    const limiter = new ReattachLimiter();
    for (let attempt = 0; attempt < MAX_REATTACHES; attempt += 1) {
      expect(limiter.tryAcquire(attempt)).toBe(true);
    }
    expect(limiter.tryAcquire(REATTACH_WINDOW_MS - 1)).toBe(false);
    expect(limiter.tryAcquire(REATTACH_WINDOW_MS)).toBe(true);
  });
});

describe("DebuggerSupervisor", () => {
  let chrome: FakeChrome;
  let tab: number;
  let agentTab: boolean;
  let lost: string[];
  let supervisor: DebuggerSupervisor;

  beforeEach(() => {
    chrome = new FakeChrome();
    tab = chrome.openUserTab("https://example.com/");
    agentTab = true;
    lost = [];
    supervisor = new DebuggerSupervisor(
      chrome.api,
      {
        isAgentTab: () => agentTab,
        mayReattach: () => true,
        onLost: (_tabId, reason) => lost.push(reason),
      },
      () => 0,
    );
  });

  function dropAttachment(reason: string): void {
    chrome.attached.delete(tab);
    supervisor.handleDetach(tab, reason);
  }

  test("reattaches and replays setup before the next command", async () => {
    await supervisor.send(tab, undefined, "Target.setAutoAttach", AUTO_ATTACH);
    await supervisor.send(tab, undefined, "Page.navigate", { url: "https://example.com/a" });
    chrome.commands.length = 0;
    dropAttachment("target_closed");
    await supervisor.send(tab, undefined, "Runtime.evaluate", { expression: "1" });
    expect(chrome.commands.map(({ method }) => method)).toEqual([
      "Target.setAutoAttach",
      "Runtime.evaluate",
    ]);
    expect(lost).toEqual([]);
  });

  test("maps script identifiers that change during a replay", async () => {
    let next = 0;
    chrome.respondToCommand = (method) => {
      next += 1;
      return method === "Page.addScriptToEvaluateOnNewDocument" ? { identifier: String(next) } : {};
    };
    const add = "Page.addScriptToEvaluateOnNewDocument";
    expect(await supervisor.send(tab, undefined, add, { source: "a" })).toEqual({
      identifier: "1",
    });
    dropAttachment("target_closed");
    const remove = "Page.removeScriptToEvaluateOnNewDocument";
    await supervisor.send(tab, undefined, remove, { identifier: "1" });
    expect(chrome.commands.at(-1)?.params).toEqual({ identifier: "2" });
    dropAttachment("target_closed");
    await settle();
    expect(chrome.commands.at(-1)?.method).toBe(remove);
  });

  test("gives up after five failed attempts", async () => {
    await supervisor.attach(tab);
    chrome.attachFailures = 100;
    dropAttachment("target_closed");
    await settle();
    expect(chrome.attachFailures).toBe(100 - MAX_REATTACHES);
    expect(lost).toHaveLength(1);
    expect(supervisor.isAttached(tab)).toBe(false);
  });

  test("does not reattach when the owner cancels debugging", async () => {
    await supervisor.attach(tab);
    dropAttachment("canceled_by_user");
    await settle();
    expect(chrome.attached.size).toBe(0);
    expect(lost).toEqual(["canceled_by_user"]);
  });

  test("removes foreign extension frames from agent tabs only", async () => {
    await supervisor.attach(tab);
    expect(chrome.scripts.map(({ name }) => name)).toEqual([removeForeignExtensionFrames.name]);
    await supervisor.detach(tab);
    chrome.scripts.length = 0;
    agentTab = false;
    await supervisor.attach(tab);
    expect(chrome.scripts).toEqual([]);
  });

  test("detach finishes although Chrome never answers", async () => {
    await supervisor.attach(tab);
    chrome.api.debugger.detach = () => new Promise(() => undefined);
    await supervisor.detach(tab);
    expect(supervisor.isAttached(tab)).toBe(false);
  });

  test("access revoked during an attach ends in a detached tab", async () => {
    const attaching = supervisor.attach(tab);
    await supervisor.detach(tab);
    expect(attaching).rejects.toThrow("access to the tab ended");
    await settle();
    expect(chrome.attached.size).toBe(0);
  });
});
