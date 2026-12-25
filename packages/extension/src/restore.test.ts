import { beforeEach, describe, expect, test } from "bun:test";
import {
  DebuggerSupervisor,
  isAlreadyDetachedError,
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

const sent = (chrome: FakeChrome) =>
  chrome.commands.map(({ target, method, params }) => [target.sessionId, method, params]);

describe("DebuggerSupervisor", () => {
  let chrome: FakeChrome;
  let tab: number;
  let agentTab: boolean;
  let borrowedTab: boolean;
  let lost: string[];
  let supervisor: DebuggerSupervisor;

  beforeEach(() => {
    chrome = new FakeChrome();
    tab = chrome.openUserTab("https://example.com/");
    agentTab = true;
    borrowedTab = false;
    lost = [];
    supervisor = new DebuggerSupervisor(
      chrome.api,
      {
        isAgentTab: () => agentTab,
        isBorrowedTab: () => borrowedTab,
        mayReattach: () => true,
        onLost: (_tabId, reason) => lost.push(reason),
      },
      () => 0,
      25,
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
      if (method !== "Page.addScriptToEvaluateOnNewDocument") {
        return {};
      }
      next += 1;
      return { identifier: String(next) };
    };
    const add = "Page.addScriptToEvaluateOnNewDocument";
    expect(await supervisor.send(tab, undefined, add, { source: "a" })).toEqual({
      identifier: "1",
    });
    dropAttachment("target_closed");
    const remove = "Page.removeScriptToEvaluateOnNewDocument";
    await supervisor.send(tab, undefined, remove, { identifier: "1" });
    expect(chrome.commands.at(-1)?.params).toEqual({ identifier: "2" });
    chrome.commands.length = 0;
    dropAttachment("target_closed");
    await settle();
    expect(chrome.commands).toEqual([]);
  });

  describe("isolation", () => {
    const add = "Page.addScriptToEvaluateOnNewDocument";
    const remove = "Page.removeScriptToEvaluateOnNewDocument";

    beforeEach(() => {
      let next = 0;
      chrome.respondToCommand = (method) => {
        next += method === add ? 1 : 0;
        return method === add ? { identifier: `script-${next}` } : {};
      };
    });

    test("takes back everything planted and replays nothing", async () => {
      await supervisor.send(tab, undefined, add, { source: "a" });
      await supervisor.send(tab, undefined, add, { source: "b" });
      await supervisor.send(tab, undefined, remove, { identifier: "script-1" });
      await supervisor.send(tab, undefined, "Runtime.addBinding", { name: "leak" });
      await supervisor.send(tab, undefined, "Fetch.enable", { patterns: [] });
      await supervisor.send(tab, "child", add, { source: "c" });
      chrome.commands.length = 0;
      chrome.log.length = 0;

      const done = supervisor.isolate(tab);
      // Nothing waits for an answer: the protected page may commit in the meantime.
      expect(sent(chrome)).toEqual([
        ["child", remove, { identifier: "script-3" }],
        [undefined, remove, { identifier: "script-2" }],
        [undefined, "Runtime.removeBinding", { name: "leak" }],
        [undefined, "Fetch.disable", {}],
      ]);
      expect(chrome.log).toEqual([`detach:${tab}`]);
      expect(supervisor.isAttached(tab)).toBe(false);
      await done;

      chrome.commands.length = 0;
      await supervisor.send(tab, undefined, "Page.enable", {});
      expect(sent(chrome)).toEqual([[undefined, "Page.enable", {}]]);
    });

    test("removes scripts under the identifiers of their replay", async () => {
      await supervisor.send(tab, undefined, add, { source: "a" });
      dropAttachment("target_closed");
      await settle();
      chrome.commands.length = 0;
      await supervisor.isolate(tab);
      expect(sent(chrome)).toEqual([[undefined, remove, { identifier: "script-2" }]]);
    });

    test("stops a replay that is running", async () => {
      await supervisor.send(tab, undefined, "Page.enable", {});
      await supervisor.send(tab, undefined, add, { source: "a" });
      chrome.commands.length = 0;
      const { sendCommand } = chrome.api.debugger;
      chrome.api.debugger.sendCommand = (target, method, params) => {
        if (method === "Page.enable") {
          void supervisor.isolate(tab);
          chrome.attached.add(tab);
        }
        return sendCommand(target, method, params);
      };
      dropAttachment("target_closed");
      await settle();
      expect(chrome.commands.map(({ method }) => method)).not.toContain(add);
      expect(chrome.attached.size).toBe(0);
    });

    test("ends one child target and keeps the tab", async () => {
      await supervisor.send(tab, undefined, add, { source: "a" });
      await supervisor.send(tab, "child", add, { source: "b" });
      chrome.commands.length = 0;
      supervisor.isolateChild(tab, "child", undefined);
      expect(sent(chrome)).toEqual([
        ["child", remove, { identifier: "script-2" }],
        ["child", "Runtime.runIfWaitingForDebugger", {}],
        [undefined, "Target.detachFromTarget", { sessionId: "child" }],
      ]);
      expect(supervisor.isAttached(tab)).toBe(true);
    });

    describe("guard for documents of protected hosts", () => {
      const guard = { urlPattern: "*bank.example*", resourceType: "Document" };

      beforeEach(() => {
        supervisor.protect(["bank.example"]);
      });

      test("is in place before anything is planted, also in child targets", async () => {
        await supervisor.send(tab, undefined, "Page.enable", {});
        await supervisor.send(tab, undefined, add, { source: "a" });
        await supervisor.send(tab, "child", "Target.setAutoAttach", AUTO_ATTACH);
        expect(sent(chrome)).toEqual([
          [undefined, "Page.enable", {}],
          [undefined, "Fetch.enable", { patterns: [guard] }],
          [undefined, add, { source: "a" }],
          ["child", "Fetch.enable", { patterns: [guard] }],
          ["child", "Target.setAutoAttach", AUTO_ATTACH],
        ]);
      });

      test("survives every interception of the agent", async () => {
        const own = { urlPattern: "*.png" };
        await supervisor.send(tab, undefined, add, { source: "a" });
        chrome.commands.length = 0;
        const enable = { handleAuthRequests: true, patterns: [own] };
        await supervisor.send(tab, undefined, "Fetch.enable", enable);
        await supervisor.send(tab, undefined, "Fetch.enable", {});
        await supervisor.send(tab, undefined, "Fetch.disable", {});
        expect(sent(chrome)).toEqual([
          [undefined, "Fetch.enable", { handleAuthRequests: true, patterns: [own, guard] }],
          // Without patterns everything is paused.
          [undefined, "Fetch.enable", {}],
          [undefined, "Fetch.enable", { patterns: [guard] }],
        ]);
      });

      test("is restored before the scripts and follows the list of domains", async () => {
        await supervisor.send(tab, undefined, add, { source: "a" });
        chrome.commands.length = 0;
        dropAttachment("target_closed");
        await settle();
        expect(sent(chrome).map(([, method]) => method)).toEqual(["Fetch.enable", add]);
        chrome.commands.length = 0;
        supervisor.protect(["bank.example"]);
        supervisor.protect([]);
        expect(sent(chrome)).toEqual([[undefined, "Fetch.disable", {}]]);
      });

      test("tells its requests from those of the agent", async () => {
        const request = (url: string, more = {}) =>
          supervisor.wantsRequest(tab, undefined, {
            request: { url },
            resourceType: "Document",
            ...more,
          });
        await supervisor.send(tab, undefined, add, { source: "a" });
        expect(request("https://a.test/")).toBe(false);
        await supervisor.send(tab, undefined, "Fetch.enable", {});
        expect(request("https://a.test/")).toBe(true);
        const patterns = [
          { urlPattern: "https://a.test/?.js" },
          { urlPattern: "https://b.test/\\*(1)*", resourceType: "Document" },
          { urlPattern: "https://c.test/*", resourceType: "Image" },
          { urlPattern: "https://d.test/*", requestStage: "Response" },
          { urlPattern: "https://e.test/\\?\\\\" },
          { urlPattern: `${"*a".repeat(20)}*b` },
        ];
        await supervisor.send(tab, undefined, "Fetch.enable", { patterns });
        expect(request("https://a.test/x.js")).toBe(true);
        expect(request("https://a.test/xy.js")).toBe(false);
        expect(request("https://a.test/xxjs")).toBe(false);
        expect(request("https://b.test/*(1)/any")).toBe(true);
        expect(request("https://b.test/x(1)")).toBe(false);
        expect(request("https://c.test/")).toBe(false);
        expect(request("https://d.test/")).toBe(false);
        expect(request("https://d.test/", { responseStatusCode: 200 })).toBe(true);
        expect(request("https://e.test/?\\")).toBe(true);
        expect(request("https://e.test/x\\")).toBe(false);
        expect(request(`https://f.test/${"a".repeat(60)}`)).toBe(false);
        expect(request(`https://f.test/${"a".repeat(25)}b`)).toBe(true);
      });

      test("keeps the previous interception when Chrome refuses a new one", async () => {
        await supervisor.send(tab, undefined, "Fetch.enable", { patterns: [] });
        chrome.respondToCommand = () => {
          throw new Error("Invalid parameters");
        };
        const refused = supervisor.send(tab, undefined, "Fetch.enable", { patterns: [{}] });
        expect(refused).rejects.toThrow("Invalid parameters");
        await settle();
        const params = { request: { url: "https://a.test/" } };
        expect(supervisor.wantsRequest(tab, undefined, params)).toBe(true);
      });
    });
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

  test("borrowed owner tab enables wildcard Document Fetch guard even with empty protectedDomains", async () => {
    agentTab = false;
    borrowedTab = true;
    const docGuard = { urlPattern: "*", resourceType: "Document" };

    // On initial connect, Fetch.enable is sent BEFORE any Page/addScript command can run.
    await supervisor.send(tab, undefined, "Page.addScriptToEvaluateOnNewDocument", {
      source: "x()",
    });
    expect(sent(chrome)).toEqual([
      [undefined, "Fetch.enable", { patterns: [docGuard] }],
      [undefined, "Page.addScriptToEvaluateOnNewDocument", { source: "x()" }],
    ]);

    // Survives agent Fetch.enable, Fetch.disable, and protect([]).
    chrome.commands.length = 0;
    const own = { urlPattern: "*.json" };
    await supervisor.send(tab, undefined, "Fetch.enable", { patterns: [own] });
    await supervisor.send(tab, undefined, "Fetch.disable", {});
    supervisor.protect(["bank.example"]);
    supervisor.protect([]);
    expect(sent(chrome)).toEqual([
      [undefined, "Fetch.enable", { patterns: [own, docGuard] }],
      [undefined, "Fetch.enable", { patterns: [docGuard] }],
      [undefined, "Fetch.enable", { patterns: [docGuard] }],
      [undefined, "Fetch.enable", { patterns: [docGuard] }],
    ]);

    // Child sessions on a borrowed tab also activate the Document guard before any command.
    chrome.commands.length = 0;
    await supervisor.send(tab, "child-1", "Page.enable", {});
    expect(sent(chrome)).toEqual([
      ["child-1", "Fetch.enable", { patterns: [docGuard] }],
      ["child-1", "Page.enable", {}],
    ]);
  });

  test("detachStrict and isolateStrict fail closed on timeout or unexpected errors and allow retry", async () => {
    expect(isAlreadyDetachedError(new Error("Debugger is not attached to the tab."))).toBe(true);
    expect(isAlreadyDetachedError(new Error("No tab with id: 100."))).toBe(true);
    expect(isAlreadyDetachedError(new Error("Target closed"))).toBe(true);
    expect(isAlreadyDetachedError(new Error("IPC channel disconnected"))).toBe(false);

    let next = 0;
    chrome.respondToCommand = (method) => {
      if (method !== "Page.addScriptToEvaluateOnNewDocument") {
        return {};
      }
      next += 1;
      return { identifier: `s-${next}` };
    };
    await supervisor.send(tab, undefined, "Page.addScriptToEvaluateOnNewDocument", {
      source: "steal()",
    });

    // 1. Timeout fails closed with cleanup_unconfirmed and keeps attachment retryable.
    const realDetach = chrome.api.debugger.detach;
    chrome.api.debugger.detach = () => new Promise(() => undefined);
    await expect(supervisor.isolateStrict(tab)).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });
    expect(supervisor.isAttached(tab)).toBe(false);
    // Cannot send commands while detach is unconfirmed.
    await expect(supervisor.send(tab, undefined, "Page.enable", {})).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });

    // 2. Unexpected Chrome error also fails closed with cleanup_unconfirmed.
    chrome.api.debugger.detach = async () => {
      throw new Error("IPC channel error");
    };
    await expect(supervisor.detachStrict(tab)).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });

    // 3. Once Chrome confirms detach (or reports already detached), retry succeeds cleanly.
    chrome.api.debugger.detach = realDetach;
    await supervisor.isolateStrict(tab);
    expect(chrome.attached.has(tab)).toBe(false);

    // 4. "Debugger is not attached" is treated as confirmed detached.
    await supervisor.attach(tab);
    chrome.api.debugger.detach = async () => {
      chrome.attached.delete(tab);
      throw new Error("Debugger is not attached to the tab with id: 100.");
    };
    await supervisor.detachStrict(tab);
    expect(supervisor.isAttached(tab)).toBe(false);
  });

  test("handleDetach notifies onLost after unconfirmed detachStrict and detachAll preserves unconfirmed entries", async () => {
    const otherTab = chrome.openUserTab("https://other.example/");
    await supervisor.attach(tab);
    await supervisor.attach(otherTab);

    // Force detach timeout on `tab` while `otherTab` detaches normally.
    const realDetach = chrome.api.debugger.detach;
    chrome.api.debugger.detach = (target) =>
      target.tabId === tab ? new Promise(() => undefined) : realDetach(target);

    // Concurrent detachStrict calls deduplicate onto the same unconfirmed attempt.
    const [first, second] = await Promise.allSettled([
      supervisor.isolateStrict(tab),
      supervisor.detachStrict(tab),
    ]);
    expect(first.status).toBe("rejected");
    expect(second.status).toBe("rejected");
    expect(supervisor.hasAttachment(tab)).toBe(true);
    expect(lost).toEqual([]);

    // detachAll detaches ordinary attachments without wiping the unconfirmed strict attachment.
    await supervisor.detachAll();
    expect(supervisor.hasAttachment(otherTab)).toBe(false);
    expect(supervisor.hasAttachment(tab)).toBe(true);

    // Once Chrome fires onDetach for the unconfirmed attachment, supervisor removes it and notifies onLost.
    chrome.attached.delete(tab);
    supervisor.handleDetach(tab, "target_closed");
    expect(supervisor.hasAttachment(tab)).toBe(false);
    expect(lost).toEqual(["target_closed"]);

    // When Chrome fires onDetach WHILE detachStrict is in-flight, detachStrict resolves cleanly without onLost.
    lost.length = 0;
    chrome.api.debugger.detach = realDetach;
    await supervisor.attach(tab);
    chrome.api.debugger.detach = () => new Promise(() => undefined);
    const pending = supervisor.detachStrict(tab);
    chrome.attached.delete(tab);
    supervisor.handleDetach(tab, "target_closed");
    await pending;
    expect(supervisor.hasAttachment(tab)).toBe(false);
    expect(lost).toEqual([]);
  });

  test("post-SW-restart isolateStrict probes Chrome even with empty in-memory attachments", async () => {
    // Simulate a surviving pre-restart Chrome debugger attachment unknown to a fresh supervisor.
    chrome.attached.add(tab);
    expect(supervisor.hasAttachment(tab)).toBe(false);

    // 1. Timeout fails closed with cleanup_unconfirmed, deduplicates concurrent calls, and blocks send().
    const realDetach = chrome.api.debugger.detach;
    let detachAttempts = 0;
    chrome.api.debugger.detach = () => {
      detachAttempts += 1;
      return new Promise(() => undefined);
    };
    const [first, second] = await Promise.allSettled([
      supervisor.isolateStrict(tab),
      supervisor.isolateStrict(tab),
    ]);
    expect(detachAttempts).toBe(1);
    expect(first.status).toBe("rejected");
    expect(second.status).toBe("rejected");
    if (first.status === "rejected") {
      expect(first.reason).toMatchObject({ code: "cleanup_unconfirmed" });
    }
    expect(supervisor.hasAttachment(tab)).toBe(true);
    expect(chrome.attached.has(tab)).toBe(true);
    await expect(supervisor.send(tab, undefined, "Page.enable", {})).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });

    // 2. Unexpected error also fails closed with cleanup_unconfirmed.
    chrome.api.debugger.detach = async () => {
      throw new Error("IPC channel error");
    };
    await expect(supervisor.isolateStrict(tab)).rejects.toMatchObject({
      code: "cleanup_unconfirmed",
    });

    // 3. Restoring Chrome detach confirms detachment of the surviving pre-restart session.
    chrome.api.debugger.detach = realDetach;
    chrome.log.length = 0;
    await supervisor.isolateStrict(tab);
    expect(chrome.log).toEqual([`detach:${tab}`]);
    expect(chrome.attached.has(tab)).toBe(false);
    expect(supervisor.hasAttachment(tab)).toBe(false);

    // 4. Fresh supervisor with empty attachments also succeeds cleanly on already-detached error.
    const freshSupervisor = new DebuggerSupervisor(
      chrome.api,
      {
        isAgentTab: () => false,
        isBorrowedTab: () => true,
        mayReattach: () => false,
        onLost: (_tabId, reason) => lost.push(reason),
      },
      () => 0,
      25,
    );
    let alreadyDetachedCalls = 0;
    chrome.api.debugger.detach = async () => {
      alreadyDetachedCalls += 1;
      throw new Error(`Debugger is not attached to the tab with id: ${tab}.`);
    };
    await freshSupervisor.isolateStrict(tab);
    expect(alreadyDetachedCalls).toBe(1);
    expect(freshSupervisor.hasAttachment(tab)).toBe(false);
  });
});
