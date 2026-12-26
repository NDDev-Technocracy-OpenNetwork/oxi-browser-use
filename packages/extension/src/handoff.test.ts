import { describe, expect, test } from "bun:test";
import type { HandoffCard } from "./handoff.ts";
import { HandoffRequests, PersonalTab, renderHandoffCard } from "./handoff.ts";
import { FakeChrome } from "./testing/fake-chrome.ts";

const PROOF = { sessionId: "s1", generation: "g", reclaimDigest: "d1" };

function setup() {
  const chrome = new FakeChrome();
  const events: string[] = [];
  const personal = new PersonalTab(chrome.api, {
    onGranted: (session, tab) => events.push(`granted:${session}:${tab}`),
    onRevoked: async (session, tab) => {
      // Access must already be gone when the debugger is being detached.
      events.push(`revoked:${session}:${tab}:${personal.allows(session ?? "", tab)}`);
    },
  });
  return { chrome, events, personal, tab: chrome.openUserTab("https://mail.example/") };
}

describe("personal tab", () => {
  test("gives one session access to exactly one tab, with a visible badge", async () => {
    const { chrome, events, personal, tab } = setup();
    expect(await personal.open(PROOF, "Test")).toBeUndefined();
    expect(personal.allows("s1", tab)).toBe(false);
    await personal.share(tab, "s1");
    expect(personal.allows("s1", tab)).toBe(true);
    expect(personal.allows("s2", tab)).toBe(false);
    expect(personal.allows("s1", tab + 1)).toBe(false);
    expect(chrome.badges.get(tab)).toBe("ON");
    expect(events).toEqual([`granted:s1:${tab}`]);
  });

  test("revoking ends access at once and clears the badge", async () => {
    const { chrome, events, personal, tab } = setup();
    await personal.open(PROOF, "Test");
    await personal.share(tab, "s1");
    await personal.revoke();
    expect(events.at(-1)).toBe(`revoked:s1:${tab}:false`);
    expect(chrome.badges.get(tab)).toBe("");
    expect(personal.sharedTabId).toBeUndefined();
  });

  test("sharing another tab withdraws the first one", async () => {
    const { chrome, personal, tab } = setup();
    const other = chrome.openUserTab("https://docs.example/");
    await personal.open(PROOF, "Test");
    await personal.share(tab, "s1");
    await personal.share(other, "s1");
    expect(personal.allows("s1", tab)).toBe(false);
    expect(personal.allows("s1", other)).toBe(true);
  });

  test("a grant ends with its session and never closes the tab", async () => {
    const { chrome, personal, tab } = setup();
    await personal.share(tab, undefined);
    expect(personal.isWaiting).toBe(true);
    expect(await personal.open(PROOF, "Test")).toBe(tab);
    expect(await personal.close({ ...PROOF, reclaimDigest: "forged" })).toBe(false);
    expect(personal.allows("s1", tab)).toBe(true);
    expect(await personal.close(PROOF)).toBe(true);
    expect(personal.sharedTabId).toBeUndefined();
    expect(chrome.liveTabIds()).toEqual([tab]);
  });

  test("a grant survives a service worker restart", async () => {
    const { chrome, personal, tab } = setup();
    await personal.open(PROOF, "Test");
    await personal.share(tab, "s1");
    const reloaded = new PersonalTab(chrome.api, {
      onGranted: () => undefined,
      onRevoked: async () => undefined,
    });
    await reloaded.load();
    expect(reloaded.allows("s1", tab)).toBe(true);
  });
});

describe("handoff requests", () => {
  test("a stalled card draw or redraw leaves the request pending for the owner", async () => {
    const chrome = new FakeChrome();
    const tab = chrome.openUserTab("https://example.com/");
    const done: number[] = [];
    const requests = new HandoffRequests(chrome.api, (_session, tabId) => done.push(tabId));
    const execute = chrome.api.scripting.executeScript;
    chrome.api.scripting.executeScript = () => new Promise<never>(() => undefined);

    await requests.request("s1", tab, "Sign in");
    expect(chrome.notifications.get(`handoff:${tab}`)?.message).toBe("Sign in");
    await requests.load();
    expect(requests.count).toBe(1);
    await requests.pageLoaded(tab);
    expect(done).toEqual([]);

    chrome.api.scripting.executeScript = execute;
    await requests.notificationDone(`handoff:${tab}`);
    expect(done).toEqual([tab]);
    expect(chrome.session.data.pendingHandoffs).toEqual([]);
  }, 2_500);

  test("stalled notifications still allow explicit card completion exactly once", async () => {
    const chrome = new FakeChrome();
    const tab = chrome.openUserTab("https://example.com/");
    const done: number[] = [];
    const requests = new HandoffRequests(chrome.api, (_session, tabId) => done.push(tabId));
    chrome.api.notifications.create = () => new Promise<never>(() => undefined);
    chrome.api.notifications.clear = () => new Promise<never>(() => undefined);

    await requests.request("s1", tab, "Sign in");
    const card = chrome.scripts.at(-1)?.args[0] as HandoffCard;
    expect(done).toEqual([]);
    await requests.cardDone(tab, card.handoffId);
    await requests.cardDone(tab, card.handoffId);
    expect(done).toEqual([tab]);
    expect(chrome.session.data.pendingHandoffs).toEqual([]);
  }, 2_500);

  test("shows a card and a notification, and accepts Done only for the right request", async () => {
    const chrome = new FakeChrome();
    const tab = chrome.openUserTab("https://example.com/");
    const done: number[] = [];
    const requests = new HandoffRequests(chrome.api, (_session, tabId) => done.push(tabId));
    await requests.request("s1", tab, "Please sign in");
    const card = chrome.scripts.at(-1)?.args[0] as HandoffCard;
    expect(card.message).toBe("Please sign in");
    expect(chrome.notifications.get(`handoff:${tab}`)?.message).toBe("Please sign in");

    await requests.cardDone(tab, "guess");
    await requests.cardDone(tab + 1, card.handoffId);
    expect(done).toEqual([]);
    await requests.cardDone(tab, card.handoffId);
    await requests.cardDone(tab, card.handoffId);
    expect(done).toEqual([tab]);
    expect(chrome.notifications.size).toBe(0);
  });

  test("draws the card again after a navigation", async () => {
    const chrome = new FakeChrome();
    const tab = chrome.openUserTab("https://example.com/");
    const requests = new HandoffRequests(chrome.api, () => undefined);
    await requests.pageLoaded(tab);
    expect(chrome.scripts).toEqual([]);
    await requests.request("s1", tab, "Solve the check");
    await requests.pageLoaded(tab);
    expect(chrome.scripts.filter(({ name }) => name === renderHandoffCard.name)).toHaveLength(2);
  });
});

/** Just enough DOM to run the card. Any other property or method fails the test. */
class FakeElement {
  textContent = "";
  type = "";
  removed = false;
  shadow: FakeShadow | undefined;
  readonly children: FakeElement[] = [];
  readonly attributes = new Map<string, string>();
  private readonly clicks: ((event: { isTrusted: boolean }) => void)[] = [];
  readonly tag: string;

  constructor(tag: string) {
    this.tag = tag;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }

  attachShadow(options: { mode: string }): FakeShadow {
    this.shadow = new FakeShadow(options.mode);
    return this.shadow;
  }

  append(...children: FakeElement[]): void {
    this.children.push(...children);
  }

  addEventListener(_type: string, listener: (event: { isTrusted: boolean }) => void): void {
    this.clicks.push(listener);
  }

  click(isTrusted: boolean): void {
    for (const listener of this.clicks) {
      listener({ isTrusted });
    }
  }

  remove(): void {
    this.removed = true;
  }
}

class FakeShadow extends FakeElement {
  adoptedStyleSheets: unknown[] = [];
  readonly mode: string;

  constructor(mode: string) {
    super("#shadow");
    this.mode = mode;
  }
}

describe("in-page card", () => {
  const card: HandoffCard = {
    handoffId: "h1",
    title: "Help",
    message: "<img src=x onerror=alert(1)>",
    doneLabel: "Done",
    doneType: "handoff.done",
  };

  test("runs from its own source, renders text only, and reports a trusted click", () => {
    const root = new FakeElement("html");
    const sent: unknown[] = [];
    const page = {
      document: {
        documentElement: root,
        createElement: (tag: string) => new FakeElement(tag),
        querySelectorAll: () => [],
      },
      CSSStyleSheet: class {
        replaceSync(): void {}
      },
      chrome: {
        runtime: {
          sendMessage: async (message: unknown) => {
            sent.push(message);
          },
        },
      },
    };
    // Chrome serializes the function, so it has to work without anything from this module.
    const run = new Function(
      "document",
      "CSSStyleSheet",
      "globalThis",
      `return (${renderHandoffCard.toString()})`,
    )(page.document, page.CSSStyleSheet, page) as typeof renderHandoffCard;
    run(card);

    const host = root.children[0];
    expect(host?.shadow?.mode).toBe("closed");
    expect(host?.shadow?.adoptedStyleSheets).toHaveLength(1);
    const [heading, message, button] = host?.shadow?.children[0]?.children ?? [];
    expect([heading?.textContent, message?.textContent]).toEqual([card.title, card.message]);

    button?.click(false);
    expect(sent).toEqual([]);
    expect(host?.removed).toBe(false);
    button?.click(true);
    expect(sent).toEqual([{ type: "handoff.done", handoffId: "h1" }]);
    expect(host?.removed).toBe(true);
  });

  test("uses no HTML sinks, inline styles, or focus changes", () => {
    const source = renderHandoffCard.toString();
    expect(source).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
    expect(source).not.toMatch(/\.focus\(|autofocus|\.style\b|createElement\("style"\)/);
  });
});
