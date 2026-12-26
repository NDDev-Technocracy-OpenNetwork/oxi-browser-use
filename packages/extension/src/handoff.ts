// The two ways the owner and an agent meet: the owner lends one personal tab, or the agent asks
// the owner to do a manual step such as a sign-in or a human verification.

import type { ChromeApi } from "./chrome.ts";
import type { SessionTitle } from "./groups.ts";
import { groupTitle } from "./groups.ts";
import type { OwnershipProof } from "./protocol.ts";
import { ExtensionError, isObject, stringList } from "./protocol.ts";
import { withTimeout } from "./restore.ts";

const PERSONAL_KEY = "personalTab";
const PENDING_KEY = "pendingHandoffs";
const STORAGE_TIMEOUT_MS = 5_000;
const HANDOFF_UI_TIMEOUT_MS = 500;
const MAX_MESSAGE_LENGTH = 500;
const BADGE_COLOR = "#b3261e";
const NOTIFICATION_PREFIX = "handoff:";

/** Message that the in-page card sends when the owner presses Done. */
export const HANDOFF_DONE = "handoff.done";

interface PersonalState {
  tabId: number | undefined;
  /** Session using the tab. Unset until a session opens, which then receives the tab. */
  sessionId: string | undefined;
  /** Sessions without a tab group, which only ever work on a shared tab. */
  sessions: { sessionId: string; reclaimDigest: string; title: string }[];
}

export interface PersonalListener {
  onGranted(sessionId: string, tabId: number): void;
  /** Runs before the owner's request completes, so access ends immediately. */
  onRevoked(sessionId: string | undefined, tabId: number): Promise<void>;
}

/** Access to at most one personal tab, granted by the owner and revocable at any time. */
export class PersonalTab {
  private readonly api: ChromeApi;
  private readonly listener: PersonalListener;
  private state: PersonalState = { tabId: undefined, sessionId: undefined, sessions: [] };

  constructor(api: ChromeApi, listener: PersonalListener) {
    this.api = api;
    this.listener = listener;
  }

  get sharedTabId(): number | undefined {
    return this.state.tabId;
  }

  /** The owner shared a tab before any session could receive it. */
  get isWaiting(): boolean {
    return this.state.tabId !== undefined && this.state.sessionId === undefined;
  }

  get titles(): SessionTitle[] {
    return this.state.sessions.map(({ sessionId, title }) => ({ id: sessionId, title }));
  }

  allows(sessionId: string, tabId: number): boolean {
    return this.state.tabId === tabId && this.state.sessionId === sessionId;
  }

  hasSession(sessionId: string): boolean {
    return this.state.sessions.some((session) => session.sessionId === sessionId);
  }

  sessionOf(tabId: number): string | undefined {
    return this.state.tabId === tabId ? this.state.sessionId : undefined;
  }

  async load(): Promise<void> {
    const stored = await withTimeout(
      this.api.storage.session.get(PERSONAL_KEY),
      STORAGE_TIMEOUT_MS,
      "storage read",
    );
    const raw = stored[PERSONAL_KEY];
    if (!isObject(raw)) {
      return;
    }
    const sessions = Array.isArray(raw.sessions) ? raw.sessions.filter(isObject) : [];
    this.state = {
      tabId: typeof raw.tabId === "number" ? raw.tabId : undefined,
      sessionId: typeof raw.sessionId === "string" ? raw.sessionId : undefined,
      sessions: sessions.flatMap(({ sessionId, reclaimDigest, title }) =>
        typeof sessionId === "string" &&
        typeof reclaimDigest === "string" &&
        typeof title === "string"
          ? [{ sessionId, reclaimDigest, title }]
          : [],
      ),
    };
  }

  /** The owner shares a tab with one session, or with the next one when none is open. */
  async share(tabId: number, sessionId: string | undefined): Promise<void> {
    if (this.state.tabId === tabId && this.state.sessionId === sessionId) {
      return;
    }
    await this.revoke();
    this.state.tabId = tabId;
    this.state.sessionId = sessionId;
    await this.save();
    await this.showIndicator(tabId);
    if (sessionId !== undefined && this.allows(sessionId, tabId)) {
      this.listener.onGranted(sessionId, tabId);
    }
  }

  /** Give a waiting tab to a session that has just opened. */
  async claim(sessionId: string): Promise<number | undefined> {
    if (!this.isWaiting) {
      return undefined;
    }
    this.state.sessionId = sessionId;
    await this.save();
    return this.state.tabId;
  }

  async revoke(): Promise<void> {
    const { tabId, sessionId } = this.state;
    if (tabId === undefined) {
      return;
    }
    this.state.tabId = undefined;
    this.state.sessionId = undefined;
    await this.listener.onRevoked(sessionId, tabId);
    await this.save();
    await this.clearIndicator(tabId);
  }

  /** Open a session without a tab group. Returns the shared tab if one is waiting. */
  async open(proof: OwnershipProof, title: string): Promise<number | undefined> {
    const { sessionId, reclaimDigest } = proof;
    if (this.hasSession(sessionId)) {
      throw new ExtensionError("invalid_configuration", "session is already open");
    }
    const label = groupTitle(title, reclaimDigest);
    this.state.sessions.push({ sessionId, reclaimDigest, title: label });
    await this.save();
    return this.claim(sessionId);
  }

  /** End a session. The owner's tab always stays open. */
  async close(proof: OwnershipProof): Promise<boolean> {
    const known = this.state.sessions.some(
      (session) =>
        session.sessionId === proof.sessionId && session.reclaimDigest === proof.reclaimDigest,
    );
    if (!known) {
      return false;
    }
    this.state.sessions = this.state.sessions.filter(
      (session) => session.sessionId !== proof.sessionId,
    );
    await this.save();
    await this.release(proof.sessionId);
    return true;
  }

  /** A session ends: it loses the shared tab, which stays open. */
  async release(sessionId: string): Promise<void> {
    if (this.state.sessionId === sessionId) {
      await this.revoke();
    }
  }

  async tabRemoved(tabId: number): Promise<void> {
    if (this.state.tabId === tabId) {
      await this.revoke();
    }
  }

  private async save(): Promise<void> {
    await withTimeout(
      this.api.storage.session.set({ [PERSONAL_KEY]: this.state }),
      STORAGE_TIMEOUT_MS,
      "storage write",
    );
  }

  /** Chrome clears tab badges on navigation, so this also runs after each page load. */
  async showIndicator(tabId: number): Promise<void> {
    const title = this.api.i18n.getMessage("sharedTabTitle");
    await Promise.allSettled([
      this.api.action.setBadgeText({ tabId, text: "ON" }),
      this.api.action.setBadgeBackgroundColor({ tabId, color: BADGE_COLOR }),
      this.api.action.setTitle({ tabId, title }),
    ]);
  }

  private async clearIndicator(tabId: number): Promise<void> {
    const title = this.api.i18n.getMessage("extName");
    await Promise.allSettled([
      this.api.action.setBadgeText({ tabId, text: "" }),
      this.api.action.setTitle({ tabId, title }),
    ]);
  }
}

export interface HandoffCard {
  readonly handoffId: string;
  readonly title: string;
  readonly message: string;
  readonly doneLabel: string;
  readonly doneType: string;
}

/**
 * Draw the handoff card. Runs in the page's isolated world, so it must not refer to anything
 * outside its own body. It uses only DOM construction and a constructed style sheet, which a
 * strict CSP and Trusted Types both permit, and it never moves the focus.
 */
export function renderHandoffCard(card: HandoffCard): void {
  const tag = "oxi-browser-use-handoff";
  for (const previous of document.querySelectorAll(tag)) {
    previous.remove();
  }
  const host = document.createElement(tag);
  const shadow = host.attachShadow({ mode: "closed" });
  const sheet = new CSSStyleSheet();
  sheet.replaceSync(`
    :host { all: initial; position: fixed; right: 16px; bottom: 16px; z-index: 2147483647; }
    section {
      box-sizing: border-box; width: min(340px, calc(100vw - 32px)); padding: 16px;
      border: 1px solid #747775; border-radius: 12px; background: #ffffff; color: #1f1f1f;
      font: 14px/1.45 system-ui, sans-serif; box-shadow: 0 4px 16px rgb(0 0 0 / 30%);
      color-scheme: light;
    }
    h2 { margin: 0 0 8px; font-size: 15px; }
    p { margin: 0 0 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
    button {
      min-height: 36px; padding: 0 20px; border: 0; border-radius: 18px;
      background: #0b57d0; color: #ffffff; font: inherit; font-weight: 600; cursor: pointer;
    }
    button:focus-visible { outline: 3px solid #0b57d0; outline-offset: 2px; }
  `);
  shadow.adoptedStyleSheets = [sheet];

  const section = document.createElement("section");
  section.setAttribute("role", "status");
  const heading = document.createElement("h2");
  heading.textContent = card.title;
  const message = document.createElement("p");
  message.textContent = card.message;
  const done = document.createElement("button");
  done.type = "button";
  done.textContent = card.doneLabel;
  done.addEventListener("click", (event) => {
    // A page script can dispatch clicks, but only a person produces a trusted one.
    if (!event.isTrusted) {
      return;
    }
    host.remove();
    const { chrome } = globalThis as unknown as {
      chrome: { runtime: { sendMessage(message: unknown): Promise<unknown> } };
    };
    void chrome.runtime.sendMessage({ type: card.doneType, handoffId: card.handoffId });
  });
  section.append(heading, message, done);
  shadow.append(section);
  document.documentElement.append(host);
}

/** Remove the card. Runs in the page's isolated world, like `renderHandoffCard`. */
export function removeHandoffCard(): void {
  for (const card of document.querySelectorAll("oxi-browser-use-handoff")) {
    card.remove();
  }
}

/** Show a desktop notification. `buttons` are optional action labels. */
export async function notifyOwner(
  api: ChromeApi,
  id: string,
  message: string,
  buttons: readonly string[] = [],
): Promise<void> {
  await api.notifications.create(id, {
    type: "basic",
    iconUrl: api.runtime.getURL("icons/icon-128.png"),
    title: api.i18n.getMessage("extName"),
    message: message.slice(0, MAX_MESSAGE_LENGTH),
    ...(buttons.length > 0 ? { buttons: buttons.map((title) => ({ title })) } : {}),
  });
}

interface PendingHandoff {
  readonly handoffId: string;
  readonly sessionId: string;
  readonly tabId: number;
  readonly message: string;
}

// Chrome can leave a script or notification pending indefinitely. Bound only the UI wait,
// since cleanup holds the session queue and a timeout says nothing about owner completion.
async function waitForHandoffUi(...operations: Promise<unknown>[]): Promise<void> {
  await withTimeout(Promise.allSettled(operations), HANDOFF_UI_TIMEOUT_MS, "handoff UI").catch(
    () => undefined,
  );
}

function isPending(value: unknown): value is PendingHandoff {
  return (
    isObject(value) &&
    typeof value.tabId === "number" &&
    stringList([value.handoffId, value.sessionId, value.message]).length === 3
  );
}

/** Manual steps the agent is waiting for, at most one per tab. */
export class HandoffRequests {
  private readonly api: ChromeApi;
  private readonly onDone: (sessionId: string, tabId: number) => void;
  private pending = new Map<number, PendingHandoff>();

  constructor(api: ChromeApi, onDone: (sessionId: string, tabId: number) => void) {
    this.api = api;
    this.onDone = onDone;
  }

  get count(): number {
    return this.pending.size;
  }

  async load(): Promise<void> {
    const stored = await withTimeout(
      this.api.storage.session.get(PENDING_KEY),
      STORAGE_TIMEOUT_MS,
      "storage read",
    );
    const list = Array.isArray(stored[PENDING_KEY]) ? stored[PENDING_KEY] : [];
    this.pending = new Map(list.filter(isPending).map((entry) => [entry.tabId, entry]));
  }

  async request(sessionId: string, tabId: number, message: string): Promise<void> {
    const entry = {
      handoffId: crypto.randomUUID(),
      sessionId,
      tabId,
      message: message.slice(0, MAX_MESSAGE_LENGTH),
    };
    await this.clear(tabId);
    this.pending.set(tabId, entry);
    await this.save();
    // The notification also covers pages where Chrome does not allow the card.
    await waitForHandoffUi(
      this.draw(entry),
      notifyOwner(this.api, `${NOTIFICATION_PREFIX}${tabId}`, entry.message, [
        this.api.i18n.getMessage("handoffDone"),
      ]),
    );
  }

  /** The card disappears with its page; a pending step stays visible after a navigation. */
  async pageLoaded(tabId: number): Promise<void> {
    const entry = this.pending.get(tabId);
    if (entry !== undefined) {
      await waitForHandoffUi(this.draw(entry));
    }
  }

  /** Accept Done from the card, checking that it comes from the tab the request was made for. */
  async cardDone(tabId: number, handoffId: unknown): Promise<void> {
    if (this.pending.get(tabId)?.handoffId === handoffId) {
      await this.finish(tabId);
    }
  }

  async notificationDone(notificationId: string): Promise<void> {
    const tabId = this.tabOfNotification(notificationId);
    if (tabId !== undefined) {
      await this.finish(tabId);
    }
  }

  tabOfNotification(notificationId: string): number | undefined {
    if (!notificationId.startsWith(NOTIFICATION_PREFIX)) {
      return undefined;
    }
    const tabId = Number(notificationId.slice(NOTIFICATION_PREFIX.length));
    return this.pending.has(tabId) ? tabId : undefined;
  }

  /** Forget a request without reporting it as done. */
  async clear(tabId: number): Promise<void> {
    if (!this.pending.delete(tabId)) {
      return;
    }
    await this.save();
    await waitForHandoffUi(
      this.api.notifications.clear(`${NOTIFICATION_PREFIX}${tabId}`),
      this.api.scripting.executeScript({
        target: { tabId },
        world: "ISOLATED",
        func: removeHandoffCard,
        args: [],
      }),
    );
  }

  private async finish(tabId: number): Promise<void> {
    const entry = this.pending.get(tabId);
    if (entry !== undefined) {
      await this.clear(tabId);
      this.onDone(entry.sessionId, tabId);
    }
  }

  private async draw(entry: PendingHandoff): Promise<void> {
    await this.api.scripting.executeScript({
      target: { tabId: entry.tabId },
      world: "ISOLATED",
      func: renderHandoffCard,
      args: [
        {
          handoffId: entry.handoffId,
          title: this.api.i18n.getMessage("handoffTitle"),
          message: entry.message,
          doneLabel: this.api.i18n.getMessage("handoffDone"),
          doneType: HANDOFF_DONE,
        },
      ],
    });
  }

  private async save(): Promise<void> {
    await withTimeout(
      this.api.storage.session.set({ [PENDING_KEY]: [...this.pending.values()] }),
      STORAGE_TIMEOUT_MS,
      "storage write",
    );
  }
}
