// Owns every `chrome.debugger` attachment. When Chrome drops one, it reattaches within strict
// limits and replays the setup commands, so the agent's page state survives.

import type { ChromeApi, Debuggee } from "./chrome.ts";
import type { JsonObject } from "./protocol.ts";
import { describeError, ExtensionError } from "./protocol.ts";

export const MAX_REPLAY_COMMANDS = 256;
export const MAX_REPLAY_BYTES = 1024 * 1024;
export const MAX_REATTACHES = 5;
export const REATTACH_WINDOW_MS = 5_000;

const DEBUGGER_VERSION = "1.3";
const ATTACH_TIMEOUT_MS = 5_000;
const DETACH_TIMEOUT_MS = 2_000;
const REPLAY_TIMEOUT_MS = 5_000;

/**
 * Reject when `promise` does not settle in time. Chrome 153 and later can leave `chrome.storage`
 * and `chrome.debugger.detach` calls pending forever while a profile shuts down.
 */
export function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new ExtensionError("timeout", `${label} timed out after ${ms}ms`));
    }, ms);
  });
  return Promise.race([promise, deadline]).finally(() => {
    clearTimeout(timer);
  });
}

interface SetupCommand {
  readonly method: string;
  readonly params: JsonObject;
  readonly bytes: number;
  /** Identifier Chrome returned for an added script. The agent keeps using it after a replay. */
  readonly identifier: string | undefined;
}

/** Each call adds state; every other setup command replaces the previous call of its method. */
const ACCUMULATING = new Set(["Page.addScriptToEvaluateOnNewDocument", "Runtime.addBinding"]);

/** Commands whose effect reaches documents that the tab has not opened yet. */
const PERSISTENT = new Set([...ACCUMULATING, "Fetch.enable"]);

const REPLACING = new Set([
  "Fetch.enable",
  "Network.setBypassServiceWorker",
  "Network.setCacheDisabled",
  "Network.setExtraHTTPHeaders",
  "Network.setUserAgentOverride",
  "Page.setBypassCSP",
  "Page.setInterceptFileChooserDialog",
  "Page.setLifecycleEventsEnabled",
  "Security.setIgnoreCertificateErrors",
  "Target.setAutoAttach",
]);

function isReplacing(method: string): boolean {
  return (
    REPLACING.has(method) ||
    method.startsWith("Emulation.set") ||
    /^[A-Za-z]+\.enable$/.test(method)
  );
}

/** Bounded record of the commands that put one tab into its current state. */
export class SetupJournal {
  private commands: SetupCommand[] = [];
  private bytes = 0;
  private overflowed = false;
  private watching = false;

  get entries(): readonly SetupCommand[] {
    return this.commands;
  }

  /** A partial replay would silently change page behavior, so an overflow forbids replaying. */
  get complete(): boolean {
    return !this.overflowed;
  }

  /** Whether the tab must keep reporting its requests, because the agent planted something. */
  get watched(): boolean {
    return this.watching;
  }

  /** Start watching. Returns the parameters for `Network.enable`. */
  watch(): JsonObject {
    this.watching = true;
    const known = this.commands.find((entry) => entry.method === "Network.enable");
    if (known === undefined) {
      this.record("Network.enable", {}, {});
    }
    return known?.params ?? {};
  }

  /**
   * Forget everything, so nothing can be replayed, and return the commands that take back what
   * would act on the next document.
   */
  purge(): { method: string; params: JsonObject }[] {
    const undo = this.commands.flatMap(({ method, params, identifier }) => {
      switch (method) {
        case "Page.addScriptToEvaluateOnNewDocument":
          return identifier === undefined
            ? []
            : [{ method: "Page.removeScriptToEvaluateOnNewDocument", params: { identifier } }];
        case "Runtime.addBinding":
          return [{ method: "Runtime.removeBinding", params: { name: params.name } }];
        case "Fetch.enable":
          return [{ method: "Fetch.disable", params: {} }];
        default:
          return [];
      }
    });
    this.commands = [];
    this.bytes = 0;
    this.watching = false;
    return undo;
  }

  record(method: string, params: JsonObject, result: JsonObject | undefined): void {
    if (method === "Network.disable" && this.watching) {
      return;
    }
    if (method.endsWith(".disable")) {
      const domain = method.slice(0, -"disable".length);
      this.drop((entry) => entry.method === `${domain}enable`);
      return;
    }
    if (method === "Page.removeScriptToEvaluateOnNewDocument") {
      this.drop((entry) => entry.identifier === params.identifier);
      return;
    }
    if (method === "Runtime.removeBinding") {
      this.drop(
        (entry) => entry.method === "Runtime.addBinding" && entry.params.name === params.name,
      );
      return;
    }
    const accumulating = ACCUMULATING.has(method);
    if (!accumulating && !isReplacing(method)) {
      return;
    }
    if (!accumulating) {
      this.drop((entry) => entry.method === method);
    }
    const bytes = new TextEncoder().encode(method + JSON.stringify(params)).length;
    if (this.commands.length >= MAX_REPLAY_COMMANDS || this.bytes + bytes > MAX_REPLAY_BYTES) {
      this.overflowed = true;
      return;
    }
    const identifier = result?.identifier;
    this.commands.push({
      method,
      params,
      bytes,
      identifier: typeof identifier === "string" ? identifier : undefined,
    });
    this.bytes += bytes;
  }

  private drop(matches: (entry: SetupCommand) => boolean): void {
    this.commands = this.commands.filter((entry) => !matches(entry));
    this.bytes = this.commands.reduce((sum, entry) => sum + entry.bytes, 0);
  }
}

/** Allows at most `MAX_REATTACHES` attempts in any `REATTACH_WINDOW_MS`. */
export class ReattachLimiter {
  private attempts: number[] = [];

  tryAcquire(now: number): boolean {
    this.attempts = this.attempts.filter((at) => now - at < REATTACH_WINDOW_MS);
    if (this.attempts.length >= MAX_REATTACHES) {
      return false;
    }
    this.attempts.push(now);
    return true;
  }
}

/**
 * Remove iframes that other extensions injected; Chrome refuses to debug a page containing one.
 * Runs inside the page's isolated world, so it must not refer to anything outside its own body.
 */
export function removeForeignExtensionFrames(ownOrigin: string): number {
  const dom = (globalThis as { chrome?: { dom?: ShadowAccess } }).chrome?.dom;
  interface ShadowAccess {
    openOrClosedShadowRoot(element: Element): ShadowRoot | null;
  }
  const roots: (Document | ShadowRoot)[] = [document];
  let removed = 0;
  for (let root = roots.pop(); root !== undefined; root = roots.pop()) {
    for (const element of root.querySelectorAll("*")) {
      const source = element instanceof HTMLIFrameElement ? element.src : "";
      if (source.startsWith("chrome-extension://") && !source.startsWith(ownOrigin)) {
        element.remove();
        removed += 1;
        continue;
      }
      const shadow =
        element instanceof HTMLElement
          ? (dom?.openOrClosedShadowRoot(element) ?? element.shadowRoot)
          : null;
      if (shadow !== null) {
        roots.push(shadow);
      }
    }
  }
  return removed;
}

interface Attachment {
  readonly journal: SetupJournal;
  /** Records of flat child sessions. They end with the attachment and are never replayed. */
  readonly children: Map<string, SetupJournal>;
  readonly limiter: ReattachLimiter;
  /** Replayed scripts get new identifiers; the agent still knows the old ones. */
  readonly scriptIds: Map<string, string>;
  /** Settles when the tab is attached, including while a reattach is running. */
  ready: Promise<void>;
  attached: boolean;
}

function childJournal(children: Map<string, SetupJournal>, sessionId: string): SetupJournal {
  const journal = children.get(sessionId) ?? new SetupJournal();
  children.set(sessionId, journal);
  return journal;
}

export interface SupervisorListener {
  /** True only for tabs this extension created. Personal tabs are never modified. */
  isAgentTab(tabId: number): boolean;
  /** Access to the tab still exists, so a dropped attachment may be restored. */
  mayReattach(tabId: number): boolean;
  /** The attachment is gone for good. */
  onLost(tabId: number, reason: string): void;
}

export class DebuggerSupervisor {
  private readonly api: ChromeApi;
  private readonly listener: SupervisorListener;
  private readonly now: () => number;
  private readonly attachments = new Map<number, Attachment>();

  constructor(api: ChromeApi, listener: SupervisorListener, now: () => number = Date.now) {
    this.api = api;
    this.listener = listener;
    this.now = now;
  }

  isAttached(tabId: number): boolean {
    return this.attachments.get(tabId)?.attached === true;
  }

  attach(tabId: number): Promise<void> {
    const existing = this.attachments.get(tabId);
    if (existing !== undefined) {
      return existing.ready;
    }
    const attachment: Attachment = {
      journal: new SetupJournal(),
      children: new Map(),
      limiter: new ReattachLimiter(),
      scriptIds: new Map(),
      ready: Promise.resolve(),
      attached: false,
    };
    this.attachments.set(tabId, attachment);
    attachment.ready = this.connect(tabId, attachment).catch((error: unknown) => {
      if (this.attachments.get(tabId) === attachment) {
        this.attachments.delete(tabId);
      }
      throw error;
    });
    return attachment.ready;
  }

  /**
   * Send one command. On an attached tab the call reaches Chrome synchronously, so commands keep
   * the order in which the host sent them.
   */
  send(
    tabId: number,
    cdpSessionId: string | undefined,
    method: string,
    params: JsonObject,
  ): Promise<JsonObject> {
    const attachment = this.attachments.get(tabId);
    if (attachment?.attached === true) {
      return this.dispatch(tabId, attachment, cdpSessionId, method, params);
    }
    return this.attach(tabId).then(() => {
      const current = this.attachments.get(tabId);
      if (current === undefined) {
        throw new ExtensionError("browser_unavailable", "debugger is not attached");
      }
      return this.dispatch(tabId, current, cdpSessionId, method, params);
    });
  }

  async detach(tabId: number): Promise<void> {
    const attachment = this.attachments.get(tabId);
    if (attachment === undefined) {
      return;
    }
    this.attachments.delete(tabId);
    attachment.attached = false;
    await this.detachQuietly(tabId);
  }

  /**
   * The tab is about to show a page that the agent must not touch. Everything is sent in the
   * current tick, because the page can commit before any answer arrives. Detaching alone already
   * ends all planted state; the explicit removal covers a detach that Chrome does not answer.
   */
  async isolate(tabId: number): Promise<void> {
    const attachment = this.attachments.get(tabId);
    if (attachment === undefined) {
      return;
    }
    for (const [sessionId, journal] of attachment.children) {
      this.purge({ tabId, sessionId }, journal);
    }
    attachment.children.clear();
    this.purge({ tabId }, attachment.journal, attachment.scriptIds);
    await this.detach(tabId);
  }

  /** The same for one child target, whose tab stays under control. */
  isolateChild(tabId: number, sessionId: string, parentId: string | undefined): void {
    const children = this.attachments.get(tabId)?.children;
    const journal = children?.get(sessionId);
    if (journal !== undefined) {
      this.purge({ tabId, sessionId }, journal);
      children?.delete(sessionId);
    }
    // Auto-attach may have paused the target, and it must load undisturbed.
    this.post({ tabId, sessionId }, "Runtime.runIfWaitingForDebugger", {});
    const parent = parentId === undefined ? { tabId } : { tabId, sessionId: parentId };
    this.post(parent, "Target.detachFromTarget", { sessionId });
  }

  forgetChild(tabId: number, sessionId: string): void {
    this.attachments.get(tabId)?.children.delete(sessionId);
  }

  private purge(
    target: Debuggee,
    journal: SetupJournal,
    scriptIds: ReadonlyMap<string, string> = new Map(),
  ): void {
    for (const { method, params } of journal.purge()) {
      const replayed = scriptIds.get(String(params.identifier));
      this.post(target, method, replayed === undefined ? params : { identifier: replayed });
    }
  }

  /** Send a command whose answer does not matter. */
  private post(target: Debuggee, method: string, params: JsonObject): void {
    this.api.debugger.sendCommand(target, method, params).catch(() => undefined);
  }

  async detachAll(): Promise<void> {
    await Promise.all([...this.attachments.keys()].map((tabId) => this.detach(tabId)));
  }

  /** Handle `chrome.debugger.onDetach`. */
  handleDetach(tabId: number, reason: string): void {
    const attachment = this.attachments.get(tabId);
    if (attachment === undefined || !attachment.attached) {
      return;
    }
    attachment.attached = false;
    attachment.children.clear();
    // "canceled_by_user" is the owner pressing Cancel in Chrome's debugging bar: a stop request.
    if (reason === "canceled_by_user" || !this.listener.mayReattach(tabId)) {
      this.lose(tabId, attachment, reason);
      return;
    }
    attachment.ready = this.restore(tabId, attachment);
    attachment.ready.catch((error: unknown) => {
      this.lose(tabId, attachment, describeError(error));
    });
  }

  private lose(tabId: number, attachment: Attachment, reason: string): void {
    if (this.attachments.get(tabId) === attachment) {
      this.attachments.delete(tabId);
      this.listener.onLost(tabId, reason);
    }
  }

  private async restore(tabId: number, attachment: Attachment): Promise<void> {
    if (!attachment.journal.complete) {
      throw new ExtensionError("browser_unavailable", "page setup is too large to restore");
    }
    let lastError: unknown;
    while (attachment.limiter.tryAcquire(this.now())) {
      if (this.attachments.get(tabId) !== attachment || !this.listener.mayReattach(tabId)) {
        throw new ExtensionError("browser_unavailable", "access to the tab ended");
      }
      try {
        await this.connect(tabId, attachment);
        return;
      } catch (error) {
        lastError = error;
      }
    }
    throw lastError ?? new ExtensionError("browser_unavailable", "tab keeps detaching");
  }

  private async connect(tabId: number, attachment: Attachment): Promise<void> {
    if (this.listener.isAgentTab(tabId)) {
      await this.stripForeignFrames(tabId);
    }
    try {
      await withTimeout(
        this.api.debugger.attach({ tabId }, DEBUGGER_VERSION),
        ATTACH_TIMEOUT_MS,
        "debugger attach",
      );
      await withTimeout(this.replay(tabId, attachment), REPLAY_TIMEOUT_MS, "setup replay");
    } catch (error) {
      // Also covers an attach that succeeds only after its deadline.
      await this.detachQuietly(tabId);
      throw error;
    }
    // Access may have been revoked while Chrome was attaching.
    if (this.attachments.get(tabId) !== attachment) {
      await this.detachQuietly(tabId);
      throw new ExtensionError("browser_unavailable", "access to the tab ended");
    }
    attachment.attached = true;
  }

  private async replay(tabId: number, attachment: Attachment): Promise<void> {
    for (const { method, params, identifier } of attachment.journal.entries) {
      // The tab may be isolated or released while a previous command is running.
      if (this.attachments.get(tabId) !== attachment) {
        throw new ExtensionError("browser_unavailable", "access to the tab ended");
      }
      const result = await this.api.debugger.sendCommand({ tabId }, method, params);
      const replayed = result?.identifier;
      if (identifier !== undefined && typeof replayed === "string") {
        attachment.scriptIds.set(identifier, replayed);
      }
    }
  }

  private async dispatch(
    tabId: number,
    attachment: Attachment,
    cdpSessionId: string | undefined,
    method: string,
    params: JsonObject,
  ): Promise<JsonObject> {
    const target: Debuggee =
      cdpSessionId === undefined ? { tabId } : { tabId, sessionId: cdpSessionId };
    const journal =
      cdpSessionId === undefined
        ? attachment.journal
        : childJournal(attachment.children, cdpSessionId);
    // Network events announce redirects, which `webNavigation` reports only after they committed.
    if (method === "Network.disable" && journal.watched) {
      return {};
    }
    if (PERSISTENT.has(method) && !journal.watched) {
      this.post(target, "Network.enable", journal.watch());
    }
    const identifier = cdpSessionId === undefined ? params.identifier : undefined;
    const replayed =
      typeof identifier === "string" ? attachment.scriptIds.get(identifier) : undefined;
    const sent = replayed === undefined ? params : { ...params, identifier: replayed };
    let result: JsonObject | undefined;
    try {
      result = await this.api.debugger.sendCommand(target, method, sent);
    } catch (error) {
      throw new ExtensionError("cdp_error", describeError(error));
    }
    journal.record(method, params, result);
    return result ?? {};
  }

  private async stripForeignFrames(tabId: number): Promise<void> {
    try {
      await withTimeout(
        this.api.scripting.executeScript({
          target: { tabId },
          world: "ISOLATED",
          func: removeForeignExtensionFrames,
          args: [this.api.runtime.getURL("")],
        }),
        ATTACH_TIMEOUT_MS,
        "frame cleanup",
      );
    } catch {
      // Pages without script access, such as about:blank, cannot contain such a frame.
    }
  }

  private async detachQuietly(tabId: number): Promise<void> {
    try {
      await withTimeout(this.api.debugger.detach({ tabId }), DETACH_TIMEOUT_MS, "debugger detach");
    } catch {
      // Already detached, or Chrome does not answer. Either way no further command is sent.
    }
  }
}
