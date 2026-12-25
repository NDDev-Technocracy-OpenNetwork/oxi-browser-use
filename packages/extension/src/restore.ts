// Owns every `chrome.debugger` attachment. When Chrome drops one, it reattaches within strict
// limits and replays the setup commands, so the agent's page state survives.

import type { ChromeApi, Debuggee } from "./chrome.ts";
import type { JsonObject } from "./protocol.ts";
import { describeError, ExtensionError, isObject } from "./protocol.ts";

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

/**
 * Distinguish Chrome errors proving the debugger is already detached (or the tab is gone)
 * from timeouts or unexpected detach failures where debugger state remains unconfirmed.
 */
export function isAlreadyDetachedError(error: unknown): boolean {
  if (error instanceof ExtensionError && error.code === "timeout") {
    return false;
  }
  const message = describeError(error).toLowerCase();
  return (
    message.includes("not attached") ||
    message.includes("no tab with") ||
    message.includes("no target with") ||
    message.includes("target closed")
  );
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

/** Commands whose effect reaches documents and frames that the tab has not opened yet. */
const GUARDED = new Set([...ACCUMULATING, "Fetch.enable", "Target.setAutoAttach"]);

const REPLACING = new Set([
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

/** Match a `urlPattern` of the Fetch domain: `*`, `?`, and a backslash that escapes them. */
function matchesPattern(url: string, pattern: string): boolean {
  let u = 0;
  let p = 0;
  let starP = -1;
  let starU = 0;
  while (u < url.length) {
    const ch = pattern[p];
    if (ch === "*") {
      starP = p;
      p += 1;
      starU = u;
      continue;
    }
    if (ch === "?") {
      p += 1;
      u += 1;
      continue;
    }
    const escaped = ch === "\\" && p + 1 < pattern.length;
    const literal = escaped ? pattern[p + 1] : ch;
    if (literal !== undefined && url[u] === literal) {
      p += escaped ? 2 : 1;
      u += 1;
    } else if (starP !== -1) {
      starU += 1;
      u = starU;
      p = starP + 1;
    } else {
      return false;
    }
  }
  while (pattern[p] === "*") {
    p += 1;
  }
  return p === pattern.length;
}

/**
 * Request interception of one debugger session. Chrome keeps one set of patterns per session, so
 * the ones of the agent are merged with a guard: documents of protected hosts stay paused until
 * the extension has removed what the agent planted. Events alone would lose that race against a
 * fast server.
 */
export class Interception {
  /** Parameters of the agent's own `Fetch.enable`. */
  agent: JsonObject | undefined;
  guarded = false;
  /** When true (borrowed owner tabs), pause every `Document` request regardless of `domains`. */
  guardAllDocuments = false;

  /** The command that puts the current state into effect. */
  command(domains: readonly string[]): { method: string; params: JsonObject } {
    // Borrowed owner tabs guard every Document request so redirects leaving `allowed_origin`
    // pause before commit even when `protectedDomains` is empty.
    const guard = this.guardAllDocuments
      ? [{ urlPattern: "*", resourceType: "Document" }]
      : this.guarded
        ? domains.map((domain) => ({ urlPattern: `*${domain}*`, resourceType: "Document" }))
        : [];
    const own = this.agentPatterns;
    if (this.agent === undefined && guard.length === 0) {
      return { method: "Fetch.disable", params: {} };
    }
    // Without patterns Chrome pauses every request, which includes the guarded ones.
    const patterns = this.agent !== undefined && own.length === 0 ? [] : [...own, ...guard];
    return {
      method: "Fetch.enable",
      params: { ...this.agent, ...(patterns.length === 0 ? {} : { patterns }) },
    };
  }

  isActive(domains: readonly string[]): boolean {
    return this.command(domains).method === "Fetch.enable";
  }

  /** Whether the agent asked for a paused request, or only the guard did. */
  wants(params: JsonObject): boolean {
    if (this.agent === undefined) {
      return false;
    }
    const { request, resourceType, responseStatusCode, responseErrorReason } = params;
    const own = this.agentPatterns;
    // The guard never pauses responses.
    if (own.length === 0 || (responseStatusCode ?? responseErrorReason) !== undefined) {
      return true;
    }
    const url = isObject(request) ? String(request.url) : "";
    return own.some(
      (pattern) =>
        pattern.requestStage !== "Response" &&
        (pattern.resourceType ?? resourceType) === resourceType &&
        matchesPattern(url, String(pattern.urlPattern ?? "*")),
    );
  }

  private get agentPatterns(): JsonObject[] {
    const patterns = this.agent?.patterns;
    return Array.isArray(patterns) ? patterns.filter(isObject) : [];
  }
}

/** Bounded record of the commands that put one tab into its current state. */
export class SetupJournal {
  private commands: SetupCommand[] = [];
  private bytes = 0;
  private overflowed = false;
  readonly interception = new Interception();

  get entries(): readonly SetupCommand[] {
    return this.commands;
  }

  /** A partial replay would silently change page behavior, so an overflow forbids replaying. */
  get complete(): boolean {
    return !this.overflowed;
  }

  /**
   * Forget recorded setup commands and return undo commands for planted scripts and bindings
   * without disabling Fetch yet, so a paused navigation can continue before detaching.
   */
  purgePlanted(): { method: string; params: JsonObject }[] {
    const undo: { method: string; params: JsonObject }[] = [];
    for (const { method, params, identifier } of this.commands) {
      if (identifier !== undefined) {
        undo.push({ method: "Page.removeScriptToEvaluateOnNewDocument", params: { identifier } });
      } else if (method === "Runtime.addBinding") {
        undo.push({ method: "Runtime.removeBinding", params: { name: params.name } });
      }
    }
    this.commands = [];
    this.bytes = 0;
    return undo;
  }

  /**
   * Forget everything, so nothing can be replayed, and return the commands that take back what
   * would act on the next document.
   */
  purge(domains: readonly string[]): { method: string; params: JsonObject }[] {
    const undo = this.purgePlanted();
    // Last, because it lets paused requests go on.
    if (this.interception.isActive(domains)) {
      undo.push({ method: "Fetch.disable", params: {} });
    }
    this.interception.guarded = false;
    this.interception.guardAllDocuments = false;
    this.interception.agent = undefined;
    return undo;
  }

  record(method: string, params: JsonObject, result: JsonObject | undefined): void {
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
  /** True once a strict detach started until Chrome confirms detachment. */
  detaching: boolean;
  /** True when a strict detach timed out or failed and still awaits confirmation. */
  detachUnconfirmed: boolean;
  /** Deduplicates concurrent `detachStrict` calls on the same attachment. */
  detachInFlight: Promise<void> | undefined;
}

function childJournal(children: Map<string, SetupJournal>, sessionId: string): SetupJournal {
  const journal = children.get(sessionId) ?? new SetupJournal();
  children.set(sessionId, journal);
  return journal;
}

export interface SupervisorListener {
  /** True only for tabs this extension created. Personal tabs are never modified. */
  isAgentTab(tabId: number): boolean;
  /** True for task-scoped borrowed owner tabs, whose Document requests are always guarded. */
  isBorrowedTab(tabId: number): boolean;
  /** Access to the tab still exists, so a dropped attachment may be restored. */
  mayReattach(tabId: number): boolean;
  /** The attachment is gone for good. */
  onLost(tabId: number, reason: string): void;
}

export class DebuggerSupervisor {
  private readonly api: ChromeApi;
  private readonly listener: SupervisorListener;
  private readonly now: () => number;
  private readonly detachTimeoutMs: number;
  private readonly attachments = new Map<number, Attachment>();
  private protectedDomains: readonly string[] = [];

  constructor(
    api: ChromeApi,
    listener: SupervisorListener,
    now: () => number = Date.now,
    detachTimeoutMs = DETACH_TIMEOUT_MS,
  ) {
    this.api = api;
    this.listener = listener;
    this.now = now;
    this.detachTimeoutMs = detachTimeoutMs;
  }

  isAttached(tabId: number): boolean {
    return this.attachments.get(tabId)?.attached === true;
  }

  hasAttachment(tabId: number): boolean {
    return this.attachments.has(tabId);
  }

  attach(tabId: number): Promise<void> {
    const existing = this.attachments.get(tabId);
    if (existing !== undefined) {
      if (existing.detaching) {
        return Promise.reject(
          new ExtensionError("cleanup_unconfirmed", "debugger detach is pending confirmation"),
        );
      }
      return existing.ready;
    }
    const attachment: Attachment = {
      journal: new SetupJournal(),
      children: new Map(),
      limiter: new ReattachLimiter(),
      scriptIds: new Map(),
      ready: Promise.resolve(),
      attached: false,
      detaching: false,
      detachUnconfirmed: false,
      detachInFlight: undefined,
    };
    if (this.listener.isBorrowedTab(tabId)) {
      attachment.journal.interception.guardAllDocuments = true;
      attachment.journal.interception.guarded = true;
    }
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
    if (attachment?.attached === true && !attachment.detaching) {
      return this.dispatch(tabId, attachment, cdpSessionId, method, params);
    }
    return this.attach(tabId).then(() => {
      const current = this.attachments.get(tabId);
      if (current === undefined || !current.attached || current.detaching) {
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
    attachment.detaching = true;
    await this.detachQuietly(tabId);
  }

  /**
   * Detach `chrome.debugger` and require Chrome confirmation (or an error proving the debugger
   * is already detached / the tab no longer exists). Even when in-memory `attachments` is empty
   * (for example after an MV3 service-worker restart), still probes Chrome via `debugger.detach`
   * under `detachTimeoutMs`. Throws `cleanup_unconfirmed` on timeout or unexpected detach errors,
   * leaving the attachment pending so retries call `detach` again or `onDetach` confirms it.
   */
  async detachStrict(tabId: number): Promise<void> {
    let attachment = this.attachments.get(tabId);
    if (attachment === undefined) {
      attachment = {
        journal: new SetupJournal(),
        children: new Map(),
        limiter: new ReattachLimiter(),
        scriptIds: new Map(),
        ready: Promise.resolve(),
        attached: false,
        detaching: true,
        detachUnconfirmed: false,
        detachInFlight: undefined,
      };
      this.attachments.set(tabId, attachment);
    }
    if (attachment.detachInFlight !== undefined) {
      return attachment.detachInFlight;
    }
    attachment.attached = false;
    attachment.detaching = true;
    const targetAttachment = attachment;
    const attempt = (async () => {
      try {
        await withTimeout(
          this.api.debugger.detach({ tabId }),
          this.detachTimeoutMs,
          "debugger detach",
        );
      } catch (error) {
        if (this.attachments.get(tabId) !== targetAttachment) {
          // Chrome already confirmed detachment via `chrome.debugger.onDetach` while detach waited.
          return;
        }
        if (!isAlreadyDetachedError(error)) {
          targetAttachment.detachUnconfirmed = true;
          throw new ExtensionError(
            "cleanup_unconfirmed",
            `debugger detach unconfirmed: ${describeError(error)}`,
          );
        }
      }
      if (this.attachments.get(tabId) === targetAttachment) {
        this.attachments.delete(tabId);
      }
    })().finally(() => {
      if (targetAttachment.detachInFlight === attempt) {
        targetAttachment.detachInFlight = undefined;
      }
    });
    targetAttachment.detachInFlight = attempt;
    return attempt;
  }

  /** Replace the hosts whose documents wait for the extension. */
  protect(domains: readonly string[]): void {
    if (domains.join() === this.protectedDomains.join()) {
      return;
    }
    this.protectedDomains = domains;
    for (const [tabId, attachment] of this.attachments) {
      if (attachment.attached) {
        this.intercept({ tabId }, attachment.journal);
        for (const [sessionId, journal] of attachment.children) {
          this.intercept({ tabId, sessionId }, journal);
        }
      }
    }
  }

  /** Whether the agent, and not only the guard, paused this request. */
  wantsRequest(tabId: number, sessionId: string | undefined, params: JsonObject): boolean {
    const attachment = this.attachments.get(tabId);
    const journal =
      sessionId === undefined ? attachment?.journal : attachment?.children.get(sessionId);
    return journal?.interception.wants(params) === true;
  }

  private intercept(target: Debuggee, journal: SetupJournal): void {
    if (journal.interception.guarded || journal.interception.guardAllDocuments) {
      const { method, params } = journal.interception.command(this.protectedDomains);
      this.post(target, method, params);
    }
  }

  /**
   * Remove planted scripts and bindings synchronously while keeping Fetch enabled so a paused
   * owner navigation can be continued cleanly before detaching the debugger.
   */
  purgePlanted(tabId: number): void {
    const attachment = this.attachments.get(tabId);
    if (attachment === undefined) {
      return;
    }
    for (const [sessionId, journal] of attachment.children) {
      this.sendUndo({ tabId, sessionId }, journal.purgePlanted());
    }
    this.sendUndo({ tabId }, attachment.journal.purgePlanted(), attachment.scriptIds);
  }

  /** The same for one child session before continuing its paused request and hiding it. */
  purgeChildPlanted(tabId: number, sessionId: string): void {
    const journal = this.attachments.get(tabId)?.children.get(sessionId);
    if (journal !== undefined) {
      this.sendUndo({ tabId, sessionId }, journal.purgePlanted());
    }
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

  /**
   * Synchronously purge any tracked planted state and require Chrome to confirm
   * `chrome.debugger.detach` (even when in-memory attachments are empty after an MV3 service
   * worker restart). Throws `cleanup_unconfirmed` if detachment cannot be confirmed.
   */
  async isolateStrict(tabId: number): Promise<void> {
    const attachment = this.attachments.get(tabId);
    if (attachment !== undefined) {
      for (const [sessionId, journal] of attachment.children) {
        this.purge({ tabId, sessionId }, journal);
      }
      attachment.children.clear();
      this.purge({ tabId }, attachment.journal, attachment.scriptIds);
    }
    await this.detachStrict(tabId);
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
    this.sendUndo(target, journal.purge(this.protectedDomains), scriptIds);
  }

  private sendUndo(
    target: Debuggee,
    commands: readonly { method: string; params: JsonObject }[],
    scriptIds: ReadonlyMap<string, string> = new Map(),
  ): void {
    for (const { method, params } of commands) {
      const replayed = scriptIds.get(String(params.identifier));
      this.post(target, method, replayed === undefined ? params : { identifier: replayed });
    }
  }

  /** Send a command whose answer does not matter. */
  private post(target: Debuggee, method: string, params: JsonObject): void {
    this.api.debugger.sendCommand(target, method, params).catch(() => undefined);
  }

  async detachAll(): Promise<void> {
    await Promise.all(
      [...this.attachments.entries()]
        .filter(([, attachment]) => !attachment.detachUnconfirmed)
        .map(([tabId]) => this.detach(tabId)),
    );
  }

  /** Handle `chrome.debugger.onDetach`. */
  handleDetach(tabId: number, reason: string): void {
    const attachment = this.attachments.get(tabId);
    if (attachment === undefined) {
      return;
    }
    if (attachment.detaching) {
      const unconfirmed = attachment.detachUnconfirmed;
      this.attachments.delete(tabId);
      if (unconfirmed) {
        this.listener.onLost(tabId, reason);
      }
      return;
    }
    if (!attachment.attached) {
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
    if (this.attachments.get(tabId) !== attachment || attachment.detaching) {
      await this.detachQuietly(tabId);
      throw new ExtensionError("browser_unavailable", "access to the tab ended");
    }
    attachment.attached = true;
  }

  private async replay(tabId: number, attachment: Attachment): Promise<void> {
    if (this.listener.isBorrowedTab(tabId)) {
      attachment.journal.interception.guardAllDocuments = true;
      attachment.journal.interception.guarded = true;
    }
    // First, so no replayed script or navigation can meet a disallowed page.
    if (attachment.journal.interception.isActive(this.protectedDomains)) {
      const { method, params } = attachment.journal.interception.command(this.protectedDomains);
      await this.api.debugger.sendCommand({ tabId }, method, params);
    }
    for (const { method, params, identifier } of attachment.journal.entries) {
      // The tab may be isolated or released while a previous command is running.
      if (this.attachments.get(tabId) !== attachment || attachment.detaching) {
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
    const { interception } = journal;
    const borrowed = this.listener.isBorrowedTab(tabId);
    if (borrowed && !interception.guardAllDocuments) {
      interception.guardAllDocuments = true;
      interception.guarded = true;
      if (method !== "Fetch.enable" && method !== "Fetch.disable") {
        this.intercept(target, journal);
      }
    } else if (GUARDED.has(method) && !interception.guarded) {
      interception.guarded = true;
      if (
        method !== "Fetch.enable" &&
        (this.protectedDomains.length > 0 || interception.guardAllDocuments)
      ) {
        this.intercept(target, journal);
      }
    }
    if (method === "Fetch.enable" || method === "Fetch.disable") {
      return this.setInterception(
        target,
        interception,
        method === "Fetch.enable" ? params : undefined,
      );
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

  private async setInterception(
    target: Debuggee,
    interception: Interception,
    agent: JsonObject | undefined,
  ): Promise<JsonObject> {
    const previous = interception.agent;
    interception.agent = agent;
    const { method, params } = interception.command(this.protectedDomains);
    try {
      return (await this.api.debugger.sendCommand(target, method, params)) ?? {};
    } catch (error) {
      if (interception.agent === agent) {
        interception.agent = previous;
      }
      throw new ExtensionError("cdp_error", describeError(error));
    }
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
      await withTimeout(
        this.api.debugger.detach({ tabId }),
        this.detachTimeoutMs,
        "debugger detach",
      );
    } catch {
      // Already detached, or Chrome does not answer. Either way no further command is sent.
    }
  }
}
