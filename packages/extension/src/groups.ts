// Strict tab ownership. A tab belongs to a session only when this extension created it, or when a
// page inside such a tab opened it. The proof lives in `storage.session`, which Chrome clears when
// the browser restarts, so restored groups can never be mistaken for owned ones.

import type { ChromeApi, ChromeTab, ChromeTabGroup } from "./chrome.ts";
import type { OwnerTabAuditEntry } from "./contract.generated.ts";
import {
  BROWSER_INTERNAL_URL_PREFIXES,
  MAX_OWNER_TAB_AUDIT_ENTRIES,
  MAX_SESSIONS_PER_PROFILE,
  MAX_TABS_PER_SESSION,
} from "./contract.generated.ts";
import {
  clampOwnerTabTtlSecs,
  matchesOwnerTabUrl,
  normalizeUrlPrefix,
  parseAllowedOrigin,
  validateOwnerTabPurpose,
} from "./policy.ts";
import type {
  CleanupReportMessage,
  OwnerReviewGroup,
  OwnershipProof,
  OwnerTabAttachRequest,
} from "./protocol.ts";
import { ExtensionError, isObject } from "./protocol.ts";
import { isAlreadyDetachedError, withTimeout } from "./restore.ts";

const SESSION_KEY = "ownedGroups";
const REVIEW_KEY = "ownerReview";
const TOMBSTONE_KEY = "closedTabTombstones";
const PENDING_DISCARD_KEY = "pendingDiscardTabs";
const ANCHOR_KEY = "groupAnchors";
const BORROWED_KEY = "ownerBorrowedLeases";
const AUDIT_KEY = "ownerTabAudit";
export const OWNER_LEASE_ALARM = "owner-lease-sweep";
const OWNER_LEASE_ALARM_MINUTES = 0.5;
const BORROWED_BADGE_COLOR = "#b3261e";
const NO_GROUP = -1;
const MAX_ANCHORS = 128;
const MAX_PENDING_DISCARDS = MAX_SESSIONS_PER_PROFILE * MAX_TABS_PER_SESSION;
const MAX_TITLE_LENGTH = 40;
const API_TIMEOUT_MS = 5_000;
const REMOVE_TIMEOUT_MS = 3_000;
const RETRIES = 5;
const RETRY_DELAY_MS = 100;
/** How long a removed tab is remembered. Chrome reports the popups of a page asynchronously. */
export const TOMBSTONE_TTL_MS = 15_000;
const GROUP_COLORS = "grey blue red yellow green pink purple cyan orange".split(" ");

function normalizeTabUrl(rawUrl: string | undefined): string {
  if (rawUrl === undefined) {
    return "";
  }
  return Array.from(rawUrl)
    .filter((char) => char > " ")
    .join("")
    .toLowerCase();
}

/** Whether `rawUrl` is a browser-internal or new-tab URL that web pages cannot open via `window.open`. */
export function isBrowserInternalUrl(rawUrl: string | undefined): boolean {
  const normalized = normalizeTabUrl(rawUrl);
  return BROWSER_INTERNAL_URL_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}

/** Whether either `pendingUrl` or `url` on `tab` points to a browser-internal or new-tab page. */
export function isBrowserInternalTab(tab: Pick<ChromeTab, "url" | "pendingUrl">): boolean {
  return isBrowserInternalUrl(tab.pendingUrl) || isBrowserInternalUrl(tab.url);
}

function isBlankPopupUrl(rawUrl: string | undefined): boolean {
  const normalized = normalizeTabUrl(rawUrl);
  return normalized === "" || normalized === "about:blank";
}

function isBlankTab(tab: Pick<ChromeTab, "url" | "pendingUrl">): boolean {
  return isBlankPopupUrl(tab.pendingUrl) && isBlankPopupUrl(tab.url);
}

/**
 * Browser-initiated blank tabs (such as CDP `Target.createTarget({ url: "about:blank" })` or
 * `chrome.tabs.create({ url: "about:blank" })`) fire `tabs.onCreated` with `status: "loading"`,
 * `url: ""`, and `pendingUrl: "about:blank"`, and can inherit `openerTabId` from the active tab
 * without ever firing `webNavigation.onCreatedNavigationTarget`. Genuine page-initiated
 * `window.open(...)` popups report `status: "complete"` with no `pendingUrl` and also emit
 * `webNavigation.onCreatedNavigationTarget`.
 */
function isBrowserCreatedLoadingBlankTab(
  tab: Pick<ChromeTab, "status" | "url" | "pendingUrl">,
): boolean {
  return (
    tab.status === "loading" &&
    normalizeTabUrl(tab.url) === "" &&
    normalizeTabUrl(tab.pendingUrl) === "about:blank"
  );
}

interface OwnedTab {
  id: number;
  /** Popup windows cannot hold tab groups; their tabs are owned without one. */
  grouped: boolean;
}

interface SessionGroup {
  readonly sessionId: string;
  readonly reclaimDigest: string;
  readonly title: string;
  readonly color: string;
  readonly useTabGroups: boolean;
  groupId: number;
  tabs: OwnedTab[];
  /** Set once cleanup started: no command, popup, or regrouping can use the session any more. */
  closing: boolean;
}

export interface OpenSessionOptions {
  /** Opt in to Chrome tab groups (default `false` to prevent Saved Tab Group ghosts). */
  readonly useTabGroups?: boolean;
}

function isOwnedInChrome(
  tab: Pick<OwnedTab, "grouped">,
  expectedGroupId: number,
  live: Pick<ChromeTab, "groupId" | "pinned">,
): boolean {
  if (live.pinned === true) {
    return false;
  }
  return tab.grouped ? live.groupId === expectedGroupId : live.groupId === NO_GROUP;
}

/** Survives a browser restart. Identifies a restored group, but proves no ownership of its tabs. */
interface GroupAnchor {
  readonly title: string;
  readonly reclaimDigest: string;
}

interface ReviewGroup extends GroupAnchor {
  readonly groupId: number;
}

export interface SessionTitle {
  readonly id: string;
  readonly title: string;
}

export interface ClosedSessionResult {
  readonly sessionId: string;
  readonly closedTabs: number[];
  readonly survivingTabs: number[];
}

export interface CleanupRetryResult {
  readonly closedTabs: number[];
  readonly survivingTabs: number[];
}

interface ClosedTabTombstone {
  readonly tabId: number;
  readonly expiresAt: number;
  readonly groupId?: number;
}

interface PendingDiscardTab {
  readonly tabId: number;
  readonly groupId: number;
}

type UngroupOwnedOutcome = "ungrouped" | "released_or_gone" | "failed";

type UngroupOwnedAttempt =
  | { readonly status: "ungrouped" }
  | { readonly status: "released_or_gone"; readonly live: boolean }
  | { readonly status: "failed"; readonly error: unknown };

/** Ephemeral evidence from adoption. Never persist it or use it to claim another tab. */
export interface PopupSource {
  readonly tabId: number;
  readonly signal: "navigation" | "tab";
  readonly destination: string;
  childCurrent(): boolean;
  openerCurrent(): boolean;
}

export interface GroupListener {
  /** A page in an owned tab opened another tab, which now belongs to the same session. */
  onAdopted(sessionId: string, tab: ChromeTab, source: PopupSource): void;
  /** An owned tab was closed, or the owner moved it out of the group. */
  onReleased(sessionId: string, tabId: number): void;
  /** A pin or group change took a tab out of session ownership. */
  onClaimed?(sessionId: string, tabId: number): void;
  onReplaced(sessionId: string, oldTabId: number, newTabId: number): void;
  /** A closing session or discarded popup left surviving tabs that need a bounded cleanup retry. */
  onCleanupBacklog?(): void;
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** An empty generation is allowed after a host crash, when only the digest is still known. */
async function isConsistent(proof: OwnershipProof): Promise<boolean> {
  return (
    /^[0-9a-f]{64}$/.test(proof.reclaimDigest) &&
    (proof.generation === "" || (await sha256Hex(proof.generation)) === proof.reclaimDigest)
  );
}

/** Label of a session on its tab group and in the popup. */
export function groupTitle(title: string, digest: string): string {
  const clean = title.replace(/\s+/g, " ").trim().slice(0, MAX_TITLE_LENGTH);
  return `${clean || "agent"} · ${digest.slice(0, 8)}`;
}

function isSessionGroup(value: unknown): value is SessionGroup {
  return isObject(value) && typeof value.sessionId === "string" && Array.isArray(value.tabs);
}

function isAnchor(value: unknown): value is GroupAnchor {
  return (
    isObject(value) && typeof value.title === "string" && typeof value.reclaimDigest === "string"
  );
}

function isReview(value: unknown): value is ReviewGroup {
  return isAnchor(value) && typeof (value as { groupId?: unknown }).groupId === "number";
}

function isTombstone(value: unknown): value is ClosedTabTombstone {
  return (
    isObject(value) &&
    typeof value.tabId === "number" &&
    Number.isSafeInteger(value.tabId) &&
    typeof value.expiresAt === "number" &&
    Number.isFinite(value.expiresAt) &&
    (value.groupId === undefined ||
      (typeof value.groupId === "number" && Number.isSafeInteger(value.groupId)))
  );
}

function isPendingDiscard(value: unknown): value is PendingDiscardTab {
  return (
    isObject(value) &&
    typeof value.tabId === "number" &&
    Number.isSafeInteger(value.tabId) &&
    typeof value.groupId === "number" &&
    Number.isSafeInteger(value.groupId)
  );
}

function listOf<T>(value: unknown, guard: (entry: unknown) => entry is T): T[] {
  return Array.isArray(value) ? value.filter(guard) : [];
}

function tabIdOf(tab: ChromeTab): number {
  if (tab.id === undefined) {
    throw new ExtensionError("browser_error", "Chrome returned a tab without an ID");
  }
  return tab.id;
}

export class GroupRegistry {
  private readonly api: ChromeApi;
  private readonly listener: GroupListener;
  private readonly sessions = new Map<string, SessionGroup>();
  private anchors: GroupAnchor[] = [];
  private anchorsDirty = false;
  private review: ReviewGroup[] = [];
  private queue: Promise<unknown> = Promise.resolve();
  private readonly now: () => number;
  /** Removed agent tabs and when to forget them. A popup of such a tab has no session to join. */
  private readonly recentlyClosedTabs = new Map<
    number,
    { readonly expiresAt: number; readonly groupId: number }
  >();
  /**
   * Late popups discarded via `recentlyClosedTabs` whose cleanup failed transiently.
   * Stored strictly in `storage.session` (never `storage.local`) so browser restarts clear it.
   */
  private readonly pendingDiscards = new Map<number, number>();
  private readonly adopting = new WeakSet<OwnedTab>();

  isAdopting(tabId: number): boolean {
    const tab = this.sessions.get(this.sessionOf(tabId) ?? "")?.tabs.find((t) => t.id === tabId);
    return tab !== undefined && this.adopting.has(tab);
  }

  constructor(api: ChromeApi, listener: GroupListener, now: () => number = Date.now) {
    this.api = api;
    this.listener = listener;
    this.now = now;
  }

  get activeCount(): number {
    return this.sessions.size;
  }

  get titles(): SessionTitle[] {
    return [...this.sessions.values()].map(({ sessionId, title }) => ({ id: sessionId, title }));
  }

  get reviewCount(): number {
    return this.review.length;
  }

  /** Whether any closing session or tombstone-discarded popup still has tabs awaiting cleanup retry. */
  hasCleanupBacklog(): boolean {
    if (this.pendingDiscards.size > 0) {
      return true;
    }
    for (const session of this.sessions.values()) {
      if (session.closing) {
        return true;
      }
    }
    return false;
  }

  owns(sessionId: string, tabId: number): boolean {
    const session = this.sessions.get(sessionId);
    return session?.closing === false && session.tabs.some((tab) => tab.id === tabId);
  }

  ownsLiveTab(sessionId: string, tab: ChromeTab): boolean {
    const session = this.sessions.get(sessionId);
    if (session === undefined || session.closing) return false;
    const owned = session.tabs.find((entry) => entry.id === tab.id);
    return owned !== undefined && isOwnedInChrome(owned, session.groupId, tab);
  }

  sessionOf(tabId: number): string | undefined {
    for (const session of this.sessions.values()) {
      if (session.tabs.some((tab) => tab.id === tabId)) {
        return session.sessionId;
      }
    }
    return undefined;
  }

  tabIds(sessionId: string): number[] {
    return this.sessions.get(sessionId)?.tabs.map((tab) => tab.id) ?? [];
  }

  /** Session IDs backed by positively verified `storage.session` proofs in this browser run. */
  sessionIds(): string[] {
    return [...this.sessions.keys()];
  }

  /** Load proofs after a service worker start and quarantine groups that have none. */
  load(): Promise<void> {
    return this.exclusive(async () => {
      const [session, local] = await Promise.all([
        this.call(
          this.api.storage.session.get([
            SESSION_KEY,
            REVIEW_KEY,
            TOMBSTONE_KEY,
            PENDING_DISCARD_KEY,
          ]),
        ),
        this.call(this.api.storage.local.get(ANCHOR_KEY)),
      ]);
      this.anchors = listOf(local[ANCHOR_KEY], isAnchor);
      this.review = listOf(session[REVIEW_KEY], isReview);
      this.recentlyClosedTabs.clear();
      const now = this.now();
      for (const entry of listOf(session[TOMBSTONE_KEY], isTombstone)) {
        if (entry.expiresAt > now) {
          this.recentlyClosedTabs.set(entry.tabId, {
            expiresAt: entry.expiresAt,
            groupId: entry.groupId ?? NO_GROUP,
          });
        }
      }
      const allTabs = await this.call(this.api.tabs.query({}));
      const liveTabOf = new Map(allTabs.map((tab) => [tab.id, tab]));
      this.pendingDiscards.clear();
      const rawDiscards = session[PENDING_DISCARD_KEY];
      if (Array.isArray(rawDiscards)) {
        for (const entry of rawDiscards) {
          const parsed = isPendingDiscard(entry)
            ? entry
            : typeof entry === "number" && Number.isSafeInteger(entry)
              ? { tabId: entry, groupId: NO_GROUP }
              : undefined;
          if (parsed === undefined) {
            continue;
          }
          const liveTab = liveTabOf.get(parsed.tabId);
          if (liveTab === undefined || liveTab.pinned === true) {
            continue;
          }
          if (
            parsed.groupId === NO_GROUP
              ? liveTab.groupId === NO_GROUP
              : liveTab.groupId === parsed.groupId
          ) {
            this.recordPendingDiscard(parsed.tabId, parsed.groupId);
          }
        }
      }
      this.sessions.clear();
      for (const group of listOf(session[SESSION_KEY], isSessionGroup)) {
        const normalized: SessionGroup = {
          sessionId: group.sessionId,
          reclaimDigest: group.reclaimDigest,
          title: group.title,
          color: group.color,
          useTabGroups: group.useTabGroups === true,
          groupId: group.groupId,
          closing: group.closing === true,
          tabs: group.tabs.filter((tab) => {
            const liveTab = liveTabOf.get(tab.id);
            return liveTab !== undefined && isOwnedInChrome(tab, group.groupId, liveTab);
          }),
        };
        if (normalized.closing && normalized.tabs.length === 0) {
          this.forget(normalized);
          continue;
        }
        this.sessions.set(normalized.sessionId, normalized);
      }
      const groups = await this.call(this.api.tabGroups.query({}));
      const live = new Set(groups.map((group) => group.id));
      this.review = this.review.filter((entry) => live.has(entry.groupId));
      for (const group of groups) {
        this.quarantine(group);
      }
      await this.save();
    });
  }

  open(
    proof: OwnershipProof,
    title: string,
    color: string,
    options?: OpenSessionOptions,
  ): Promise<{ groupId: number }> {
    return this.exclusive(async () => {
      if (proof.generation === "" || !(await isConsistent(proof))) {
        throw new ExtensionError("unauthorized_caller", "generation does not match its digest");
      }
      if (this.sessions.has(proof.sessionId)) {
        throw new ExtensionError("invalid_configuration", "session is already open");
      }
      if (this.sessions.size >= MAX_SESSIONS_PER_PROFILE) {
        throw new ExtensionError("browser_unavailable", "too many sessions on this profile");
      }
      const useTabGroups = options?.useTabGroups === true;
      const session: SessionGroup = {
        sessionId: proof.sessionId,
        reclaimDigest: proof.reclaimDigest,
        title: groupTitle(title, proof.reclaimDigest),
        color: GROUP_COLORS.includes(color) ? color : "blue",
        useTabGroups,
        groupId: NO_GROUP,
        tabs: [],
        closing: false,
      };
      this.sessions.set(session.sessionId, session);
      if (useTabGroups) {
        // Saved before the group exists: a crash must never leave a group nobody recognizes.
        this.anchors = [...this.anchors, session]
          .slice(-MAX_ANCHORS)
          .map((entry) => ({ title: entry.title, reclaimDigest: entry.reclaimDigest }));
        this.anchorsDirty = true;
      }
      try {
        await this.addTab(session, "about:blank");
      } catch (error) {
        await this.removeOwned(session).catch(() => undefined);
        if (session.tabs.length === 0) {
          this.forget(session);
        }
        await this.save().catch(() => undefined);
        throw error;
      }
      return { groupId: session.groupId };
    });
  }

  createTab(sessionId: string, url: string): Promise<ChromeTab> {
    return this.exclusive(async () => {
      const session = this.active(sessionId);
      if (session.tabs.length >= MAX_TABS_PER_SESSION) {
        throw new ExtensionError("browser_unavailable", "too many tabs in this session");
      }
      return this.addTab(session, url);
    });
  }

  /** Close one owned tab. Returns `false` when Chrome still reports it afterwards. */
  closeTab(sessionId: string, tabId: number): Promise<boolean> {
    return this.exclusive(async () => {
      const session = this.active(sessionId);
      const tab = (await this.liveTabs(session)).find((entry) => entry.id === tabId);
      if (tab === undefined) {
        if (session.tabs.some((entry) => entry.id === tabId)) {
          await this.drop(session, tabId);
        }
        throw new ExtensionError("unauthorized_caller", "tab does not belong to this session");
      }
      // Always, not only for the last tab: another tab can leave the group at any moment, and
      // removing the last grouped tab would leave a ghost in Chrome's saved tab groups.
      if (tab.grouped) {
        const outcome = await this.attemptUngroupOwnedTab(tabId, session.groupId);
        if (outcome.status === "released_or_gone") {
          await this.drop(session, tabId);
          if (outcome.live) {
            throw new ExtensionError("unauthorized_caller", "tab does not belong to this session");
          }
          return true;
        }
        if (outcome.status === "failed") {
          throw outcome.error;
        }
        tab.grouped = false;
        await this.save();
      }
      const live = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
      if (live === undefined) {
        await this.drop(session, tabId);
        return true;
      }
      if (live.pinned === true || live.groupId !== NO_GROUP) {
        await this.drop(session, tabId);
        throw new ExtensionError("unauthorized_caller", "tab does not belong to this session");
      }
      const { survivors, released } = await this.removeTabs([tabId], session.groupId);
      if (released.includes(tabId)) {
        await this.drop(session, tabId);
        throw new ExtensionError("unauthorized_caller", "tab does not belong to this session");
      }
      session.tabs = session.tabs.filter((entry) => entry.id !== tabId || survivors.length > 0);
      await this.save();
      if (survivors.length === 0) {
        this.listener.onReleased(sessionId, tabId);
      }
      return survivors.length === 0;
    });
  }

  /** Close (or release) every verified tab and report what Chrome still shows afterwards. */
  close(
    proof: OwnershipProof,
    keepTabs: boolean,
    beforeClose: (tabIds: number[]) => Promise<void>,
  ): Promise<CleanupReportMessage> {
    return this.exclusive(async () => {
      const session = await this.proven(proof);
      if (session === undefined) {
        return this.report(proof, [], await this.unproven(proof));
      }
      // Before the first await: from here on no command can reach the tabs again.
      session.closing = true;
      await this.save();
      const owned = await this.liveTabs(session);
      await beforeClose(owned.map((tab) => tab.id));
      if (keepTabs) {
        const grouped = owned.filter((tab) => tab.grouped);
        // Released tabs belong to the owner now, even if Chrome refuses to take the group away.
        for (const tab of grouped) {
          await this.ungroupOwnedTab(tab.id, session.groupId).catch(() => undefined);
        }
        this.forget(session);
        await this.save();
        return this.report(proof, [], []);
      }
      const { closedTabs, survivingTabs } = await this.removeOwned(session, owned);
      if (survivingTabs.length === 0) {
        this.forget(session);
      }
      await this.save();
      return this.report(proof, closedTabs, survivingTabs);
    });
  }

  /**
   * Close only the explicitly listed session IDs that are positively verified in `storage.session`.
   * Never touches `personal`, `owner_borrowed`, or unverified restored `owner_review` groups.
   */
  closeOrphanSessions(
    ids: readonly string[],
    beforeClose: (tabIds: number[], sessionId: string) => Promise<void>,
  ): Promise<ClosedSessionResult[]> {
    return this.exclusive(async () => this.closeVerifiedSessionsLocked(new Set(ids), beforeClose));
  }

  /**
   * Close all positively verified same-browser-run owned sessions in `storage.session`.
   * Never touches `personal`, `owner_borrowed`, or unverified restored `owner_review` groups.
   */
  closeAllOwned(
    beforeClose: (tabIds: number[], sessionId: string) => Promise<void>,
  ): Promise<ClosedSessionResult[]> {
    return this.exclusive(async () => {
      // Record the full close set before the first fallible save. An interrupted
      // pause must leave every selected session eligible for the existing retry.
      for (const session of this.sessions.values()) {
        session.closing = true;
      }
      return this.closeVerifiedSessionsLocked(new Set(this.sessions.keys()), beforeClose);
    });
  }

  /**
   * Retry closing every session already marked `closing` and every persisted `pendingDiscardTabs`
   * survivor. Never touches active (`closing === false`) sessions, personal, borrowed, or review tabs.
   */
  retryPendingCleanup(
    beforeClose: (tabIds: number[], sessionId: string) => Promise<void>,
  ): Promise<CleanupRetryResult> {
    return this.exclusive(async () => {
      const closedTabs: number[] = [];
      const survivingTabs: number[] = [];
      const closingIds = [...this.sessions.values()]
        .filter((session) => session.closing)
        .map((session) => session.sessionId);
      if (closingIds.length > 0) {
        const results = await this.closeVerifiedSessionsLocked(new Set(closingIds), beforeClose);
        for (const result of results) {
          closedTabs.push(...result.closedTabs);
          survivingTabs.push(...result.survivingTabs);
        }
      }
      if (this.pendingDiscards.size > 0) {
        const pending = [...this.pendingDiscards.entries()];
        let changed = false;
        for (const [tabId, expectedGroupId] of pending) {
          const outcome = await this.discardPendingTab(tabId, expectedGroupId);
          if (outcome === "closed") {
            this.pendingDiscards.delete(tabId);
            changed = true;
            closedTabs.push(tabId);
          } else if (outcome === "released_or_gone") {
            this.pendingDiscards.delete(tabId);
            changed = true;
          } else {
            survivingTabs.push(tabId);
          }
        }
        if (changed) {
          await this.save();
        }
      }
      return { closedTabs, survivingTabs };
    });
  }

  /** Read back the verified tabs of a session. Never changes the browser. */
  verify(proof: OwnershipProof): Promise<CleanupReportMessage> {
    return this.exclusive(async () => {
      const session = await this.proven(proof);
      const live =
        session === undefined
          ? await this.unproven(proof)
          : (await this.liveTabs(session)).map((tab) => tab.id);
      return this.report(proof, [], live);
    });
  }

  /** The owner has looked at the quarantined groups. Their tabs stay as they are. */
  dismissReview(): Promise<void> {
    return this.exclusive(async () => {
      const digests = new Set(this.review.map((entry) => entry.reclaimDigest));
      const before = this.anchors.length;
      this.anchors = this.anchors.filter((anchor) => !digests.has(anchor.reclaimDigest));
      if (this.anchors.length !== before) {
        this.anchorsDirty = true;
      }
      this.review = [];
      await this.save();
    });
  }

  /** A page in `sourceTabId` opened `tabId`. Chrome reports only page-initiated tabs this way. */
  adopt(sourceTabId: number, tabId: number, destination = ""): Promise<void> {
    return this.exclusive(async () => {
      if (this.sessionOf(tabId) !== undefined) {
        return;
      }
      const session = this.sessions.get(this.sessionOf(sourceTabId) ?? "");
      if (session === undefined) {
        // The session ended before Chrome reported the popup, so nothing else would close it.
        const tombstone = this.liveTombstone(sourceTabId);
        if (tombstone !== undefined) {
          await this.discard(tabId, undefined, tombstone.groupId);
        }
        return;
      }
      await this.adoptLocked(session, tabId, sourceTabId, destination, "navigation");
    });
  }

  /**
   * Adopt a tab reported via `chrome.tabs.onCreated` when `openerTabId` points to an owned agent
   * tab (or a recently closed agent tab tombstone).
   *
   * Chrome also sets `openerTabId` to the active tab for unrelated user/browser new-tab actions
   * (`Ctrl+T` / `Target.createTarget` / browser UI). Browser-internal/new-tab URLs are never
   * adopted (even on the tombstone path), same-window ungrouped tabs from grouped openers are
   * ignored, and same-window ungrouped tabs from ungrouped openers are adopted here only when
   * blank (`""` or `about:blank`), leaving navigated page popups to `webNavigation`.
   */
  adoptFromCreated(openerTabId: number, tab: ChromeTab): Promise<void> {
    return this.exclusive(async () => {
      const tabId = tab.id;
      if (tabId === undefined || this.sessionOf(tabId) !== undefined) {
        return;
      }
      if (tab.pinned === true || isBrowserInternalTab(tab)) {
        return;
      }
      const liveTab = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
      if (liveTab === undefined || liveTab.pinned === true || isBrowserInternalTab(liveTab)) {
        return;
      }
      const effectiveGroupId = liveTab.groupId;
      if (effectiveGroupId === NO_GROUP && isBrowserCreatedLoadingBlankTab(tab)) {
        return;
      }
      const session = this.sessions.get(this.sessionOf(openerTabId) ?? "");
      if (session === undefined) {
        const tombstone = this.liveTombstone(openerTabId);
        if (tombstone !== undefined) {
          if (effectiveGroupId !== NO_GROUP && effectiveGroupId !== tombstone.groupId) {
            return;
          }
          await this.discard(tabId, undefined, tombstone.groupId);
        }
        return;
      }
      if (
        session.useTabGroups
          ? effectiveGroupId !== NO_GROUP && effectiveGroupId !== session.groupId
          : effectiveGroupId !== NO_GROUP
      ) {
        return;
      }
      const openerEntry = session.tabs.find((entry) => entry.id === openerTabId);
      if (openerEntry?.grouped === true && effectiveGroupId !== session.groupId) {
        const opener = await this.call(this.api.tabs.get(openerTabId)).catch(() => undefined);
        if (opener !== undefined && liveTab.windowId === opener.windowId) {
          return;
        }
      } else if (openerEntry?.grouped === false && effectiveGroupId === NO_GROUP) {
        const opener = await this.call(this.api.tabs.get(openerTabId)).catch(() => undefined);
        if (
          opener !== undefined &&
          liveTab.windowId === opener.windowId &&
          (!isBlankTab(tab) || !isBlankTab(liveTab))
        ) {
          return;
        }
      }
      await this.adoptLocked(session, tabId, openerTabId, tab.pendingUrl || tab.url || "", "tab");
    });
  }

  private async adoptLocked(
    session: SessionGroup,
    tabId: number,
    sourceTabId: number,
    destination: string,
    signal: PopupSource["signal"],
  ): Promise<void> {
    const opener = session.tabs.find((owned) => owned.id === sourceTabId);
    if (session.closing) {
      await this.discard(tabId, session, session.groupId);
      return;
    }
    if (session.tabs.length >= MAX_TABS_PER_SESSION) {
      await this.discard(tabId, undefined, session.groupId);
      return;
    }
    const liveTab = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
    if (liveTab === undefined || liveTab.pinned === true) {
      return;
    }
    if (
      session.useTabGroups
        ? liveTab.groupId !== NO_GROUP && liveTab.groupId !== session.groupId
        : liveTab.groupId !== NO_GROUP
    ) {
      return;
    }
    const entry: OwnedTab = { id: tabId, grouped: false };
    this.adopting.add(entry);
    session.tabs.push(entry);
    await this.save();
    if (session.useTabGroups) {
      try {
        await this.joinGroup(session, entry);
      } catch {
        // Popup windows cannot hold groups. The tab stays owned through its recorded ID.
      }
      await this.save();
    }
    const refreshed = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
    if (refreshed === undefined || !isOwnedInChrome(entry, session.groupId, refreshed)) {
      await this.drop(session, tabId);
      return;
    }
    this.adopting.delete(entry);
    const current = (owned: OwnedTab) =>
      this.sessions.get(session.sessionId) === session &&
      !session.closing &&
      session.tabs.includes(owned);
    this.listener.onAdopted(session.sessionId, refreshed, {
      tabId: sourceTabId,
      signal,
      destination,
      childCurrent: () => current(entry),
      openerCurrent: () => opener !== undefined && current(opener),
    });
  }

  /** Release a tab that the owner dragged out of its group (or moved into an owner group). */
  regrouped(tabId: number): Promise<void> {
    return this.exclusive(async () => {
      await this.releaseIfUnownedLocked(tabId);
    });
  }

  /** Release a tab immediately when the owner pins it. Never closes, unpins, or ungroups it. */
  tabPinned(tabId: number): Promise<void> {
    return this.exclusive(async () => {
      await this.releaseIfUnownedLocked(tabId);
    });
  }

  private async releaseIfUnownedLocked(tabId: number): Promise<void> {
    const pendingGroup = this.pendingDiscards.get(tabId);
    if (pendingGroup !== undefined) {
      const live = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
      const matches =
        live !== undefined &&
        live.pinned !== true &&
        (pendingGroup === NO_GROUP ? live.groupId === NO_GROUP : live.groupId === pendingGroup);
      if (!matches) {
        this.pendingDiscards.delete(tabId);
        await this.save();
      }
    }
    const session = this.sessions.get(this.sessionOf(tabId) ?? "");
    if (session === undefined) {
      return;
    }
    const live = await this.liveTabs(session);
    if (!live.some((tab) => tab.id === tabId)) {
      await this.drop(session, tabId, true);
    }
  }

  tabRemoved(tabId: number): Promise<void> {
    return this.exclusive(async () => {
      const removedPending = this.pendingDiscards.delete(tabId);
      const session = this.sessions.get(this.sessionOf(tabId) ?? "");
      if (session !== undefined) {
        await this.drop(session, tabId);
        return;
      }
      if (removedPending) {
        await this.save();
      }
    });
  }

  tabReplaced(newTabId: number, oldTabId: number): Promise<void> {
    return this.exclusive(async () => {
      const pendingGroup = this.pendingDiscards.get(oldTabId);
      if (pendingGroup !== undefined) {
        this.pendingDiscards.delete(oldTabId);
        this.recordPendingDiscard(newTabId, pendingGroup);
      }
      const session = this.sessions.get(this.sessionOf(oldTabId) ?? "");
      if (session !== undefined) {
        session.tabs = session.tabs.map((tab) =>
          tab.id === oldTabId ? { ...tab, id: newTabId } : tab,
        );
        await this.save();
        this.listener.onReplaced(session.sessionId, oldTabId, newTabId);
      } else if (pendingGroup !== undefined) {
        await this.save();
      }
    });
  }

  /** Chrome can restore a group long after startup, for example with "Reopen closed window". */
  groupSeen(group: ChromeTabGroup): Promise<void> {
    return this.exclusive(async () => {
      if (this.quarantine(group)) {
        await this.save();
      }
    });
  }

  groupRemoved(groupId: number): Promise<void> {
    return this.exclusive(async () => {
      if (this.review.some((entry) => entry.groupId === groupId)) {
        this.review = this.review.filter((entry) => entry.groupId !== groupId);
        await this.save();
      }
    });
  }

  /** Runs operations one at a time, so ownership is never read halfway through a change. */
  private exclusive<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.queue.then(operation);
    this.queue = result.catch(() => undefined);
    return result;
  }

  private call<T>(promise: Promise<T>): Promise<T> {
    return withTimeout(promise, API_TIMEOUT_MS, "browser call");
  }

  private active(sessionId: string): SessionGroup {
    const session = this.sessions.get(sessionId);
    if (session === undefined || session.closing) {
      throw new ExtensionError("unauthorized_caller", "unknown or closing session");
    }
    return session;
  }

  private async proven(proof: OwnershipProof): Promise<SessionGroup | undefined> {
    const session = this.sessions.get(proof.sessionId);
    const matches = session?.reclaimDigest === proof.reclaimDigest && (await isConsistent(proof));
    return matches ? session : undefined;
  }

  /** Tabs that survive because the caller did not prove ownership of an existing session. */
  private async unproven(proof: OwnershipProof): Promise<number[]> {
    const session = this.sessions.get(proof.sessionId);
    return session === undefined ? [] : (await this.liveTabs(session)).map((tab) => tab.id);
  }

  private async report(
    proof: OwnershipProof,
    closed: number[],
    surviving: number[],
  ): Promise<CleanupReportMessage> {
    return {
      type: "cleanup_report",
      session_id: proof.sessionId,
      generation: proof.generation,
      reclaim_digest: proof.reclaimDigest,
      closed_tabs: closed,
      surviving_tabs: surviving,
      owner_review_groups: await Promise.all(
        this.review.map(async ({ groupId }): Promise<OwnerReviewGroup> => {
          const tabs = await this.call(this.api.tabs.query({ groupId }));
          return { group_id: String(groupId), tab_count: tabs.length };
        }),
      ),
    };
  }

  /** Recorded tabs that Chrome still shows where this extension put them. */
  private async liveTabs(session: SessionGroup): Promise<OwnedTab[]> {
    const all = await this.call(this.api.tabs.query({}));
    const liveTabOf = new Map(all.map((tab) => [tab.id, tab]));
    return session.tabs.filter((tab) => {
      const live = liveTabOf.get(tab.id);
      return live !== undefined && isOwnedInChrome(tab, session.groupId, live);
    });
  }

  private async addTab(session: SessionGroup, url: string): Promise<ChromeTab> {
    const tab = await this.call(this.api.tabs.create({ url, active: false }));
    const entry: OwnedTab = { id: tabIdOf(tab), grouped: false };
    session.tabs.push(entry);
    await this.save();
    if (session.useTabGroups) {
      await this.joinGroup(session, entry);
      await this.save();
    }
    return tab;
  }

  private async closeVerifiedSessionsLocked(
    sessionIds: ReadonlySet<string>,
    beforeClose: (tabIds: number[], sessionId: string) => Promise<void>,
  ): Promise<ClosedSessionResult[]> {
    const results: ClosedSessionResult[] = [];
    for (const sessionId of sessionIds) {
      const session = this.sessions.get(sessionId);
      if (session === undefined) {
        continue;
      }
      session.closing = true;
      await this.save();
      const owned = await this.liveTabs(session);
      const ownedIds = owned.map((tab) => tab.id);
      await beforeClose(ownedIds, sessionId).catch(() => undefined);
      const { closedTabs, survivingTabs } = await this.removeOwned(session, owned);
      if (survivingTabs.length === 0) {
        this.forget(session);
      }
      results.push({ sessionId, closedTabs, survivingTabs });
    }
    if (results.length > 0) {
      await this.save();
    }
    return results;
  }

  private async joinGroup(session: SessionGroup, tab: OwnedTab): Promise<void> {
    const groups = await this.call(this.api.tabGroups.query({}));
    if (groups.some((group) => group.id === session.groupId)) {
      await this.call(this.api.tabs.group({ tabIds: [tab.id], groupId: session.groupId }));
      tab.grouped = true;
      await this.save();
      return;
    }
    const { windowId } = await this.call(this.api.tabs.get(tab.id));
    session.groupId = await this.call(
      this.api.tabs.group({ tabIds: [tab.id], createProperties: { windowId } }),
    );
    tab.grouped = true;
    await this.save();
    const { title, color } = session;
    await this.call(this.api.tabGroups.update(session.groupId, { title, color })).catch(
      () => undefined,
    );
  }

  /** Ungroup per tab, then remove, then read back. Never closes tabs the owner moved or pinned. */
  private async removeOwned(
    session: SessionGroup,
    trackedBefore?: readonly OwnedTab[],
  ): Promise<CleanupRetryResult> {
    session.closing = true;
    const all = await this.call(this.api.tabs.query({}));
    const liveTabOf = new Map(all.map((tab) => [tab.id, tab]));
    const initialTabs = trackedBefore ?? session.tabs;
    const releasedIds = new Set<number>();
    const stillOwned: OwnedTab[] = [];

    for (const tab of session.tabs) {
      const live = liveTabOf.get(tab.id);
      if (live === undefined) {
        continue;
      }
      if (!isOwnedInChrome(tab, session.groupId, live)) {
        releasedIds.add(tab.id);
        continue;
      }
      stillOwned.push(tab);
    }
    session.tabs = stillOwned;

    const ungroupFailed = new Set<number>();
    const removable: number[] = [];
    // Removing the last tab of a group leaves a ghost in Chrome's saved tab groups. Re-verify
    // each tab's live group and pin state immediately before ungrouping so a tab the owner pinned
    // or dragged out (to `NO_GROUP` or another group) is released and never ungrouped or closed.
    for (const tab of session.tabs) {
      if (!tab.grouped) {
        const live = await this.call(this.api.tabs.get(tab.id)).catch(() => undefined);
        if (live === undefined) {
          continue;
        }
        if (live.pinned === true || live.groupId !== NO_GROUP) {
          releasedIds.add(tab.id);
          continue;
        }
        removable.push(tab.id);
        continue;
      }
      const outcome = await this.attemptUngroupOwnedTab(tab.id, session.groupId);
      if (outcome.status === "ungrouped") {
        tab.grouped = false;
        removable.push(tab.id);
      } else if (outcome.status === "released_or_gone") {
        if (outcome.live) {
          releasedIds.add(tab.id);
        }
      } else {
        ungroupFailed.add(tab.id);
      }
    }
    let finalRemovable = removable;
    if (removable.length > 1) {
      const currentTabs = await this.call(this.api.tabs.query({}));
      const currentTabOf = new Map(currentTabs.map((tab) => [tab.id, tab]));
      finalRemovable = [];
      for (const id of removable) {
        const current = currentTabOf.get(id);
        if (current === undefined) {
          continue;
        }
        if (current.pinned === true || current.groupId !== NO_GROUP) {
          releasedIds.add(id);
          continue;
        }
        finalRemovable.push(id);
      }
    }
    session.tabs = session.tabs.filter(
      (tab) => ungroupFailed.has(tab.id) || finalRemovable.includes(tab.id),
    );
    await this.save();

    const removeResult =
      finalRemovable.length > 0
        ? await this.removeTabs(finalRemovable, session.groupId)
        : { survivors: [], released: [] };
    for (const id of removeResult.released) {
      releasedIds.add(id);
    }
    const survivingTabs = session.tabs
      .map((tab) => tab.id)
      .filter((id) => ungroupFailed.has(id) || removeResult.survivors.includes(id));
    session.tabs = session.tabs.filter((tab) => survivingTabs.includes(tab.id));

    for (const tabId of releasedIds) {
      this.listener.onReleased(session.sessionId, tabId);
    }

    const trackedIds = new Set([...initialTabs.map((tab) => tab.id), ...finalRemovable]);
    const closedTabs = [...trackedIds].filter(
      (id) => !survivingTabs.includes(id) && !releasedIds.has(id),
    );
    return { closedTabs, survivingTabs };
  }

  /**
   * Re-verify `live.pinned !== true && live.groupId === expectedGroupId` before ungrouping `tabId`.
   *
   * Returns `"released_or_gone"` whenever the tab closed, was pinned, or moved out of
   * `expectedGroupId` (to `NO_GROUP` or another group), so an owner-claimed tab is never ungrouped
   * or closed.
   */
  private async attemptUngroupOwnedTab(
    tabId: number,
    expectedGroupId: number,
  ): Promise<UngroupOwnedAttempt> {
    for (let attempt = 1; ; attempt += 1) {
      const live = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
      if (live === undefined || live.pinned === true || live.groupId !== expectedGroupId) {
        return { status: "released_or_gone", live: live !== undefined };
      }
      try {
        await this.call(this.api.tabs.ungroup([tabId]));
        return { status: "ungrouped" };
      } catch (error) {
        const after = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
        if (after === undefined || after.pinned === true || after.groupId !== expectedGroupId) {
          return { status: "released_or_gone", live: after !== undefined };
        }
        if (attempt >= RETRIES) {
          return { status: "failed", error };
        }
        await delay(RETRY_DELAY_MS);
      }
    }
  }

  private async ungroupOwnedTab(
    tabId: number,
    expectedGroupId: number,
  ): Promise<UngroupOwnedOutcome> {
    const result = await this.attemptUngroupOwnedTab(tabId, expectedGroupId);
    return result.status;
  }

  /**
   * Close a popup that no session may keep. It can have inherited the group of its opener.
   *
   * Never ungroups or closes a pinned tab or a tab in an unrelated group, never removes a
   * still-grouped tab if ungrouping failed (preventing saved-tab-group ghosts), and tracks
   * surviving popups on any closing session or in `storage.session` (`pendingDiscardTabs`) for
   * bounded cleanup retries.
   */
  private async discard(
    tabId: number,
    closingSession?: SessionGroup,
    expectedGroupId = NO_GROUP,
  ): Promise<boolean> {
    const tab = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
    if (tab === undefined || tab.pinned === true) {
      return true;
    }
    const allowedGroupId =
      expectedGroupId !== NO_GROUP ? expectedGroupId : (closingSession?.groupId ?? NO_GROUP);
    if (tab.groupId !== NO_GROUP) {
      if (allowedGroupId === NO_GROUP || tab.groupId !== allowedGroupId) {
        return true;
      }
      const outcome = await this.ungroupOwnedTab(tabId, allowedGroupId);
      if (outcome === "released_or_gone") {
        return true;
      }
      if (outcome === "failed") {
        await this.trackDiscardedSurvivor(tabId, allowedGroupId, closingSession);
        return false;
      }
    }
    const { survivors } = await this.removeTabs([tabId], tab.groupId);
    if (survivors.length > 0) {
      await this.trackDiscardedSurvivor(tabId, NO_GROUP, closingSession);
      return false;
    }
    return true;
  }

  private async discardPendingTab(
    tabId: number,
    expectedGroupId: number,
  ): Promise<"closed" | "released_or_gone" | "survived"> {
    const tab = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
    if (tab === undefined || tab.pinned === true) {
      return "released_or_gone";
    }
    if (expectedGroupId === NO_GROUP) {
      if (tab.groupId !== NO_GROUP) {
        return "released_or_gone";
      }
    } else {
      if (tab.groupId !== expectedGroupId) {
        return "released_or_gone";
      }
      const outcome = await this.ungroupOwnedTab(tabId, expectedGroupId);
      if (outcome === "released_or_gone") {
        return "released_or_gone";
      }
      if (outcome === "failed") {
        return "survived";
      }
      // Tab is now ungrouped in Chrome; persist NO_GROUP before removal in case removal fails.
      this.pendingDiscards.set(tabId, NO_GROUP);
      await this.save();
    }
    const { survivors, released } = await this.removeTabs([tabId], expectedGroupId);
    if (released.includes(tabId)) {
      return "released_or_gone";
    }
    return survivors.length === 0 ? "closed" : "survived";
  }

  private async trackDiscardedSurvivor(
    tabId: number,
    liveGroupId: number,
    closingSession?: SessionGroup,
  ): Promise<void> {
    if (closingSession?.closing) {
      if (!this.sessions.has(closingSession.sessionId)) {
        this.sessions.set(closingSession.sessionId, closingSession);
      }
      if (liveGroupId !== NO_GROUP && closingSession.groupId === NO_GROUP) {
        closingSession.groupId = liveGroupId;
      }
      const grouped = liveGroupId !== NO_GROUP && liveGroupId === closingSession.groupId;
      const existing = closingSession.tabs.find((entry) => entry.id === tabId);
      if (existing === undefined) {
        closingSession.tabs.push({ id: tabId, grouped });
      } else {
        existing.grouped = grouped;
      }
      await this.save();
      this.listener.onCleanupBacklog?.();
    } else {
      this.recordPendingDiscard(tabId, liveGroupId);
      await this.save();
      this.listener.onCleanupBacklog?.();
    }
  }

  private recordPendingDiscard(tabId: number, groupId: number): void {
    this.pendingDiscards.delete(tabId);
    this.pendingDiscards.set(tabId, groupId);
    while (this.pendingDiscards.size > MAX_PENDING_DISCARDS) {
      const oldest = this.pendingDiscards.keys().next().value;
      if (oldest === undefined) {
        break;
      }
      this.pendingDiscards.delete(oldest);
    }
  }

  private async removeTabs(
    tabIds: number[],
    groupId = NO_GROUP,
  ): Promise<{ readonly survivors: number[]; readonly released: number[] }> {
    if (tabIds.length === 0) {
      return { survivors: [], released: [] };
    }
    this.bury(tabIds, groupId);
    await this.saveTombstones().catch(() => undefined);
    const releasedSet = new Set<number>();
    // One call per tab: Chrome stops a batch at the first tab that no longer exists.
    // Re-verify `pinned !== true && groupId === NO_GROUP` right before removal so a concurrent
    // owner pin or move into a personal tab group never closes an owner-claimed tab.
    await Promise.allSettled(
      tabIds.map(async (id) => {
        let live: ChromeTab;
        try {
          live = await this.call(this.api.tabs.get(id));
        } catch (error) {
          if (isAlreadyDetachedError(error)) {
            return;
          }
          throw error;
        }
        if (live.pinned === true || live.groupId !== NO_GROUP) {
          releasedSet.add(id);
          return;
        }
        await withTimeout(this.api.tabs.remove([id]), REMOVE_TIMEOUT_MS, "tab removal");
      }),
    );
    const released = tabIds.filter((id) => releasedSet.has(id));
    if (released.length > 0) {
      for (const id of released) {
        this.recentlyClosedTabs.delete(id);
      }
      await this.saveTombstones().catch(() => undefined);
    }
    const attempted = tabIds.filter((id) => !releasedSet.has(id));
    let survivors: number[] = [];
    if (attempted.length > 0) {
      for (let attempt = 1; ; attempt += 1) {
        const live = new Set((await this.call(this.api.tabs.query({}))).map((tab) => tab.id));
        survivors = attempted.filter((id) => live.has(id));
        if (survivors.length === 0 || attempt >= RETRIES) {
          break;
        }
        await delay(RETRY_DELAY_MS);
      }
    }
    const removedIds = attempted.filter((id) => !survivors.includes(id));
    if (removedIds.length > 0) {
      // Refresh tombstones after Chrome confirms removal so the full TTL runs post-confirmation.
      this.bury(removedIds, groupId);
      await this.saveTombstones().catch(() => undefined);
    }
    return { survivors, released };
  }

  private liveTombstone(
    tabId: number,
  ): { readonly expiresAt: number; readonly groupId: number } | undefined {
    const entry = this.recentlyClosedTabs.get(tabId);
    if (entry === undefined || entry.expiresAt <= this.now()) {
      return undefined;
    }
    return entry;
  }

  private bury(tabIds: number[], groupId = NO_GROUP): void {
    const now = this.now();
    for (const [tabId, entry] of this.recentlyClosedTabs) {
      if (entry.expiresAt <= now) {
        this.recentlyClosedTabs.delete(tabId);
      }
    }
    for (const tabId of tabIds) {
      this.recentlyClosedTabs.set(tabId, { expiresAt: now + TOMBSTONE_TTL_MS, groupId });
    }
  }

  private serializedTombstones(): ClosedTabTombstone[] {
    const now = this.now();
    const live: ClosedTabTombstone[] = [];
    for (const [tabId, entry] of this.recentlyClosedTabs) {
      if (entry.expiresAt <= now) {
        this.recentlyClosedTabs.delete(tabId);
      } else {
        live.push(
          entry.groupId === NO_GROUP
            ? { tabId, expiresAt: entry.expiresAt }
            : { tabId, expiresAt: entry.expiresAt, groupId: entry.groupId },
        );
      }
    }
    return live;
  }

  private serializedPendingDiscards(): PendingDiscardTab[] {
    return [...this.pendingDiscards.entries()]
      .slice(-MAX_PENDING_DISCARDS)
      .map(([tabId, groupId]) => ({ tabId, groupId }));
  }

  private async saveTombstones(): Promise<void> {
    await this.call(
      this.api.storage.session.set({
        [TOMBSTONE_KEY]: this.serializedTombstones(),
      }),
    );
  }

  private async drop(session: SessionGroup, tabId: number, claimed = false): Promise<void> {
    session.tabs = session.tabs.filter((tab) => tab.id !== tabId);
    if (claimed) this.listener.onClaimed?.(session.sessionId, tabId);
    if (session.closing && session.tabs.length === 0) {
      this.forget(session);
    }
    await this.save();
    this.listener.onReleased(session.sessionId, tabId);
  }

  private forget(session: SessionGroup): void {
    this.sessions.delete(session.sessionId);
    const before = this.anchors.length;
    this.anchors = this.anchors.filter((anchor) => anchor.reclaimDigest !== session.reclaimDigest);
    if (this.anchors.length !== before) {
      this.anchorsDirty = true;
    }
  }

  private quarantine(group: ChromeTabGroup): boolean {
    const anchor = this.anchors.find((entry) => entry.title === group.title);
    const active = [...this.sessions.values()].some((session) => session.title === group.title);
    if (anchor === undefined || active || this.review.some((entry) => entry.groupId === group.id)) {
      return false;
    }
    this.review.push({ ...anchor, groupId: group.id });
    return true;
  }

  private async save(): Promise<void> {
    await this.call(
      this.api.storage.session.set({
        [SESSION_KEY]: [...this.sessions.values()],
        [REVIEW_KEY]: this.review,
        [TOMBSTONE_KEY]: this.serializedTombstones(),
        [PENDING_DISCARD_KEY]: this.serializedPendingDiscards(),
      }),
    );
    if (this.anchorsDirty) {
      await this.call(this.api.storage.local.set({ [ANCHOR_KEY]: this.anchors }));
      this.anchorsDirty = false;
    }
  }
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

/** Active task-scoped lease over one existing owner tab (`owner_borrowed`). Never closed or grouped. */
export interface BorrowedOwnerTab {
  readonly leaseId: string;
  readonly sessionId: string;
  readonly reclaimDigest: string;
  readonly tabId: number;
  readonly taskId: string;
  readonly agentId: string;
  readonly allowedOrigin: string;
  readonly urlPrefix: string | undefined;
  readonly purpose: string;
  readonly grantedAt: number;
  readonly expiresAt: number;
  /** Set when strict detach failed with `cleanup_unconfirmed`; awaits retry or `onDetach`. */
  pendingDetachReason?: string;
}

/** Metadata-only view of an active borrowed owner tab shown in the extension popup. */
export interface BorrowedTabSummary {
  readonly leaseId: string;
  readonly tabId: number;
  readonly taskId: string;
  readonly agentId: string;
  readonly origin: string;
  readonly purpose: string;
  readonly grantedAt: number;
  readonly expiresAt: number;
}

export interface OwnerBorrowedListener {
  /**
   * Synchronously purge planted state and strictly confirm `chrome.debugger.detach`.
   * Must throw `ExtensionError("cleanup_unconfirmed", ...)` if Chrome does not confirm detachment.
   */
  strictIsolate?(tabId: number): Promise<void>;
  /** Runs when a lease ends. Must strictly detach `chrome.debugger` ONLY and NEVER close the tab. */
  onDetached(lease: BorrowedOwnerTab, reason: string, tabPreserved: boolean): Promise<void>;
}

function isBorrowedOwnerTab(value: unknown): value is BorrowedOwnerTab {
  return (
    isObject(value) &&
    typeof value.leaseId === "string" &&
    typeof value.sessionId === "string" &&
    typeof value.reclaimDigest === "string" &&
    typeof value.tabId === "number" &&
    typeof value.taskId === "string" &&
    typeof value.agentId === "string" &&
    typeof value.allowedOrigin === "string" &&
    typeof value.purpose === "string" &&
    typeof value.grantedAt === "number" &&
    typeof value.expiresAt === "number"
  );
}

function isAuditEntry(value: unknown): value is OwnerTabAuditEntry {
  return (
    isObject(value) &&
    typeof value.lease_id === "string" &&
    typeof value.task_id === "string" &&
    typeof value.agent_id === "string" &&
    typeof value.origin === "string" &&
    typeof value.purpose === "string" &&
    typeof value.granted_at === "number" &&
    (value.detached_at === null || typeof value.detached_at === "number") &&
    typeof value.reason === "string"
  );
}

/**
 * Manages task-scoped `owner_borrowed` tab leases and bounded metadata-only local audit records.
 *
 * Invariants:
 * - Least-data local matching: never discloses unmatched tabs to the host.
 * - Never adds/removes borrowed tabs from any `SessionGroup` or calls `chrome.tabs.remove`.
 * - Bounded TTL enforced by both exact in-memory timers and periodic `chrome.alarms` sweeps.
 */
export class OwnerBorrowedRegistry {
  private readonly api: ChromeApi;
  private readonly listener: OwnerBorrowedListener;
  private readonly now: () => number;
  private readonly leases = new Map<string, BorrowedOwnerTab>();
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  private audit: OwnerTabAuditEntry[] = [];
  private queue: Promise<unknown> = Promise.resolve();

  constructor(api: ChromeApi, listener: OwnerBorrowedListener, now: () => number = Date.now) {
    this.api = api;
    this.listener = listener;
    this.now = now;
  }

  get activeCount(): number {
    return this.leases.size;
  }

  summaries(): BorrowedTabSummary[] {
    return [...this.leases.values()].map((lease) => ({
      leaseId: lease.leaseId,
      tabId: lease.tabId,
      taskId: lease.taskId,
      agentId: lease.agentId,
      origin: lease.allowedOrigin,
      purpose: lease.purpose,
      grantedAt: lease.grantedAt,
      expiresAt: lease.expiresAt,
    }));
  }

  auditEntries(limit?: number): OwnerTabAuditEntry[] {
    const cap =
      limit === undefined
        ? MAX_OWNER_TAB_AUDIT_ENTRIES
        : Math.max(0, Math.min(limit, MAX_OWNER_TAB_AUDIT_ENTRIES));
    return this.audit.slice(0, cap).map((entry) => ({ ...entry }));
  }

  allows(sessionId: string, tabId: number): boolean {
    for (const lease of this.leases.values()) {
      if (lease.sessionId === sessionId && lease.tabId === tabId) {
        return true;
      }
    }
    return false;
  }

  hasSession(sessionId: string): boolean {
    return this.bySession(sessionId) !== undefined;
  }

  hasTab(tabId: number): boolean {
    return this.byTab(tabId) !== undefined;
  }

  isPendingDetach(tabId: number): boolean {
    return this.byTab(tabId)?.pendingDetachReason !== undefined;
  }

  sessionOf(tabId: number): string | undefined {
    return this.byTab(tabId)?.sessionId;
  }

  byTab(tabId: number): BorrowedOwnerTab | undefined {
    for (const lease of this.leases.values()) {
      if (lease.tabId === tabId) {
        return lease;
      }
    }
    return undefined;
  }

  bySession(sessionId: string): BorrowedOwnerTab | undefined {
    for (const lease of this.leases.values()) {
      if (lease.sessionId === sessionId) {
        return lease;
      }
    }
    return undefined;
  }

  byLease(leaseId: string): BorrowedOwnerTab | undefined {
    return this.leases.get(leaseId);
  }

  activeLeases(): BorrowedOwnerTab[] {
    return [...this.leases.values()];
  }

  load(): Promise<void> {
    return this.exclusive(async () => {
      const [session, local] = await Promise.all([
        this.call(this.api.storage.session.get(BORROWED_KEY)),
        this.call(this.api.storage.local.get(AUDIT_KEY)),
      ]);
      this.audit = listOf(local[AUDIT_KEY], isAuditEntry).slice(0, MAX_OWNER_TAB_AUDIT_ENTRIES);
      this.clearAllTimers();
      this.leases.clear();
      const loaded = listOf(session[BORROWED_KEY], isBorrowedOwnerTab);
      const current = this.now();
      for (const lease of loaded) {
        this.leases.set(lease.leaseId, lease);
        const dueReason =
          lease.pendingDetachReason ?? (lease.expiresAt <= current ? "lease_expired" : undefined);
        if (dueReason !== undefined) {
          try {
            await this.runStrictIsolateLocked(lease, dueReason);
          } catch (error) {
            if (this.isCleanupUnconfirmed(error)) {
              continue;
            }
            throw error;
          }
          await this.finalizeDetach(lease, dueReason);
        } else {
          this.armTimer(lease);
        }
      }
      await this.syncAlarm();
      await this.save();
    });
  }

  /** Locally match one eligible owner tab without ever disclosing unrelated tabs. */
  attach(
    request: OwnerTabAttachRequest,
    options: {
      protectedDomains: readonly string[];
      isExcludedTab: (tabId: number) => boolean;
      totalActiveSessions: number;
    },
  ): Promise<{ lease: BorrowedOwnerTab; tab: ChromeTab }> {
    return this.exclusive(async () => {
      await this.sweepExpiredLocked(false);
      if (request.proof.generation === "" || !(await isConsistent(request.proof))) {
        throw new ExtensionError("unauthorized_caller", "generation does not match its digest");
      }
      if (this.leases.has(request.leaseId) || this.hasSession(request.proof.sessionId)) {
        throw new ExtensionError("invalid_configuration", "lease or session is already active");
      }
      if (options.totalActiveSessions >= MAX_SESSIONS_PER_PROFILE) {
        throw new ExtensionError("browser_unavailable", "too many sessions on this profile");
      }
      const canonicalOrigin = parseAllowedOrigin(request.allowedOrigin, options.protectedDomains);
      const normalizedPrefix = normalizeUrlPrefix(
        request.urlPrefix,
        canonicalOrigin,
        options.protectedDomains,
      );
      const purpose = validateOwnerTabPurpose(request.purpose);
      const ttlSecs = clampOwnerTabTtlSecs(request.leaseTtlSecs);

      const allTabs = await this.call(this.api.tabs.query({}));
      const candidates = allTabs.filter((tab) => {
        if (tab.id === undefined) {
          return false;
        }
        if (options.isExcludedTab(tab.id) || this.hasTab(tab.id)) {
          return false;
        }
        if (request.tabId !== undefined && tab.id !== request.tabId) {
          return false;
        }
        if (tab.status === "loading") {
          return false;
        }
        if (typeof tab.pendingUrl === "string" && tab.pendingUrl.trim().length > 0) {
          return false;
        }
        return matchesOwnerTabUrl(
          tab.url ?? "",
          canonicalOrigin,
          normalizedPrefix,
          options.protectedDomains,
        );
      });

      if (candidates.length === 0) {
        throw new ExtensionError("target_not_found", "no matching owner tab found");
      }

      candidates.sort((a, b) => {
        if (a.active !== b.active) {
          return a.active ? -1 : 1;
        }
        return (a.id ?? 0) - (b.id ?? 0);
      });
      const matched = candidates[0];
      if (matched === undefined || matched.id === undefined) {
        throw new ExtensionError("target_not_found", "no matching owner tab found");
      }

      const grantedAt = this.now();
      const expiresAt = grantedAt + ttlSecs * 1_000;
      const lease: BorrowedOwnerTab = {
        leaseId: request.leaseId,
        sessionId: request.proof.sessionId,
        reclaimDigest: request.proof.reclaimDigest,
        tabId: matched.id,
        taskId: request.taskId,
        agentId: request.agentId,
        allowedOrigin: canonicalOrigin,
        urlPrefix: normalizedPrefix,
        purpose,
        grantedAt,
        expiresAt,
      };
      this.leases.set(lease.leaseId, lease);
      this.audit = [
        {
          lease_id: lease.leaseId,
          task_id: lease.taskId,
          agent_id: lease.agentId,
          origin: lease.allowedOrigin,
          purpose: lease.purpose,
          granted_at: grantedAt,
          detached_at: null,
          reason: "active",
        },
        ...this.audit,
      ].slice(0, MAX_OWNER_TAB_AUDIT_ENTRIES);
      this.armTimer(lease);
      await this.syncAlarm();
      await this.save();
      await this.showIndicator(lease.tabId);
      return { lease, tab: matched };
    });
  }

  /** Strictly detach a borrowed lease (never closes the tab). */
  detach(
    leaseOrSessionId: string,
    reason: string,
    proof?: OwnershipProof,
    beforeDetach?: (lease: BorrowedOwnerTab) => Promise<void>,
  ): Promise<{ lease: BorrowedOwnerTab; tabPreserved: boolean } | undefined> {
    return this.exclusive(async () => {
      const lease = this.leases.get(leaseOrSessionId) ?? this.bySession(leaseOrSessionId);
      if (lease === undefined) {
        return undefined;
      }
      if (proof !== undefined) {
        const valid =
          proof.sessionId === lease.sessionId &&
          proof.reclaimDigest === lease.reclaimDigest &&
          (await isConsistent(proof));
        if (!valid) {
          throw new ExtensionError("unauthorized_caller", "recovery digest mismatch");
        }
      }
      await this.runStrictIsolateLocked(lease, reason, beforeDetach, false);
      const tabPreserved = await this.finalizeDetach(lease, reason, false);
      await this.syncAlarm();
      await this.save();
      return { lease, tabPreserved };
    });
  }

  detachByTab(tabId: number, reason: string, tabAlreadyClosed = false): Promise<boolean> {
    return this.exclusive(async () => {
      const lease = this.byTab(tabId);
      if (lease === undefined) {
        return false;
      }
      const confirmedClosed = tabAlreadyClosed && (await this.isTabConfirmedAbsent(tabId));
      await this.runStrictIsolateLocked(lease, reason, undefined, confirmedClosed);
      await this.finalizeDetach(lease, reason, confirmedClosed);
      await this.syncAlarm();
      await this.save();
      return true;
    });
  }

  /**
   * Finalize a borrowed lease whose debugger detachment Chrome just confirmed via
   * `chrome.debugger.onDetach`, preserving any pending detach reason recorded on timeout.
   */
  confirmDetachedByTab(tabId: number, fallbackReason: string): Promise<boolean> {
    return this.exclusive(async () => {
      const lease = this.byTab(tabId);
      if (lease === undefined) {
        return false;
      }
      const effectiveReason = lease.pendingDetachReason ?? fallbackReason;
      await this.finalizeDetach(lease, effectiveReason);
      await this.syncAlarm();
      await this.save();
      return true;
    });
  }

  detachAll(reason: string): Promise<void> {
    return this.exclusive(async () => {
      const active = [...this.leases.values()];
      if (active.length === 0) {
        return;
      }
      for (const lease of active) {
        const effectiveReason = lease.pendingDetachReason ?? reason;
        try {
          await this.runStrictIsolateLocked(lease, effectiveReason);
        } catch (error) {
          if (this.isCleanupUnconfirmed(error)) {
            continue;
          }
          throw error;
        }
        await this.finalizeDetach(lease, effectiveReason);
      }
      await this.syncAlarm();
      await this.save();
    });
  }

  sweepExpired(): Promise<void> {
    return this.exclusive(async () => {
      await this.sweepExpiredLocked(true);
    });
  }

  /** Re-apply the visible borrowed indicator after a page load clears Chrome's tab badge. */
  async showIndicator(tabId: number): Promise<void> {
    const title = this.api.i18n.getMessage("borrowedTabTitle");
    await Promise.allSettled([
      this.api.action.setBadgeText({ tabId, text: "ON" }),
      this.api.action.setBadgeBackgroundColor({ tabId, color: BORROWED_BADGE_COLOR }),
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

  private isCleanupUnconfirmed(error: unknown): boolean {
    return error instanceof ExtensionError && error.code === "cleanup_unconfirmed";
  }

  private cancelTimer(leaseId: string): void {
    const timer = this.timers.get(leaseId);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(leaseId);
    }
  }

  private async markUnconfirmedDetachLocked(
    lease: BorrowedOwnerTab,
    reason: string,
  ): Promise<void> {
    if (lease.pendingDetachReason === undefined) {
      lease.pendingDetachReason = reason;
    }
    this.cancelTimer(lease.leaseId);
    await this.clearIndicator(lease.tabId);
    await this.syncAlarm();
    await this.save();
  }

  private async isTabConfirmedAbsent(tabId: number): Promise<boolean> {
    try {
      await this.call(this.api.tabs.get(tabId));
      return false;
    } catch (error) {
      return isAlreadyDetachedError(error);
    }
  }

  private async runStrictIsolateLocked(
    lease: BorrowedOwnerTab,
    reason: string,
    beforeDetach?: (lease: BorrowedOwnerTab) => Promise<void>,
    tabConfirmedClosed = false,
  ): Promise<void> {
    if (tabConfirmedClosed) {
      return;
    }
    const strictIsolate = this.listener.strictIsolate;
    const isolate =
      beforeDetach ??
      (strictIsolate === undefined
        ? undefined
        : (target: BorrowedOwnerTab) => strictIsolate(target.tabId));
    if (isolate === undefined) {
      return;
    }
    try {
      await isolate(lease);
    } catch (error) {
      if (this.isCleanupUnconfirmed(error)) {
        await this.markUnconfirmedDetachLocked(lease, reason);
      }
      throw error;
    }
  }

  private async sweepExpiredLocked(retryUnconfirmed = true): Promise<void> {
    const current = this.now();
    const expired = [...this.leases.values()].filter((lease) =>
      retryUnconfirmed
        ? lease.pendingDetachReason !== undefined || lease.expiresAt <= current
        : lease.pendingDetachReason === undefined && lease.expiresAt <= current,
    );
    if (expired.length === 0) {
      return;
    }
    for (const lease of expired) {
      const effectiveReason = lease.pendingDetachReason ?? "lease_expired";
      try {
        await this.runStrictIsolateLocked(lease, effectiveReason);
      } catch (error) {
        if (this.isCleanupUnconfirmed(error)) {
          continue;
        }
        throw error;
      }
      await this.finalizeDetach(lease, effectiveReason);
    }
    await this.syncAlarm();
    await this.save();
  }

  private async finalizeDetach(
    lease: BorrowedOwnerTab,
    reason: string,
    tabConfirmedClosed = false,
  ): Promise<boolean> {
    this.leases.delete(lease.leaseId);
    this.cancelTimer(lease.leaseId);
    const tabPreserved = tabConfirmedClosed
      ? false
      : await this.call(this.api.tabs.get(lease.tabId))
          .then(() => true)
          .catch(() => false);
    const detachedAt = this.now();
    const entry = this.audit.find((item) => item.lease_id === lease.leaseId);
    if (entry !== undefined && entry.detached_at === null) {
      entry.detached_at = detachedAt;
      entry.reason = reason;
    }
    await this.listener.onDetached(lease, reason, tabPreserved);
    if (tabPreserved) {
      await this.clearIndicator(lease.tabId);
    }
    return tabPreserved;
  }

  private armTimer(lease: BorrowedOwnerTab): void {
    const existing = this.timers.get(lease.leaseId);
    if (existing !== undefined) {
      clearTimeout(existing);
    }
    const waitMs = Math.max(0, lease.expiresAt - this.now());
    const timer = setTimeout(() => {
      this.detach(lease.leaseId, "lease_expired").catch(() => undefined);
    }, waitMs);
    this.timers.set(lease.leaseId, timer);
  }

  private clearAllTimers(): void {
    for (const timer of this.timers.values()) {
      clearTimeout(timer);
    }
    this.timers.clear();
  }

  private async syncAlarm(): Promise<void> {
    if (this.leases.size > 0) {
      await this.call(
        this.api.alarms.create(OWNER_LEASE_ALARM, { periodInMinutes: OWNER_LEASE_ALARM_MINUTES }),
      ).catch(() => undefined);
    } else {
      await this.call(this.api.alarms.clear(OWNER_LEASE_ALARM)).catch(() => undefined);
    }
  }

  private exclusive<T>(operation: () => Promise<T>): Promise<T> {
    const result = this.queue.then(operation);
    this.queue = result.catch(() => undefined);
    return result;
  }

  private call<T>(promise: Promise<T>): Promise<T> {
    return withTimeout(promise, API_TIMEOUT_MS, "browser call");
  }

  private async save(): Promise<void> {
    await this.call(
      this.api.storage.session.set({
        [BORROWED_KEY]: [...this.leases.values()],
      }),
    );
    await this.call(this.api.storage.local.set({ [AUDIT_KEY]: this.audit }));
  }
}
