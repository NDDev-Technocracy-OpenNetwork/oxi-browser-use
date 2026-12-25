// Strict tab ownership. A tab belongs to a session only when this extension created it, or when a
// page inside such a tab opened it. The proof lives in `storage.session`, which Chrome clears when
// the browser restarts, so restored groups can never be mistaken for owned ones.

import type { ChromeApi, ChromeTab, ChromeTabGroup } from "./chrome.ts";
import type { OwnerTabAuditEntry } from "./contract.generated.ts";
import {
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
import { withTimeout } from "./restore.ts";

const SESSION_KEY = "ownedGroups";
const REVIEW_KEY = "ownerReview";
const ANCHOR_KEY = "groupAnchors";
const BORROWED_KEY = "ownerBorrowedLeases";
const AUDIT_KEY = "ownerTabAudit";
export const OWNER_LEASE_ALARM = "owner-lease-sweep";
const OWNER_LEASE_ALARM_MINUTES = 0.5;
const BORROWED_BADGE_COLOR = "#b3261e";
const NO_GROUP = -1;
const MAX_ANCHORS = 128;
const MAX_TITLE_LENGTH = 40;
const API_TIMEOUT_MS = 5_000;
const REMOVE_TIMEOUT_MS = 3_000;
const RETRIES = 5;
const RETRY_DELAY_MS = 100;
/** How long a removed tab is remembered. Chrome reports the popups of a page asynchronously. */
export const TOMBSTONE_TTL_MS = 15_000;
const GROUP_COLORS = "grey blue red yellow green pink purple cyan orange".split(" ");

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
  groupId: number;
  tabs: OwnedTab[];
  /** Set once cleanup started: no command, popup, or regrouping can use the session any more. */
  closing: boolean;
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

export interface GroupListener {
  /** A page in an owned tab opened another tab, which now belongs to the same session. */
  onAdopted(sessionId: string, tab: ChromeTab): void;
  /** An owned tab was closed, or the owner moved it out of the group. */
  onReleased(sessionId: string, tabId: number): void;
  onReplaced(sessionId: string, oldTabId: number, newTabId: number): void;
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
  private review: ReviewGroup[] = [];
  private queue: Promise<unknown> = Promise.resolve();
  private readonly now: () => number;
  /** Removed agent tabs and when to forget them. A popup of such a tab has no session to join. */
  private readonly recentlyClosedTabs = new Map<number, number>();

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

  owns(sessionId: string, tabId: number): boolean {
    const session = this.sessions.get(sessionId);
    return session?.closing === false && session.tabs.some((tab) => tab.id === tabId);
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

  /** Load proofs after a service worker start and quarantine groups that have none. */
  load(): Promise<void> {
    return this.exclusive(async () => {
      const [session, local] = await Promise.all([
        this.call(this.api.storage.session.get([SESSION_KEY, REVIEW_KEY])),
        this.call(this.api.storage.local.get(ANCHOR_KEY)),
      ]);
      this.anchors = listOf(local[ANCHOR_KEY], isAnchor);
      this.review = listOf(session[REVIEW_KEY], isReview);
      this.sessions.clear();
      for (const group of listOf(session[SESSION_KEY], isSessionGroup)) {
        group.closing = group.closing === true;
        group.tabs = await this.liveTabs(group);
        this.sessions.set(group.sessionId, group);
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

  open(proof: OwnershipProof, title: string, color: string): Promise<{ groupId: number }> {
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
      const session: SessionGroup = {
        sessionId: proof.sessionId,
        reclaimDigest: proof.reclaimDigest,
        title: groupTitle(title, proof.reclaimDigest),
        color: GROUP_COLORS.includes(color) ? color : "blue",
        groupId: NO_GROUP,
        tabs: [],
        closing: false,
      };
      this.sessions.set(session.sessionId, session);
      // Saved before the group exists: a crash must never leave a group nobody recognizes.
      this.anchors = [...this.anchors, session]
        .slice(-MAX_ANCHORS)
        .map((entry) => ({ title: entry.title, reclaimDigest: entry.reclaimDigest }));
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
        throw new ExtensionError("unauthorized_caller", "tab does not belong to this session");
      }
      // Always, not only for the last tab: another tab can leave the group at any moment, and
      // removing the last grouped tab would leave a ghost in Chrome's saved tab groups.
      if (tab.grouped) {
        await this.ungroup([tabId]);
        tab.grouped = false;
        await this.save();
      }
      const survivors = await this.removeTabs([tabId]);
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
      const owned = await this.liveTabs(session);
      await beforeClose(owned.map((tab) => tab.id));
      if (keepTabs) {
        const grouped = owned.filter((tab) => tab.grouped).map((tab) => tab.id);
        // Released tabs belong to the owner now, even if Chrome refuses to take the group away.
        await this.ungroup(grouped).catch(() => undefined);
        this.forget(session);
        await this.save();
        return this.report(proof, [], []);
      }
      const survivors = await this.removeOwned(session);
      if (survivors.length === 0) {
        this.forget(session);
      }
      await this.save();
      const closed = owned.map((tab) => tab.id).filter((id) => !survivors.includes(id));
      return this.report(proof, closed, survivors);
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
      this.anchors = this.anchors.filter((anchor) => !digests.has(anchor.reclaimDigest));
      this.review = [];
      await this.save();
    });
  }

  /** A page in `sourceTabId` opened `tabId`. Chrome reports only page-initiated tabs this way. */
  adopt(sourceTabId: number, tabId: number): Promise<void> {
    return this.exclusive(async () => {
      if (this.sessionOf(tabId) !== undefined) {
        return;
      }
      const session = this.sessions.get(this.sessionOf(sourceTabId) ?? "");
      if (session === undefined) {
        // The session ended before Chrome reported the popup, so nothing else would close it.
        if ((this.recentlyClosedTabs.get(sourceTabId) ?? 0) > this.now()) {
          await this.discard(tabId);
        }
        return;
      }
      if (session.closing || session.tabs.length >= MAX_TABS_PER_SESSION) {
        await this.discard(tabId);
        return;
      }
      const entry: OwnedTab = { id: tabId, grouped: false };
      session.tabs.push(entry);
      await this.save();
      try {
        await this.joinGroup(session, entry);
      } catch {
        // Popup windows cannot hold groups. The tab stays owned through its recorded ID.
      }
      await this.save();
      this.listener.onAdopted(session.sessionId, await this.call(this.api.tabs.get(tabId)));
    });
  }

  /** Release a tab that the owner dragged out of its group. */
  regrouped(tabId: number): Promise<void> {
    return this.exclusive(async () => {
      const session = this.sessions.get(this.sessionOf(tabId) ?? "");
      if (session === undefined || session.closing) {
        return;
      }
      const live = await this.liveTabs(session);
      if (!live.some((tab) => tab.id === tabId)) {
        await this.drop(session, tabId);
      }
    });
  }

  tabRemoved(tabId: number): Promise<void> {
    return this.exclusive(async () => {
      const session = this.sessions.get(this.sessionOf(tabId) ?? "");
      if (session !== undefined) {
        await this.drop(session, tabId);
      }
    });
  }

  tabReplaced(newTabId: number, oldTabId: number): Promise<void> {
    return this.exclusive(async () => {
      const session = this.sessions.get(this.sessionOf(oldTabId) ?? "");
      if (session !== undefined) {
        session.tabs = session.tabs.map((tab) =>
          tab.id === oldTabId ? { ...tab, id: newTabId } : tab,
        );
        await this.save();
        this.listener.onReplaced(session.sessionId, oldTabId, newTabId);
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
    const groupOf = new Map(all.map((tab) => [tab.id, tab.groupId]));
    return session.tabs.filter((tab) => {
      const groupId = groupOf.get(tab.id);
      return groupId !== undefined && (!tab.grouped || groupId === session.groupId);
    });
  }

  private async addTab(session: SessionGroup, url: string): Promise<ChromeTab> {
    const tab = await this.call(this.api.tabs.create({ url, active: false }));
    const entry: OwnedTab = { id: tabIdOf(tab), grouped: false };
    session.tabs.push(entry);
    await this.save();
    await this.joinGroup(session, entry);
    await this.save();
    return tab;
  }

  private async joinGroup(session: SessionGroup, tab: OwnedTab): Promise<void> {
    const groups = await this.call(this.api.tabGroups.query({}));
    if (groups.some((group) => group.id === session.groupId)) {
      await this.call(this.api.tabs.group({ tabIds: [tab.id], groupId: session.groupId }));
      tab.grouped = true;
      return;
    }
    const { windowId } = await this.call(this.api.tabs.get(tab.id));
    session.groupId = await this.call(
      this.api.tabs.group({ tabIds: [tab.id], createProperties: { windowId } }),
    );
    tab.grouped = true;
    const { title, color } = session;
    await this.call(this.api.tabGroups.update(session.groupId, { title, color }));
  }

  /** Ungroup, then remove, then read back. Returns the owned tabs that still exist. */
  private async removeOwned(session: SessionGroup): Promise<number[]> {
    session.closing = true;
    session.tabs = await this.liveTabs(session);
    const grouped = session.tabs.filter((tab) => tab.grouped);
    // Removing the last tab of a group leaves a ghost in Chrome's saved tab groups. A tab whose
    // ungrouping fails is therefore kept and reported as a survivor.
    try {
      await this.ungroup(grouped.map((tab) => tab.id));
    } catch {
      return session.tabs.map((tab) => tab.id);
    }
    for (const tab of grouped) {
      tab.grouped = false;
    }
    await this.save();
    const survivors = await this.removeTabs(session.tabs.map((tab) => tab.id));
    session.tabs = session.tabs.filter((tab) => survivors.includes(tab.id));
    return survivors;
  }

  /** Chrome rejects tab strip edits while the owner is dragging a tab, so this retries briefly. */
  private async ungroup(tabIds: number[]): Promise<void> {
    if (tabIds.length === 0) {
      return;
    }
    for (let attempt = 1; ; attempt += 1) {
      try {
        await this.call(this.api.tabs.ungroup(tabIds));
        return;
      } catch (error) {
        if (attempt >= RETRIES) {
          throw error;
        }
        await delay(RETRY_DELAY_MS);
      }
    }
  }

  /** Close a popup that no session may keep. It can have inherited the group of its opener. */
  private async discard(tabId: number): Promise<void> {
    const tab = await this.call(this.api.tabs.get(tabId)).catch(() => undefined);
    if (tab !== undefined && tab.groupId !== NO_GROUP) {
      await this.ungroup([tabId]).catch(() => undefined);
    }
    await this.removeTabs([tabId]);
  }

  private async removeTabs(tabIds: number[]): Promise<number[]> {
    this.bury(tabIds);
    // One call per tab: Chrome stops a batch at the first tab that no longer exists.
    await Promise.allSettled(
      tabIds.map((id) => withTimeout(this.api.tabs.remove([id]), REMOVE_TIMEOUT_MS, "tab removal")),
    );
    for (let attempt = 1; ; attempt += 1) {
      const live = new Set((await this.call(this.api.tabs.query({}))).map((tab) => tab.id));
      const survivors = tabIds.filter((id) => live.has(id));
      if (survivors.length === 0 || attempt >= RETRIES) {
        return survivors;
      }
      await delay(RETRY_DELAY_MS);
    }
  }

  private bury(tabIds: number[]): void {
    const now = this.now();
    for (const [tabId, expiry] of this.recentlyClosedTabs) {
      if (expiry <= now) {
        this.recentlyClosedTabs.delete(tabId);
      }
    }
    for (const tabId of tabIds) {
      this.recentlyClosedTabs.set(tabId, now + TOMBSTONE_TTL_MS);
    }
  }

  private async drop(session: SessionGroup, tabId: number): Promise<void> {
    session.tabs = session.tabs.filter((tab) => tab.id !== tabId);
    if (session.closing && session.tabs.length === 0) {
      this.forget(session);
    }
    await this.save();
    this.listener.onReleased(session.sessionId, tabId);
  }

  private forget(session: SessionGroup): void {
    this.sessions.delete(session.sessionId);
    this.anchors = this.anchors.filter((anchor) => anchor.reclaimDigest !== session.reclaimDigest);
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
      }),
    );
    await this.call(this.api.storage.local.set({ [ANCHOR_KEY]: this.anchors }));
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
        if (lease.expiresAt <= current) {
          await this.finalizeDetach(lease, "lease_expired");
        } else {
          this.leases.set(lease.leaseId, lease);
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
      await this.sweepExpiredLocked();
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
      if (beforeDetach !== undefined) {
        await beforeDetach(lease);
      }
      const tabPreserved = await this.finalizeDetach(lease, reason);
      await this.syncAlarm();
      await this.save();
      return { lease, tabPreserved };
    });
  }

  detachByTab(tabId: number, reason: string): Promise<boolean> {
    return this.exclusive(async () => {
      const lease = this.byTab(tabId);
      if (lease === undefined) {
        return false;
      }
      await this.finalizeDetach(lease, reason);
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
        await this.finalizeDetach(lease, reason);
      }
      await this.syncAlarm();
      await this.save();
    });
  }

  sweepExpired(): Promise<void> {
    return this.exclusive(async () => {
      await this.sweepExpiredLocked();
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

  private async sweepExpiredLocked(): Promise<void> {
    const current = this.now();
    const expired = [...this.leases.values()].filter((lease) => lease.expiresAt <= current);
    if (expired.length === 0) {
      return;
    }
    for (const lease of expired) {
      await this.finalizeDetach(lease, "lease_expired");
    }
    await this.syncAlarm();
    await this.save();
  }

  private async finalizeDetach(lease: BorrowedOwnerTab, reason: string): Promise<boolean> {
    this.leases.delete(lease.leaseId);
    const timer = this.timers.get(lease.leaseId);
    if (timer !== undefined) {
      clearTimeout(timer);
      this.timers.delete(lease.leaseId);
    }
    const tabPreserved =
      reason === "tab_closed"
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
